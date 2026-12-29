import AppKit
import Foundation

/// The ways into this Mac from another device, and whether they ask for the login.
struct WaysIn: Equatable, Sendable {
    var tailscale = false
    var direct = false
    var login = false

    init(tailscale: Bool = false, direct: Bool = false, login: Bool = false) {
        self.tailscale = tailscale
        self.direct = direct
        self.login = login
    }

    init?(word: String) {
        let all = [false, true].flatMap { login in
            [false, true].flatMap { direct in
                [false, true].map { WaysIn(tailscale: $0, direct: direct, login: login) }
            }
        }
        guard let ways = all.first(where: { $0.word == word }) else { return nil }
        self = ways
    }

    var word: String {
        let names = [tailscale ? "tailscale" : nil, direct ? "direct" : nil, login ? "login" : nil].compactMap { $0 }
        return names.isEmpty ? "none" : names.joined(separator: "+")
    }
}

/// The program from before an update watches the new one. If the new one does not run, or cannot be
/// reached as before, the update helper brings the old one back.
enum UpdateProof {
    /// How long the new version must run without a break, and how long it may need for that.
    static let span: TimeInterval = 15, limit: TimeInterval = 90

    /// `TailRemote --prove-update <version> <ways> <app>` ends with 0 if that version runs,
    /// or ran well until a person quit it.
    /// If not, it ends the program of the app. With the app alone there is nothing to prove.
    static func run(_ arguments: [String], proof: (String, WaysIn, URL) -> Bool) -> Int32 {
        guard let app = arguments.last.map({ URL(fileURLWithPath: $0) }) else { return 2 }
        if arguments.count != 1 {
            guard arguments.count == 3, let ways = WaysIn(word: arguments[1]) else { return 2 }
            if proof(arguments[0], ways, app) { return 0 }
        }
        end(app)
        return 1
    }

    /// `status` is the present answer of the host, or nil if there is none. `quit` says if it has ended
    /// because a person quit it. `run` names the program that answered last. `crashed` says if one has ended
    /// without a person and was started again.
    static func holds(
        version: String, ways: WaysIn, status: () -> NSDictionary?, quit: () -> Bool = { false },
        run: () -> String? = { nil }, crashed: () -> Bool = { false },
        clock: () -> TimeInterval = awakeTime, pause: () -> Void = { Thread.sleep(forTimeInterval: 1) }
    ) -> Bool {
        let start = clock()
        var since: TimeInterval?, lastGood: TimeInterval?, last: String?, hadBadAnswer = false
        while true {
            let answer = status(), time = clock()
            // Without the login, everybody who can reach the new version may use it. So it must end at once.
            guard !lostLogin(version, ways, answer), !crashed() else { return false }
            let good = runs(version, ways, answer)
            // Before the first good answer, the program is still starting.
            if good { lastGood = time } else if answer != nil, lastGood != nil { hadBadAnswer = true }
            // A person may quit only a version that ran well all the time until then. All others count as broken.
            if !good, !hadBadAnswer, let lastGood, time - lastGood <= span, quit() { return true }
            guard time - start <= limit else { return false }
            // The seconds of a program that has ended do not count for the next one.
            let now = run()
            if now != last { (since, last) = (nil, now) }
            since = good ? since ?? time : nil
            if let since, time - since >= span { return true }
            pause()
        }
    }

    private static func isAnswer(_ status: NSDictionary?, of version: String) -> Bool {
        (status?["update"] as? NSDictionary)?["current"] as? String == version
    }

    /// The host reads the login before its first answer, so it does not come later.
    private static func lostLogin(_ version: String, _ ways: WaysIn, _ status: NSDictionary?) -> Bool {
        ways.login && isAnswer(status, of: version) && status?["login"] as? Bool != true
    }

    private static func runs(_ version: String, _ ways: WaysIn, _ status: NSDictionary?) -> Bool {
        guard let status, isAnswer(status, of: version) else { return false }
        // The host has an address only after Tailscale has taken it.
        if ways.tailscale, (status["url"] as? String ?? "").isEmpty { return false }
        guard ways.direct else { return true }
        let direct = status["direct"] as? NSDictionary
        return direct?["listening"] as? Bool == true && direct?["error"] == nil
    }

    /// True if one of the processes listens on the port of the host. Without this, any other program
    /// that has the port could answer for a new version that does not run.
    static func listens(_ pids: [pid_t], port: UInt16 = TSAccess.localPort) -> Bool {
        pids.contains { pid in
            let stride = MemoryLayout<proc_fdinfo>.stride
            let room = Int(max(0, proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0))) / stride + 32
            var files = [proc_fdinfo](repeating: proc_fdinfo(), count: room)
            let used = Int(max(0, proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &files, Int32(room * stride)))) / stride
            return files.prefix(used).contains { file in
                var info = socket_fdinfo()
                let size = Int32(MemoryLayout<socket_fdinfo>.size)
                guard file.proc_fdtype == UInt32(PROX_FDTYPE_SOCKET),
                      proc_pidfdinfo(pid, file.proc_fd, PROC_PIDFDSOCKETINFO, &info, size) == size,
                      info.psi.soi_kind == SOCKINFO_TCP else { return false }
                let tcp = info.psi.soi_proto.pri_tcp
                return tcp.tcpsi_state == TSI_S_LISTEN
                    && UInt16(bigEndian: UInt16(truncatingIfNeeded: tcp.tcpsi_ini.insi_lport)) == port
            }
        }
    }

    /// Seconds in which the computer was awake. A sleep must not look like a failure.
    static func awakeTime() -> TimeInterval {
        TimeInterval(clock_gettime_nsec_np(CLOCK_UPTIME_RAW)) / 1e9
    }

    /// Asks the program of the app to quit, and ends it by force if it does not.
    static func end(_ app: URL, patience: TimeInterval = 5) {
        for pid in programs(of: app) where NSRunningApplication(processIdentifier: pid)?.terminate() != true {
            kill(pid, SIGTERM)
        }
        let deadline = awakeTime() + patience
        while !programs(of: app).isEmpty, awakeTime() < deadline { Thread.sleep(forTimeInterval: 0.1) }
        let left = programs(of: app)
        for pid in left { kill(pid, SIGKILL) }
        TailRemoteCLI.waitForExit(left)
    }

    /// The processes of this user that run from the app.
    static func programs(of app: URL) -> [pid_t] {
        let folder = app.appendingPathComponent("Contents/MacOS").path
        guard let real = realpath(folder, nil) else { return [] }
        defer { free(real) }
        let prefix = String(cString: real) + "/"
        var pids = [pid_t](repeating: 0, count: Int(max(0, proc_listallpids(nil, 0))) + 256)
        let count = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.stride))
        return pids.prefix(Int(max(0, count))).filter { pid in
            guard pid > 0, pid != getpid(), kill(pid, 0) == 0 else { return false }
            var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
            return proc_pidpath(pid, &path, UInt32(path.count)) > 0 && String(cString: path).hasPrefix(prefix)
        }
    }
}
