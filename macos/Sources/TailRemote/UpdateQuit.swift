import AppKit
import Foundation

/// A person can quit a new version while the version before it still watches it. Then it must stay closed
/// and installed. To the check, this end looks like that of a broken version. So the program that a person
/// quits writes a note as the last thing it does. Without the note, the old version comes back.
///
/// The version before this one reads the notes. Do not change the name, the place or the form of them.
enum UpdateQuit {
    private static var folder: URL { SettingsStore.defaultURL.deletingLastPathComponent() }
    /// From the program that a person has quit.
    static var noteURL: URL { folder.appendingPathComponent("last-quit") }
    /// From the command `stop`, for the program that it asks to quit. The system does not say who asks.
    static var requestURL: URL { folder.appendingPathComponent("stop-request") }
    /// From the program that a person quits, as the first step of its end. Until its last step it may be silent.
    static var startURL: URL { folder.appendingPathComponent("quit-start") }

    /// Names one run of a program: its number and the time of its start. A number alone comes back later.
    static func name(of pid: pid_t) -> String? {
        info(of: pid).map { "\(pid) \($0.pbi_start_tvsec) \($0.pbi_start_tvusec)" }
    }

    static func start(of pid: pid_t) -> Date? {
        info(of: pid).map { Date(timeIntervalSince1970: Double($0.pbi_start_tvsec) + Double($0.pbi_start_tvusec) / 1e6) }
    }

    /// True for a command of the app, such as `tailremote status`. It ends by itself, and never listens.
    static func isCommand(_ pid: pid_t) -> Bool {
        var request = [CTL_KERN, KERN_PROCARGS2, pid], size = 0
        guard sysctl(&request, 3, nil, &size, nil, 0) == 0, size > 4 else { return false }
        var data = [UInt8](repeating: 0, count: size)
        guard sysctl(&request, 3, &data, &size, nil, 0) == 0, size > 4 else { return false }
        // The number of the arguments, the path of the program, the arguments, the environment.
        let count = Int(data.withUnsafeBytes { $0.load(as: Int32.self) })
        let words = data[4..<size].split(separator: 0, maxSplits: count + 1).dropFirst().prefix(count)
        return TailRemoteCLI.shouldHandle(words.map { String(decoding: $0, as: UTF8.self) })
    }

    private static func info(of pid: pid_t) -> proc_bsdinfo? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        return proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size ? info : nil
    }

    static func write(_ pids: [pid_t], to url: URL) {
        let names = pids.compactMap { name(of: $0) }
        guard !names.isEmpty else { return }
        do { try writeAtomicPrivateFile(Data(names.map { $0 + "\n" }.joined().utf8), to: url) }
        catch { NSLog("TailRemote: could not write %@: %@", url.lastPathComponent, error.localizedDescription) }
    }

    /// Each name has its own line. One without an end is not complete.
    static func names(in url: URL) -> [String] {
        let text = (try? String(contentsOf: url, encoding: .utf8)) ?? ""
        return text.components(separatedBy: "\n").dropLast()
    }

    /// True for a menu of this app and for the command `stop`. A shutdown, the end for an update, the check
    /// itself and other programs that ask are not a person who quits, or cannot be told from one.
    static func isByPerson(_ sender: Any?, request url: URL = requestURL) -> Bool {
        sender is NSMenuItem || name(of: getpid()).map(names(in: url).contains) == true
    }
}

/// The program of a new version, as the check sees it. It remembers each fault, because a fault that has
/// passed is still one: after it, a quit does not count any more. The program must then prove that it runs.
/// After an end without a quit, no later start can prove that.
final class WatchedProgram {
    private let began: Date
    private var pid: pid_t = 0, hasAnswered = false, hadFault = false
    /// The run that listened last, also after its end.
    private(set) var name: String?
    /// The run that started last. A second one beside it does not count: it ends by itself.
    private var latest: (pid: pid_t, name: String)?
    /// True if a run ended without the note of a person, and the app was started again after that.
    private(set) var hasCrashed = false

    /// The update starts the new version before the check begins.
    init(began: Date = Date()) { self.began = began }

    /// The answer of the program that listens, or nil if none of them does.
    func status(of pids: [pid_t], port: UInt16 = TSAccess.localPort, ask: () -> NSDictionary?) -> NSDictionary? {
        let asked = Date()
        look(at: pids)
        var answer: NSDictionary?
        if let pid = pids.first(where: { UpdateProof.listens([$0], port: port) }),
           let now = UpdateQuit.name(of: pid), let start = UpdateQuit.start(of: pid) {
            // The run before this one has ended, also if the check has never seen it.
            if name.map({ $0 != now }) ?? (start > began) { hadFault = true }
            (self.pid, name) = (pid, now)
            answer = ask()
        }
        if answer != nil { hasAnswered = true } else if hasAnswered, isRunning, !wasQuitting(at: asked) { hadFault = true }
        return answer
    }

    /// True once the program that listened last has ended, and has noted that a person quit it. `running`
    /// are the programs of the app now. One of them can be a new start, and nobody knows yet how it runs.
    func wasQuit(note url: URL = UpdateQuit.noteURL, running: [pid_t]) -> Bool {
        look(at: running, note: url)
        guard let name, name == latest?.name, !hadFault, !isRunning, running.isEmpty else { return false }
        return UpdateQuit.names(in: url).contains(name)
    }

    /// A new start can end before it listens. So each program counts from the first look that finds it.
    private func look(at pids: [pid_t], note url: URL = UpdateQuit.noteURL) {
        if let latest, UpdateQuit.name(of: latest.pid) == latest.name { return }
        let starts = pids.filter { !UpdateQuit.isCommand($0) }.compactMap { pid in UpdateQuit.start(of: pid).map { (pid, $0) } }
        guard let pid = starts.min(by: { $0.1 < $1.1 })?.0, let next = UpdateQuit.name(of: pid) else { return }
        if let latest, !UpdateQuit.names(in: url).contains(latest.name) { hasCrashed = true }
        latest = (pid, next)
    }

    private var isRunning: Bool { name != nil && UpdateQuit.name(of: pid) == name }

    /// A program that hangs starts its end only after that. So a start of the end that is much later than
    /// the question does not explain why there was no answer.
    private func wasQuitting(at asked: Date) -> Bool {
        let url = UpdateQuit.startURL
        guard let name, UpdateQuit.names(in: url).contains(name),
              let start = (try? FileManager.default.attributesOfItem(atPath: url.path))?[.modificationDate] as? Date
        else { return false }
        return start.timeIntervalSince(asked) < 2
    }
}

/// Remembers if a person asked for the end. A menu item and a request from another program both end here.
final class TailRemoteApplication: NSApplication {
    private(set) var isQuitByPerson = false

    override func terminate(_ sender: Any?) {
        isQuitByPerson = UpdateQuit.isByPerson(sender)
        if isQuitByPerson { UpdateQuit.write([getpid()], to: UpdateQuit.startURL) }
        super.terminate(sender)
    }
}
