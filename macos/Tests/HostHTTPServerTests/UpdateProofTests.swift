import Foundation
import XCTest
@testable import TailRemote

final class UpdateProofTests: XCTestCase {
    private let new = "2.5.1-login.2"

    private func answer(_ version: String? = nil, url: Any = "https://mac.example.ts.net:7443/", listening: Bool = true, error: String? = nil, login: Bool? = nil) -> NSDictionary {
        var direct: [String: Any] = ["enabled": true, "listening": listening]
        if let error { direct["error"] = error }
        var status: [String: Any] = ["url": url, "update": ["current": version ?? new], "direct": direct]
        if let login { status["login"] = login }
        return status as NSDictionary
    }

    /// The result and the time it took. `status` gets the seconds since the start.
    private func prove(
        _ ways: WaysIn = WaysIn(tailscale: true, direct: true), status: (TimeInterval) -> NSDictionary?
    ) -> (good: Bool, time: TimeInterval) {
        var time: TimeInterval = 1000
        let good = UpdateProof.holds(
            version: new, ways: ways, status: { status(time - 1000) }, clock: { time }, pause: { time += 1 }
        )
        return (good, time - 1000)
    }

    func testANewVersionThatRunsForFifteenSecondsIsAccepted() {
        let fast = prove { _ in self.answer() }
        XCTAssertTrue(fast.good)
        XCTAssertEqual(fast.time, 15)
        let slow = prove { $0 < 60 ? nil : self.answer() }
        XCTAssertTrue(slow.good)
        XCTAssertEqual(slow.time, 75)
    }

    func testWhatDoesNotRunIsRefusedAfterNinetySeconds() {
        let bad: [(String, (TimeInterval) -> NSDictionary?)] = [
            ("no answer", { _ in nil }),
            ("an empty answer", { _ in [:] }),
            ("the old version", { _ in self.answer("2.5.1-login.1") }),
            ("an answer that stops after 5 seconds", { $0 < 5 ? self.answer() : nil }),
            ("an app that ends again and again", { $0.truncatingRemainder(dividingBy: 14) < 13 ? self.answer() : nil }),
            ("no Tailscale address", { _ in self.answer(url: NSNull()) }),
            ("an empty Tailscale address", { _ in self.answer(url: "") }),
            ("no Direct Network", { _ in self.answer(listening: false) }),
            ("Direct Network with an error", { _ in self.answer(error: "port in use") }),
            ("too late", { $0 < 80 ? nil : self.answer() }),
        ]
        for (name, status) in bad {
            let result = prove(status: status)
            XCTAssertFalse(result.good, name)
            XCTAssertEqual(result.time, 90, accuracy: 1, name)
        }
    }

    func testAWayInThatWasClosedBeforeIsNotAskedFor() {
        XCTAssertTrue(prove(WaysIn()) { _ in self.answer(url: NSNull(), listening: false) }.good)
        XCTAssertTrue(prove(WaysIn(tailscale: true, direct: false)) { _ in self.answer(listening: false, error: "off") }.good)
        XCTAssertTrue(prove(WaysIn(tailscale: false, direct: true)) { _ in self.answer(url: NSNull()) }.good)
        XCTAssertFalse(prove(WaysIn(tailscale: true, direct: false)) { _ in self.answer(url: NSNull()) }.good)
        XCTAssertFalse(prove(WaysIn(tailscale: false, direct: true)) { _ in self.answer(listening: false) }.good)
    }

    func testALoginThatWasOnBeforeMustStillBeOn() {
        let ways = WaysIn(tailscale: true, direct: true, login: true)
        XCTAssertTrue(prove(ways) { _ in self.answer(login: true) }.good)
        XCTAssertFalse(prove(ways) { _ in self.answer() }.good)
        XCTAssertFalse(prove(ways) { _ in self.answer(login: false) }.good)
        XCTAssertTrue(prove { _ in self.answer(login: true) }.good, "Somebody may turn it on during the update.")
    }

    /// Each further second is one in which everybody who can reach the new version may use this Mac.
    func testANewVersionWithoutTheLoginIsRefusedAtOnce() {
        let ways = WaysIn(tailscale: true, direct: true, login: true)
        let cases: [(String, NSDictionary, TimeInterval)] = [
            ("no login", answer(), 3),
            ("the login is off", answer(login: false), 3),
            ("no login, and the ways in are not open yet", answer(url: NSNull(), listening: false), 3),
            ("not the new version", answer("2.5.1-login.1"), 91),
            ("no version", [:], 91),
        ]
        for (name, status, end) in cases {
            let result = prove(ways) { $0 < 3 ? nil : status }
            XCTAssertFalse(result.good, name)
            XCTAssertEqual(result.time, end, name)
        }
        let later = prove(ways) { self.answer(login: $0 < 8) }
        XCTAssertFalse(later.good)
        XCTAssertEqual(later.time, 8)
    }

    func testABreakStartsTheFifteenSecondsAgain() {
        let result = prove { $0 == 10 ? nil : self.answer() }
        XCTAssertTrue(result.good)
        XCTAssertEqual(result.time, 26)
    }

    func testTheWaysHaveOneWordEach() {
        for (tailscale, direct, word) in [(false, false, "none"), (true, false, "tailscale"), (false, true, "direct"), (true, true, "tailscale+direct")] {
            let ways = WaysIn(tailscale: tailscale, direct: direct), withLogin = WaysIn(tailscale: tailscale, direct: direct, login: true)
            XCTAssertEqual(ways.word, word)
            XCTAssertEqual(WaysIn(word: word), ways)
            XCTAssertEqual(withLogin.word, word == "none" ? "login" : word + "+login")
            XCTAssertEqual(WaysIn(word: withLogin.word), withLogin)
        }
        XCTAssertNil(WaysIn(word: ""))
        XCTAssertNil(WaysIn(word: "login+tailscale"))
        XCTAssertNil(WaysIn(word: "all"))
    }

    @MainActor
    func testTheAppTellsTheUpdaterWhichWaysAreOpen() throws {
        let host = HostController(), updater = AppUpdater(executableURLProvider: { nil })
        AppDelegate.reportOpenWays(of: host, to: updater)
        XCTAssertEqual(updater.openWays(), WaysIn())
        host.access = TSAccess(url: try XCTUnwrap(URL(string: "https://mac.example.ts.net:7443/")), addresses: [], peers: [], online: true)
        XCTAssertEqual(updater.openWays(), WaysIn(tailscale: true, direct: false))
        // Nobody can come in while Tailscale has no connection, and a new start may give no address then.
        host.access = TSAccess(url: try XCTUnwrap(URL(string: "https://mac.example.ts.net:7443/")), addresses: [], peers: [], online: false)
        XCTAssertEqual(updater.openWays(), WaysIn())
        let store = LoginStore(hash: testHash)
        host.useLogin(store)
        XCTAssertEqual(updater.openWays(), WaysIn())
        _ = try store.perform(passwordBody())
        XCTAssertEqual(updater.openWays(), WaysIn(login: true))
    }

    // MARK: - The end of a new version without proof

    /// A program that runs from an app, and one beside it that must live on.
    private func runningApps(ignoringRequests: Bool) throws -> (app: URL, inside: Process, beside: Process) {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("TailRemote-Proof-\(UUID().uuidString)", isDirectory: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        // The system ends a copy of its own programs, for example of /bin/sleep.
        let source = root.appendingPathComponent("wait.c"), waiter = root.appendingPathComponent("wait")
        // It listens on a free port of this Mac and writes the number beside itself.
        try Data("""
        #include <arpa/inet.h>
        #include <stdio.h>
        #include <unistd.h>
        int main(int argc, char **argv) {
            struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
            socklen_t size = sizeof a;
            int s = socket(AF_INET, SOCK_STREAM, 0);
            char name[4096];
            if (bind(s, (void *)&a, size) || listen(s, 1) || getsockname(s, (void *)&a, &size)) return 1;
            snprintf(name, sizeof name, "%s.port", argv[0]);
            FILE *f = fopen(name, "w");
            fprintf(f, "%d\\n", ntohs(a.sin_port));
            fclose(f);
            sleep(60);
            return 0;
        }

        """.utf8).write(to: source)
        let compiler = Process()
        compiler.executableURL = URL(fileURLWithPath: "/usr/bin/cc")
        compiler.arguments = ["-o", waiter.path, source.path]
        try compiler.run()
        compiler.waitUntilExit()
        XCTAssertEqual(compiler.terminationStatus, 0)
        func start(_ name: String) throws -> Process {
            let folder = root.appendingPathComponent("\(name)/Contents/MacOS", isDirectory: true)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let program = folder.appendingPathComponent("TailRemote")
            try FileManager.default.copyItem(at: waiter, to: program)
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/bin/sh")
            process.arguments = ["-c", (ignoringRequests ? "trap '' TERM; " : "") + "exec \"$1\"", "sh", program.path]
            try process.run()
            addTeardownBlock { if process.isRunning { kill(process.processIdentifier, SIGKILL) } }
            return process
        }
        let result = (root.appendingPathComponent("TailRemote.app"), try start("TailRemote.app"), try start("TailRemote.app.backup-1"))
        for _ in 0..<200 where UpdateProof.programs(of: result.0).isEmpty { Thread.sleep(forTimeInterval: 0.05) }
        XCTAssertEqual(UpdateProof.programs(of: result.0), [result.1.processIdentifier])
        return result
    }

    /// Another program can take the port while no TailRemote runs, and answer as it likes.
    func testOnlyTheProgramOfTheAppCanProveThatItRuns() throws {
        let (app, inside, beside) = try runningApps(ignoringRequests: false)
        func port(_ name: String) throws -> UInt16 {
            let file = app.deletingLastPathComponent().appendingPathComponent("\(name)/Contents/MacOS/TailRemote.port")
            for _ in 0..<200 {
                if let text = try? String(contentsOf: file, encoding: .utf8), text.hasSuffix("\n") { return try XCTUnwrap(UInt16(text.dropLast())) }
                Thread.sleep(forTimeInterval: 0.05)
            }
            throw CocoaError(.fileNoSuchFile)
        }
        let own = try port("TailRemote.app"), other = try port("TailRemote.app.backup-1")
        XCTAssertTrue(UpdateProof.listens(UpdateProof.programs(of: app), port: own))
        XCTAssertFalse(UpdateProof.listens(UpdateProof.programs(of: app), port: other))
        XCTAssertFalse(UpdateProof.listens([], port: own))
        XCTAssertTrue(UpdateProof.listens([inside.processIdentifier, beside.processIdentifier], port: other))
    }

    /// The host listens with another part of the system than the program above.
    func testTheServerOfTheHostIsSeen() async throws {
        let server = TailHTTPServer(host: "127.0.0.1", port: 0)
        let running = Task { try await server.run { _ in .error("", status: 404) } }
        try await server.waitUntilListening()
        let bound = await server.listeningPort
        let port = try XCTUnwrap(bound)
        XCTAssertTrue(UpdateProof.listens([getpid()], port: port))
        await server.stop()
        _ = await running.result
        XCTAssertFalse(UpdateProof.listens([getpid()], port: port))
    }

    func testWithoutProofTheNewProgramEnds() throws {
        for ignoring in [false, true] {
            let (app, inside, beside) = try runningApps(ignoringRequests: ignoring)
            UpdateProof.end(app, patience: 0.5)
            XCTAssertEqual(UpdateProof.programs(of: app), [])
            inside.waitUntilExit()
            XCTAssertEqual(inside.terminationStatus, ignoring ? SIGKILL : SIGTERM)
            XCTAssertTrue(beside.isRunning)
        }
    }

    func testTheCommandEndsTheProgramOnlyWithoutProof() throws {
        let (app, inside, _) = try runningApps(ignoringRequests: false)
        var asked = 0
        func run(_ arguments: [String], good: Bool) -> Int32 {
            UpdateProof.run(arguments) { version, ways, asker in
                asked += 1
                XCTAssertEqual(version, new)
                XCTAssertEqual(asker.path, app.path)
                XCTAssertEqual(ways, WaysIn(tailscale: false, direct: true))
                return good
            }
        }
        XCTAssertEqual(run([new, "direct", app.path], good: true), 0)
        XCTAssertTrue(inside.isRunning)
        XCTAssertEqual(run([], good: true), 2)
        XCTAssertEqual(run([new, "everything", app.path], good: true), 2)
        XCTAssertTrue(inside.isRunning)
        XCTAssertEqual(asked, 1)
        XCTAssertEqual(run([new, "direct", app.path], good: false), 1)
        XCTAssertEqual(UpdateProof.programs(of: app), [])
        XCTAssertEqual(asked, 2)

        // With the app alone there is nothing to prove.
        let second = try runningApps(ignoringRequests: false)
        XCTAssertEqual(run([second.app.path], good: true), 1)
        XCTAssertEqual(UpdateProof.programs(of: second.app), [])
        XCTAssertEqual(asked, 2)
    }
}
