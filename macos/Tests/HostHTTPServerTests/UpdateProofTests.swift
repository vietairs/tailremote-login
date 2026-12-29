import AppKit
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
        _ ways: WaysIn = WaysIn(tailscale: true, direct: true), quit: @escaping (TimeInterval) -> Bool = { _ in false },
        status: (TimeInterval) -> NSDictionary?
    ) -> (good: Bool, time: TimeInterval) {
        var time: TimeInterval = 1000
        let good = UpdateProof.holds(
            version: new, ways: ways, status: { status(time - 1000) },
            quit: { quit(time - 1000) }, clock: { time }, pause: { time += 1 }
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

    /// The system or a person can start a program that ended again before the next question.
    func testAnotherProgramStartsTheFifteenSecondsAgain() {
        var time: TimeInterval = 0
        let good = UpdateProof.holds(
            version: new, ways: WaysIn(), status: { self.answer() }, run: { time < 10 ? "first" : "second" },
            clock: { time }, pause: { time += 1 }
        )
        XCTAssertTrue(good)
        XCTAssertEqual(time, 25)
    }

    /// A fault that has passed stays a fault for a quit. A full run without a break after it is still a proof.
    func testAQuitDoesNotCountAfterAWayInWasClosedForAMoment() {
        let ways = WaysIn(tailscale: true, direct: true, login: true)
        for closed in [answer(url: NSNull(), login: true), answer(listening: false, login: true), answer("2.5.1-login.1", login: true)] {
            XCTAssertFalse(prove(ways, quit: { $0 >= 12 }) { $0 == 4 ? closed : $0 < 12 ? self.answer(login: true) : nil }.good)
            let full = prove(ways) { $0 == 4 ? closed : self.answer(login: true) }
            XCTAssertTrue(full.good)
            XCTAssertEqual(full.time, 20)
            XCTAssertTrue(prove(ways, quit: { $0 >= 12 }) { $0 < 4 ? closed : $0 < 12 ? self.answer(login: true) : nil }.good, "It was still starting.")
        }
        let lost = prove(ways, quit: { $0 >= 12 }) { $0 < 12 ? self.answer(login: $0 != 4) : nil }
        XCTAssertFalse(lost.good)
        XCTAssertEqual(lost.time, 4)
    }

    /// Nothing answers after the end. So without the note of the program, this looks like a crash.
    func testANewVersionThatAPersonQuitsIsAccepted() {
        let done = prove(quit: { $0 >= 8 }) { $0 < 5 ? self.answer() : nil }
        XCTAssertTrue(done.good)
        XCTAssertEqual(done.time, 8, "The program needs a moment to end.")
        let late = prove(quit: { $0 >= 91 }) { $0 < 80 ? nil : $0 < 90 ? self.answer() : nil }
        XCTAssertTrue(late.good)
    }

    func testANewVersionThatDidNotRunWellBeforeItWasQuitIsRefused() {
        let login = WaysIn(tailscale: true, direct: true, login: true)
        let bad: [(String, WaysIn, (TimeInterval) -> NSDictionary?, TimeInterval)] = [
            ("never an answer", WaysIn(), { _ in nil }, 91),
            ("the old version", WaysIn(), { $0 < 20 ? self.answer("2.5.1-login.1") : nil }, 91),
            ("a way in was still closed", login, { $0 < 20 ? self.answer(url: NSNull(), login: true) : nil }, 91),
            ("a way in closed again", login, { $0 < 10 ? self.answer(login: true) : $0 < 20 ? self.answer(listening: false, login: true) : nil }, 91),
            ("no answer for a long time before", WaysIn(), { $0 < 4 ? self.answer() : nil }, 91),
            ("the login was lost", login, { $0 < 5 ? self.answer(login: true) : $0 < 20 ? self.answer(login: false) : nil }, 5),
        ]
        for (name, ways, status, end) in bad {
            let result = prove(ways, quit: { $0 >= 20 }, status: status)
            XCTAssertFalse(result.good, name)
            XCTAssertEqual(result.time, end, name)
        }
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
        // It listens on a free port of this Mac, or on the one after `--headless`, and writes the number beside itself.
        // With the word "silent" there, and as a command such as `status`, it does not listen.
        try Data("""
        #include <arpa/inet.h>
        #include <stdio.h>
        #include <stdlib.h>
        #include <string.h>
        #include <unistd.h>
        int main(int argc, char **argv) {
            struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
            if (argc == 2 || (argc > 2 && !strcmp(argv[2], "silent"))) { sleep(180); return 0; }
            if (argc > 2) a.sin_port = htons(atoi(argv[2]));
            socklen_t size = sizeof a;
            int s = socket(AF_INET, SOCK_STREAM, 0);
            char name[4096];
            if (bind(s, (void *)&a, size) || listen(s, 1) || getsockname(s, (void *)&a, &size)) return 1;
            snprintf(name, sizeof name, "%s.port", argv[0]);
            FILE *f = fopen(name, "w");
            fprintf(f, "%d\\n", ntohs(a.sin_port));
            fclose(f);
            sleep(180);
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
        for _ in 0..<1200 where UpdateProof.programs(of: result.0).isEmpty { Thread.sleep(forTimeInterval: 0.05) }
        XCTAssertEqual(UpdateProof.programs(of: result.0), [result.1.processIdentifier])
        return result
    }

    private func listeningPort(of app: URL) throws -> UInt16 {
        let file = app.appendingPathComponent("Contents/MacOS/TailRemote.port")
        for _ in 0..<1200 {
            if let text = try? String(contentsOf: file, encoding: .utf8), text.hasSuffix("\n") { return try XCTUnwrap(UInt16(text.dropLast())) }
            Thread.sleep(forTimeInterval: 0.05)
        }
        throw CocoaError(.fileNoSuchFile)
    }

    /// Another program can take the port while no TailRemote runs, and answer as it likes.
    func testOnlyTheProgramOfTheAppCanProveThatItRuns() throws {
        let (app, inside, beside) = try runningApps(ignoringRequests: false)
        let own = try listeningPort(of: app)
        let other = try listeningPort(of: app.deletingLastPathComponent().appendingPathComponent("TailRemote.app.backup-1"))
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

    /// A crash, a program that ends by itself and a forced end leave no note, or only that of another run.
    func testOnlyTheNoteOfTheProgramThatRanCountsAndOnlyAfterItsEnd() throws {
        _ = try useOwnSettingsFolder()
        let (app, inside, beside) = try runningApps(ignoringRequests: false)
        let file = app.deletingLastPathComponent().appendingPathComponent("last-quit")
        let port = try listeningPort(of: app)
        let program = WatchedProgram(), restarted = WatchedProgram()
        XCTAssertNotNil(restarted.status(of: [inside.processIdentifier], port: port) { [:] })
        XCTAssertNil(program.status(of: UpdateProof.programs(of: app), port: port) { nil })
        XCTAssertFalse(program.wasQuit(note: file, running: []), "It runs.")
        let closing = WatchedProgram()
        XCTAssertNotNil(closing.status(of: [inside.processIdentifier], port: port) { [:] })
        XCTAssertNil(closing.status(of: [inside.processIdentifier], port: port &+ 1) { [:] })
        XCTAssertNotNil(closing.status(of: [inside.processIdentifier], port: port) { [:] })
        UpdateQuit.write([inside.processIdentifier], to: file)
        let note = try XCTUnwrap(UpdateQuit.names(in: file).first)
        XCTAssertFalse(program.wasQuit(note: file, running: []), "It hangs while it quits.")

        kill(inside.processIdentifier, SIGKILL)
        inside.waitUntilExit()
        XCTAssertTrue(program.wasQuit(note: file, running: []))
        XCTAssertFalse(closing.wasQuit(note: file, running: []), "It had closed its port for a moment.")
        XCTAssertFalse(WatchedProgram().wasQuit(note: file, running: []), "Nobody has seen it run.")
        XCTAssertNil(program.status(of: [], port: port) { [:] })
        XCTAssertTrue(program.wasQuit(note: file, running: []), "Nothing listens after the end.")
        XCTAssertFalse(restarted.wasQuit(note: file, running: [beside.processIdentifier]), "It was started again.")
        XCTAssertFalse(restarted.wasQuit(note: file, running: []), "The new start has ended by itself.")

        UpdateQuit.write([beside.processIdentifier], to: file)
        XCTAssertFalse(program.wasQuit(note: file, running: []), "Another program was quit.")
        let parts = note.split(separator: " ")
        try Data("\(parts[0]) \(try XCTUnwrap(Int(parts[1])) - 100) \(parts[2])\n".utf8).write(to: file)
        XCTAssertFalse(program.wasQuit(note: file, running: []), "An earlier program had the same number.")
        try Data(note.utf8).write(to: file)
        XCTAssertFalse(program.wasQuit(note: file, running: []), "The note is not complete.")
        try FileManager.default.removeItem(at: file)
        XCTAssertFalse(program.wasQuit(note: file, running: []), "It crashed.")
    }

    @MainActor
    func testOnlyAMenuAndTheCommandStopCountAsAPerson() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("TailRemote-stop-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: file) }
        XCTAssertTrue(UpdateQuit.isByPerson(NSMenuItem(), request: file))
        XCTAssertFalse(UpdateQuit.isByPerson(nil, request: file), "An update, a shutdown or another program ends it.")
        UpdateQuit.write([getppid()], to: file)
        XCTAssertFalse(UpdateQuit.isByPerson(nil, request: file), "The command was for another program.")
        UpdateQuit.write([getppid(), getpid()], to: file)
        XCTAssertTrue(UpdateQuit.isByPerson(nil, request: file))
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? Int, 0o600)
    }

    /// The settings folder of this Mac must stay as it is.
    private func useOwnSettingsFolder() throws -> URL {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("TailRemote-Quit-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        setenv("TAILREMOTE_SETTINGS_PATH", folder.appendingPathComponent("settings.json").path, 1)
        addTeardownBlock {
            unsetenv("TAILREMOTE_SETTINGS_PATH")
            try? FileManager.default.removeItem(at: folder)
        }
        return folder
    }

    /// Stands for a running TailRemote. The real one of this Mac must not get a request.
    private final class RunningProgram: NSRunningApplication {
        let process = Process()
        var requested: [String] = []
        override var processIdentifier: pid_t { process.processIdentifier }
        override func terminate() -> Bool {
            requested = UpdateQuit.names(in: UpdateQuit.requestURL)
            process.terminate()
            process.waitUntilExit()
            return true
        }
    }

    func testTheCommandStopSaysWhomItAsksBeforeItAsks() throws {
        let folder = try useOwnSettingsFolder(), program = RunningProgram()
        program.process.executableURL = URL(fileURLWithPath: "/bin/sleep")
        program.process.arguments = ["60"]
        try program.process.run()
        defer { if program.process.isRunning { kill(program.processIdentifier, SIGKILL) } }
        let name = try XCTUnwrap(UpdateQuit.name(of: program.processIdentifier))
        XCTAssertEqual(TailRemoteCLI.runStop([program]), 0)
        XCTAssertEqual(program.requested, [name])
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: folder.path), ["stop-request"], "Only the program itself notes its end.")
    }

    /// Without the note, this takes 90 seconds and fails.
    func testTheCheckOfAnUpdateReadsTheNote() throws {
        _ = try useOwnSettingsFolder()
        let (app, inside, _) = try runningApps(ignoringRequests: false)
        let port = try listeningPort(of: app)
        XCTAssertTrue(TailRemoteCLI.proveUpdate(version: new, ways: WaysIn(), app: app, port: port) {
            UpdateQuit.write([inside.processIdentifier], to: UpdateQuit.noteURL)
            kill(inside.processIdentifier, SIGKILL)
            inside.waitUntilExit()
            return self.answer()
        })
    }

    /// Real programs with a clock of the test. Each case starts with a program that runs before the check.
    func testAnEndWithoutAQuitBringsTheOldVersionBack() throws {
        let folder = try useOwnSettingsFolder(), (app, first, _) = try runningApps(ignoringRequests: false)
        let port = try listeningPort(of: app), portFile = app.appendingPathComponent("Contents/MacOS/TailRemote.port")
        var program = first, answers = true, others: [Process] = []

        func launch(_ arguments: [String]) throws -> Process {
            let next = Process()
            next.executableURL = app.appendingPathComponent("Contents/MacOS/TailRemote")
            next.arguments = arguments
            try next.run()
            addTeardownBlock { if next.isRunning { kill(next.processIdentifier, SIGKILL) } }
            return next
        }
        func start(silent: Bool = false) throws {
            try? FileManager.default.removeItem(at: portFile)
            program = try launch(["--headless", silent ? "silent" : "\(port)"])
            if !silent { XCTAssertEqual(try listeningPort(of: app), port) }
        }
        func crash() {
            kill(program.processIdentifier, SIGKILL)
            program.waitUntilExit()
        }
        func beginQuit() { UpdateQuit.write([program.processIdentifier], to: UpdateQuit.startURL) }
        func endQuit() {
            UpdateQuit.write([program.processIdentifier], to: UpdateQuit.noteURL)
            crash()
        }
        func quit() { beginQuit(); endQuit() }
        /// Programs of the app beside the host: a command, or a second start, which ends while the host runs.
        func open(_ arguments: String...) throws { others.append(try launch(arguments)) }
        func closeOthers() {
            for other in others {
                kill(other.processIdentifier, SIGKILL)
                other.waitUntilExit()
            }
            others = []
        }
        /// As if the program had come to the quit only this long after the question of the check.
        func delayMark(_ seconds: TimeInterval) throws {
            try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSinceNow: seconds)], ofItemAtPath: UpdateQuit.startURL.path)
        }

        let cases: [(name: String, good: Bool, end: TimeInterval, steps: [Int: () throws -> Void])] = [
            ("a person quits it", true, 8, [8: quit]),
            ("it needs some seconds to end", true, 12, [8: { beginQuit(); answers = false }, 12: endQuit]),
            ("a quit, and a command of the app still runs", true, 10, [6: { try open("status") }, 8: quit, 10: closeOthers]),
            ("a quit, then a command of the app", true, 11, [8: { quit(); try open("status") }, 11: closeOthers]),
            ("a quit, a new start", true, 20, [5: { quit(); try start() }]),
            ("a quit, some time with a command of the app, a new start", true, 23, [5: { quit(); try open("start") }, 8: { try start() }, 9: closeOthers]),
            ("a second start ends while the first one runs, a quit, a new start", true, 24, [3: { try open("--headless", "silent") }, 6: closeOthers, 9: { quit(); try start() }]),
            ("it starts long after the update", true, 45, [0: crash, 30: { try start() }]),
            ("it starts late, after a command of the app", true, 27, [0: { crash(); try open("status") }, 5: closeOthers, 12: { try start() }]),
            ("no answer for a moment", true, 21, [5: { answers = false }, 6: { answers = true }]),
            ("a crash, a new start that runs well, a quit", false, 5, [5: { crash(); try start() }, 9: quit]),
            ("a crash, some time, a new start that runs well, a quit", false, 7, [5: crash, 7: { try start() }, 11: quit]),
            ("a crash, a new start that never answers, a quit", false, 5, [5: { crash(); answers = false; try start() }, 9: quit]),
            ("a crash, a new start that does not even listen, a quit", false, 5, [5: { crash(); try start(silent: true) }, 9: quit]),
            ("a crash before the check looks, a new start, a quit", false, 91, [0: { crash(); try start() }, 6: quit]),
            ("a crash and a new start between two questions", false, 5, [5: { crash(); try start() }]),
            ("a crash, some time, a new start", false, 11, [5: crash, 11: { try start() }]),
            ("a crash before it listens, a new start", false, 3, [0: { crash(); try start(silent: true) }, 2: crash, 3: { try start() }]),
            ("a crash, nothing", false, 91, [5: crash]),
            ("a hang, a forced end, a new start", false, 8, [5: { answers = false }, 8: { crash(); answers = true; try start() }]),
            ("the quit begins, but it crashes, a new start", false, 7, [5: { beginQuit(); answers = false }, 7: { crash(); answers = true; try start() }]),
            ("a quit, a new start, a crash", false, 91, [5: { quit(); try start() }, 9: crash]),
            ("a quit, a new start, a crash, a new start", false, 9, [5: { quit(); try start() }, 9: { crash(); try start() }]),
            ("a quit, a new start that does not come up, a crash", false, 91, [5: { quit(); try start(silent: true) }, 30: crash]),
            ("a quit, a new start that crashes soon before it listens", false, 91, [5: { quit(); try start(silent: true) }, 8: crash]),
            ("the same, then a new start", false, 10, [5: { quit(); try start(silent: true) }, 8: crash, 10: { try start() }]),
            ("no answer for a moment, then a quit", false, 91, [4: { answers = false }, 5: { answers = true }, 9: quit]),
            ("no answer until the quit", false, 91, [4: { answers = false }, 7: quit]),
            ("the quit begins only when the hang ends", false, 91, [4: { answers = false; beginQuit(); try delayMark(5) }, 5: endQuit]),
        ]
        for (name, good, end, steps) in cases {
            for file in try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil) { try FileManager.default.removeItem(at: file) }
            if !program.isRunning { try start() }
            answers = true
            var time = 0, started = false, failure: Error?
            func step() { do { try steps[time]?() } catch { failure = error } }
            let result = TailRemoteCLI.proveUpdate(
                version: new, ways: WaysIn(), app: app, port: port, clock: {
                    // The first look at the clock comes before the first question.
                    if !started { started = true; step() }
                    return TimeInterval(time)
                }, pause: { time += 1; step() }
            ) { answers ? self.answer() : nil }
            XCTAssertNil(failure, name)
            XCTAssertEqual(result, good, name)
            XCTAssertEqual(TimeInterval(time), end, name)
            if program.isRunning { crash() }
            closeOthers()
        }
    }

    private static let endKey = "TAILREMOTE_TEST_END"

    /// Each end needs its own process, because the app ends its process.
    func testOnlyAnAppThatAPersonQuitsLeavesANote() throws {
        let cases: [(end: String, signal: Int32?, note: Bool)] = [
            ("menu", nil, true), ("stop", nil, true), ("itself", nil, false), ("crash", SIGABRT, false), ("signal", SIGTERM, false),
        ]
        for (end, signal, note) in cases {
            let folder = try useOwnSettingsFolder(), child = Process()
            child.executableURL = Bundle.main.executableURL
            child.arguments = ["-XCTest", "HostHTTPServerTests.UpdateProofTests/testAnAppEndsInItsOwnProcess", Bundle(for: Self.self).bundlePath]
            child.environment = ProcessInfo.processInfo.environment
                .filter { !$0.key.hasPrefix("XCTest") }
                .merging([Self.endKey: end]) { $1 }
            child.standardOutput = FileHandle.nullDevice
            child.standardError = FileHandle.nullDevice
            try child.run()
            child.waitUntilExit()
            XCTAssertEqual(child.terminationReason, signal == nil ? .exit : .uncaughtSignal, end)
            XCTAssertEqual(child.terminationStatus, signal ?? 0, end)
            let names = UpdateQuit.names(in: folder.appendingPathComponent("last-quit"))
            XCTAssertEqual(names.map { $0.components(separatedBy: " ")[0] }, note ? ["\(child.processIdentifier)"] : [], end)
            XCTAssertEqual(UpdateQuit.names(in: folder.appendingPathComponent("quit-start")), names, end)
        }
    }

    /// Does nothing by itself: the test above runs it. The app does not start its host, because it never runs its loop.
    @MainActor
    func testAnAppEndsInItsOwnProcess() throws {
        guard let end = ProcessInfo.processInfo.environment[Self.endKey] else { return }
        let (app, delegate) = TailRemoteApp.makeApplication()
        // A person has asked, but the program does not come to its regular end.
        if ["stop", "crash", "signal"].contains(end) { UpdateQuit.write([getpid()], to: UpdateQuit.requestURL) }
        switch end {
        case "menu": AppDelegate.makeMainMenu().items[0].submenu?.performActionForItem(at: 0)
        case "stop", "itself": app.terminate(nil)
        case "crash": abort()
        default: kill(getpid(), SIGTERM)
        }
        withExtendedLifetime(delegate) { _exit(99) }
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
