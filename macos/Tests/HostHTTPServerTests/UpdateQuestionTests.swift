import Foundation
import XCTest
@testable import TailRemote

/// The check after an update with real questions to a small host of the test, never to the TailRemote of this Mac.
final class UpdateQuestionTests: XCTestCase {
    private static let version = "2.5.1-login.2"

    /// A program that runs from an app and keeps its connections open, as TailRemote does.
    private final class Host {
        /// `refuse` ends each new connection and still answers on the open ones. `close` stops listening.
        /// `slow` needs 3 seconds for an answer. `pieces` sends one in 8 parts, one each second.
        enum Mode: String { case good, refuse, close, slow, pieces }

        let app: URL, port: UInt16
        private let process = Process(), program: URL

        init(in root: URL) throws {
            app = root.appendingPathComponent("TailRemote.app")
            let folder = app.appendingPathComponent("Contents/MacOS", isDirectory: true), source = root.appendingPathComponent("host.c")
            program = folder.appendingPathComponent("TailRemote")
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            try Data(Self.source.utf8).write(to: source)
            let compiler = try Process.run(URL(fileURLWithPath: "/usr/bin/cc"), arguments: ["-o", program.path, source.path])
            compiler.waitUntilExit()
            process.executableURL = program
            process.arguments = ["--headless", UpdateQuestionTests.version]
            try process.run()
            let file = program.appendingPathExtension("port")
            for _ in 0..<1200 where (try? String(contentsOf: file, encoding: .utf8))?.hasSuffix("\n") != true { Thread.sleep(forTimeInterval: 0.05) }
            port = try XCTUnwrap(UInt16(String(contentsOf: file, encoding: .utf8).dropLast()))
        }

        func set(_ mode: Mode) throws {
            try Data(mode.rawValue.utf8).write(to: program.appendingPathExtension("mode"), options: .atomic)
            Thread.sleep(forTimeInterval: 0.2) // The host looks at it every 20 ms.
        }

        /// The connections and the questions until now.
        var seen: (connections: Int, questions: Int) {
            let log = (try? String(contentsOf: program.appendingPathExtension("log"), encoding: .utf8)) ?? ""
            return (log.filter { $0 == "c" }.count, log.filter { $0 == "q" }.count)
        }

        /// Frozen, it gives no answer to anybody. The system still takes new connections for it.
        func freeze(for seconds: TimeInterval) {
            let pid = process.processIdentifier
            kill(pid, SIGSTOP)
            DispatchQueue.global().asyncAfter(deadline: .now() + seconds) { kill(pid, SIGCONT) }
        }

        func quit() {
            UpdateQuit.write([process.processIdentifier], to: UpdateQuit.startURL)
            UpdateQuit.write([process.processIdentifier], to: UpdateQuit.noteURL)
            end()
        }

        func end() {
            guard process.isRunning else { return }
            kill(process.processIdentifier, SIGKILL)
            process.waitUntilExit()
        }

        private static let source = """
        #include <arpa/inet.h>
        #include <fcntl.h>
        #include <poll.h>
        #include <pthread.h>
        #include <signal.h>
        #include <stdio.h>
        #include <string.h>
        #include <unistd.h>
        static char name[4096], body[256];
        static int port, notes;
        static char mode(void) {
            char path[4200], m = 'g';
            snprintf(path, sizeof path, "%s.mode", name);
            int f = open(path, O_RDONLY);
            if (f >= 0) { read(f, &m, 1); close(f); }
            return m;
        }
        static int start(void) {
            struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(port) };
            socklen_t size = sizeof a;
            int s = socket(AF_INET, SOCK_STREAM, 0), on = 1;
            setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
            if (bind(s, (void *)&a, size) || listen(s, 16) || getsockname(s, (void *)&a, &size)) _exit(1);
            port = ntohs(a.sin_port);
            return s;
        }
        static void *serve(void *arg) {
            int s = (int)(long)arg;
            char in[8192], head[128];
            size_t used = 0;
            for (;;) {
                ssize_t n = read(s, in + used, sizeof in - 1 - used);
                if (n <= 0) break;
                in[used += n] = 0;
                if (!strstr(in, "\\r\\n\\r\\n")) continue;
                used = 0;
                write(notes, "q", 1);
                char m = mode();
                if (m == 's') sleep(3);
                int size = (int)strlen(body), part = m == 'p' ? size / 8 + 1 : size;
                snprintf(head, sizeof head, "HTTP/1.1 200 OK\\r\\ncontent-length: %d\\r\\n\\r\\n", size);
                write(s, head, strlen(head));
                for (int at = 0; at < size; at += part) {
                    if (m == 'p') sleep(1);
                    write(s, body + at, size - at < part ? size - at : part);
                }
            }
            close(s);
            return 0;
        }
        int main(int argc, char **argv) {
            signal(SIGPIPE, SIG_IGN);
            snprintf(name, sizeof name, "%s", argv[0]);
            snprintf(body, sizeof body, "{\\"update\\":{\\"current\\":\\"%s\\"},\\"more\\":\\"%064d\\"}", argv[2], 0);
            char path[4200];
            snprintf(path, sizeof path, "%s.log", name);
            notes = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
            int s = start();
            snprintf(path, sizeof path, "%s.port", name);
            FILE *f = fopen(path, "w");
            fprintf(f, "%d\\n", port);
            fclose(f);
            while (getppid() != 1) {
                char m = mode();
                if (m == 'c' && s >= 0) { close(s); s = -1; }
                if (m != 'c' && s < 0) s = start();
                struct pollfd p = { .fd = s, .events = POLLIN };
                if (poll(&p, 1, 20) < 1) continue;
                int c = accept(s, 0, 0);
                if (c < 0) continue;
                write(notes, "c", 1);
                if (mode() == 'r') {
                    struct linger now = { 1, 0 };
                    setsockopt(c, SOL_SOCKET, SO_LINGER, &now, sizeof now);
                    close(c);
                    continue;
                }
                pthread_t t;
                pthread_create(&t, 0, serve, (void *)(long)c);
                pthread_detach(t);
            }
            return 0;
        }

        """
    }

    /// The settings folder of this Mac must stay as it is, and the test must not use what is in it.
    private func makeHost() throws -> Host {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("TailRemote-Question-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        setenv("TAILREMOTE_SETTINGS_PATH", root.appendingPathComponent("settings.json").path, 1)
        addTeardownBlock {
            unsetenv("TAILREMOTE_SETTINGS_PATH")
            try? FileManager.default.removeItem(at: root)
        }
        let host = try Host(in: root)
        addTeardownBlock { host.end() }
        XCTAssertNotEqual(host.port, TSAccess.localPort)
        return host
    }

    func testAQuestionOfTheCheckHasItsOwnConnectionAndOneLimit() throws {
        let host = try makeHost()
        func ask(alone: Bool) -> (answer: NSDictionary?, time: TimeInterval) {
            let start = UpdateProof.awakeTime()
            let result = TailRemoteCLI.localRequest(method: "GET", path: "/api/status", body: nil, port: host.port, alone: alone)
            guard case .response(200, let data) = result else { return (nil, UpdateProof.awakeTime() - start) }
            return (TailRemoteCLI.parseJSON(data), UpdateProof.awakeTime() - start)
        }
        for _ in 0..<3 { XCTAssertNotNil(ask(alone: true).answer) }
        XCTAssertEqual(host.seen.connections, 3)
        for _ in 0..<3 { XCTAssertNotNil(ask(alone: false).answer) }
        XCTAssertEqual(host.seen.connections, 4, "The other commands use an open connection again.")
        XCTAssertEqual(host.seen.questions, 6)

        try host.set(.pieces)
        let pieces = ask(alone: true), others = ask(alone: false)
        XCTAssertNil(pieces.answer)
        XCTAssertEqual(pieces.time, 5, accuracy: 0.7)
        XCTAssertNotNil(others.answer, "The other commands wait as long as something comes.")
        try host.set(.slow)
        XCTAssertNotNil(ask(alone: true).answer)
        host.freeze(for: 8)
        let silent = ask(alone: true)
        XCTAssertNil(silent.answer)
        XCTAssertEqual(silent.time, 5, accuracy: 0.7)
    }

    /// The seconds of the check pass at once, and those that a question needs are real. A step names the pause
    /// before it. So a question that waits moves all later steps.
    func testAShortSilenceIsAFaultAndOneSlowAnswerIsNot() throws {
        typealias Step = (Host) throws -> Void
        let refuse: Step = { try $0.set(.refuse) }, good: Step = { try $0.set(.good) }, quit: Step = { $0.quit() }
        let cases: [(name: String, good: Bool, end: ClosedRange<TimeInterval>, steps: [Int: Step])] = [
            ("it runs well, a quit", true, 8...12, [8: quit]),
            ("it refuses new connections for 4 seconds", true, 24...30, [5: refuse, 9: good]),
            ("the same, then a quit", false, 90...96, [5: refuse, 9: good, 13: quit]),
            ("it answers once, then it refuses every new connection", false, 90...96, [1: refuse]),
            ("it does not listen for 4 seconds, then a quit", false, 90...96, [5: { try $0.set(.close) }, 9: good, 13: quit]),
            ("it is silent for 6 seconds", true, 26...33, [5: { $0.freeze(for: 6) }]),
            ("the same, then a quit", false, 90...97, [5: { $0.freeze(for: 6) }, 10: quit]),
            ("one answer comes in pieces for 8 seconds, then a quit", false, 90...97, [5: { try $0.set(.pieces) }, 6: good, 10: quit]),
            ("one answer comes after 3 seconds, then a quit", true, 13...17, [5: { try $0.set(.slow) }, 6: good, 10: quit]),
        ]
        for (name, good, end, steps) in cases {
            let host = try makeHost(), start = UpdateProof.awakeTime()
            var pauses = 0, failure: Error?
            func time() -> TimeInterval { UpdateProof.awakeTime() - start + TimeInterval(pauses) }
            let result = TailRemoteCLI.proveUpdate(version: Self.version, ways: WaysIn(), app: host.app, port: host.port, clock: time, pause: {
                pauses += 1
                do { try steps[pauses]?(host) } catch { failure = error }
            })
            let took = time()
            XCTAssertNil(failure, name)
            XCTAssertEqual(result, good, name)
            XCTAssertTrue(end.contains(took), "\(name): \(took)")
            host.end()
        }
    }
}
