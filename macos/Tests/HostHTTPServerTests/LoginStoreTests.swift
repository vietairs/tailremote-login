import CTailRTC
import Foundation
import XCTest
@testable import TailRemote

/// Quick stand-in for the real password hash.
let testHash: LoginStore.Hash = { password, salt, _ in
    var out = [UInt8](repeating: 0, count: 32)
    let input = salt + Array(password.utf8)
    return login_sha256(input, input.count, &out) ? out : nil
}
let testPassword = "correct horse battery"

/// The body that sets a password, as the command line sends it.
func passwordBody(_ action: String = "set-password", _ password: String = testPassword, hash: LoginStore.Hash = testHash) -> [String: Any] {
    let salt = LoginStore.random(LOGIN_SALT_LEN)!
    return ["action": action, "salt": Data(salt).base64url, "rounds": Int(LOGIN_ROUNDS),
            "hash": Data(hash(password, salt, UInt32(LOGIN_ROUNDS))!).base64url]
}

final class LoginStoreTests: XCTestCase {
    private var folder: URL!
    private let clock = Locked<UInt64>(1_900_000_000)

    override func setUpWithError() throws {
        folder = FileManager.default.temporaryDirectory.appendingPathComponent("TailRemote-login-\(UUID())")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder.path)
        try FileManager.default.removeItem(at: folder)
    }

    private func open() -> LoginStore {
        LoginStore(folder: folder, now: { [clock] in clock.value }, hash: testHash)
    }

    private func signIn(_ store: LoginStore, _ typed: String = testPassword, from: login_from_t = LOGIN_FROM_TAILSCALE) async throws -> String {
        let result = await store.signIn(typed, from: from, address: "100.64.0.9", name: "Test")
        guard case .ok(let cookie, _) = result else {
            XCTFail("Sign-in failed: \(result)")
            throw XCTSkip("no sign-in")
        }
        return String(cookie.prefix { $0 != ";" })
    }

    private func decision(_ store: LoginStore, _ cookie: String? = nil, from: login_from_t = LOGIN_FROM_TAILSCALE) -> login_decision_t {
        store.check(from, method: "GET", path: "/api/status", cookie: cookie).decision
    }

    private func exists(_ name: String) -> Bool {
        FileManager.default.fileExists(atPath: folder.appendingPathComponent(name).path)
    }

    // MARK: - Files

    func testLoginIsOffUntilAPasswordIsSet() throws {
        let store = open()
        XCTAssertFalse(store.isOn)
        XCTAssertEqual(decision(store), LOGIN_ALLOW)
        XCTAssertThrowsError(try store.perform(["action": "on"]))
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: folder.path), [])

        let reply = try store.perform(passwordBody())
        XCTAssertEqual(reply["login"] as? String, "on")
        XCTAssertEqual(reply["passwordSet"] as? Bool, true)
        XCTAssertEqual(decision(store), LOGIN_NEED_SIGN_IN)
        for name in ["login.dat", "login.required", "sign-ins.dat"] {
            let mode = try FileManager.default.attributesOfItem(atPath: folder.appendingPathComponent(name).path)[.posixPermissions]
            XCTAssertEqual(mode as? Int, 0o600, name)
        }

        _ = try store.perform(["action": "off"])
        XCTAssertFalse(exists("login.required"))
        XCTAssertEqual(decision(open()), LOGIN_ALLOW)
        _ = try open().perform(["action": "on"])
        XCTAssertTrue(exists("login.required"))
        XCTAssertEqual(decision(open()), LOGIN_NEED_SIGN_IN)
    }

    func testAnUnusableLoginFileRefusesRemoteAccess() throws {
        _ = try open().perform(passwordBody())
        let url = LoginStore.loginURL(folder)
        let good = try Data(contentsOf: url)
        let files = FileManager.default

        func assertRefused(_ what: String) {
            let store = open()
            XCTAssertTrue(store.isOn, what)
            for from in [LOGIN_FROM_TAILSCALE, LOGIN_FROM_DIRECT] { XCTAssertEqual(decision(store, from: from), LOGIN_DAMAGED, what) }
            XCTAssertEqual(decision(store, from: LOGIN_FROM_COMPUTER), LOGIN_ALLOW, what)
            XCTAssertThrowsError(try store.perform(["action": "off"]), what)
            XCTAssertThrowsError(try store.perform(passwordBody()), what)
            XCTAssertTrue(exists("login.required"), what)
        }
        try files.removeItem(at: url)
        assertRefused("removed while the marker exists")
        for damaged in [Data(), good.dropLast(), good + [0], Data(repeating: 7, count: good.count), Data(repeating: 0, count: 20_000)] {
            try writeAtomicPrivateFile(Data(damaged), to: url)
            assertRefused("damaged, \(damaged.count) bytes")
        }
        try writeAtomicPrivateFile(good, to: url)
        try files.setAttributes([.posixPermissions: 0o000], ofItemAtPath: url.path)
        assertRefused("no read permission")
        try files.setAttributes([.posixPermissions: 0o666], ofItemAtPath: url.path)
        assertRefused("others may write it")
        try files.removeItem(at: url)
        try files.createSymbolicLink(at: url, withDestinationURL: folder.appendingPathComponent("elsewhere"))
        assertRefused("a link")
        try files.removeItem(at: url)
        try files.createDirectory(at: url, withIntermediateDirectories: false)
        assertRefused("a folder")
        try files.removeItem(at: url)

        let store = open()
        XCTAssertEqual(try store.perform(["action": "status"])["login"] as? String, "damaged")
        XCTAssertEqual(try store.perform(passwordBody("reset"))["login"] as? String, "on")
        XCTAssertEqual(decision(open()), LOGIN_NEED_SIGN_IN)
    }

    func testAnUnusableLoginFileWithoutMarkerAlsoRefuses() throws {
        try writeAtomicPrivateFile(Data("junk".utf8), to: LoginStore.loginURL(folder))
        XCTAssertEqual(decision(open()), LOGIN_DAMAGED)
    }

    func testMarkerIsRepaired() throws {
        _ = try open().perform(passwordBody())
        try FileManager.default.removeItem(at: LoginStore.markerURL(folder))
        XCTAssertTrue(open().isOn)
        XCTAssertTrue(exists("login.required"))
    }

    func testRewrittenSettingsKeepLoginOn() throws {
        _ = try open().perform(passwordBody())
        let settings = folder.appendingPathComponent("settings.json")
        try SettingsStore.saveDirectNetwork(DirectNetworkConfig(enabled: true, port: 7444, token: "A3K9M7"), to: settings)
        try Data("not json".utf8).write(to: settings)
        try SettingsStore.saveDirectNetwork(DirectNetworkConfig(enabled: false, port: 7444, token: ""), to: settings)
        XCTAssertEqual(decision(open()), LOGIN_NEED_SIGN_IN)
    }

    func testAChangeThatCannotBeSavedIsUndone() async throws {
        let store = open()
        _ = try store.perform(passwordBody())
        let cookie = try await signIn(store)
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: folder.path)
        XCTAssertThrowsError(try store.perform(["action": "off"]))
        XCTAssertThrowsError(try store.perform(passwordBody("reset", "another long password")))
        XCTAssertEqual(decision(store), LOGIN_NEED_SIGN_IN)
        XCTAssertEqual(decision(store, cookie), LOGIN_ALLOW)
    }

    // MARK: - Sign-ins

    func testSignInSurvivesARestartAndEndsInTime() async throws {
        let day: UInt64 = 86400
        _ = try open().perform(passwordBody())
        let unused = try await signIn(open())
        XCTAssertEqual(decision(open(), unused), LOGIN_ALLOW)
        clock.value += 30 * day
        XCTAssertEqual(decision(open(), unused), LOGIN_NEED_SIGN_IN)

        let used = try await signIn(open())
        for _ in 0..<8 {
            clock.value += 11 * day
            XCTAssertEqual(decision(open(), used), LOGIN_ALLOW)
        }
        clock.value += 2 * day
        XCTAssertEqual(decision(open(), used), LOGIN_NEED_SIGN_IN)
    }

    func testDamagedOrOldSignInsFile() async throws {
        let url = LoginStore.signInsURL(folder)
        var store = open()
        _ = try store.perform(passwordBody())
        let cookie = try await signIn(store)
        let old = try Data(contentsOf: url)

        try Data("junk".utf8).write(to: url)
        store = open()
        XCTAssertEqual(decision(store, cookie), LOGIN_NEED_SIGN_IN)
        let second = try await signIn(store)
        XCTAssertEqual(decision(open(), second), LOGIN_ALLOW)

        _ = try store.perform(["action": "sign-out-all"])
        XCTAssertEqual(decision(store, second), LOGIN_NEED_SIGN_IN)
        try writeAtomicPrivateFile(old, to: url)
        XCTAssertEqual(decision(open(), cookie), LOGIN_NEED_SIGN_IN)
    }

    func testASignOutThatCannotBeSavedDoesNotComeBack() async throws {
        let store = open()
        _ = try store.perform(passwordBody())
        let result = await store.signIn(testPassword, from: LOGIN_FROM_DIRECT, address: "a", name: "Test")
        guard case .ok(let cookie, let id) = result else { return XCTFail("\(result)") }
        // A folder in the way makes the rename fail, and only the rename.
        let url = LoginStore.signInsURL(folder)
        try FileManager.default.removeItem(at: url)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
        XCTAssertTrue(store.endSignIn(id))
        XCTAssertEqual(decision(open(), cookie, from: LOGIN_FROM_DIRECT), LOGIN_NEED_SIGN_IN)
        try FileManager.default.removeItem(at: url)
        XCTAssertEqual(decision(store, cookie, from: LOGIN_FROM_DIRECT), LOGIN_NEED_SIGN_IN)
        XCTAssertTrue(exists("sign-ins.dat"), "It is written again as soon as that works.")
    }

    func testAFailedSaveIsTriedAgainButNotOnEveryCall() async throws {
        let store = open(), folder = folder!
        _ = try store.perform(passwordBody())
        let cookie = try await signIn(store)
        let told = Locked(0)
        store.onSignInsChanged = { told.withLock { $0 += 1 } }
        func block(_ blocked: Bool) throws {
            try FileManager.default.setAttributes([.posixPermissions: blocked ? 0o500 : 0o700], ofItemAtPath: folder.path)
        }
        clock.value += 3600
        try block(true)
        for _ in 0..<100 { XCTAssertEqual(decision(store, cookie), LOGIN_ALLOW) }
        XCTAssertEqual(told.value, 1, "Only the change counts, not a retry.")

        // The retry at once has gone, so the next one waits.
        try block(false)
        try FileManager.default.removeItem(at: LoginStore.signInsURL(folder))
        clock.value += 29
        XCTAssertEqual(decision(store, cookie), LOGIN_ALLOW)
        XCTAssertFalse(exists("sign-ins.dat"))
        clock.value += 1
        XCTAssertEqual(decision(store, cookie), LOGIN_ALLOW)
        XCTAssertTrue(exists("sign-ins.dat"))
        XCTAssertEqual(told.value, 1)
        XCTAssertEqual(decision(open(), cookie), LOGIN_ALLOW)
    }

    func testListsAndRemove() async throws {
        let store = open()
        _ = try store.perform(passwordBody())
        _ = try await signIn(store)
        _ = try await signIn(store, from: LOGIN_FROM_DIRECT)
        let rows = try XCTUnwrap(store.perform(["action": "devices"])["signIns"] as? [[String: Any]])
        XCTAssertEqual(rows.map { $0["listener"] as? String }, ["tailscale", "direct"])
        XCTAssertEqual(rows.map { $0["method"] as? String }, ["password", "password"])
        XCTAssertEqual(rows[0]["address"] as? String, "100.64.0.9")
        XCTAssertEqual(rows[0]["name"] as? String, "Test")
        XCTAssertEqual(rows[0]["createdAt"] as? Int, Int(clock.value))
        let id = try XCTUnwrap(rows[0]["id"] as? String)
        XCTAssertEqual((try store.perform(["action": "remove", "id": id])["signIns"] as? [Any])?.count, 1)
        XCTAssertThrowsError(try store.perform(["action": "remove", "id": id]))
        store.endDirectSignIns()
        XCTAssertEqual((store.lists()["signIns"] as? [Any])?.count, 0)
    }

    func testPasswordTextInBothUnicodeFormsIsTheSame() {
        let salt = [UInt8](repeating: 1, count: 16)
        let composed = LoginStore.passwordHash("caf\u{e9} caf\u{e9} caf\u{e9} caf\u{e9}", salt, 1000)
        XCTAssertNotNil(composed)
        XCTAssertEqual(composed, LoginStore.passwordHash("cafe\u{301} cafe\u{301} cafe\u{301} cafe\u{301}", salt, 1000))
    }

    // MARK: - Commands

    private final class Terminal {
        var typed: [String] = []
        var lines: [String] = []
        var sent: [[String: Any]] = []
    }

    private func command(_ terminal: Terminal, host: LoginStore? = nil) -> LoginCommand {
        var command = LoginCommand()
        command.settings = folder.appendingPathComponent("settings.json")
        command.hash = testHash
        command.out = { terminal.lines.append($0) }
        command.askPassword = { _ in terminal.typed.isEmpty ? nil : terminal.typed.removeFirst() }
        command.readInput = { terminal.typed.isEmpty ? nil : terminal.typed.removeFirst() }
        command.send = { body in
            terminal.sent.append(body)
            guard let host else { return .notRunning }
            do { return .host(try host.perform(body)) } catch { return .failed(error.localizedDescription) }
        }
        return command
    }

    func testCommandsWithoutAHostChangeTheFiles() async throws {
        let settings = folder.appendingPathComponent("settings.json")
        try SettingsStore.saveDirectNetwork(DirectNetworkConfig(enabled: true, port: 7444, token: "A3K9M7"), to: settings)
        let terminal = Terminal()
        let login = command(terminal)

        terminal.typed = [testPassword, testPassword]
        XCTAssertEqual(login.run(["set-password"]), 0)
        let config = SettingsStore.loadDirectNetwork(from: settings)
        XCTAssertNotEqual(config.token, "A3K9M7")
        XCTAssertTrue(config.enabled)
        _ = try await signIn(open())

        XCTAssertEqual(login.run(["devices"]), 0)
        XCTAssertTrue(terminal.lines.contains { $0.contains("Test (tailscale, password, 100.64.0.9)") }, "\(terminal.lines)")
        XCTAssertEqual(login.run(["code"]), 1)
        XCTAssertEqual(login.run(["remove", "00000000000000a1"]), 1)
        XCTAssertEqual(login.run(["sign-out-all"]), 0)
        XCTAssertEqual((open().lists()["signIns"] as? [Any])?.count, 0)
        XCTAssertEqual(login.run(["off"]), 0)
        XCTAssertFalse(open().isOn)
        XCTAssertNotEqual(SettingsStore.loadDirectNetwork(from: settings).token, config.token)
        XCTAssertEqual(login.run(["on"]), 0)
        XCTAssertTrue(open().isOn)

        try FileManager.default.removeItem(at: LoginStore.loginURL(folder))
        XCTAssertEqual(login.run(["off"]), 1)
        terminal.lines = []
        XCTAssertEqual(login.run(["status"]), 0)
        XCTAssertEqual(terminal.lines.first, "Login:    damaged")
        terminal.typed = ["another long password"]
        XCTAssertEqual(login.run(["reset", "--stdin"]), 0)
        _ = try await signIn(open(), "another long password")
    }

    func testTheRequestThatSetsAPasswordDoesNotHoldIt() throws {
        let terminal = Terminal()
        let host = open()
        terminal.typed = [testPassword, testPassword]
        XCTAssertEqual(command(terminal, host: host).run(["set-password"]), 0)
        XCTAssertTrue(host.isOn)
        let body = try XCTUnwrap(terminal.sent.first)
        XCTAssertEqual(Set(body.keys), ["action", "salt", "rounds", "hash"])
        let text = String(decoding: try JSONSerialization.data(withJSONObject: body), as: UTF8.self)
        XCTAssertFalse(text.contains(testPassword))
        XCTAssertFalse(text.contains(Data(testPassword.utf8).base64url))
        XCTAssertFalse(terminal.lines.joined().contains(testPassword))
    }

    func testAPasswordThatDidNotReachTheFileIsReported() {
        let terminal = Terminal()
        // Something answers, but it is not the host of this folder.
        let other = LoginStore(hash: testHash)
        for action in ["set-password", "reset"] {
            terminal.typed = [testPassword]
            XCTAssertEqual(command(terminal, host: other).run([action, "--stdin"]), 1)
        }
        XCTAssertFalse(exists("login.dat"))
    }

    func testACommandWithoutAHostWaitsForTheFileLock() async throws {
        let lock = try LocalKeyStore.acquireLock(for: folder.appendingPathComponent("local.key"), createDir: true)
        let terminal = Terminal(), result = Locked<Int32?>(nil)
        terminal.typed = [testPassword]
        let login = command(terminal)
        let done = expectation(description: "The command ends")
        Thread.detachNewThread {
            result.value = login.run(["set-password", "--stdin"])
            done.fulfill()
        }
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertNil(result.value)
        XCTAssertFalse(exists("login.dat"))
        LocalKeyStore.releaseLock(lock)
        await fulfillment(of: [done], timeout: 5)
        XCTAssertEqual(result.value, 0)
        XCTAssertTrue(open().isOn)
    }

    func testAHostThatDoesNotTakeAChangeOverIsReported() async throws {
        var login = command(Terminal())
        var calls = 0
        func answerLater(_ answer: @escaping ([String: Any]) -> LoginCommand.Reply) {
            calls = 0
            login.send = { body in
                calls += 1
                return calls == 1 ? .notRunning : answer(body)
            }
        }
        _ = try open().perform(passwordBody())
        answerLater { _ in .failed("No answer.") }
        XCTAssertEqual(login.run(["sign-out-all"]), 1)

        // This host has read the files after the change, so the sign-in is gone there too.
        _ = try await signIn(open())
        let rows = try XCTUnwrap(open().lists()["signIns"] as? [[String: Any]]), id = try XCTUnwrap(rows.first?["id"] as? String)
        let folder = folder!
        answerLater { body in
            do { return .host(try LoginStore(folder: folder).perform(body)) } catch { return .failed(error.localizedDescription) }
        }
        XCTAssertEqual(login.run(["remove", id]), 0)
        XCTAssertEqual(calls, 3)

        _ = try await signIn(open())
        let next = try XCTUnwrap((open().lists()["signIns"] as? [[String: Any]])?.first?["id"] as? String)
        answerLater { body in body["action"] as? String == "devices" ? .host(["signIns": [["id": next]]]) : .failed("No answer.") }
        XCTAssertEqual(login.run(["remove", next]), 1)
    }

    func testPasswordRulesOfTheCommand() {
        let terminal = Terminal()
        let login = command(terminal)
        for typed in [["only 14 chars.", "only 14 chars."], [testPassword, testPassword + "x"], [String(repeating: "a", count: 1001)], []] {
            terminal.typed = typed
            XCTAssertEqual(login.run(["set-password"]), 1)
        }
        terminal.typed = [testPassword, testPassword]
        XCTAssertEqual(login.run(["set-password", testPassword]), 1, "The password must not be an argument.")
        XCTAssertEqual(login.run(["nonsense"]), 2)
        XCTAssertEqual(login.run(["off", "now"]), 2)
        XCTAssertTrue(terminal.sent.isEmpty)
        XCTAssertFalse(exists("login.dat"))
    }

    func testRemainingPasskeysAreListedAfterANewPassword() {
        let terminal = Terminal()
        var login = command(terminal)
        let folder = folder!
        login.send = { body in
            _ = try? LoginStore(folder: folder, hash: testHash).perform(body)
            return .host(["login": "on", "passkeys": [["id": "00000000000000a1", "name": "iPhone", "createdAt": 1_900_000_000, "currentName": true]]])
        }
        terminal.typed = [testPassword]
        XCTAssertEqual(login.run(["set-password", "--stdin"]), 0)
        let text = terminal.lines.joined(separator: "\n")
        XCTAssertTrue(text.contains("00000000000000a1  iPhone, saved 2030-03-1"), text)
        XCTAssertTrue(text.contains("tailremote login reset"), text)
    }

    // MARK: - Tailscale address

    func testTheAddressIsTakenDownOnlyIfItIsOurs() throws {
        let log = folder.appendingPathComponent("calls.log")
        func calls(proxy: String) throws -> String {
            try? FileManager.default.removeItem(at: log)
            let script = folder.appendingPathComponent("tailscale-\(UUID())")
            try """
            #!/bin/sh
            echo "$@" >> "\(log.path)"
            if [ "$1" = "status" ]; then
              echo '{"BackendState":"Running","CertDomains":["mac.tailnet.ts.net"],"Self":{"ID":"1","DNSName":"mac.tailnet.ts.net.","OS":"macOS","Online":true,"TailscaleIPs":["100.64.0.1"]}}'
            elif [ "$2" = "status" ]; then
              echo '{"TCP":{"7443":{"HTTPS":true}},"Web":{"mac.tailnet.ts.net:7443":{"Handlers":{"/":{"Proxy":"\(proxy)"}}}}}'
            fi
            """.write(to: script, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)
            try? TSAccess.removeServeRoute(cli: script.path)
            return try String(contentsOf: log, encoding: .utf8)
        }
        XCTAssertEqual(try calls(proxy: "http://127.0.0.1:17581"), "status --json\nserve status --json\nserve --https=7443 off\n")
        XCTAssertEqual(try calls(proxy: "http://127.0.0.1:3000"), "status --json\nserve status --json\n")
    }

    /// A stand-in for Tailscale that remembers its Serve route and writes down each call.
    private func fakeTailscale(state: String = "Running", online: Bool = true, offFails: Bool = false, port: Int = 17581) throws -> String {
        let route = folder.appendingPathComponent("route").path, script = folder.appendingPathComponent("tailscale-\(UUID())")
        let names = online ? #""CertDomains":["mac.tailnet.ts.net"],"# : ""
        try """
        #!/bin/sh
        echo "$@" >> "\(folder.path)/calls.log"
        case "$*" in
        "status --json")
          echo '{"BackendState":"\(state)",\(names)"Self":{"ID":"1","DNSName":"mac.tailnet.ts.net.","OS":"macOS","Online":\(online),"TailscaleIPs":["100.64.0.1"]}}' ;;
        "serve status --json")
          if [ -e "\(route)" ]; then
            echo '{"TCP":{"7443":{"HTTPS":true}},"Web":{"mac.tailnet.ts.net:7443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:\(port)"}}}}}'
          else echo '{}'; fi ;;
        "serve --bg --https=7443 http://127.0.0.1:17581") touch "\(route)" ;;
        "serve --https=7443 off") \(offFails ? "echo 'Tailscale is stopped.' >&2; exit 1" : "rm \"\(route)\"") ;;
        *) exit 2 ;;
        esac
        """.write(to: script, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)
        return script.path
    }

    func testTheAddressGoesDownOnQuitOnlyWhileLoginIsOnAndComesBack() throws {
        let cli = try fakeTailscale()
        _ = try TSAccess.configure(cli: cli)
        XCTAssertTrue(exists("route"))
        try FileManager.default.removeItem(at: folder.appendingPathComponent("calls.log"))
        XCTAssertTrue(TSAccess.takeAddressDown(loginOn: false, cli: cli))
        XCTAssertFalse(exists("calls.log"), "Without login, a quit does not touch Tailscale.")
        XCTAssertTrue(exists("route"))

        XCTAssertTrue(TSAccess.takeAddressDown(loginOn: true, cli: cli, timeout: 10))
        XCTAssertFalse(exists("route"))
        XCTAssertTrue(TSAccess.takeAddressDown(loginOn: true, cli: cli, timeout: 10), "Nothing is left to remove.")
        _ = try TSAccess.configure(cli: cli)
        XCTAssertTrue(exists("route"))
    }

    func testTheAddressGoesDownWhileTailscaleIsDisconnected() throws {
        _ = try TSAccess.configure(cli: fakeTailscale())
        let stopped = try fakeTailscale(state: "Stopped", online: false, offFails: true)
        XCTAssertFalse(TSAccess.takeAddressDown(loginOn: true, cli: stopped, timeout: 10), "The user has to hear of it.")
        XCTAssertTrue(exists("route"))
        let other = try fakeTailscale(state: "Stopped", online: false, port: 3000)
        XCTAssertTrue(TSAccess.takeAddressDown(loginOn: true, cli: other, timeout: 10), "Another program has the address now.")
        XCTAssertTrue(exists("route"))
        XCTAssertTrue(TSAccess.takeAddressDown(loginOn: true, cli: try fakeTailscale(state: "Stopped", online: false), timeout: 10))
        XCTAssertFalse(exists("route"))
    }

    func testQuittingDoesNotWaitLongForTailscale() throws {
        let script = folder.appendingPathComponent("slow")
        try "#!/bin/sh\nsleep 2\n".write(to: script, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)
        let begin = Date()
        XCTAssertFalse(TSAccess.takeAddressDown(loginOn: true, cli: script.path, timeout: 0.3))
        XCTAssertLessThan(Date().timeIntervalSince(begin), 1.5)
    }

    // MARK: - Other commands

    /// Every word is a command, so a mistyped one never opens the app. What macOS passes to the app is none.
    func testLoginIsACommand() {
        for word in ["login", "status", "--version", "logni"] { XCTAssertTrue(TailRemoteCLI.shouldHandle(["tailremote", word]), word) }
        for word in ["--headless", "-psn_0_1", "-NSDocumentRevisionsDebugMode"] { XCTAssertFalse(TailRemoteCLI.shouldHandle(["tailremote", word]), word) }
        XCTAssertFalse(TailRemoteCLI.shouldHandle(["tailremote"]))
    }

    func testStopWaitsForTheProcess() throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sleep")
        process.arguments = ["1"]
        try process.run()
        let pid = process.processIdentifier
        XCTAssertFalse(TailRemoteCLI.waitForExit([pid], timeout: 0.2))
        XCTAssertFalse(TailRemoteCLI.waitForExit([pid], or: { true }))
        XCTAssertTrue(TailRemoteCLI.waitForExit([pid], timeout: 10))
        XCTAssertTrue(TailRemoteCLI.waitForExit([]))
    }

    func testDirectLinksHoldTheAccessCodeOnlyWithoutLogin() {
        let config = DirectNetworkConfig(enabled: true, port: 7444, token: "A3K9M7")
        XCTAssertEqual(TailRemoteCLI.directLinks(config, addresses: ["192.168.1.10"], loginOn: false), [DirectNetwork.shareURL(ip: "192.168.1.10", port: 7444, token: "A3K9M7")])
        XCTAssertEqual(TailRemoteCLI.directLinks(config, addresses: ["192.168.1.10"], loginOn: true), [DirectNetwork.baseURL(ip: "192.168.1.10", port: 7444)])
        XCTAssertFalse(DirectNetwork.baseURL(ip: "192.168.1.10", port: 7444).contains("A3K9M7"))
    }

    func testTheUpdateCommandSaysWhyItIsRefused() throws {
        func text(_ body: [String: Any]) throws -> String {
            TailRemoteCLI.installRefusal(try JSONSerialization.data(withJSONObject: body))
        }
        XCTAssertEqual(try text(["error": "No update."]), "No update.")
        XCTAssertEqual(try text(["error": "Local access required.", "code": "x"]), "Local access required.")
        XCTAssertEqual(TailRemoteCLI.installRefusal(nil), "Could not start update.")
    }
}
