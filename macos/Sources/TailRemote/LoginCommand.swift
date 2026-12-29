import CTailRTC
import Foundation

/// `tailremote login …`. A change goes to the running host, or into the files if none runs.
/// The password itself never leaves this process.
struct LoginCommand {
    enum Reply {
        case host([String: Any])
        case notRunning
        case failed(String)
    }

    static let usage = """
    Usage: tailremote login status | set-password [--stdin] | reset [--stdin] | on | off | code
                            sign-out-all | devices | remove <id>
    """

    var settings = SettingsStore.defaultURL
    var send: ([String: Any]) -> Reply = LoginCommand.sendToHost
    /// Shows the prompt and reads without showing what is typed. Nil without a terminal.
    var askPassword: (String) -> String? = LoginCommand.askTerminal
    var readInput: () -> String? = { readLine(strippingNewline: true) }
    var hash: LoginStore.Hash = LoginStore.passwordHash
    var out: (String) -> Void = { print($0) }

    private var folder: URL { settings.deletingLastPathComponent() }

    func run(_ args: [String]) -> Int32 {
        let action = args.first ?? "", rest = Array(args.dropFirst())
        do {
            switch action {
            case "set-password", "reset":
                guard rest.isEmpty || rest == ["--stdin"] else {
                    throw PlatformError("Do not put the password on the command line, because other accounts can see it there. Type it when asked, or use --stdin.")
                }
                try setPassword(action, stdin: !rest.isEmpty)
            case "remove" where rest.count == 1:
                _ = try apply(["action": action, "id": rest[0]])
                out("Removed \(rest[0]).")
            case "status" where rest.isEmpty:
                showStatus(try apply(["action": action]))
            case "devices" where rest.isEmpty:
                showDevices(try apply(["action": action]))
            case "on" where rest.isEmpty, "off" where rest.isEmpty:
                showStatus(try apply(["action": action]))
            case "sign-out-all" where rest.isEmpty:
                _ = try apply(["action": action])
                out("Every device is signed out.")
            case "code" where rest.isEmpty:
                let reply = try apply(["action": action])
                out("Sign-in code: \(reply["code"] as? String ?? "")")
                out("It works once, for \((reply["expiresIn"] as? Int ?? 0) / 60) minutes.")
                for link in reply["links"] as? [String] ?? [] { out("  - " + link) }
            default:
                print(Self.usage)
                return ["", "help", "--help", "-h"].contains(action) ? 0 : 2
            }
            return 0
        } catch {
            return TailRemoteCLI.fail(error.localizedDescription)
        }
    }

    // MARK: - Password

    private func setPassword(_ action: String, stdin: Bool) throws {
        let password = try newPassword(stdin: stdin)
        let salt = try LoginStore.requireRandom(LOGIN_SALT_LEN)
        guard let hashed = hash(password, salt, UInt32(LOGIN_ROUNDS)) else { throw PlatformError("Could not hash the password.") }
        let reply = try apply([
            "action": action, "salt": Data(salt).base64url, "rounds": Int(LOGIN_ROUNDS), "hash": Data(hashed).base64url
        ])
        // Only the file on disk proves that the password was saved.
        guard LoginStore.savedSalt(in: folder) == salt else {
            throw PlatformError("The password was not saved. \(LoginStore.loginURL(folder).path) did not change.")
        }
        out(action == "reset" ? "Login is reset and on. Every device and passkey was removed." : "The password is set and login is on. Every device was signed out.")
        let passkeys = reply["passkeys"] as? [[String: Any]] ?? []
        if !passkeys.isEmpty {
            out("These passkeys still work:")
            passkeys.forEach(showPasskey)
            out("If you do not know one of them, run `tailremote login reset`.")
        }
        out("Run `tailremote login code` to sign in a phone or another computer.")
    }

    private func newPassword(stdin: Bool) throws -> String {
        let typed: String?
        if stdin {
            typed = readInput()
        } else {
            typed = askPassword("New password (at least \(LOGIN_PASSWORD_MIN) characters): ")
            guard typed != nil else { throw PlatformError("There is no terminal to type the password. Use --stdin.") }
        }
        guard let typed, typed.unicodeScalars.count >= Int(LOGIN_PASSWORD_MIN) else {
            throw PlatformError("The password needs at least \(LOGIN_PASSWORD_MIN) characters.")
        }
        // A sign-in request holds 4096 bytes.
        guard typed.utf8.count <= 1000 else { throw PlatformError("The password is too long.") }
        if !stdin, askPassword("Repeat the password: ") != typed { throw PlatformError("The two passwords are not the same.") }
        return typed
    }

    private static func askTerminal(_ prompt: String) -> String? {
        var buffer = [CChar](repeating: 0, count: 1100)
        defer { _ = memset_s(&buffer, buffer.count, 0, buffer.count) }
        guard readpassphrase(prompt, &buffer, buffer.count, RPP_REQUIRE_TTY) != nil else { return nil }
        return buffer.withUnsafeBytes { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
    }

    // MARK: - Host or files

    private func apply(_ body: [String: Any]) throws -> [String: Any] {
        let action = body["action"] as? String ?? ""
        switch send(body) {
        case .host(let reply): return reply
        case .failed(let message): throw PlatformError(message)
        case .notRunning: break
        }
        if action == "code" { throw PlatformError(TailRemoteCLI.notRunningMsg) }
        let reply = try LoginStore.locked(folder) { store in
            let wasOn = store.isOn
            let reply = try store.perform(body)
            if store.isOn != wasOn { replaceAccessCode() }
            return reply
        }
        // A host that began to listen in the meantime may have read the files before the change.
        switch send(body) {
        case .host(let later): return later
        case .notRunning: return reply
        case .failed(let message):
            // It may have read them after the change, and then has nothing left to remove.
            if action == "remove", case .host(let later) = send(["action": "devices"]), !lists(later, body) { return later }
            throw PlatformError("The change was saved, but the running TailRemote did not take it over. Quit and start it. " + message)
        }
    }

    private func lists(_ reply: [String: Any], _ body: [String: Any]) -> Bool {
        func id(_ row: [String: Any]) -> UInt64 { login_id_parse(row["id"] as? String ?? "") }
        return ["signIns", "passkeys"].contains { (reply[$0] as? [[String: Any]] ?? []).contains { id($0) == id(body) } }
    }

    /// The access code that was used before login came on must not work again.
    private func replaceAccessCode() {
        var config = SettingsStore.loadDirectNetwork(from: settings)
        guard !config.token.isEmpty else { return }
        config.token = DirectNetworkConfig.generateToken()
        do { try SettingsStore.saveDirectNetwork(config, to: settings) }
        catch { _ = TailRemoteCLI.fail("Could not replace the access code: " + error.localizedDescription) }
    }

    private static func sendToHost(_ body: [String: Any]) -> Reply {
        let data = try? JSONSerialization.data(withJSONObject: body)
        switch TailRemoteCLI.localRequest(method: "POST", path: "/api/login", body: data, timeout: 10) {
        case .notRunning: return .notRunning
        case .transportError(let message): return .failed(message)
        case .response(let status, let data):
            guard status == 200, let reply = TailRemoteCLI.parseJSON(data) as? [String: Any] else {
                return .failed(TailRemoteCLI.extractError(data) ?? "The running TailRemote did not accept this.")
            }
            return .host(reply)
        }
    }

    // MARK: - Output

    private func showStatus(_ reply: [String: Any]) {
        let login = reply["login"] as? String ?? ""
        out("Login:    " + login)
        out("Password: " + (reply["passwordSet"] as? Bool == true ? "set" : "not set"))
        out("Sign-ins: \((reply["signIns"] as? [Any])?.count ?? 0)")
        out("Passkeys: \((reply["passkeys"] as? [Any])?.count ?? 0)")
        if login == "damaged" {
            out("The login file is missing or damaged, so remote access is refused. Run `tailremote login reset`.")
        }
    }

    private func showDevices(_ reply: [String: Any]) {
        let signIns = reply["signIns"] as? [[String: Any]] ?? [], passkeys = reply["passkeys"] as? [[String: Any]] ?? []
        out(signIns.isEmpty ? "Sign-ins: none" : "Sign-ins:")
        for row in signIns {
            func field(_ key: String) -> String { row[key] as? String ?? "" }
            out("  - \(field("id"))  \(field("name")) (\(field("listener")), \(field("method")), \(field("address"))), last used \(date(row["lastUsedAt"]))")
        }
        out(passkeys.isEmpty ? "Passkeys: none" : "Passkeys:")
        passkeys.forEach(showPasskey)
    }

    private func showPasskey(_ row: [String: Any]) {
        let old = row["currentName"] as? Bool == false ? ", made for another computer name" : ""
        out("  - \(row["id"] as? String ?? "")  \(row["name"] as? String ?? ""), saved \(date(row["createdAt"]))\(old)")
    }

    private func date(_ value: Any?) -> String {
        let format = DateFormatter()
        format.dateFormat = "yyyy-MM-dd HH:mm"
        return format.string(from: Date(timeIntervalSince1970: TimeInterval(value as? Int ?? 0)))
    }
}
