import CTailRTC
import Foundation
import Security

/// What the system said about one login file. Only "file not found" counts as not found,
/// so an error is never taken for a computer without a login.
enum LoginFile {
    case notFound, unreadable, bytes(Data)

    static func read(_ url: URL) -> LoginFile {
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return errno == ENOENT ? .notFound : .unreadable }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0,
              (info.st_mode & S_IFMT) == S_IFREG,
              info.st_uid == geteuid(),
              (info.st_mode & 0o022) == 0,
              info.st_size <= Int64(LOGIN_FILE_MAX) else { return .unreadable }
        if (info.st_mode & 0o077) != 0 { _ = fchmod(fd, 0o600) }
        do {
            let data = try handle.read(upToCount: Int(LOGIN_FILE_MAX)) ?? Data()
            return data.count == Int(info.st_size) ? .bytes(data) : .unreadable
        } catch {
            return .unreadable
        }
    }
}

/// Password hashes run one at a time. Four more may wait for each listener, one for each address.
private actor HashLine {
    private var busy = false
    private var waiting: [(direct: Bool, address: String, go: CheckedContinuation<Void, Never>)] = []

    func enter(direct: Bool, address: String) async -> Bool {
        guard busy else {
            busy = true
            return true
        }
        let others = waiting.filter { $0.direct == direct }
        guard others.count < 4, !others.contains(where: { $0.address == address }) else { return false }
        await withCheckedContinuation { waiting.append((direct, address, $0)) }
        return true
    }

    func leave() {
        if waiting.isEmpty { busy = false } else { waiting.removeFirst().go.resume() }
    }
}

/// The login of this Mac: the shared core behind one lock, and its three files.
final class LoginStore: @unchecked Sendable {
    typealias Random = @Sendable (_ count: Int32) -> [UInt8]?
    typealias Hash = @Sendable (_ password: String, _ salt: [UInt8], _ rounds: UInt32) -> [UInt8]?

    struct Check {
        let decision: login_decision_t
        let state: login_state_t
        /// The valid sign-in of the caller, else 0.
        let signIn: UInt64
    }

    enum SignIn {
        case ok(cookie: String, id: UInt64)
        case wait(Int)
        case busy
        case refused(login_result_t)
    }

    /// Runs after sign-ins began or ended, without the lock.
    var onSignInsChanged: (@Sendable () -> Void)?

    private let lock = NSLock()
    private let memory: UnsafeMutableRawPointer
    private let core: OpaquePointer
    private let folder: URL?
    private let now: @Sendable () -> UInt64
    private let hash: Hash
    private let random: Random
    private let line = HashLine()
    /// When the last write of `sign-ins.dat` failed. One retry goes at once, the others wait.
    private var saveFailedAt: UInt64?
    private var retryAtOnce = false
    private static let retrySeconds: UInt64 = 30

    /// Without a folder the login is off and nothing is saved.
    init(
        folder: URL? = nil,
        now: @escaping @Sendable () -> UInt64 = { UInt64(max(0, Date().timeIntervalSince1970)) },
        hash: @escaping Hash = LoginStore.passwordHash,
        random: @escaping Random = LoginStore.random
    ) {
        memory = .allocate(byteCount: login_core_size(), alignment: 16)
        core = OpaquePointer(memory)
        self.folder = folder
        self.now = now
        self.hash = hash
        self.random = random
        if let folder { readFiles(folder) } else { load(.notFound, marker: false) }
    }

    deinit { memory.deallocate() }

    private func readFiles(_ folder: URL) {
        let file = LoginFile.read(Self.loginURL(folder))
        var info = stat()
        load(file, marker: lstat(Self.markerURL(folder).path, &info) == 0 || errno != ENOENT)
        if case .bytes(let data) = LoginFile.read(Self.signInsURL(folder)) {
            _ = data.withUnsafeBytes { login_load_sign_ins(core, $0.baseAddress, $0.count) }
        }
        let state = readState()
        if state.damaged { NSLog("TailRemote login: the login file is missing or damaged. Remote access is refused.") }
        if case .bytes = file, !state.damaged { saveMarker(state.on) }
    }

    /// Takes over what a command wrote before the host was listening. With Direct Network off,
    /// the sign-ins made over it end: it may have gone off while the host did not run.
    func reload(directIsOn: Bool) {
        guard let folder else { return }
        let fd = try? LocalKeyStore.acquireLock(for: Self.lockURL(folder), createDir: true)
        defer { if let fd { LocalKeyStore.releaseLock(fd) } }
        lock.withLock { readFiles(folder) }
        if !directIsOn { endDirectSignIns() }
    }

    /// Opens the files and runs `body` while no other TailRemote process can change them.
    static func locked<T>(_ folder: URL, _ body: (LoginStore) throws -> T) throws -> T {
        let fd = try LocalKeyStore.acquireLock(for: lockURL(folder), createDir: true)
        defer { LocalKeyStore.releaseLock(fd) }
        return try body(LoginStore(folder: folder))
    }

    // MARK: - Files

    static func loginURL(_ folder: URL) -> URL { folder.appendingPathComponent("login.dat") }
    static func markerURL(_ folder: URL) -> URL { folder.appendingPathComponent("login.required") }
    private static func lockURL(_ folder: URL) -> URL { folder.appendingPathComponent("local.key") }
    static func signInsURL(_ folder: URL) -> URL { folder.appendingPathComponent("sign-ins.dat") }

    /// The salt that `login.dat` holds on disk now.
    static func savedSalt(in folder: URL) -> [UInt8]? {
        let store = LoginStore()
        store.load(LoginFile.read(loginURL(folder)), marker: true)
        return store.passwordParams()?.salt
    }

    private func load(_ file: LoginFile, marker: Bool) {
        switch file {
        case .notFound: login_load(core, LOGIN_FILE_NOT_FOUND, nil, 0, marker)
        case .unreadable: login_load(core, LOGIN_FILE_UNREADABLE, nil, 0, marker)
        case .bytes(let data):
            data.withUnsafeBytes { login_load(core, LOGIN_FILE_BYTES, $0.baseAddress, $0.count, marker) }
        }
    }

    private func write(_ bytes: ArraySlice<UInt8>, to url: URL) throws {
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        try writeAtomicPrivateFile(Data(bytes), to: url)
    }

    private func saveMarker(_ on: Bool) {
        guard let folder else { return }
        let url = Self.markerURL(folder)
        if !on {
            _ = Darwin.unlink(url.path)
        } else if !FileManager.default.fileExists(atPath: url.path) {
            do { try write([], to: url) }
            catch { NSLog("TailRemote login: could not write the marker file: %@", error.localizedDescription) }
        }
    }

    /// Runs a change that `login.dat` must hold. If it cannot be written, the change is undone.
    private func save(_ body: () -> login_result_t) throws -> login_result_t {
        try locked {
            let before = Data(bytes: memory, count: login_core_size())
            let result = body()
            guard result == LOGIN_OK, let folder else { return result }
            var out = [UInt8](repeating: 0, count: Int(LOGIN_FILE_MAX))
            let count = login_save(core, &out, out.count)
            // Login was never set up, so there is nothing to keep.
            guard count > 0 else { return result }
            do {
                try write(out[..<count], to: Self.loginURL(folder))
            } catch {
                before.withUnsafeBytes { memory.copyMemory(from: $0.baseAddress!, byteCount: $0.count) }
                throw PlatformError("Could not save the login: " + error.localizedDescription)
            }
            saveMarker(readState().on)
            return result
        }
    }

    /// A change that the owner asked for.
    private func change(_ body: () -> login_result_t) throws {
        guard try save(body) == LOGIN_OK else { throw locked { refusal() } }
    }

    /// True if the sign-ins changed. A retry alone is no change.
    private func saveSignIns() -> Bool {
        let time = now()
        let changed = login_sign_ins_unsaved(core, time)
        guard changed || retryIsDue(time) else { return false }
        var out = [UInt8](repeating: 0, count: Int(LOGIN_FILE_MAX))
        let count = login_save_sign_ins(core, time, &out, out.count)
        guard let folder, count > 0 else { return changed }
        do {
            try write(out[..<count], to: Self.signInsURL(folder))
            saveFailedAt = nil
        } catch {
            // The old file could bring back a sign-in that has ended.
            _ = Darwin.unlink(Self.signInsURL(folder).path)
            if saveFailedAt == nil { NSLog("TailRemote login: could not save the sign-ins: %@", error.localizedDescription) }
            retryAtOnce = saveFailedAt == nil
            saveFailedAt = time
        }
        return changed
    }

    private func retryIsDue(_ time: UInt64) -> Bool {
        guard let saveFailedAt else { return false }
        // A clock that jumped back must not hold the retry up.
        return retryAtOnce || time < saveFailedAt || time - saveFailedAt >= Self.retrySeconds
    }

    private func locked<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer {
            let changed = saveSignIns()
            lock.unlock()
            if changed { onSignInsChanged?() }
        }
        return try body()
    }

    // MARK: - State and gate

    private func readState(_ from: login_from_t = LOGIN_FROM_COMPUTER, _ cookie: String? = nil) -> login_state_t {
        var state = login_state_t()
        login_state(core, from, cookie, now(), &state)
        return state
    }

    /// True if a sign-in is needed, also while the login file is damaged.
    var isOn: Bool { locked { readState().on } }

    func check(_ from: login_from_t, method: String, path: String, cookie: String?) -> Check {
        locked {
            let state = readState(from, cookie)
            // The core reads text up to the first NUL and could see another route than the host.
            guard !method.utf8.contains(0), !path.utf8.contains(0) else {
                return Check(decision: state.on ? LOGIN_HOST_ONLY : LOGIN_ALLOW, state: state, signIn: 0)
            }
            var id: UInt64 = 0
            let decision = login_check(core, from, method, path, cookie, now(), &id)
            return Check(decision: decision, state: state, signIn: id)
        }
    }

    /// The host's own address as Tailscale reports it. Passkeys belong to it.
    func setSite(_ origin: String?) {
        locked { _ = login_set_site(core, origin) }
    }

    // MARK: - Signing in and out

    func signIn(_ typed: String, from: login_from_t, address: String, name: String) async -> SignIn {
        let wait = locked { login_begin_attempt(core, from, address, now()) }
        guard wait == 0 else { return .wait(Int(wait)) }
        if login_is_code(typed) {
            return finish(from) { login_use_code(core, from, address, name, typed, $0, now(), $1, $2) }
        }
        guard await line.enter(direct: from == LOGIN_FROM_DIRECT, address: address) else {
            locked { login_give_back_attempt(core, from, address) }
            return .busy
        }
        var hashed: [UInt8]?
        if let (salt, rounds) = passwordParams() {
            hashed = await withCheckedContinuation { done in
                DispatchQueue.global(qos: .userInitiated).async { [hash] in
                    done.resume(returning: hash(typed, salt, rounds))
                }
            }
        }
        await line.leave()
        guard let hashed, hashed.count == Int(LOGIN_HASH_LEN) else { return .refused(LOGIN_UNAVAILABLE) }
        return finish(from) { login_use_password(core, from, address, name, hashed, $0, now(), $1, $2) }
    }

    private func passwordParams() -> (salt: [UInt8], rounds: UInt32)? {
        locked {
            var salt = [UInt8](repeating: 0, count: Int(LOGIN_SALT_LEN))
            var rounds: UInt32 = 0
            return login_password_params(core, &salt, &rounds) ? (salt, rounds) : nil
        }
    }

    private func finish(
        _ from: login_from_t,
        _ use: ([UInt8], UnsafeMutablePointer<CChar>, UnsafeMutablePointer<UInt64>) -> login_result_t
    ) -> SignIn {
        guard let random = random(LOGIN_SIGN_IN_RANDOM) else { return .refused(LOGIN_UNAVAILABLE) }
        var token = [CChar](repeating: 0, count: Int(LOGIN_TOKEN_SIZE))
        var id: UInt64 = 0
        let result = locked { use(random, &token, &id) }
        return result == LOGIN_OK ? .ok(cookie: Self.cookie(from, token), id: id) : .refused(result)
    }

    /// The Set-Cookie value. Without a token it clears the cookie.
    static func cookie(_ from: login_from_t, _ token: [CChar]? = nil) -> String {
        text(LOGIN_COOKIE_SIZE) { login_set_cookie(from, token, $0) }
    }

    @discardableResult
    func endSignIn(_ id: UInt64) -> Bool {
        locked { login_end_sign_in(core, id) }
    }

    func endDirectSignIns() {
        locked { login_end_listener(core, LOGIN_FROM_DIRECT) }
    }

    func isAlive(_ signIn: UInt64) -> Bool {
        locked { login_sign_in_alive(core, signIn) }
    }

    /// False if the sign-in ended while the offer was handled.
    func desktopOpened(_ signIn: UInt64) -> Bool {
        locked { login_desktop_opened(core, signIn) }
    }

    func desktopClosed(_ signIn: UInt64) {
        locked { login_desktop_closed(core, signIn, now()) }
    }

    // MARK: - Passkeys

    private func savedPasskeys() -> [login_passkey_t] {
        var passkeys: [login_passkey_t] = []
        var passkey = login_passkey_t()
        while login_passkey_at(core, passkeys.count, &passkey) { passkeys.append(passkey) }
        return passkeys
    }

    /// The options for the browser's prompt, with a new challenge. Nil if passkeys cannot be used now.
    func passkeyOptions(_ purpose: login_purpose_t, address: String) -> [String: Any]? {
        guard let bytes = random(LOGIN_CHALLENGE_LEN) else { return nil }
        let name = Host.current().localizedName ?? "Mac"
        return locked {
            var made = false
            let challenge = Self.text(LOGIN_TOKEN_SIZE) { made = login_make_challenge(core, purpose, address, bytes, now(), $0) }
            guard made else { return nil }
            let site = String(cString: login_site_name(core))
            var options: [String: Any] = ["challenge": challenge, "timeout": Int(LOGIN_CHALLENGE_SECONDS) * 1000]
            guard purpose == LOGIN_TO_SAVE_PASSKEY else {
                options["rpId"] = site
                options["userVerification"] = "required"
                return options
            }
            var user = [UInt8](repeating: 0, count: Int(LOGIN_USER_ID_LEN))
            guard login_user_id(core, &user) else { return nil }
            options["rp"] = ["id": site, "name": name]
            options["user"] = ["id": Data(user).base64url, "name": name, "displayName": name]
            options["pubKeyCredParams"] = [LOGIN_ES256, LOGIN_RS256].map { ["type": "public-key", "alg": Int($0)] as [String: Any] }
            options["excludeCredentials"] = savedPasskeys().map { passkey in
                ["type": "public-key", "id": withUnsafeBytes(of: passkey.credential) { Data($0.prefix(Int(passkey.credential_n))) }.base64url]
            }
            options["authenticatorSelection"] = [
                "residentKey": "required", "requireResidentKey": true, "userVerification": "required"
            ] as [String: Any]
            options["attestation"] = "none"
            return options
        }
    }

    func signIn(_ reply: PasskeyReply, user: [UInt8], signature: [UInt8], address: String, name: String) -> SignIn {
        var client = reply.client
        return finish(LOGIN_FROM_TAILSCALE) {
            login_use_passkey(
                core, address, name, &client, reply.credential, reply.credential.count, user, user.count,
                reply.authData, reply.authData.count, signature, signature.count, $0, now(), $1, $2
            )
        }
    }

    /// `LOGIN_UNAVAILABLE` if the sign-in ended while the request was read.
    func savePasskey(_ reply: PasskeyReply, key: [UInt8], algorithm: Int32, name: String, signIn: UInt64) throws -> login_result_t {
        let bytes = try Self.requireRandom(LOGIN_PASSKEY_RANDOM)
        var client = reply.client
        return try save {
            guard login_sign_in_alive(core, signIn) else { return LOGIN_UNAVAILABLE }
            return login_save_passkey(
                core, name, &client, reply.credential, reply.credential.count, key, key.count, algorithm,
                reply.authData, reply.authData.count, bytes, now()
            )
        }
    }

    /// Also ends the sign-ins made with it. False if no passkey has this ID.
    func removePasskey(_ id: UInt64) throws -> Bool {
        try save { login_remove_passkey(core, id) ? LOGIN_OK : LOGIN_UNAVAILABLE } == LOGIN_OK
    }

    // MARK: - Lists and actions

    func lists(current: UInt64 = 0) -> [String: Any] {
        locked {
            var signIns: [[String: Any]] = []
            var signIn = login_sign_in_t()
            while login_sign_in_at(core, signIns.count, now(), &signIn) {
                signIns.append([
                    "id": Self.idText(signIn.id), "name": Self.text(signIn.name),
                    "listener": signIn.from == LOGIN_FROM_DIRECT ? "direct" : "tailscale",
                    "method": signIn.method == LOGIN_BY_PASSKEY ? "passkey" : signIn.method == LOGIN_BY_CODE ? "code" : "password",
                    "address": Self.text(signIn.address),
                    "createdAt": Int(signIn.created_at), "lastUsedAt": Int(signIn.last_used_at),
                    "current": signIn.id == current
                ])
            }
            let passkeys = savedPasskeys().map {
                ["id": Self.idText($0.id), "name": Self.text($0.name), "createdAt": Int($0.created_at), "currentName": $0.current_name] as [String: Any]
            }
            return ["signIns": signIns, "passkeys": passkeys]
        }
    }

    /// One action of `/api/login` or of the command line. The caller has proved to be the owner.
    func perform(_ body: [String: Any]) throws -> [String: Any] {
        var extra: [String: Any] = [:]
        let action = body["action"] as? String ?? ""
        switch action {
        case "status", "devices":
            break
        case "set-password", "reset":
            guard let salt = (body["salt"] as? String).flatMap(Data.init(base64url:)), salt.count == Int(LOGIN_SALT_LEN),
                  let hash = (body["hash"] as? String).flatMap(Data.init(base64url:)), hash.count == Int(LOGIN_HASH_LEN),
                  let rounds = JSONObject.int(body, "rounds"),
                  (Int(LOGIN_ROUNDS)...Int(LOGIN_ROUNDS) * 10).contains(rounds) else {
                throw PlatformError("Supply salt, rounds and hash.", status: 400)
            }
            guard let user = random(LOGIN_USER_ID_LEN) else { throw PlatformError("The system gave no random bytes.") }
            try change {
                login_set_password(core, [UInt8](salt), UInt32(rounds), [UInt8](hash), action == "reset", user, now())
            }
        case "on", "off":
            try change { login_set_on(core, action == "on", now()) }
        case "sign-out-all":
            try change { login_sign_out_all(core, now()) }
        case "remove":
            let id = login_id_parse(body["id"] as? String ?? "")
            if !endSignIn(id), try !removePasskey(id) { throw PlatformError("No sign-in or passkey has this ID.", status: 404) }
        case "code":
            let random = try Self.requireRandom(LOGIN_CODE_LEN)
            extra["code"] = try locked {
                var made = LOGIN_UNAVAILABLE
                let code = Self.text(LOGIN_CODE_SIZE) { made = login_make_code(core, random, now(), $0) }
                guard made == LOGIN_OK else { throw refusal() }
                return code
            }
            extra["expiresIn"] = Int(LOGIN_CODE_SECONDS)
        default:
            throw PlatformError("Unknown login action.", status: 400)
        }
        let state = locked { readState() }
        extra["login"] = state.damaged ? "damaged" : state.on ? "on" : "off"
        extra["passwordSet"] = state.password_set
        return extra.merging(lists()) { own, _ in own }
    }

    /// Why the core refused an action of the owner.
    private func refusal() -> PlatformError {
        let state = readState()
        if state.damaged {
            return PlatformError("The login file is missing or damaged. Run `tailremote login reset`.", status: 409)
        }
        return PlatformError(
            state.password_set ? "Login is off. Run `tailremote login on`."
                : "No password is set. Run `tailremote login set-password`.",
            status: 409
        )
    }

    // MARK: - Helpers

    /// Every place that sets or checks a password must hash it here, so that the same typed
    /// text always gives the same bytes.
    static let passwordHash: Hash = { password, salt, rounds in
        let text = password.precomposedStringWithCanonicalMapping
        var out = [UInt8](repeating: 0, count: Int(LOGIN_HASH_LEN))
        return login_pbkdf2(text, text.utf8.count, salt, rounds, &out) ? out : nil
    }

    @Sendable static func random(_ count: Int32) -> [UInt8]? {
        var bytes = [UInt8](repeating: 0, count: Int(count))
        return SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess ? bytes : nil
    }

    static func requireRandom(_ count: Int32) throws -> [UInt8] {
        guard let bytes = random(count) else { throw PlatformError("The system gave no random bytes.") }
        return bytes
    }

    private static func idText(_ id: UInt64) -> String {
        text(LOGIN_ID_SIZE) { login_id_text(id, $0) }
    }

    private static func text(_ size: Int32, _ fill: (UnsafeMutablePointer<CChar>) -> Void) -> String {
        var out = [CChar](repeating: 0, count: Int(size))
        fill(&out)
        return out.withUnsafeBytes { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
    }

    /// Reads a fixed-size C text field.
    private static func text<Field>(_ field: Field) -> String {
        withUnsafeBytes(of: field) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
    }
}

extension Data {
    init?(base64url text: String) {
        let plain = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        self.init(base64Encoded: plain + String(repeating: "=", count: (4 - plain.count % 4) % 4))
    }

    var base64url: String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
}
