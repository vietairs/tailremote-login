import CTailRTC
import Foundation
import XCTest

/// Runs the shared login test data through the same calls that the Mac host makes.
/// `tests/vectors/test_login.c` runs it on every system, and covers the rest of the core.
final class LoginCoreTests: XCTestCase {
    private typealias Row = [String: Any]

    private static let folder = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("tests/vectors")
    private static let site = "https://studio.tail1234.ts.net:7443"
    private static let salt = [UInt8](repeating: 1, count: Int(LOGIN_SALT_LEN))
    private static let hash = [UInt8](repeating: 2, count: Int(LOGIN_HASH_LEN))
    private static let user = [UInt8](repeating: 3, count: Int(LOGIN_USER_ID_LEN))

    private var vectors: Row = [:]
    private var now: UInt64 = 0
    private var memory: UnsafeMutableRawPointer!
    private var core: OpaquePointer!

    override func setUpWithError() throws {
        vectors = try load("login-vectors.json")
        now = try XCTUnwrap(vectors["now"] as? NSNumber).uint64Value
        memory = .allocate(byteCount: login_core_size(), alignment: 16)
        core = OpaquePointer(memory)
        login_load(core, LOGIN_FILE_NOT_FOUND, nil, 0, false)
    }

    override func tearDown() {
        memory.deallocate()
    }

    private func load(_ name: String) throws -> Row {
        let data = try Data(contentsOf: Self.folder.appendingPathComponent(name))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? Row)
    }

    private func rows(_ name: String) throws -> [Row] {
        let rows = try XCTUnwrap(vectors[name] as? [Row])
        XCTAssertFalse(rows.isEmpty)
        return rows
    }

    private func text(_ row: Row, _ key: String) -> String { row[key] as! String }

    private func bytes(_ row: Row, _ key: String) -> [UInt8] {
        let hex = Array(text(row, key).utf8)
        return stride(from: 0, to: hex.count, by: 2).map {
            UInt8(String(decoding: hex[$0..<$0 + 2], as: UTF8.self), radix: 16)!
        }
    }

    private func turnOn() {
        login_load(core, LOGIN_FILE_NOT_FOUND, nil, 0, false)
        XCTAssertEqual(login_set_password(core, Self.salt, UInt32(LOGIN_ROUNDS), Self.hash, false, Self.user, now), LOGIN_OK)
        XCTAssertTrue(login_set_site(core, Self.site))
    }

    private func listener(_ name: String) -> login_from_t {
        ["computer": LOGIN_FROM_COMPUTER, "tailscale": LOGIN_FROM_TAILSCALE, "direct": LOGIN_FROM_DIRECT][name]!
    }

    private func name(_ result: login_result_t) -> String {
        ["ok", "wrong", "expired", "unknown", "old-name", "failed", "exists", "full", "unavailable"][Int(result.rawValue)]
    }

    private func name(_ decision: login_decision_t) -> String {
        ["allow", "need-sign-in", "need-recent", "host-only", "tailscale-only", "damaged"][Int(decision.rawValue)]
    }

    private func base64url(_ data: [UInt8]) -> String {
        Data(data).base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    private func cookie(_ from: login_from_t, _ token: String) -> String {
        (from == LOGIN_FROM_DIRECT ? "tr_session=" : "__Host-tr_session=") + token
    }

    private func signIn(_ from: login_from_t, _ address: String, _ label: UInt8, at time: UInt64) -> login_result_t {
        var token = [CChar](repeating: 0, count: Int(LOGIN_TOKEN_SIZE))
        var id: UInt64 = 0
        let random = [UInt8](repeating: label, count: Int(LOGIN_SIGN_IN_RANDOM))
        let result = login_use_password(core, from, address, "Test browser", Self.hash, random, time, &token, &id)
        if result == LOGIN_OK {
            XCTAssertEqual(String(cString: token), base64url([UInt8](repeating: label, count: 32)))
            XCTAssertEqual(id, UInt64(label) * 0x0101_0101_0101_0101)
        }
        return result
    }

    // MARK: - Shared data

    func testCryptoKnownAnswers() throws {
        var out = [UInt8](repeating: 0, count: 32)
        for row in try rows("sha256") {
            let data = bytes(row, "data")
            XCTAssertTrue(login_sha256(data, data.count, &out))
            XCTAssertEqual(out, bytes(row, "hash"))
        }
        for row in try rows("pbkdf2") {
            let password = text(row, "password")
            let rounds = (row["rounds"] as! NSNumber).uint32Value
            XCTAssertTrue(login_pbkdf2(password, password.utf8.count, bytes(row, "salt"), rounds, &out))
            XCTAssertEqual(out, bytes(row, "hash"), password)
        }
        for row in try rows("es256") {
            let key = bytes(row, "key"), message = bytes(row, "message"), signature = bytes(row, "signature")
            XCTAssertEqual(login_es256_key_ok(key, key.count), row["keyOk"] as? Bool, text(row, "name"))
            XCTAssertEqual(login_es256_verify(key, key.count, message, message.count, signature, signature.count),
                           row["ok"] as? Bool, text(row, "name"))
        }
        for row in try rows("rs256") {
            let key = bytes(row, "key"), message = bytes(row, "message"), signature = bytes(row, "signature")
            XCTAssertEqual(login_rs256_key_ok(key, key.count), row["keyOk"] as? Bool, text(row, "name"))
            XCTAssertEqual(login_rs256_verify(key, key.count, message, message.count, signature, signature.count),
                           row["ok"] as? Bool, text(row, "name"))
        }
    }

    func testRouteTable() throws {
        let table = try XCTUnwrap(load("login-routes.json")["rows"] as? [[String]])
        XCTAssertGreaterThan(table.count, 500)
        for row in table {
            let from = listener(row[2]), login = row[3], state = row[4]
            let label = UInt8(ascii: "a")
            turnOn()
            if login == "off" { XCTAssertEqual(login_set_on(core, false, now), LOGIN_OK) }
            if login == "damaged" { login_load(core, LOGIN_FILE_UNREADABLE, nil, 0, true) }
            let other = from == LOGIN_FROM_DIRECT ? LOGIN_FROM_TAILSCALE : LOGIN_FROM_DIRECT
            switch state {
            case "old": XCTAssertEqual(signIn(from, "a", label, at: now - 1000), LOGIN_OK)
            case "recent": XCTAssertEqual(signIn(from, "a", label, at: now), LOGIN_OK)
            case "other": XCTAssertEqual(signIn(other, "a", label, at: now), LOGIN_OK)
            default: break
            }
            let header = state == "none" ? nil : cookie(from, base64url([UInt8](repeating: label, count: 32)))
            var id: UInt64 = 0
            XCTAssertEqual(name(login_check(core, from, row[0], row[1], header, now, &id)), row[5], row.joined(separator: " "))
        }
    }

    func testFiles() throws {
        var out = [UInt8](repeating: 0, count: Int(LOGIN_FILE_MAX))
        for row in try rows("loginFiles") {
            let content = bytes(row, "bytes")
            let found = ["not-found": LOGIN_FILE_NOT_FOUND, "unreadable": LOGIN_FILE_UNREADABLE][text(row, "found")] ?? LOGIN_FILE_BYTES
            login_load(core, found, content, content.count, row["marker"] as! Bool)
            var state = login_state_t()
            login_state(core, LOGIN_FROM_TAILSCALE, nil, now, &state)
            XCTAssertEqual(state.damaged ? "damaged" : state.on ? "on" : "off", text(row, "expect"), text(row, "name"))
            let length = login_save(core, &out, out.count)
            XCTAssertEqual(Array(out[..<length]), state.damaged ? [] : content, text(row, "name"))
        }
        for row in try rows("signInFiles") {
            let login = bytes(row, "login"), content = bytes(row, "bytes"), expected = row["expect"] as! Int
            login_load(core, LOGIN_FILE_BYTES, login, login.count, true)
            XCTAssertEqual(login_load_sign_ins(core, content, content.count), expected >= 0, text(row, "name"))
            var signIn = login_sign_in_t()
            var count = 0
            while login_sign_in_at(core, count, now, &signIn) { count += 1 }
            XCTAssertEqual(count, max(0, expected), text(row, "name"))
        }
    }

    func testScenarios() throws {
        for scenario in try rows("scenarios") {
            turnOn()
            for step in try XCTUnwrap(scenario["steps"] as? [Row]) {
                let counts = text(step, "do") == "count-attempts"
                for _ in 0..<(counts ? 1 : step["times"] as! Int) {
                    XCTAssertEqual(run(step), text(step, "expect"), "\(text(scenario, "name")): \(step)")
                }
            }
        }
    }

    /// The actions are described in `tests/vectors/test_login.c`.
    private func run(_ step: Row) -> String {
        let time = UInt64(Int64(now) + (step["at"] as! NSNumber).int64Value)
        let from = listener(text(step, "from")), address = text(step, "address"), value = text(step, "text")
        let label = value.utf8.first ?? 0
        let id = UInt64(label) * 0x0101_0101_0101_0101
        let random = [UInt8](repeating: label, count: Int(LOGIN_SIGN_IN_RANDOM))
        let token = base64url([UInt8](repeating: label, count: 32))
        var out = [CChar](repeating: 0, count: Int(LOGIN_TOKEN_SIZE))
        var signInID: UInt64 = 0
        func yes(_ value: Bool) -> String { value ? "yes" : "no" }

        switch text(step, "do") {
        case "make-code":
            let digits = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ".utf8)
            let result = login_make_code(core, value.utf8.map { UInt8(digits.firstIndex(of: $0)!) }, time, &out)
            XCTAssertEqual(String(cString: out), result == LOGIN_OK ? value : "")
            return name(result)
        case "use-code":
            return name(login_use_code(core, from, address, "Test", value, random, time, &out, &signInID))
        case "attempt":
            return String(login_begin_attempt(core, from, address, time))
        case "count-attempts":
            return String((0..<(step["times"] as! Int)).filter { _ in login_begin_attempt(core, from, address, time) == 0 }.count)
        case "give-back":
            login_give_back_attempt(core, from, address)
            return ""
        case "set-password":
            return name(login_set_password(core, Self.salt, UInt32(LOGIN_ROUNDS), Self.hash, false, Self.user, time))
        case "on": return name(login_set_on(core, true, time))
        case "off": return name(login_set_on(core, false, time))
        case "sign-in": return name(signIn(from, address, label, at: time))
        case "sign-out": return yes(login_end_sign_in(core, id))
        case "status": return name(login_check(core, from, "GET", "/api/status", cookie(from, token), time, &signInID))
        case "change": return name(login_check(core, from, "POST", "/api/auth/passkeys", cookie(from, token), time, &signInID))
        case "alive": return yes(login_sign_in_alive(core, id))
        case "open-desktop": return yes(login_desktop_opened(core, id))
        case "close-desktop":
            login_desktop_closed(core, id, time)
            return ""
        case "make-challenge":
            return yes(login_make_challenge(core, LOGIN_TO_USE_PASSKEY, address, random, time, &out))
        case "answer":
            var client = login_client_data_t()
            login_read_client_data(&client, random, 1, "webauthn.get", token, Self.site, false, false)
            return name(login_use_passkey(core, address, "Test", &client, random, 32, nil, 0, random, 37,
                                          random, 8, random, time, &out, &signInID))
        default: return "no such step"
        }
    }

    // MARK: - Passkeys

    func testPasskeys() throws {
        for row in try rows("passkeys") {
            XCTAssertEqual(runPasskey(row), text(row, "expect"), text(row, "name"))
            guard text(row, "kind") == "use", text(row, "expect") == "ok" else { continue }
            for part in ["clientData", "authData", "signature"] {
                XCTAssertEqual(runPasskey(row, flip: part), "failed", "\(text(row, "name")), \(part)")
            }
        }
    }

    /// Checks one row. `flip` names the part in which one bit changes.
    private func runPasskey(_ row: Row, flip: String? = nil) -> String {
        func part(_ key: String) -> [UInt8] {
            var value = bytes(row, key)
            if key == flip { value[key == "clientData" ? value.count / 2 : value.count - 1] ^= 1 }
            return value
        }
        let use = text(row, "kind") == "use"
        let key = part("key")
        let goodKey = bytes((vectors["es256"] as! [Row])[0], "key")
        login_load(core, LOGIN_FILE_NOT_FOUND, nil, 0, false)
        XCTAssertEqual(login_set_password(core, Self.salt, UInt32(LOGIN_ROUNDS), Self.hash, false, bytes(row, "storedUser"), now), LOGIN_OK)
        XCTAssertTrue(login_set_site(core, text(row, "savedFor")))
        let algorithm = use ? Int32(row["algorithm"] as! Int) : LOGIN_ES256
        XCTAssertEqual(savePasskey(bytes(row, "savedCredential"), key: use ? key : goodKey, algorithm, origin: text(row, "savedFor")), LOGIN_OK)
        XCTAssertTrue(login_set_site(core, text(row, "site")))

        var out = [CChar](repeating: 0, count: Int(LOGIN_TOKEN_SIZE))
        let purpose = text(row, "issuedFor") == "use" ? LOGIN_TO_USE_PASSKEY : LOGIN_TO_SAVE_PASSKEY
        XCTAssertTrue(login_make_challenge(core, purpose, "100.64.0.9", bytes(row, "challenge"), now, &out))
        XCTAssertEqual(String(cString: out), base64url(bytes(row, "challenge")))

        let clientData = part("clientData"), credential = part("credential"), auth = part("authData")
        var client = login_client_data_t()
        login_read_client_data(&client, clientData, clientData.count, text(row, "type"), text(row, "answered"),
                               text(row, "origin"), row["crossOrigin"] as! Bool, row["topOrigin"] as! Bool)
        guard use else {
            return name(login_save_passkey(core, "iPhone", &client, credential, credential.count, key, key.count,
                                           Int32(row["algorithm"] as! Int), auth, auth.count,
                                           [UInt8](repeating: 4, count: Int(LOGIN_PASSKEY_RANDOM)), now))
        }
        let user = part("user"), signature = part("signature")
        var id: UInt64 = 0
        return name(login_use_passkey(core, "100.64.0.9", "Test", &client, credential, credential.count, user, user.count,
                                      auth, auth.count, signature, signature.count,
                                      [UInt8](repeating: 5, count: Int(LOGIN_SIGN_IN_RANDOM)), now, &out, &id))
    }

    private func savePasskey(_ credential: [UInt8], key: [UInt8], _ algorithm: Int32, origin: String) -> login_result_t {
        var challenge = [CChar](repeating: 0, count: Int(LOGIN_TOKEN_SIZE))
        let random = [UInt8](repeating: 7, count: Int(LOGIN_CHALLENGE_LEN))
        XCTAssertTrue(login_make_challenge(core, LOGIN_TO_SAVE_PASSKEY, "x", random, now, &challenge))
        var client = login_client_data_t()
        login_read_client_data(&client, random, random.count, "webauthn.create", String(cString: challenge), origin, false, false)
        var auth = [UInt8](repeating: 0, count: 32)
        let site = String(cString: login_site_name(core))
        XCTAssertTrue(login_sha256(site, site.utf8.count, &auth))
        auth += [0x45, 0, 0, 0, 0]
        return login_save_passkey(core, "iPhone", &client, credential, credential.count, key, key.count, algorithm,
                                  auth, auth.count, random, now)
    }

    /// Replies recorded with `tests/manual/login_probe.py`. They name a real computer, so they may
    /// not be in the repository.
    func testRecordedDeviceReplies() throws {
        let url = Self.folder.appendingPathComponent("device-replies.json")
        guard FileManager.default.fileExists(atPath: url.path) else {
            print("SKIPPED: replies of real devices. \(url.path) is not there.")
            throw XCTSkip("No recorded replies of real devices.")
        }
        let replies = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [Row])
        func hex(_ value: Any?) -> String {
            let base64 = (value as? String ?? "").replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            let padded = base64 + String(repeating: "=", count: (4 - base64.count % 4) % 4)
            return Data(base64Encoded: padded)!.map { String(format: "%02x", $0) }.joined()
        }
        for reply in replies {
            let use = text(reply, "kind") == "use"
            let saved = replies.first { text($0, "kind") == "save" && text($0, "id") == text(reply, "id") } ?? reply
            let clientData = hex(reply["clientDataJSON"])
            let fields = try XCTUnwrap(JSONSerialization.jsonObject(
                with: Data(bytes(["value": clientData], "value"))) as? Row)
            let row: Row = [
                "kind": text(reply, "kind"), "site": text(reply, "origin"), "savedFor": text(reply, "origin"),
                "issuedFor": text(reply, "kind"), "challenge": hex(reply["challenge"]), "type": text(fields, "type"),
                "answered": text(fields, "challenge"), "origin": text(fields, "origin"),
                "crossOrigin": fields["crossOrigin"].map { $0 as? Bool != false } ?? false,
                "topOrigin": fields["topOrigin"] != nil, "clientData": clientData, "credential": hex(reply["id"]),
                "savedCredential": use ? hex(reply["id"]) : "00", "storedUser": hex(saved["user"]),
                "user": hex(reply["userHandle"]), "authData": hex(reply["authenticatorData"]),
                "key": hex(saved["publicKey"]), "algorithm": saved["algorithm"] as! Int, "signature": hex(reply["signature"])
            ]
            XCTAssertEqual(runPasskey(row), "ok", text(reply, "device"))
            guard use else { continue }
            for part in ["clientData", "authData", "signature"] {
                XCTAssertEqual(runPasskey(row, flip: part), "failed", "\(text(reply, "device")), \(part)")
            }
        }
    }
}
