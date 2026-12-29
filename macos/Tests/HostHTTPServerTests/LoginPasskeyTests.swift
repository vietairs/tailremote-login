import CryptoKit
import CTailRTC
import Foundation
import Security
import XCTest
@testable import TailRemote

/// A device with one passkey. It answers the options of the host as a browser does.
private struct SoftPasskey {
    let key = P256.Signing.PrivateKey()
    /// With this the device makes RS256 signatures, as Windows Hello does on some PCs.
    var rsa: SecKey?
    var id = Data(LoginStore.random(32)!)
    var user = Data()

    static func rs256() throws -> SoftPasskey {
        let kind = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048] as [CFString: Any]
        return SoftPasskey(rsa: try XCTUnwrap(SecKeyCreateRandomKey(kind as CFDictionary, nil)))
    }

    private func publicKey() throws -> Data {
        guard let rsa else { return key.publicKey.derRepresentation }
        let numbers = try XCTUnwrap(SecKeyCopyPublicKey(rsa).flatMap { SecKeyCopyExternalRepresentation($0, nil) }) as Data
        return Data([0x30, 0x82, 1, 0x22, 0x30, 0x0d, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1, 5, 0, 3, 0x82, 1, 0x0f, 0]) + numbers
    }

    private func sign(_ data: Data) throws -> Data {
        guard let rsa else { return try key.signature(for: data).derRepresentation }
        return try XCTUnwrap(SecKeyCreateSignature(rsa, .rsaSignatureMessagePKCS1v15SHA256, data as CFData, nil)) as Data
    }

    /// The key as the authenticator writes it. No host reads it, but it makes the reply longer.
    private func cose() throws -> Data {
        guard rsa == nil else {
            return try Data([0xa4, 1, 3, 3, 0x39, 1, 0, 0x20, 0x59, 1, 0]) + publicKey().dropFirst(33).prefix(256) + [0x21, 0x43, 1, 0, 1]
        }
        let point = key.publicKey.rawRepresentation
        return Data([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 0x20]) + point.prefix(32) + [0x22, 0x58, 0x20] + point.suffix(32)
    }

    static func clientData(_ type: String, _ options: [String: Any], _ origin: String, extra: String = "") -> Data {
        Data("{\"type\":\"\(type)\",\"challenge\":\"\(options["challenge"] as? String ?? "")\",\"origin\":\"\(origin)\"\(extra)}".utf8)
    }

    private static func authData(_ site: String, flags: UInt8) -> Data {
        Data(SHA256.hash(data: Data(site.utf8))) + [flags, 0, 0, 0, 0]
    }

    mutating func save(_ options: [String: Any], origin: String, name: String = "iPhone · Safari") throws -> [String: Any] {
        let site = try XCTUnwrap((options["rp"] as? [String: Any])?["id"] as? String)
        user = try XCTUnwrap(((options["user"] as? [String: Any])?["id"] as? String).flatMap(Data.init(base64url:)))
        let auth = try Self.authData(site, flags: 0x5d) + Data(count: 16) + [0, UInt8(id.count)] + id + cose()
        return [
            "id": id.base64url, "publicKey": try publicKey().base64url, "algorithm": rsa == nil ? -7 : -257, "name": name,
            "clientDataJSON": Self.clientData("webauthn.create", options, origin).base64url, "authenticatorData": auth.base64url
        ]
    }

    /// This device, claiming to be another one.
    func renamed(_ other: SoftPasskey) -> SoftPasskey {
        var copy = self
        copy.id = other.id
        copy.user = other.user
        return copy
    }

    func use(_ options: [String: Any], origin: String, site: String? = nil, extra: String = "") throws -> [String: Any] {
        let auth = Self.authData(try XCTUnwrap(site ?? options["rpId"] as? String), flags: 0x1d)
        let clientData = Self.clientData("webauthn.get", options, origin, extra: extra)
        let signature = try sign(auth + Data(SHA256.hash(data: clientData)))
        return [
            "id": id.base64url, "clientDataJSON": clientData.base64url, "authenticatorData": auth.base64url,
            "signature": signature.base64url, "userHandle": user.base64url
        ]
    }
}

final class LoginPasskeyTests: XCTestCase {
    private static let use = "/api/auth/passkey", save = "/api/auth/passkeys"
    private static let origin = "https://" + LoginHost.site
    private static let vectors = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("tests/vectors")

    private let clock = Locked<UInt64>(1_800_000_000)
    /// Random bytes to give out, by their number. The rest come from the system.
    private let fixed = Locked<[Int32: [UInt8]]>([:])
    private var root: URL!
    private var hosts: [LoginHost] = []

    override func setUp() async throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("TailRemote-passkey-\(UUID())")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    }

    override func tearDown() async throws {
        for host in hosts { await host.stop() }
        hosts = []
        try FileManager.default.removeItem(at: root)
    }

    private func open(_ folder: URL) -> LoginStore {
        LoginStore(folder: folder, now: { [clock] in clock.value }, hash: testHash, random: { [fixed] in fixed.value[$0] ?? LoginStore.random($0) })
    }

    private func start(on: Bool = true) async throws -> LoginHost {
        let folder = root.appendingPathComponent(UUID().uuidString)
        let store = open(folder)
        if on { _ = try store.perform(passwordBody()) }
        let host = try await LoginHost(folder: folder, store: store)
        hosts.append(host)
        return host
    }

    private func options(_ host: LoginHost, _ route: String = use, cookie: String? = nil, forwarded: String = "100.64.0.9") throws -> [String: Any] {
        let reply = try host.request("POST", route + "/options", from: LOGIN_FROM_TAILSCALE, cookie: cookie, forwarded: forwarded, body: [:])
        XCTAssertEqual(reply.status, 200, "\(reply.json)")
        return reply.json
    }

    private func send(_ host: LoginHost, _ route: String, _ body: [String: Any], cookie: String? = nil) throws -> WireResponse {
        try host.request("POST", route, from: LOGIN_FROM_TAILSCALE, cookie: cookie, body: body)
    }

    private func savedPasskey(_ host: LoginHost, cookie: String, _ device: SoftPasskey = SoftPasskey()) throws -> SoftPasskey {
        var passkey = device
        let reply = try send(host, Self.save, passkey.save(options(host, Self.save, cookie: cookie), origin: "https://" + host.site), cookie: cookie)
        XCTAssertEqual(reply.status, 200, "\(reply.json)")
        XCTAssertEqual(reply.json as NSDictionary, ["ok": true])
        return passkey
    }

    private func signIn(_ host: LoginHost, _ passkey: SoftPasskey) throws -> WireResponse {
        try send(host, Self.use, passkey.use(options(host), origin: "https://" + host.site))
    }

    private func assertRefused(_ reply: WireResponse, _ status: Int, _ code: String?, _ what: String = "", line: UInt = #line) {
        XCTAssertEqual(reply.status, status, what, line: line)
        XCTAssertEqual(reply.json["code"] as? String, code, what, line: line)
        XCTAssertEqual(reply.json["authRequired"] as? Bool, status == 401 ? true : nil, what, line: line)
        XCTAssertNil(reply.headers["set-cookie"], what, line: line)
    }

    private func passkeys(_ store: LoginStore) -> [[String: Any]] { store.lists()["passkeys"] as? [[String: Any]] ?? [] }
    private func signIns(_ store: LoginStore) -> [[String: Any]] { store.lists()["signIns"] as? [[String: Any]] ?? [] }

    // MARK: - Saving and signing in

    func testSaveAPasskeyThenSignInWithIt() async throws {
        let host = try await start()
        let cookie = try host.signIn(from: LOGIN_FROM_TAILSCALE)
        let passkey = try savedPasskey(host, cookie: cookie)
        let state = try host.request("GET", "/api/auth/state", from: LOGIN_FROM_TAILSCALE).json
        XCTAssertEqual(state["methods"] as? [String], ["passkey", "password", "code"])
        XCTAssertEqual(state["passkeyOldName"] as? Bool, false)
        XCTAssertEqual(try host.request("GET", "/api/auth/state", from: LOGIN_FROM_DIRECT).json["methods"] as? [String], ["code", "password"])

        let reply = try signIn(host, passkey)
        XCTAssertEqual(reply.status, 200, "\(reply.json)")
        XCTAssertEqual(reply.json as NSDictionary, ["ok": true])
        XCTAssertTrue(try XCTUnwrap(reply.headers["set-cookie"]).contains("HttpOnly; Secure; SameSite=Strict"))
        let new = host.cookie(reply)
        XCTAssertNotEqual(new, cookie)
        XCTAssertEqual(try host.request("GET", "/api/status", from: LOGIN_FROM_TAILSCALE, cookie: new).status, 200)
        XCTAssertEqual(try host.request("GET", "/api/auth/state", from: LOGIN_FROM_TAILSCALE, cookie: new).json["recent"] as? Bool, true)

        let devices = try host.request("GET", "/api/auth/devices", from: LOGIN_FROM_TAILSCALE, cookie: new).json
        let own = try XCTUnwrap((devices["signIns"] as? [[String: Any]])?.first { $0["current"] as? Bool == true })
        XCTAssertEqual(own["method"] as? String, "passkey")
        XCTAssertEqual(own["name"] as? String, "Safari, iPhone")
        XCTAssertEqual(own["address"] as? String, "100.64.0.9")
        let listed = try XCTUnwrap(devices["passkeys"] as? [[String: Any]])
        XCTAssertEqual(listed.count, 1)
        XCTAssertEqual(Set(listed[0].keys), ["id", "name", "createdAt", "currentName"])
        XCTAssertEqual(listed[0]["name"] as? String, "iPhone · Safari")
        XCTAssertEqual(listed[0]["createdAt"] as? Int, 1_800_000_000)
        XCTAssertEqual(listed[0]["currentName"] as? Bool, true)

        // A browser may leave the user ID out.
        var noUser = try passkey.use(options(host), origin: Self.origin)
        noUser["userHandle"] = nil
        XCTAssertEqual(try send(host, Self.use, noUser).status, 200)
    }

    /// Also the most and the longest that a host keeps: 16 passkeys, each with 255 bytes of ID.
    func testRS256Passkeys() async throws {
        let host = try await start()
        let cookie = try host.signIn(from: LOGIN_FROM_TAILSCALE)
        var device = try SoftPasskey.rs256(), saved: [SoftPasskey] = []
        for _ in 0..<16 {
            device.id = Data(try XCTUnwrap(LoginStore.random(255)))
            saved.append(try savedPasskey(host, cookie: cookie, device))
        }
        device.id = Data(try XCTUnwrap(LoginStore.random(255)))
        assertRefused(try send(host, Self.save, device.save(options(host, Self.save, cookie: cookie), origin: Self.origin), cookie: cookie),
                      403, "passkey-failed", "a seventeenth")

        // Also after a restart.
        let folder = root.appendingPathComponent(UUID().uuidString)
        try FileManager.default.copyItem(at: host.folder, to: folder)
        let again = try await LoginHost(folder: folder, store: open(folder))
        hosts.append(again)
        XCTAssertEqual(passkeys(again.store).count, 16)
        for host in [host, again] {
            for passkey in [saved[0], saved[15]] {
                let reply = try signIn(host, passkey)
                XCTAssertEqual(reply.status, 200, "\(reply.json)")
                XCTAssertNotNil(reply.headers["set-cookie"])
            }
        }

        // Another key with the ID of a saved one, of either kind. What a sign-in names as its algorithm counts for nothing.
        var other = try SoftPasskey.rs256(), elliptic = SoftPasskey()
        for number in [nil, -7, -257] as [Int?] {
            var good = try saved[0].use(options(host), origin: Self.origin)
            good["algorithm"] = number
            XCTAssertEqual(try send(host, Self.use, good).status, 200)
            for wrong in [other.renamed(saved[0]), elliptic.renamed(saved[0])] {
                var bad = try wrong.use(options(host), origin: Self.origin)
                bad["algorithm"] = number
                assertRefused(try send(host, Self.use, bad), 403, "passkey-failed")
            }
        }
        // The named algorithm must fit the key.
        XCTAssertEqual(try host.request("DELETE", Self.save + "/" + XCTUnwrap(passkeys(host.store).first?["id"] as? String),
                                        from: LOGIN_FROM_TAILSCALE, cookie: cookie).status, 200)
        var body = try other.save(options(host, Self.save, cookie: cookie), origin: Self.origin)
        body["algorithm"] = -7
        assertRefused(try send(host, Self.save, body, cookie: cookie), 403, "passkey-failed")
        body = try elliptic.save(options(host, Self.save, cookie: cookie), origin: Self.origin)
        body["algorithm"] = -257
        assertRefused(try send(host, Self.save, body, cookie: cookie), 403, "passkey-failed")
        XCTAssertEqual(passkeys(host.store).count, 15)
    }

    func testOptions() async throws {
        let host = try await start()
        let cookie = try host.signIn(from: LOGIN_FROM_TAILSCALE)
        let passkey = try savedPasskey(host, cookie: cookie)
        var use = try options(host), save = try options(host, Self.save, cookie: cookie)
        let challenges = [use, save].compactMap { ($0["challenge"] as? String).flatMap(Data.init(base64url:)) }
        XCTAssertEqual(challenges.map(\.count), [32, 32])
        XCTAssertNotEqual(challenges[0], challenges[1])
        use["challenge"] = nil
        save["challenge"] = nil
        XCTAssertEqual(use as NSDictionary, ["rpId": "studio.tail1234.ts.net", "timeout": 300_000, "userVerification": "required"])
        let name = Host.current().localizedName ?? "Mac"
        XCTAssertEqual(passkey.user.count, 16)
        XCTAssertEqual(save as NSDictionary, [
            "rp": ["id": "studio.tail1234.ts.net", "name": name],
            "user": ["id": passkey.user.base64url, "name": name, "displayName": name],
            "pubKeyCredParams": [["type": "public-key", "alg": -7], ["type": "public-key", "alg": -257]] as [[String: Any]],
            "excludeCredentials": [["type": "public-key", "id": passkey.id.base64url]],
            "authenticatorSelection": ["residentKey": "required", "requireResidentKey": true, "userVerification": "required"] as [String: Any],
            "attestation": "none", "timeout": 300_000
        ] as [String: Any] as NSDictionary)

        // Without its own Tailscale address the host has no domain for passkeys.
        host.store.setSite(nil)
        assertRefused(try host.request("POST", Self.use + "/options", from: LOGIN_FROM_TAILSCALE, body: [:]), 403, "passkey-failed")
    }

    func testAChallengeWorksOnceForItsPurposeAndFiveMinutes() async throws {
        let host = try await start()
        let cookie = try host.signIn(from: LOGIN_FROM_TAILSCALE)
        let passkey = try savedPasskey(host, cookie: cookie)

        let answer = try passkey.use(options(host), origin: Self.origin)
        XCTAssertEqual(try send(host, Self.use, answer).status, 200)
        assertRefused(try send(host, Self.use, answer), 403, "passkey-failed", "used twice")

        assertRefused(try send(host, Self.use, passkey.use(
            options(host, Self.save, cookie: cookie), origin: Self.origin, site: "studio.tail1234.ts.net"
        )), 403, "passkey-failed", "issued for saving")
        var other = SoftPasskey(), save = try options(host, Self.save, cookie: cookie)
        save["challenge"] = try options(host)["challenge"]
        assertRefused(try send(host, Self.save, other.save(save, origin: Self.origin), cookie: cookie), 403, "passkey-failed", "issued for a sign-in")

        // A wrong answer also uses the challenge up.
        let asked = try options(host)
        assertRefused(try send(host, Self.use, passkey.use(asked, origin: "https://evil.tail1234.ts.net:7443")), 403, "passkey-failed")
        assertRefused(try send(host, Self.use, passkey.use(asked, origin: Self.origin)), 403, "passkey-failed")

        let inTime = try passkey.use(options(host), origin: Self.origin), late = try passkey.use(options(host), origin: Self.origin)
        clock.value += 299
        XCTAssertEqual(try send(host, Self.use, inTime).status, 200)
        clock.value += 1
        assertRefused(try send(host, Self.use, late), 403, "passkey-failed", "too old")
        XCTAssertEqual(passkeys(host.store).count, 1)
    }

    func testOnlyThisComputersPasskeysAndPageWork() async throws {
        let host = try await start()
        let cookie = try host.signIn(from: LOGIN_FROM_TAILSCALE)
        let passkey = try savedPasskey(host, cookie: cookie)
        assertRefused(try signIn(host, SoftPasskey()), 403, "passkey-unknown")
        assertRefused(try send(host, Self.use, passkey.use(options(host), origin: Self.origin, site: "other.tail1234.ts.net")), 403, "passkey-failed")
        for extra in [",\"crossOrigin\":true", ",\"crossOrigin\":0", ",\"crossOrigin\":null", ",\"topOrigin\":\"\(Self.origin)\"", ",\"topOrigin\":null"] {
            assertRefused(try send(host, Self.use, passkey.use(options(host), origin: Self.origin, extra: extra)), 403, "passkey-failed", extra)
        }
        assertRefused(try send(host, Self.use, passkey.use(options(host), origin: Self.origin + "\\u0000.example")), 403, "passkey-failed")
        XCTAssertEqual(try send(host, Self.use, passkey.use(options(host), origin: Self.origin, extra: ",\"crossOrigin\":false")).status, 200)

        await host.rename(to: "studio-2.tail1234.ts.net:7443")
        let state = try host.request("GET", "/api/auth/state", from: LOGIN_FROM_TAILSCALE).json
        XCTAssertEqual(state["passkeyOldName"] as? Bool, true)
        XCTAssertEqual(state["methods"] as? [String], ["password", "code"])
        assertRefused(try signIn(host, passkey), 403, "passkey-old-name")
        XCTAssertEqual(passkeys(host.store).map { $0["currentName"] as? Bool }, [false])

        // A new one for the new name works next to it.
        let new = try savedPasskey(host, cookie: cookie)
        XCTAssertEqual(try signIn(host, new).status, 200)
        XCTAssertEqual(passkeys(host.store).map { $0["currentName"] as? Bool }, [false, true])
    }

    func testBadBodiesAreRefused() async throws {
        let host = try await start()
        let cookie = try host.signIn(from: LOGIN_FROM_TAILSCALE)
        let passkey = try savedPasskey(host, cookie: cookie)
        for route in [Self.use, Self.save] {
            var good: [String: Any] = try passkey.use(options(host), origin: Self.origin)
            var needed = ["signature"]
            if route == Self.save {
                var new = SoftPasskey()
                good = try new.save(options(host, route, cookie: cookie), origin: Self.origin)
                needed = ["publicKey", "algorithm"]
            }
            for key in ["id", "clientDataJSON", "authenticatorData"] + needed {
                for value in [nil, "%", 5, NSNull(), ["a"]] as [Any?] where key != "algorithm" || value as? Int == nil {
                    var body = good
                    body[key] = value
                    assertRefused(try send(host, route, body, cookie: cookie), 403, "passkey-failed", "\(route) \(key) \(String(describing: value))")
                }
            }
            for clientData in ["", "[]", "{", "{\"type\":5}"] {
                var body = good
                body["clientDataJSON"] = Data(clientData.utf8).base64url
                assertRefused(try send(host, route, body, cookie: cookie), 403, "passkey-failed", clientData)
            }
            var large = good
            large["more"] = String(repeating: "a", count: 17000)
            assertRefused(try send(host, route, large, cookie: cookie), 403, "passkey-failed")
            var user = good
            user["userHandle"] = 5
            if route == Self.use { assertRefused(try send(host, route, user, cookie: cookie), 403, "passkey-failed") }
            assertRefused(try send(host, route, [:], cookie: cookie), 403, "passkey-failed")
        }
        XCTAssertEqual(passkeys(host.store).count, 1)
        XCTAssertEqual(signIns(host.store).count, 1)
    }

    // MARK: - Who may use the routes

    func testPasskeyRoutesNeedTailscale() async throws {
        let host = try await start(), off = try await start(on: false)
        let cookie = try host.signIn(from: LOGIN_FROM_TAILSCALE), direct = try host.signIn(from: LOGIN_FROM_DIRECT)
        let passkey = try savedPasskey(host, cookie: cookie)
        let id = try XCTUnwrap(passkeys(host.store).first?["id"] as? String)
        let answer = try passkey.use(options(host), origin: Self.origin)
        let routes = [("POST", Self.use + "/options"), ("POST", Self.use), ("POST", Self.save + "/options"), ("POST", Self.save), ("DELETE", Self.save + "/" + id)]
        for (method, path) in routes {
            for cookie in [nil, direct] {
                assertRefused(try host.request(method, path, from: LOGIN_FROM_DIRECT, cookie: cookie, body: answer), 403, "tailscale-only", path)
            }
            assertRefused(try off.request(method, path, from: LOGIN_FROM_DIRECT, cookie: "tr_direct=" + LoginHost.accessCode, body: answer), 403, nil, path)
            assertRefused(try off.request(method, path, from: LOGIN_FROM_TAILSCALE, body: answer), 403, nil, path)
            assertRefused(try host.request(method, path, from: LOGIN_FROM_TAILSCALE, cookie: cookie, origin: "https://evil.tail1234.ts.net:7443", body: answer), 403, nil, path)
        }
        XCTAssertEqual(passkeys(host.store).count, 1)
        // None of these used the challenge.
        XCTAssertEqual(try send(host, Self.use, answer).status, 200)
    }

    func testChangesNeedARecentSignIn() async throws {
        let host = try await start()
        let cookie = try host.signIn(from: LOGIN_FROM_TAILSCALE)
        _ = try savedPasskey(host, cookie: cookie)
        let id = try XCTUnwrap(passkeys(host.store).first?["id"] as? String)
        var new = SoftPasskey()
        let body = try new.save(options(host, Self.save, cookie: cookie), origin: Self.origin)
        let changes = [("POST", Self.save + "/options"), ("POST", Self.save), ("DELETE", Self.save + "/" + id)]
        for (method, path) in changes {
            assertRefused(try host.request(method, path, from: LOGIN_FROM_TAILSCALE, body: body), 401, nil, path)
        }
        clock.value += 300
        for (method, path) in changes {
            assertRefused(try host.request(method, path, from: LOGIN_FROM_TAILSCALE, cookie: cookie, body: body), 403, "login-recent", path)
        }
        XCTAssertEqual(passkeys(host.store).count, 1)
    }

    func testASignInThatEndsWhileSavingSavesNothing() async throws {
        let host = try await start()
        let cookie = try host.signIn(from: LOGIN_FROM_TAILSCALE)
        var passkey = SoftPasskey()
        let body = try JSONSerialization.data(withJSONObject: passkey.save(options(host, Self.save, cookie: cookie), origin: Self.origin))
        let client = try host.open("POST", Self.save, from: LOGIN_FROM_TAILSCALE, cookie: cookie, length: body.count)
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertEqual(try host.request("POST", "/api/auth/logout", from: LOGIN_FROM_TAILSCALE, cookie: cookie).status, 200)
        try client.write(body)
        assertRefused(try client.response(), 401, "login-ended")
        XCTAssertEqual(passkeys(host.store).count, 0)
    }

    // MARK: - Keeping and removing

    func testAPasskeySurvivesANewPasswordButNotAReset() async throws {
        let host = try await start()
        let passkey = try savedPasskey(host, cookie: host.signIn(from: LOGIN_FROM_TAILSCALE))
        XCTAssertEqual(try signIn(host, passkey).status, 200)
        _ = try host.store.perform(passwordBody("set-password", "another long password"))
        XCTAssertEqual(signIns(host.store).count, 0)
        XCTAssertEqual(passkeys(host.store).count, 1)
        XCTAssertEqual(try signIn(host, passkey).status, 200)

        // Also after a restart.
        let folder = root.appendingPathComponent(UUID().uuidString)
        try FileManager.default.copyItem(at: host.folder, to: folder)
        let again = try await LoginHost(folder: folder, store: open(folder))
        hosts.append(again)
        XCTAssertEqual(signIns(again.store).map { $0["method"] as? String }, ["passkey"])
        XCTAssertEqual(try signIn(again, passkey).status, 200)

        _ = try host.store.perform(passwordBody("reset"))
        XCTAssertEqual(passkeys(host.store).count, 0)
        XCTAssertEqual(signIns(host.store).count, 0)
        assertRefused(try signIn(host, passkey), 403, "passkey-unknown")
    }

    func testRemovingAPasskeyEndsItsSignInsOnly() async throws {
        let host = try await start()
        let cookie = try host.signIn(from: LOGIN_FROM_TAILSCALE)
        let first = try savedPasskey(host, cookie: cookie), second = try savedPasskey(host, cookie: cookie)
        let gone = try host.cookie(signIn(host, first)), kept = try host.cookie(signIn(host, second))
        let desktops = signIns(host.store).compactMap { ($0["id"] as? String).map { login_id_parse($0) } }
        XCTAssertEqual(desktops.count, 3)
        XCTAssertTrue(host.store.desktopOpened(desktops[1]))
        let told = Locked(0)
        host.store.onSignInsChanged = { told.withLock { $0 += 1 } }

        let rows = passkeys(host.store).compactMap { $0["id"] as? String }
        func remove(_ id: String) throws -> WireResponse {
            try host.request("DELETE", Self.save + "/" + id, from: LOGIN_FROM_TAILSCALE, cookie: cookie)
        }
        // The ID of a sign-in is not the ID of a passkey.
        for id in ["", "0000000000000000", "x", String(format: "%016llx", desktops[2])] { XCTAssertEqual(try remove(id).status, 404, id) }
        XCTAssertEqual(told.value, 0)
        XCTAssertEqual(try remove(rows[0]).json as NSDictionary, ["ok": true])
        XCTAssertGreaterThan(told.value, 0)
        XCTAssertEqual(desktops.map(host.store.isAlive), [true, false, true])
        XCTAssertEqual(try remove(rows[0]).status, 404)
        assertRefused(try host.request("GET", "/api/status", from: LOGIN_FROM_TAILSCALE, cookie: gone), 401, "login-ended")
        XCTAssertEqual(try host.request("GET", "/api/status", from: LOGIN_FROM_TAILSCALE, cookie: kept).status, 200)
        assertRefused(try signIn(host, first), 403, "passkey-unknown")
        XCTAssertEqual(try signIn(host, second).status, 200)

        XCTAssertEqual(try host.store.perform(["action": "remove", "id": rows[1]])["passkeys"] as? [NSDictionary], [])
        XCTAssertEqual(signIns(host.store).map { $0["method"] as? String }, ["password"])
        XCTAssertEqual(passkeys(open(host.folder)).count, 0)
    }

    @MainActor
    func testRemovingAPasskeyClosesItsOpenDesktop() async throws {
        setenv("TAILREMOTE_SETTINGS_PATH", root.appendingPathComponent("settings.json").path, 1)
        defer { unsetenv("TAILREMOTE_SETTINGS_PATH") }
        let host = try await start()
        let (controller, offer) = try desktopHost(host.store)
        let cookie = try host.signIn(from: LOGIN_FROM_TAILSCALE)
        XCTAssertEqual(try signIn(host, savedPasskey(host, cookie: cookie)).status, 200)
        for row in signIns(host.store) {
            let reply = await offer(login_id_parse(try XCTUnwrap(row["id"] as? String)))
            XCTAssertEqual(reply.status, 200, String(decoding: reply.body, as: UTF8.self))
        }
        XCTAssertEqual(controller.media.sessionCount, 2)
        let id = try XCTUnwrap(passkeys(host.store).first?["id"] as? String)
        XCTAssertEqual(try host.request("DELETE", Self.save + "/" + id, from: LOGIN_FROM_TAILSCALE, cookie: cookie).status, 200)
        for _ in 0..<200 where controller.media.sessionCount > 1 { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(controller.media.sessionCount, 1, "The desktop of the password stays.")
        host.store.endSignIn(login_id_parse(try XCTUnwrap(signIns(host.store).first?["id"] as? String)))
        for _ in 0..<200 where controller.media.sessionCount > 0 { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(controller.media.sessionCount, 0)
    }

    func testSigningInAgainWithAPasskeyReplacesTheOldSignIn() async throws {
        let host = try await start()
        let cookie = try host.signIn(from: LOGIN_FROM_TAILSCALE)
        let passkey = try savedPasskey(host, cookie: cookie)
        assertRefused(try send(host, Self.use, SoftPasskey().use(options(host), origin: Self.origin), cookie: cookie), 403, "passkey-unknown")
        XCTAssertEqual(signIns(host.store).map { $0["method"] as? String }, ["password"], "A failed try ends nothing.")
        let reply = try send(host, Self.use, passkey.use(options(host), origin: Self.origin), cookie: cookie)
        XCTAssertEqual(reply.status, 200)
        XCTAssertEqual(signIns(host.store).map { $0["method"] as? String }, ["passkey"])
        assertRefused(try host.request("GET", "/api/status", from: LOGIN_FROM_TAILSCALE, cookie: cookie), 401, "login-ended")
        XCTAssertEqual(try host.request("GET", "/api/status", from: LOGIN_FROM_TAILSCALE, cookie: host.cookie(reply)).status, 200)
    }

    func testAPasskeyThatCannotBeWrittenIsNotKept() async throws {
        let host = try await start()
        let cookie = try host.signIn(from: LOGIN_FROM_TAILSCALE)
        var passkey = SoftPasskey()
        let body = try passkey.save(options(host, Self.save, cookie: cookie), origin: Self.origin)
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: host.folder.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: host.folder.path) }
        XCTAssertEqual(try send(host, Self.save, body, cookie: cookie).status, 500)
        XCTAssertEqual(passkeys(host.store).count, 0)
    }

    // MARK: - Shared data

    /// Every shared passkey row, with its own challenge and signature, through the routes.
    func testSharedPasskeyRows() async throws {
        let file = try JSONSerialization.jsonObject(with: Data(contentsOf: Self.vectors.appendingPathComponent("login-vectors.json"))) as? [String: Any]
        let rows = try XCTUnwrap(file?["passkeys"] as? [[String: Any]])
        XCTAssertGreaterThan(rows.count, 40)
        clock.value = try XCTUnwrap(file?["now"] as? NSNumber).uint64Value
        func hex(_ text: Any?) -> Data {
            let digits = Array((text as! String).utf8)
            return Data(stride(from: 0, to: digits.count, by: 2).map { UInt8(String(decoding: digits[$0..<$0 + 2], as: UTF8.self), radix: 16)! })
        }
        let goodKey = hex((file?["es256"] as? [[String: Any]])?.first?["key"])
        for row in rows {
            let name = row["name"] as! String, use = row["kind"] as! String == "use"
            fixed.value = [LOGIN_USER_ID_LEN: [UInt8](hex(row["storedUser"]))]
            let host = try await start()
            await host.rename(to: String((row["savedFor"] as! String).dropFirst("https://".count)))
            let cookie = try host.signIn(from: LOGIN_FROM_TAILSCALE)
            let asked = try options(host, Self.save, cookie: cookie)
            var first = SoftPasskey()
            var saved = try first.save(asked, origin: row["savedFor"] as! String)
            XCTAssertEqual(first.user, hex(row["storedUser"]), name)
            saved["id"] = hex(row["savedCredential"]).base64url
            saved["publicKey"] = (use ? hex(row["key"]) : goodKey).base64url
            saved["algorithm"] = use ? row["algorithm"] : -7
            XCTAssertEqual(try send(host, Self.save, saved, cookie: cookie).status, 200, name)

            await host.rename(to: String((row["site"] as! String).dropFirst("https://".count)))
            fixed.value = [LOGIN_CHALLENGE_LEN: [UInt8](hex(row["challenge"]))]
            let issued = row["issuedFor"] as! String == "use" ? Self.use : Self.save
            XCTAssertEqual(try options(host, issued, cookie: cookie)["challenge"] as? String, hex(row["challenge"]).base64url)
            fixed.value = [:]
            var body: [String: Any] = [
                "id": hex(row["credential"]).base64url, "clientDataJSON": hex(row["clientData"]).base64url,
                "authenticatorData": hex(row["authData"]).base64url
            ]
            if use {
                body["signature"] = hex(row["signature"]).base64url
                if !hex(row["user"]).isEmpty { body["userHandle"] = hex(row["user"]).base64url }
            } else {
                body["publicKey"] = hex(row["key"]).base64url
                body["algorithm"] = row["algorithm"]
            }
            let reply = try send(host, use ? Self.use : Self.save, body, cookie: use ? nil : cookie)
            let expected = row["expect"] as! String
            XCTAssertEqual(reply.status, expected == "ok" ? 200 : expected == "exists" ? 409 : 403, name)
            XCTAssertEqual(reply.json["code"] as? String, expected == "ok" ? nil : "passkey-" + expected, name)
            XCTAssertEqual(reply.headers["set-cookie"] != nil, use && expected == "ok", name)
            await host.stop()
            hosts.removeLast()
        }
    }

    /// Replies recorded with `tests/manual/login_probe.py`. They name a real computer, so they may
    /// not be in the repository.
    func testRecordedDeviceReplies() async throws {
        let url = Self.vectors.appendingPathComponent("device-replies.json")
        guard FileManager.default.fileExists(atPath: url.path) else {
            print("SKIPPED: replies of real devices. \(url.path) is not there.")
            throw XCTSkip("No recorded replies of real devices.")
        }
        let replies = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [[String: Any]])
        func bytes(_ row: [String: Any], _ key: String) -> [UInt8] { PasskeyReply.bytes(row, key) ?? [] }
        for reply in replies where reply["kind"] as? String == "save" {
            let device = "\(reply["device"] ?? "")", id = reply["id"] as? String, site = try XCTUnwrap(reply["origin"] as? String)
            guard site.hasPrefix("https://") else { continue }
            fixed.value = [LOGIN_USER_ID_LEN: bytes(reply, "user"), LOGIN_CHALLENGE_LEN: bytes(reply, "challenge")]
            let host = try await start()
            await host.rename(to: String(site.dropFirst("https://".count)))
            let cookie = try host.signIn(from: LOGIN_FROM_TAILSCALE)
            _ = try options(host, Self.save, cookie: cookie)
            XCTAssertEqual(try send(host, Self.save, reply, cookie: cookie).status, 200, device)
            for used in replies where used["kind"] as? String == "use" && used["id"] as? String == id {
                fixed.value[LOGIN_CHALLENGE_LEN] = bytes(used, "challenge")
                _ = try options(host)
                XCTAssertEqual(try send(host, Self.use, used).status, 200, device)
            }
        }
    }
}
