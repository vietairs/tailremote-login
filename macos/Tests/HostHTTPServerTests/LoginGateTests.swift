import AppKit
import CTailRTC
import Foundation
import XCTest
@testable import TailRemote

/// One host with both listeners and its own settings folder.
final class LoginHost {
    static let site = "studio.tail1234.ts.net:7443"
    static let accessCode = "A3K9M7"

    let folder: URL
    let store: LoginStore
    let server: HostHTTPServer
    private let task: Task<Void, Error>
    let port: UInt16
    let directPort: UInt16
    private(set) var site = LoginHost.site

    /// Without `handler`, every route answers 200 with its path and does nothing.
    init(
        folder: URL, store: LoginStore, directIsOn: Bool = true,
        handler: @escaping HostHTTPServer.Handler = { try .json(["reached": $0.path]) }
    ) async throws {
        self.folder = folder
        self.store = store
        let web = folder.appendingPathComponent("web")
        try FileManager.default.createDirectory(at: web, withIntermediateDirectories: true)
        try Data("<!doctype html><script src=\"app.js\"></script>".utf8).write(to: web.appendingPathComponent("index.html"))
        let server = HostHTTPServer(
            webRoot: web, port: 0, handler: handler,
            createUpload: { _, _, _, _, _, _ in throw PlatformError("No upload here.", status: 500) },
            downloadLookup: { _ in nil },
            tailscaleProxyVerifier: { _, _, _ in true },
            login: store, directIsOn: directIsOn
        )
        self.server = server
        task = Task { try await server.run() }
        try await server.waitUntilListening()
        let bound = await server.listeningPort
        port = try XCTUnwrap(bound)
        await server.setRemoteURL(URL(string: "https://" + Self.site))
        // Another test process can take a free port before this server does.
        var free = try Self.unusedPort()
        for triesLeft in (0..<5).reversed() {
            do {
                try await server.configureDirect(DirectNetworkConfig(enabled: true, port: free, token: Self.accessCode))
                break
            } catch where triesLeft > 0 {
                free = try Self.unusedPort()
            }
        }
        directPort = free
    }

    /// Tailscale reports another name for this computer.
    func rename(to site: String) async {
        self.site = site
        await server.setRemoteURL(URL(string: "https://" + site))
    }

    func stop() async {
        await server.stop()
        task.cancel()
    }

    static func unusedPort() throws -> UInt16 {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        defer { Darwin.close(fd) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let result = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, length) + getsockname(fd, $0, &length)
            }
        }
        guard result == 0 else { throw SocketFailure("bind") }
        return UInt16(bigEndian: address.sin_port)
    }

    func open(
        _ method: String, _ path: String, from: login_from_t, cookie: String? = nil,
        forwarded: String = "100.64.0.9", origin: String? = nil, more: [String] = [], length: Int
    ) throws -> TCPClient {
        let direct = from == LOGIN_FROM_DIRECT, tailscale = from == LOGIN_FROM_TAILSCALE
        let host = tailscale ? site : "127.0.0.1:\(direct ? directPort : port)"
        var lines = [
            "\(method) \(path) HTTP/1.1", "Host: \(host)", "Connection: close", "Content-Length: \(length)",
            "Origin: \(origin ?? (tailscale ? "https://" : "http://") + host)",
            "User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Version/18.0 Mobile/15E148 Safari/604.1"
        ]
        if from != LOGIN_FROM_COMPUTER { lines.append("X-Forwarded-For: \(forwarded)") }
        if from == LOGIN_FROM_COMPUTER { lines.append("\(LocalKeyStore.headerName): \(server.localKey)") }
        if let cookie { lines.append("Cookie: \(cookie)") }
        lines += more
        let client = try TCPClient(port: direct ? directPort : port)
        try client.write(lines.joined(separator: "\r\n") + "\r\n\r\n")
        return client
    }

    func request(
        _ method: String, _ path: String, from: login_from_t, cookie: String? = nil,
        forwarded: String = "100.64.0.9", origin: String? = nil, more: [String] = [], body: [String: Any]? = nil
    ) throws -> WireResponse {
        let data = try body.map { try JSONSerialization.data(withJSONObject: $0) } ?? Data()
        let client = try open(method, path, from: from, cookie: cookie, forwarded: forwarded, origin: origin, more: more, length: data.count)
        try client.write(data)
        return try client.response(head: method == "HEAD")
    }

    func post(_ typed: String, from: login_from_t, forwarded: String = "100.64.0.9") throws -> WireResponse {
        try request("POST", "/api/auth", from: from, forwarded: forwarded, body: ["token": typed])
    }

    /// Signs in over HTTP and returns the Cookie header.
    func signIn(_ typed: String = testPassword, from: login_from_t) throws -> String {
        let reply = try post(typed, from: from)
        XCTAssertEqual(reply.status, 200, "\(reply.json)")
        return cookie(reply)
    }

    func cookie(_ reply: WireResponse) -> String {
        String((reply.headers["set-cookie"] ?? "").prefix { $0 != ";" })
    }
}

/// Runs blocking requests side by side, away from the threads of the server.
private func inParallel<T>(_ count: Int, _ work: @escaping (Int) throws -> T) async throws -> [T] {
    let results = Locked<[Result<T, Error>]>([])
    await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
        let group = DispatchGroup()
        for i in 0..<count {
            group.enter()
            Thread.detachNewThread {
                let result = Result { try work(i) }
                results.withLock { $0.append(result) }
                group.leave()
            }
        }
        group.notify(queue: .global()) { done.resume() }
    }
    return try results.value.map { try $0.get() }
}

private let desktopOffer = [
    "v=0", "o=- 123456789 2 IN IP4 127.0.0.1", "s=-", "t=0 0", "a=group:BUNDLE 0 1",
    "m=video 9 UDP/TLS/RTP/SAVPF 102", "c=IN IP4 0.0.0.0", "a=rtcp:9 IN IP4 0.0.0.0",
    "a=candidate:1 1 udp 2122260223 127.0.0.1 54321 typ host generation 0",
    "a=ice-ufrag:remufrag", "a=ice-pwd:remotepassword1234567890",
    "a=fingerprint:sha-256 " + Array(repeating: "11", count: 32).joined(separator: ":"),
    "a=setup:actpass", "a=mid:0", "a=recvonly", "a=rtcp-mux", "a=rtpmap:102 H264/90000",
    "a=fmtp:102 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f",
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel", "c=IN IP4 0.0.0.0", "a=mid:1", "a=sctp-port:5000", ""
].joined(separator: "\r\n")

/// A real controller, and a function that opens a desktop for a sign-in.
@MainActor
func desktopHost(_ store: LoginStore) throws -> (HostController, (UInt64) async -> HostResponse) {
    let controller = HostController()
    controller.useLogin(store)
    controller.directConfig = DirectNetworkConfig(enabled: true, port: 7444, token: LoginHost.accessCode)
    guard let display = controller.displays.list().first?["id"] as? String else { throw XCTSkip("No display for an offer.") }
    let body = try JSONSerialization.data(withJSONObject: [
        "sdp": desktopOffer, "displayID": display, "fps": 60, "audio": false, "showCursor": false, "clientId": "device-a"
    ] as [String: Any])
    return (controller, { signIn in
        await controller.handle(HostRequest(
            method: "POST", path: "/api/offer", body: body, local: false, direct: true,
            directToken: controller.directConfig.token, clientIP: "203.0.113.5", hostHeader: "192.168.1.10:7444", signIn: signIn
        ))
    })
}

final class LoginGateTests: XCTestCase {
    private let both = [LOGIN_FROM_TAILSCALE, LOGIN_FROM_DIRECT]
    private let clock = Locked<UInt64>(1_900_000_000)
    private var root: URL!
    private var hosts: [LoginHost] = []

    override func setUp() async throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("TailRemote-gate-\(UUID())")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        // Changing the login writes settings.json. Keep that away from the real one.
        setenv("TAILREMOTE_SETTINGS_PATH", root.appendingPathComponent("settings.json").path, 1)
        guard SettingsStore.defaultURL.path.hasPrefix(root.path) else { fatalError("Tests must not use the real settings.") }
    }

    override func tearDown() async throws {
        for host in hosts { await host.stop() }
        hosts = []
        unsetenv("TAILREMOTE_SETTINGS_PATH")
        try FileManager.default.removeItem(at: root)
    }

    private func newStore(on: Bool = true, hash: @escaping LoginStore.Hash = testHash) throws -> LoginStore {
        let folder = root.appendingPathComponent(UUID().uuidString)
        let store = LoginStore(folder: folder, now: { [clock] in clock.value }, hash: hash)
        if on { _ = try store.perform(passwordBody(hash: hash)) }
        return store
    }

    private func start(_ store: LoginStore, handler: HostHTTPServer.Handler? = nil) async throws -> LoginHost {
        let folder = root.appendingPathComponent(UUID().uuidString)
        let host = if let handler { try await LoginHost(folder: folder, store: store, handler: handler) }
            else { try await LoginHost(folder: folder, store: store) }
        hosts.append(host)
        return host
    }

    /// A server in front of a real host controller.
    private func startReal(_ store: LoginStore) async throws -> (LoginHost, HostController) {
        let controller = await MainActor.run { () -> HostController in
            let controller = HostController()
            controller.useLogin(store)
            return controller
        }
        let host = try await start(store) { await controller.handle($0) }
        await MainActor.run {
            controller.directConfig = DirectNetworkConfig(enabled: true, port: host.directPort, token: LoginHost.accessCode)
            controller.onDirectConfigChanged = { config, done in
                Task {
                    do { try await host.server.configureDirect(config); await MainActor.run { done(nil) } }
                    catch { await MainActor.run { done(error) } }
                }
            }
        }
        return (host, controller)
    }

    private func damagedStore() throws -> LoginStore {
        let folder = root.appendingPathComponent(UUID().uuidString)
        _ = try LoginStore(folder: folder, hash: testHash).perform(passwordBody())
        try FileManager.default.removeItem(at: LoginStore.loginURL(folder))
        return LoginStore(folder: folder, now: { [clock] in clock.value }, hash: testHash)
    }

    // MARK: - Routes

    func testEveryRouteOnBothListeners() async throws {
        let table = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("tests/vectors/login-routes.json")
        let object = try JSONSerialization.jsonObject(with: Data(contentsOf: table)) as? [String: Any]
        var rows = try XCTUnwrap(object?["rows"] as? [[String]])
        XCTAssertGreaterThan(rows.count, 500)
        rows += [
            ["GET", "/%61pi/status", "tailscale", "on", "none", "need-sign-in"],
            ["GET", "/api%2Fstatus", "direct", "on", "none", "need-sign-in"],
            ["GET", "/api/device%00", "tailscale", "on", "none", "host-only"]
        ]
        let sources = ["computer": LOGIN_FROM_COMPUTER, "tailscale": LOGIN_FROM_TAILSCALE, "direct": LOGIN_FROM_DIRECT]
        let states = [
            "on": try await start(newStore()), "off": try await start(newStore(on: false)), "damaged": try await start(damagedStore())
        ]
        let time = clock.value
        var checked = 0
        // An HTTP request cannot have a path without "/" in front.
        for row in rows where row[1].hasPrefix("/") {
            let from = sources[row[2]]!, host = states[row[3]]!
            var cookie: String?
            func signIn(_ listener: login_from_t) async -> String? {
                let result = await host.store.signIn(testPassword, from: listener, address: "a", name: "Test")
                if case .ok(let cookie, _) = result { return String(cookie.prefix { $0 != ";" }) }
                XCTFail("\(result)")
                return nil
            }
            switch row[4] {
            case "old":
                clock.value = time - 1000
                cookie = await signIn(from)
                clock.value = time
            case "recent": cookie = await signIn(from)
            case "other":
                // The value of the other listener under the name of this one.
                let value = await signIn(from == LOGIN_FROM_DIRECT ? LOGIN_FROM_TAILSCALE : LOGIN_FROM_DIRECT)
                cookie = (from == LOGIN_FROM_DIRECT ? "tr_session=" : "__Host-tr_session=") + (value?.drop { $0 != "=" }.dropFirst() ?? "")
            case "ended": cookie = (from == LOGIN_FROM_DIRECT ? "tr_session=" : "__Host-tr_session=") + String(repeating: "A", count: 43)
            default: break
            }
            // Without login, Direct Network still asks for its access code.
            if row[3] == "off", from == LOGIN_FROM_DIRECT { cookie = "tr_direct=" + LoginHost.accessCode }
            let reply = try host.request(row[0], row[1], from: from, cookie: cookie)
            let label = row.joined(separator: " ")
            let error = reply.json["error"] as? String
            let code = reply.json["code"] as? String
            let answer = switch (reply.status, code, error) {
            case (401, _, _): "need-sign-in"
            case (403, "login-recent", _): "need-recent"
            case (403, _, "Local access required."): "host-only"
            case (403, "tailscale-only", "Tailnet access required."): "tailscale-only"
            case (503, "login-damaged", _): "damaged"
            // A reply to HEAD has no body.
            case (503, nil, nil) where row[0] == "HEAD": "damaged"
            default: "allow"
            }
            XCTAssertEqual(answer, row[5], label)
            if row[5] != "allow" { XCTAssertNil(reply.json["reached"], label) }
            if reply.status == 401, row[0] != "HEAD" {
                XCTAssertEqual(reply.json["authRequired"] as? Bool, true, label)
                XCTAssertEqual(code, ["ended", "other"].contains(row[4]) ? "login-ended" : nil, label)
            }
            checked += 1
        }
        XCTAssertGreaterThan(checked, 600)
    }

    /// With login on, an update starts from the computer itself, or over Tailscale just after a sign-in.
    func testWhoMayStartAnUpdate() async throws {
        let path = "/api/update/install"
        let (on, _) = try await startReal(newStore()), (off, _) = try await startReal(newStore(on: false))
        let (damaged, _) = try await startReal(damagedStore())
        func expect(
            _ host: LoginHost, _ from: login_from_t, _ status: Int, _ code: String? = nil, _ error: String? = nil,
            cookie: String? = nil, line: UInt = #line
        ) throws {
            let reply = try host.request("POST", path, from: from, cookie: cookie)
            XCTAssertEqual(reply.status, status, "\(reply.json)", line: line)
            XCTAssertEqual(reply.json["code"] as? String, code, line: line)
            if let error { XCTAssertEqual(reply.json["error"] as? String, error, line: line) }
            let state = (reply.json["update"] as? [String: Any])?["state"] as? String
            XCTAssertEqual(state, status == 200 ? "downloading" : nil, line: line)
        }
        // Past the gate, the updater itself says that it has nothing.
        try expect(on, LOGIN_FROM_COMPUTER, 409, nil, "No update available.")

        // An update that already runs answers like a new one, without a real download.
        await MainActor.run { AppUpdater.shared.state = .downloading(version: "99.0.0", progress: 0) }
        addTeardownBlock { @MainActor in AppUpdater.shared.state = .idle }
        for host in [on, off, damaged] { try expect(host, LOGIN_FROM_COMPUTER, 200) }
        try expect(off, LOGIN_FROM_TAILSCALE, 200)
        try expect(off, LOGIN_FROM_DIRECT, 200, cookie: "tr_direct=" + LoginHost.accessCode)
        for from in both { try expect(damaged, from, 503, "login-damaged") }

        try expect(on, LOGIN_FROM_TAILSCALE, 401)
        let local = try on.signIn(from: LOGIN_FROM_DIRECT)
        for cookie in [nil, local, "tr_direct=" + LoginHost.accessCode] {
            try expect(on, LOGIN_FROM_DIRECT, 403, "tailscale-only", "Tailnet access required.", cookie: cookie)
        }
        let cookie = try on.signIn(from: LOGIN_FROM_TAILSCALE)
        clock.value += 299
        try expect(on, LOGIN_FROM_TAILSCALE, 200, cookie: cookie)
        clock.value += 1
        try expect(on, LOGIN_FROM_TAILSCALE, 403, "login-recent", cookie: cookie)
        try expect(on, LOGIN_FROM_TAILSCALE, 200, cookie: on.signIn(from: LOGIN_FROM_TAILSCALE))
        // Another site cannot use the sign-in of the browser.
        let foreign = try on.request("POST", path, from: LOGIN_FROM_TAILSCALE, cookie: on.signIn(from: LOGIN_FROM_TAILSCALE), origin: "https://evil.example")
        XCTAssertEqual(foreign.status, 403)
    }

    /// The options that came with version 2.5.0 sit on routes that a sign-in opens.
    func testRefreshHDRAndPictureSizeNeedASignIn() async throws {
        let (host, controller) = try await startReal(newStore())
        let refreshed = Locked<[Bool]>([])
        await MainActor.run {
            controller.access = TSAccess(url: URL(string: "https://" + LoginHost.site)!, addresses: ["100.64.0.10"], peers: [])
            controller.peersDiscoverer = { _, force in
                refreshed.withLock { $0.append(force) }
                return []
            }
        }
        let size: [String: Any] = ["updateMaxSize": true, "maxWidth": 1280, "maxHeight": 720]
        let offer: [String: Any] = ["sdp": "v=0", "hdr": true]
        for from in both {
            let cookie = try host.signIn(from: from)
            _ = try host.request("POST", "/api/auth/logout", from: from, cookie: cookie)
            for cookie in [nil, cookie, "tr_direct=" + LoginHost.accessCode] {
                XCTAssertEqual(try host.request("GET", "/api/peers?refresh=1", from: from, cookie: cookie).status, 401)
                XCTAssertEqual(try host.request("POST", "/api/offer", from: from, cookie: cookie, body: offer).status, 401)
                XCTAssertEqual(try host.request("POST", "/api/sessions/none/stream", from: from, cookie: cookie, body: size).status, 401)
            }
        }
        XCTAssertEqual(refreshed.value, [], "Nobody has signed in yet.")
        for from in both {
            let cookie = try host.signIn(from: from)
            let peers = try host.request("GET", "/api/peers?refresh=1", from: from, cookie: cookie)
            XCTAssertEqual(peers.status, from == LOGIN_FROM_DIRECT ? 403 : 200)
            let stream = try host.request("POST", "/api/sessions/none/stream", from: from, cookie: cookie, body: size)
            XCTAssertEqual(stream.status, 404, "\(stream.json)")
        }
        XCTAssertEqual(refreshed.value, [true])
    }

    func testSignedOutPageHoldsNoStatus() async throws {
        for store in [try newStore(), try damagedStore()] {
            let host = try await start(store)
            for from in both {
                for path in ["/", "/display/1"] {
                    for cookie in [nil, "tr_direct=" + LoginHost.accessCode] {
                        let page = try host.request("GET", path, from: from, cookie: cookie)
                        XCTAssertEqual(page.status, 200)
                        XCTAssertFalse(String(decoding: page.body, as: UTF8.self).contains("__trInitialStatus"))
                    }
                }
            }
        }
        let host = try await start(newStore())
        for from in both {
            let page = try host.request("GET", "/", from: from, cookie: host.signIn(from: from))
            XCTAssertTrue(String(decoding: page.body, as: UTF8.self).contains("__trInitialStatus"))
        }
    }

    func testLoginActionsNeedTheLocalKey() async throws {
        let store = try newStore(on: false)
        let (host, _) = try await startReal(store)
        for on in [false, true] {
            if on { XCTAssertEqual(try host.request("POST", "/api/login", from: LOGIN_FROM_COMPUTER, body: passwordBody()).status, 200) }
            for from in both {
                let old = "tr_direct=" + LoginHost.accessCode
                XCTAssertEqual(try host.request("POST", "/api/login", from: from, cookie: old, body: passwordBody("reset", "stolen password 1")).status, 403)
                XCTAssertEqual(try host.request("POST", "/api/login", from: from, cookie: old, body: ["action": "off"]).status, 403)
            }
            XCTAssertEqual(store.isOn, on)
        }
        XCTAssertEqual(try host.request("POST", "/api/login", from: LOGIN_FROM_COMPUTER, origin: "http://evil.example", body: ["action": "off"]).status, 403)
        XCTAssertTrue(store.isOn)
    }

    func testACookieWorksOnItsOwnListenerOnly() async throws {
        let host = try await start(newStore())
        let tailscale = try host.signIn(from: LOGIN_FROM_TAILSCALE), direct = try host.signIn(from: LOGIN_FROM_DIRECT)
        XCTAssertTrue(tailscale.hasPrefix("__Host-tr_session="))
        XCTAssertTrue(direct.hasPrefix("tr_session="))
        XCTAssertEqual(try host.request("GET", "/api/status", from: LOGIN_FROM_TAILSCALE, cookie: tailscale).status, 200)
        XCTAssertEqual(try host.request("GET", "/api/status", from: LOGIN_FROM_DIRECT, cookie: direct).status, 200)
        XCTAssertEqual(try host.request("GET", "/api/status", from: LOGIN_FROM_DIRECT, cookie: tailscale).status, 401)
        XCTAssertEqual(try host.request("GET", "/api/status", from: LOGIN_FROM_TAILSCALE, cookie: direct).status, 401)
    }

    func testNewRoutesNeedTheRightOrigin() async throws {
        let host = try await start(newStore())
        for from in both {
            let cookie = try host.signIn(from: from)
            for (method, path) in [("POST", "/api/auth"), ("POST", "/api/auth/logout"), ("DELETE", "/api/auth/devices/00000000000000a1")] {
                let reply = try host.request(method, path, from: from, cookie: cookie, origin: "https://evil.tail1234.ts.net:7443", body: ["token": testPassword])
                XCTAssertEqual(reply.status, 403, path)
                XCTAssertNil(reply.headers["set-cookie"])
            }
            XCTAssertEqual(try host.request("GET", "/api/status", from: from, cookie: cookie).status, 200)
        }
    }

    func testOtherComputersNeedNoCookie() async throws {
        let (host, _) = try await startReal(newStore())
        let device = try host.request("GET", "/api/device", from: LOGIN_FROM_TAILSCALE)
        XCTAssertEqual(device.json["service"] as? String, "tailremote")
        XCTAssertNotNil(device.json["lan"])
        for method in ["GET", "POST"] {
            XCTAssertEqual(try host.request(method, "/api/control-state", from: LOGIN_FROM_TAILSCALE).json["viewing"] as? Bool, false)
        }
        // A bad address shows that the route was reached, without sending a packet.
        XCTAssertEqual(try host.request("POST", "/api/wake", from: LOGIN_FROM_TAILSCALE, body: ["mac": "no"]).status, 400)
    }

    // MARK: - Signing in

    func testRepliesOfTheSignInRoute() async throws {
        let store = try newStore()
        let host = try await start(store)
        for from in both {
            let ok = try host.post(testPassword, from: from)
            XCTAssertEqual(ok.json as NSDictionary, ["ok": true])
            let wrong = try host.post("wrong horse battery", from: from)
            XCTAssertEqual(wrong.status, 401)
            XCTAssertEqual(wrong.json["code"] as? String, "login-wrong")
            XCTAssertEqual(wrong.json["authRequired"] as? Bool, true)
            XCTAssertNil(wrong.headers["set-cookie"])
            XCTAssertEqual(try host.request("POST", "/api/auth", from: from, body: ["token": ""]).status, 400)
            XCTAssertEqual(try host.request("POST", "/api/auth", from: from, body: ["token": String(repeating: "a", count: 5000)]).status, 400)
        }
        let damaged = try await start(damagedStore())
        for from in both {
            let reply = try damaged.post(testPassword, from: from)
            XCTAssertEqual(reply.status, 503)
            XCTAssertEqual(reply.json["code"] as? String, "login-damaged")
        }
        XCTAssertEqual(try damaged.request("GET", "/api/status", from: LOGIN_FROM_COMPUTER).status, 200)
    }

    func testOneTimeCode() async throws {
        let (host, _) = try await startReal(newStore())
        func code() throws -> String {
            let reply = try host.request("POST", "/api/login", from: LOGIN_FROM_COMPUTER, body: ["action": "code"]).json
            XCTAssertEqual(reply["expiresIn"] as? Int, 600)
            let code = try XCTUnwrap(reply["code"] as? String)
            for link in try XCTUnwrap(reply["links"] as? [String]) { XCTAssertTrue(link.hasSuffix("/#code=" + code), link) }
            return code
        }
        for from in both {
            let typed = try code()
            XCTAssertEqual(try host.post(typed.lowercased(), from: from).status, 200)
            let used = try host.post(typed, from: from)
            XCTAssertEqual(used.status, 403)
            XCTAssertEqual(used.json["code"] as? String, "login-code-expired")
            XCTAssertNil(used.json["authRequired"])

            let short = try code()
            let link = try host.request("GET", "/T/" + short, from: from)
            XCTAssertEqual(link.status, 302)
            XCTAssertEqual(link.headers["location"], "/")
            XCTAssertEqual(try host.request("GET", "/api/device", from: from, cookie: host.cookie(link)).status, 200)
            let again = try host.request("GET", "/T/" + short, from: from)
            XCTAssertEqual(again.status, 302)
            XCTAssertNil(again.headers["set-cookie"])

            let page = try host.request("GET", "/?token=" + code(), from: from)
            XCTAssertEqual(page.status, 200)
            XCTAssertTrue(String(decoding: page.body, as: UTF8.self).contains("__trInitialStatus"))
            XCTAssertFalse(host.cookie(page).isEmpty)

            let old = try code()
            clock.value += 600
            XCTAssertEqual(try host.post(old, from: from).json["code"] as? String, "login-code-expired")
            XCTAssertEqual(try host.request("GET", "/T/" + LoginHost.accessCode, from: from).headers["set-cookie"], nil)
            clock.value += 60
        }
    }

    func testAttemptsAreCountedByTheRealAddress() async throws {
        let host = try await start(newStore())
        for i in 0..<5 {
            XCTAssertEqual(try host.post("wrong horse battery", from: LOGIN_FROM_TAILSCALE, forwarded: "10.0.0.\(i), 100.64.0.9").status, 401)
        }
        let wait = try host.post(testPassword, from: LOGIN_FROM_TAILSCALE, forwarded: "10.0.0.77, 100.64.0.9")
        XCTAssertEqual(wait.status, 429)
        XCTAssertEqual(wait.json["code"] as? String, "login-wait")
        XCTAssertEqual(wait.json["retryAfter"] as? Int, 60)
        XCTAssertEqual(wait.headers["retry-after"], "60")
        XCTAssertNil(wait.json["authRequired"])
        XCTAssertEqual(try host.post(testPassword, from: LOGIN_FROM_TAILSCALE, forwarded: "100.64.0.10").status, 200)

        // Direct Network takes the address of the socket, whatever the header says.
        for i in 0..<5 { XCTAssertEqual(try host.post("K0M1N2", from: LOGIN_FROM_DIRECT, forwarded: "10.0.0.\(i)").status, 401) }
        XCTAssertEqual(try host.post(testPassword, from: LOGIN_FROM_DIRECT, forwarded: "10.0.0.77").status, 429)
        XCTAssertEqual(try host.request("GET", "/T/K0M1N2", from: LOGIN_FROM_DIRECT).status, 429)
        clock.value += 60
        XCTAssertEqual(try host.post(testPassword, from: LOGIN_FROM_DIRECT).status, 200)
    }

    func testALinkOpenedByAnotherSiteUsesNoTry() async throws {
        let store = try newStore(), host = try await start(store)
        func open(_ path: String, _ headers: [String]) throws -> WireResponse {
            try host.request("GET", path, from: LOGIN_FROM_TAILSCALE, more: headers)
        }
        let code = try XCTUnwrap(store.perform(["action": "code"])["code"] as? String)
        let refused = [
            ["Sec-Fetch-Site: cross-site", "Sec-Fetch-Dest: image"], ["Sec-Fetch-Site: same-site", "Sec-Fetch-Dest: document"],
            ["Sec-Fetch-Site: cross-site", "Sec-Fetch-Dest: document"], ["Sec-Fetch-Site: same-origin", "Sec-Fetch-Dest: iframe"]
        ]
        for headers in refused {
            for _ in 0..<3 {
                XCTAssertEqual(try open("/T/K0M1N2", headers).status, 302)
                XCTAssertEqual(try open("/?token=K0M1N2", headers).status, 200)
            }
            XCTAssertNil(try open("/T/" + code, headers).headers["set-cookie"])
            XCTAssertNil(try open("/?token=" + code, headers).headers["set-cookie"])
        }
        XCTAssertEqual(try host.post(testPassword, from: LOGIN_FROM_TAILSCALE).status, 200)
        // Typed, scanned or opened from another app.
        let link = try open("/T/" + code, ["Sec-Fetch-Site: none", "Sec-Fetch-Dest: document"])
        XCTAssertTrue(host.cookie(link).hasPrefix("__Host-tr_session="))
    }

    func testSigningInAgainReplacesTheOldSignIn() async throws {
        let store = try newStore(), host = try await start(store)
        func code() throws -> String { try XCTUnwrap(store.perform(["action": "code"])["code"] as? String) }
        func count() -> Int? { (store.lists()["signIns"] as? [Any])?.count }
        for from in both {
            let first = try host.signIn(from: from), other = try host.signIn(from: from)
            let before = try XCTUnwrap(count())
            var cookie = first
            let again: [(String) throws -> WireResponse] = [
                { try host.request("POST", "/api/auth", from: from, cookie: $0, body: ["token": testPassword]) },
                { try host.request("POST", "/api/auth", from: from, cookie: $0, body: ["token": code()]) },
                { try host.request("GET", "/T/" + code(), from: from, cookie: $0) },
                { try host.request("GET", "/?token=" + code(), from: from, cookie: $0) }
            ]
            for signIn in again {
                XCTAssertEqual(try host.request("POST", "/api/auth", from: from, cookie: cookie, body: ["token": "wrong horse battery"]).status, 401)
                XCTAssertEqual(try host.request("GET", "/api/status", from: from, cookie: cookie).status, 200, "A failed try ends nothing.")
                let next = try host.cookie(signIn(cookie))
                XCTAssertTrue(next.contains("tr_session="))
                XCTAssertEqual(try host.request("GET", "/api/status", from: from, cookie: cookie).json["code"] as? String, "login-ended")
                XCTAssertEqual(count(), before)
                cookie = next
                clock.value += 60
            }
            XCTAssertEqual(try host.request("POST", "/api/auth/logout", from: from, cookie: cookie).status, 200)
            for ended in [first, cookie] { XCTAssertEqual(try host.request("GET", "/api/status", from: from, cookie: ended).status, 401) }
            XCTAssertEqual(try host.request("GET", "/api/status", from: from, cookie: other).status, 200, "Another browser stays signed in.")
        }
    }

    func testAWrongCookieIsNotAFailedAttempt() async throws {
        let host = try await start(newStore())
        for from in both {
            for _ in 0..<10 {
                XCTAssertEqual(try host.request("GET", "/api/status", from: from, cookie: "tr_session=x; __Host-tr_session=y").json["code"] as? String, "login-ended")
            }
            XCTAssertEqual(try host.post(testPassword, from: from).status, 200)
        }
    }

    func testHashesRunOneAtATimeAndFewWait() async throws {
        let running = Locked(0), most = Locked(0), total = Locked(0)
        let store = try newStore()
        let slow = LoginStore(folder: nil, hash: { password, salt, rounds in
            running.withLock { $0 += 1 }
            most.withLock { $0 = max($0, running.value) }
            total.withLock { $0 += 1 }
            Thread.sleep(forTimeInterval: 0.3)
            running.withLock { $0 -= 1 }
            return testHash(password, salt, rounds)
        })
        _ = store
        _ = try slow.perform(passwordBody())
        let host = try await start(slow)

        let same = try await inParallel(20) { _ in try host.post("wrong horse battery", from: LOGIN_FROM_TAILSCALE) }
        XCTAssertLessThanOrEqual(total.value, 5)
        XCTAssertGreaterThan(total.value, 0)
        XCTAssertEqual(most.value, 1)
        let busy = same.filter { $0.status == 503 }
        XCTAssertFalse(busy.isEmpty)
        for reply in busy {
            XCTAssertEqual(reply.json["code"] as? String, "login-busy")
            XCTAssertNotNil(reply.headers["retry-after"])
        }

        total.value = 0
        let many = try await inParallel(12) { try host.post(testPassword, from: LOGIN_FROM_TAILSCALE, forwarded: "100.64.1.\($0)") }
        XCTAssertEqual(most.value, 1)
        // One runs and four wait. A late one can still find a free place.
        XCTAssertTrue((5...7).contains(total.value), "\(total.value)")
        XCTAssertEqual(many.filter { $0.status == 200 }.count, total.value)

        // A full Tailscale line leaves the places of Direct Network free.
        async let line = inParallel(8) { try host.post(testPassword, from: LOGIN_FROM_TAILSCALE, forwarded: "100.64.2.\($0)") }
        try await Task.sleep(for: .milliseconds(150))
        let direct = try await inParallel(1) { _ in try host.post(testPassword, from: LOGIN_FROM_DIRECT) }
        XCTAssertEqual(direct[0].status, 200)
        _ = try await line
    }

    func testPagesStayFastWhileTwentyPasswordsAreTried() async throws {
        let host = try await start(newStore(hash: LoginStore.passwordHash))
        async let tries = inParallel(20) { try host.post("wrong horse battery", from: LOGIN_FROM_TAILSCALE, forwarded: "100.64.1.\($0)").status }
        for _ in 0..<10 {
            let begin = DispatchTime.now()
            let page = try await inParallel(1) { _ in try host.request("GET", "/", from: LOGIN_FROM_TAILSCALE).status }
            XCTAssertEqual(page, [200])
            XCTAssertLessThan(Double(DispatchTime.now().uptimeNanoseconds - begin.uptimeNanoseconds) / 1e9, 0.5)
            // The main thread moves the open desktops.
            let turn = DispatchTime.now()
            await MainActor.run {}
            XCTAssertLessThan(Double(DispatchTime.now().uptimeNanoseconds - turn.uptimeNanoseconds) / 1e9, 0.1)
            try await Task.sleep(for: .milliseconds(50))
        }
        let statuses = try await tries
        XCTAssertTrue(statuses.allSatisfy { $0 == 401 || $0 == 503 }, "\(statuses)")
        XCTAssertEqual(try host.post(testPassword, from: LOGIN_FROM_DIRECT).status, 200)
    }

    @MainActor
    func testAnOpenDesktopStaysResponsiveWhileTwentyPasswordsAreTried() async throws {
        let store = try newStore(hash: LoginStore.passwordHash)
        let host = try await start(store)
        let (controller, offer) = try desktopHost(store)
        let opened = await offer(try await newSignIn(store))
        XCTAssertEqual(opened.status, 200)
        let id = try XCTUnwrap((JSONSerialization.jsonObject(with: opened.body) as? [String: Any])?["sessionID"] as? String)
        async let tries = inParallel(20) { try host.post("wrong horse battery", from: LOGIN_FROM_TAILSCALE, forwarded: "100.64.1.\($0)").status }
        for _ in 0..<10 {
            let begin = DispatchTime.now()
            let stats = await controller.media.stats(sessionID: id)
            XCTAssertNotNil(stats)
            XCTAssertLessThan(Double(DispatchTime.now().uptimeNanoseconds - begin.uptimeNanoseconds) / 1e9, 0.5)
            try await Task.sleep(for: .milliseconds(50))
        }
        _ = try await tries
        XCTAssertEqual(controller.media.sessionCount, 1)
        _ = try store.perform(["action": "sign-out-all"])
        try await waitUntilClosed(controller)
    }

    // MARK: - Starting

    /// The app reads the login files before it listens. A command may change them in between.
    func testAChangeBeforeTheHostListensCounts() async throws {
        let folder = root.appendingPathComponent(UUID().uuidString)
        func open() -> LoginStore { LoginStore(folder: folder, now: { [clock] in clock.value }, hash: testHash) }
        let early = open()
        XCTAssertFalse(early.isOn)
        var login = LoginCommand()
        login.settings = folder.appendingPathComponent("settings.json")
        login.hash = testHash
        login.out = { _ in }
        login.readInput = { testPassword }
        login.send = { _ in .notRunning }
        XCTAssertEqual(login.run(["set-password", "--stdin"]), 0)
        let host = try await start(early)
        XCTAssertTrue(early.isOn)
        for from in both { XCTAssertEqual(try host.request("GET", "/api/status", from: from).status, 401) }

        // The same for a sign-in that a command ended, and the next save must not undo the change.
        let cookie = try host.signIn(from: LOGIN_FROM_TAILSCALE)
        let later = open()
        XCTAssertEqual(login.run(["sign-out-all"]), 0)
        let next = try await start(later)
        XCTAssertEqual(try next.request("GET", "/api/status", from: LOGIN_FROM_TAILSCALE, cookie: cookie).status, 401)
        _ = try next.signIn(from: LOGIN_FROM_TAILSCALE)
        XCTAssertEqual((open().lists()["signIns"] as? [Any])?.count, 1)
    }

    /// Files are read again once only, so a running host keeps what it holds in memory.
    func testARequestAlsoReadsTheFilesFirst() async throws {
        let folder = root.appendingPathComponent(UUID().uuidString)
        let store = LoginStore(folder: folder, hash: testHash)
        _ = try LoginStore(folder: folder, hash: testHash).perform(passwordBody())
        let server = HostHTTPServer(
            webRoot: root, port: 0, handler: { _ in try .json(["reached": true]) },
            createUpload: { _, _, _, _, _, _ in throw PlatformError("No upload here.", status: 500) },
            downloadLookup: { _ in nil }, tailscaleProxyVerifier: { _, _, _ in true }, login: store
        )
        await server.setRemoteURL(URL(string: "https://" + LoginHost.site))
        let task = Task { try await server.run() }
        defer { task.cancel() }
        var port: UInt16?
        for _ in 0..<200 where port == nil {
            port = await server.listeningPort
            try await Task.sleep(for: .milliseconds(10))
        }
        let client = try TCPClient(port: XCTUnwrap(port))
        try client.write("GET /api/status HTTP/1.1\r\nHost: \(LoginHost.site)\r\nX-Forwarded-For: 100.64.0.9\r\nConnection: close\r\n\r\n")
        XCTAssertEqual(try client.response().status, 401)
        XCTAssertNotNil(try store.perform(["action": "code"])["code"])
        try await server.waitUntilListening()
        await server.stop()
        XCTAssertTrue(store.isOn)
    }

    /// Direct Network may have gone off while the app did not run, for example with a changed settings file.
    func testStartingWithDirectNetworkOffEndsItsSignIns() async throws {
        let folder = root.appendingPathComponent(UUID().uuidString)
        let settings = folder.appendingPathComponent("settings.json")
        func open() -> LoginStore { LoginStore(folder: folder, now: { [clock] in clock.value }, hash: testHash) }
        func start(tailscaleInstalled: Bool) async throws -> LoginHost {
            let config = SettingsStore.loadDirectNetwork(from: settings, tailscaleInstalled: { tailscaleInstalled })
            let host = try await LoginHost(folder: folder, store: open(), directIsOn: config.enabled)
            hosts.append(host)
            return host
        }
        func listeners() -> [String?] {
            (open().lists()["signIns"] as? [[String: Any]] ?? []).map { $0["listener"] as? String }
        }
        _ = try open().perform(passwordBody())

        // Nothing is saved and Tailscale is missing, so Direct Network is about to come on.
        let first = try await start(tailscaleInstalled: false)
        let direct = try first.signIn(from: LOGIN_FROM_DIRECT), tailscale = try first.signIn(from: LOGIN_FROM_TAILSCALE)
        let second = try await start(tailscaleInstalled: false)
        XCTAssertEqual(try second.request("GET", "/api/status", from: LOGIN_FROM_DIRECT, cookie: direct).status, 200)

        try SettingsStore.saveDirectNetwork(DirectNetworkConfig(enabled: true, port: 7444, token: LoginHost.accessCode), to: settings)
        _ = try await start(tailscaleInstalled: true)
        XCTAssertEqual(Set(listeners()), ["direct", "tailscale"])

        try SettingsStore.saveDirectNetwork(DirectNetworkConfig(enabled: false, port: 7444, token: LoginHost.accessCode), to: settings)
        let off = try await start(tailscaleInstalled: false)
        XCTAssertEqual(listeners(), ["tailscale"])
        // Turning Direct Network on again does not bring the old sign-in back.
        XCTAssertEqual(try off.request("GET", "/api/status", from: LOGIN_FROM_DIRECT, cookie: direct).status, 401)
        XCTAssertEqual(try off.request("GET", "/api/status", from: LOGIN_FROM_TAILSCALE, cookie: tailscale).status, 200)

        // Nothing is saved and Tailscale is installed, so Direct Network stays off.
        _ = try off.signIn(from: LOGIN_FROM_DIRECT)
        XCTAssertEqual(Set(listeners()), ["direct", "tailscale"])
        try FileManager.default.removeItem(at: settings)
        _ = try await start(tailscaleInstalled: true)
        XCTAssertEqual(listeners(), ["tailscale"])
    }

    /// The app also runs when another program holds its port, and its window can then turn Direct Network on.
    func testDirectNetworkTurnedOnWithoutTheMainPortAcceptsNoOldSignIn() async throws {
        let other = try await start(newStore(on: false))
        for directIsOn in [true, false] {
            let folder = root.appendingPathComponent(UUID().uuidString)
            let before = LoginStore(folder: folder, now: { [clock] in clock.value }, hash: testHash)
            _ = try before.perform(passwordBody())
            _ = await before.signIn(testPassword, from: LOGIN_FROM_TAILSCALE, address: "a", name: "Test")
            guard case .ok(let cookie, _) = await before.signIn(testPassword, from: LOGIN_FROM_DIRECT, address: "a", name: "Test")
            else { return XCTFail("The sign-in failed.") }

            let store = LoginStore(folder: folder, now: { [clock] in clock.value }, hash: testHash)
            let server = HostHTTPServer(
                webRoot: root, port: other.port, handler: { _ in try .json(["reached": true]) },
                createUpload: { _, _, _, _, _, _ in throw PlatformError("No upload here.", status: 500) },
                downloadLookup: { _ in nil }, login: store, directIsOn: directIsOn
            )
            let task = Task { try await server.run() }
            defer { task.cancel() }
            do {
                try await server.waitUntilListening()
                XCTFail("The main port must be taken.")
            } catch {}

            let port = try LoginHost.unusedPort()
            try await server.configureDirect(DirectNetworkConfig(enabled: true, port: port, token: LoginHost.accessCode))
            let client = try TCPClient(port: port)
            try client.write("GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nCookie: \(cookie.prefix { $0 != ";" })\r\nConnection: close\r\n\r\n")
            XCTAssertEqual(try client.response().status, directIsOn ? 200 : 401)
            let left = (store.lists()["signIns"] as? [[String: Any]] ?? []).map { $0["listener"] as? String }
            XCTAssertEqual(Set(left), directIsOn ? ["direct", "tailscale"] : ["tailscale"])
            await server.stop()
        }
    }

    // MARK: - State, devices and signing out

    func testStateRoute() async throws {
        func state(_ host: LoginHost, _ from: login_from_t, _ cookie: String? = nil) throws -> NSDictionary {
            let reply = try host.request("GET", "/api/auth/state", from: from, cookie: cookie)
            XCTAssertEqual(reply.status, 200)
            return reply.json as NSDictionary
        }
        let on = try await start(newStore()), off = try await start(newStore(on: false)), damaged = try await start(damagedStore())
        XCTAssertEqual(try state(on, LOGIN_FROM_TAILSCALE), [
            "login": true, "damaged": false, "signedIn": false, "recent": false, "listener": "tailscale",
            "methods": ["password", "code"], "passkeys": true, "passkeyOldName": false
        ])
        XCTAssertEqual(try state(on, LOGIN_FROM_DIRECT), [
            "login": true, "damaged": false, "signedIn": false, "recent": false, "listener": "direct",
            "methods": ["code", "password"], "passkeys": false, "passkeyOldName": false
        ])
        XCTAssertEqual(try state(damaged, LOGIN_FROM_TAILSCALE), [
            "login": true, "damaged": true, "signedIn": false, "recent": false, "listener": "tailscale",
            "methods": [String](), "passkeys": false, "passkeyOldName": false
        ])
        for (cookie, signedIn) in [(nil, false), ("tr_direct=" + LoginHost.accessCode, true), ("tr_direct=WRONG1", false)] {
            XCTAssertEqual(try state(off, LOGIN_FROM_DIRECT, cookie), [
                "login": false, "damaged": false, "signedIn": signedIn, "recent": false, "listener": "direct",
                "methods": ["accessCode"], "passkeys": false, "passkeyOldName": false
            ])
        }
        XCTAssertEqual(try state(off, LOGIN_FROM_TAILSCALE)["signedIn"] as? Bool, true)
        XCTAssertEqual(try state(off, LOGIN_FROM_TAILSCALE)["methods"] as? [String], [])
        for from in both {
            let cookie = try on.signIn(from: from)
            XCTAssertEqual(try state(on, from, cookie)["signedIn"] as? Bool, true)
            XCTAssertEqual(try state(on, from, cookie)["recent"] as? Bool, true)
            clock.value += 300
            XCTAssertEqual(try state(on, from, cookie)["recent"] as? Bool, false)
        }
    }

    /// Without login, a wrong access code counts here as on every other route.
    func testStateRouteDoesNotHelpToGuessTheAccessCode() async throws {
        let host = try await start(newStore(on: false))
        for _ in 0..<5 { _ = try host.request("GET", "/api/auth/state", from: LOGIN_FROM_DIRECT, cookie: "tr_direct=WRONG1") }
        let cookie = "tr_direct=" + LoginHost.accessCode
        XCTAssertEqual(try host.request("GET", "/api/auth/state", from: LOGIN_FROM_DIRECT, cookie: cookie).json["signedIn"] as? Bool, false)
        XCTAssertEqual(try host.request("GET", "/api/status", from: LOGIN_FROM_DIRECT, cookie: cookie).status, 429)
    }

    func testDevicesAndSignOut() async throws {
        let host = try await start(newStore())
        let first = try host.signIn(from: LOGIN_FROM_TAILSCALE)
        var second = try host.signIn(from: LOGIN_FROM_TAILSCALE)
        func devices() throws -> [[String: Any]] {
            try XCTUnwrap(host.request("GET", "/api/auth/devices", from: LOGIN_FROM_TAILSCALE, cookie: second).json["signIns"] as? [[String: Any]])
        }
        let rows = try devices()
        XCTAssertEqual(rows.map { $0["current"] as? Bool }, [false, true])
        XCTAssertEqual(rows[0]["name"] as? String, "Safari, iPhone")
        XCTAssertEqual(rows[0]["address"] as? String, "100.64.0.9")
        XCTAssertFalse("\(rows)".contains(first.dropFirst("__Host-tr_session=".count)))

        let path = "/api/auth/devices/" + (rows[0]["id"] as? String ?? "")
        clock.value += 300
        XCTAssertEqual(try host.request("DELETE", path, from: LOGIN_FROM_TAILSCALE, cookie: second).json["code"] as? String, "login-recent")
        // A clock that is set back does not help. A new sign-in does.
        clock.value -= 300
        XCTAssertEqual(try host.request("DELETE", path, from: LOGIN_FROM_TAILSCALE, cookie: second).json["code"] as? String, "login-recent")
        second = try host.signIn(from: LOGIN_FROM_TAILSCALE)
        XCTAssertEqual(try host.request("DELETE", path, from: LOGIN_FROM_TAILSCALE, cookie: second).status, 200)
        XCTAssertEqual(try host.request("DELETE", path, from: LOGIN_FROM_TAILSCALE, cookie: second).status, 404)
        XCTAssertEqual(try host.request("GET", "/api/status", from: LOGIN_FROM_TAILSCALE, cookie: first).json["code"] as? String, "login-ended")

        let out = try host.request("POST", "/api/auth/logout", from: LOGIN_FROM_TAILSCALE, cookie: second)
        XCTAssertEqual(out.status, 200)
        XCTAssertEqual(host.cookie(out), "__Host-tr_session=")
        XCTAssertTrue(try XCTUnwrap(out.headers["set-cookie"]).contains("Max-Age=0"))
        XCTAssertEqual(try host.request("GET", "/api/status", from: LOGIN_FROM_TAILSCALE, cookie: second).status, 401)
    }

    func testOldCookiesAreClearedButNeverWithANewOne() async throws {
        let host = try await start(newStore())
        for from in both {
            for name in ["tr_direct", "tr_auth"] {
                let page = try host.request("GET", "/", from: from, cookie: name + "=" + LoginHost.accessCode)
                XCTAssertEqual(host.cookie(page), name + "=")
                XCTAssertTrue(try XCTUnwrap(page.headers["set-cookie"]).contains("Max-Age=0"))
                let reply = try host.request("POST", "/api/auth", from: from, cookie: name + "=x", body: ["token": testPassword])
                XCTAssertFalse(host.cookie(reply).hasPrefix(name))
                XCTAssertTrue(host.cookie(reply).contains("tr_session="))
            }
            XCTAssertNil(try host.request("GET", "/", from: from).headers["set-cookie"])
        }
    }

    func testASlowBodyDoesNotOutliveItsSignIn() async throws {
        let host = try await start(newStore())
        for from in both {
            let cookie = try host.signIn(from: from)
            let client = try host.open("POST", "/api/clipboard", from: from, cookie: cookie, length: 2)
            try await Task.sleep(for: .milliseconds(200))
            XCTAssertEqual(try host.request("POST", "/api/auth/logout", from: from, cookie: cookie).status, 200)
            try client.write("{}")
            let reply = try client.response()
            XCTAssertEqual(reply.status, 401)
            XCTAssertNil(reply.json["reached"])
        }
    }

    func testTurningLoginOnAndOffReplacesTheAccessCode() async throws {
        let store = try newStore(on: false)
        let (host, controller) = try await startReal(store)
        func act(_ body: [String: Any]) throws { XCTAssertEqual(try host.request("POST", "/api/login", from: LOGIN_FROM_COMPUTER, body: body).status, 200) }
        func code() async -> String { await MainActor.run { controller.directConfig.token } }

        XCTAssertEqual(try host.post(LoginHost.accessCode, from: LOGIN_FROM_DIRECT).status, 200)
        try act(passwordBody())
        let during = await code()
        XCTAssertNotEqual(during, LoginHost.accessCode)
        let status = try host.request("GET", "/api/status", from: LOGIN_FROM_COMPUTER).json["direct"] as? [String: Any]
        XCTAssertNil(status?["token"])
        XCTAssertFalse("\(status ?? [:])".contains(during))
        XCTAssertEqual(try host.post(during, from: LOGIN_FROM_DIRECT).status, 401)

        try act(["action": "off"])
        let after = await code()
        XCTAssertNotEqual(after, during)
        XCTAssertEqual(try host.request("GET", "/api/device", from: LOGIN_FROM_DIRECT, cookie: "tr_direct=" + LoginHost.accessCode).status, 401)
        XCTAssertEqual(try host.request("GET", "/api/device", from: LOGIN_FROM_DIRECT, cookie: "tr_direct=" + after).status, 200)
        XCTAssertEqual(SettingsStore.loadDirectNetwork().token, after)
    }

    @MainActor
    func testTurningDirectNetworkOffEndsItsSignIns() async throws {
        let store = try newStore()
        let controller = HostController()
        controller.useLogin(store)
        controller.directConfig = DirectNetworkConfig(enabled: true, port: 7444, token: LoginHost.accessCode)
        for from in both { _ = await store.signIn(testPassword, from: from, address: "a", name: "Test") }
        await withCheckedContinuation { done in controller.updateDirect(enabled: false) { _ in done.resume() } }
        let left = store.lists()["signIns"] as? [[String: Any]]
        XCTAssertEqual(left?.map { $0["listener"] as? String }, ["tailscale"])
    }

    /// A page that signed in through a link has no other sign that this host has a device list.
    func testTheStatusSaysThatLoginIsOn() async throws {
        let store = try newStore(on: false)
        let (host, _) = try await startReal(store)
        XCTAssertNil(try host.request("GET", "/api/status", from: LOGIN_FROM_TAILSCALE).json["login"], "Login off changes no reply.")
        _ = try store.perform(passwordBody())
        for from in both {
            let status = try host.request("GET", "/api/status", from: from, cookie: host.signIn(from: from))
            XCTAssertEqual(status.json["login"] as? Bool, true)
        }
    }

    // MARK: - Remote desktops

    private func newSignIn(_ store: LoginStore) async throws -> UInt64 {
        let result = await store.signIn(testPassword, from: LOGIN_FROM_DIRECT, address: "a", name: "Test")
        guard case .ok(_, let id) = result else { throw PlatformError("\(result)") }
        return id
    }

    @MainActor
    private func waitUntilClosed(_ controller: HostController) async throws {
        for _ in 0..<200 where controller.media.sessionCount > 0 { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(controller.media.sessionCount, 0)
    }

    @MainActor
    func testEndingASignInClosesItsDesktopOnly() async throws {
        let store = try newStore()
        let (controller, offer) = try desktopHost(store)
        let first = try await newSignIn(store), second = try await newSignIn(store)
        for id in [first, second] {
            let reply = await offer(id)
            XCTAssertEqual(reply.status, 200, String(decoding: reply.body, as: UTF8.self))
        }
        XCTAssertEqual(controller.media.sessionCount, 2)
        store.endSignIn(first)
        for _ in 0..<200 where controller.media.sessionCount > 1 { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertEqual(controller.media.sessionCount, 1)
        _ = try store.perform(["action": "sign-out-all"])
        try await waitUntilClosed(controller)
    }

    /// The network thread hands input over by itself, so a closed desktop must refuse what comes late.
    func testInputStopsWithTheDesktop() {
        let posted = Locked(0)
        let input = PlatformInputSession(bounds: CGRect(x: 0, y: 0, width: 100, height: 100)) { _ in posted.withLock { $0 += 1 } }
        input.handleDirect(Data([0x01, 0, 0x00, 0x40, 0x00, 0x40, 1, 0, 0, 0]))
        XCTAssertEqual(posted.value, 1)
        input.stop()
        input.handleDirect(Data([0x01, 0, 0x00, 0x60, 0x00, 0x60, 2, 0, 0, 0]))
        XCTAssertEqual(posted.value, 1)
    }

    @MainActor
    func testAFullDiskDoesNotKeepTheMainThreadBusy() async throws {
        for count in [1, 2] {
            let folder = root.appendingPathComponent(UUID().uuidString)
            let store = LoginStore(folder: folder, now: { [clock] in clock.value }, hash: testHash)
            _ = try store.perform(passwordBody())
            let (controller, offer) = try desktopHost(store)
            let id = try await newSignIn(store)
            for _ in 0..<count {
                let reply = await offer(id)
                XCTAssertEqual(reply.status, 200)
            }
            XCTAssertEqual(controller.media.sessionCount, count)
            let told = Locked(0), next = store.onSignInsChanged
            store.onSignInsChanged = {
                told.withLock { $0 += 1 }
                next?()
            }
            try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: folder.path)
            defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder.path) }
            store.endSignIn(try await newSignIn(store))
            let changes = told.value
            XCTAssertGreaterThan(changes, 0)
            for _ in 0..<20 {
                _ = store.check(LOGIN_FROM_TAILSCALE, method: "GET", path: "/", cookie: nil)
                try await Task.sleep(for: .milliseconds(25))
            }
            XCTAssertEqual(told.value, changes, "\(count) open")
            XCTAssertEqual(controller.media.sessionCount, count)
            controller.media.closeDesktops { _ in true }
        }
    }

    @MainActor
    func testTurningLoginOnClosesOpenDesktops() async throws {
        let store = try newStore(on: false)
        let (controller, offer) = try desktopHost(store)
        let reply = await offer(0)
        XCTAssertEqual(reply.status, 200)
        XCTAssertEqual(controller.media.sessionCount, 1)
        _ = try store.perform(passwordBody())
        try await waitUntilClosed(controller)
        let refused = await offer(0)
        XCTAssertEqual(refused.status, 401)
        XCTAssertEqual(controller.media.sessionCount, 0)
    }

    @MainActor
    func testEndingASignInDuringItsOfferLeavesNoDesktop() async throws {
        let store = try newStore()
        let (controller, offer) = try desktopHost(store)
        let id = try await newSignIn(store)
        // The last check before the desktop goes live must notice it without any other help.
        store.onSignInsChanged = nil
        let open = controller.media.openDesktop
        controller.media.openDesktop = {
            store.endSignIn($0)
            return open($0)
        }
        let reply = await offer(id)
        XCTAssertEqual(reply.status, 401)
        XCTAssertTrue(String(decoding: reply.body, as: UTF8.self).contains("login-ended"))
        XCTAssertEqual(controller.media.sessionCount, 0)

        controller.useLogin(store)
        controller.media.openDesktop = open
        let other = try await newSignIn(store)
        let pending = Task { @MainActor in await offer(other) }
        while controller.media.sessionCount == 0 { await Task.yield() }
        store.endSignIn(other)
        _ = await pending.value
        try await waitUntilClosed(controller)
    }
}

extension UpdaterMenuTests {
    /// An updater of an app whose login is on. The file of the update never arrives.
    private func updaterWithLogin() throws -> (AppUpdater, UpdateRelease, Locked<Int>) {
        let store = LoginStore(hash: testHash), host = HostController()
        host.useLogin(store)
        _ = try store.perform(passwordBody())
        let app = try createAppBundle(at: fixtureRoot.appendingPathComponent("Login/TailRemote.app", isDirectory: true), version: "2.0.0")
        let updater = makeTestUpdater(executableURL: app.appendingPathComponent("Contents/MacOS/TailRemote"))
        AppDelegate.reportOpenWays(of: host, to: updater)
        let downloads = Locked(0)
        let manifest = manifestJSON(version: "99.0.0"), manifestURL = AppUpdater.manifestURL
        StubUpdaterURLProtocol.installHandler { request, proto in
            if request.url == manifestURL {
                proto.respond(headers: ["Content-Type": "application/json"], data: manifest)
            } else {
                downloads.withLock { $0 += 1 }
                proto.respond(status: 500)
            }
        }
        let release = UpdateRelease(
            version: "99.0.0", notes: "", urls: [URL(string: "\(AppUpdater.filesURL)v99.0.0/x.zip")!],
            sha256: String(repeating: "a", count: 64)
        )
        return (updater, release, downloads)
    }

    func testEveryWayToTheInstallerWorksWhileLoginIsOn() async throws {
        let (updater, release, downloads) = try updaterWithLogin()
        func expectDownload(_ number: Int, _ what: String) async throws {
            for _ in 0..<500 {
                if case .error = updater.state { break }
                try await Task.sleep(for: .milliseconds(10))
            }
            XCTAssertEqual(downloads.value, number, what)
            guard case .error = updater.state else { return XCTFail("\(what): \(updater.state)") }
        }
        updater.install(release: release)
        try await expectDownload(1, "the installer")
        XCTAssertTrue(updater.installAvailableForRemote())
        try await expectDownload(2, "the page")
        updater.retryInstall()
        for _ in 0..<500 where downloads.value < 3 { try await Task.sleep(for: .milliseconds(10)) }
        try await expectDownload(3, "the button after a fault")

        // The window offers the update, and does not send the person to the login first.
        await updater.checkForUpdates(manual: true, showAlerts: true)
        XCTAssertNil(NonModalAlert.activeAlert(tag: "update-info"))
        let alert = try XCTUnwrap(NonModalAlert.activeAlert(tag: "update-available"))
        XCTAssertEqual(alert.buttons.count, 2)
        XCTAssertEqual(alert.informativeText, "Test release notes")
        XCTAssertTrue(NonModalAlert.clickButton(tag: "update-available", index: 0))
        try await expectDownload(4, "the window")
    }

    func testLoginThatComesOnDuringTheDownloadDoesNotStopTheUpdate() async throws {
        let store = LoginStore(hash: testHash), host = HostController()
        host.useLogin(store)
        let app = try createAppBundle(at: fixtureRoot.appendingPathComponent("Late/TailRemote.app", isDirectory: true), version: "2.0.0")
        let updater = makeTestUpdater(executableURL: app.appendingPathComponent("Contents/MacOS/TailRemote"))
        AppDelegate.reportOpenWays(of: host, to: updater)
        let started = Locked(false), go = DispatchSemaphore(value: 0)
        StubUpdaterURLProtocol.installHandler { _, proto in
            started.value = true
            DispatchQueue.global().async {
                _ = go.wait(timeout: .now() + 5)
                proto.respond(headers: ["Content-Length": "4"], data: Data("file".utf8))
            }
        }
        var states: [String] = []
        updater.onStateChanged = { states.append($0["state"] as? String ?? "") }
        updater.install(release: UpdateRelease(
            version: "99.0.0", notes: "", urls: [URL(string: "\(AppUpdater.filesURL)v99.0.0/x.zip")!], sha256: String(repeating: "a", count: 64)
        ))
        for _ in 0..<500 where !started.value { try await Task.sleep(for: .milliseconds(10)) }
        XCTAssertTrue(started.value)
        _ = try store.perform(passwordBody())
        XCTAssertTrue(host.login.isOn)
        go.signal()
        for _ in 0..<1000 {
            if case .error = updater.state { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        // The file was checked as always. It is not the file of the list, so nothing was installed.
        XCTAssertTrue(states.contains("verifying"), "\(states)")
        XCTAssertEqual(states.last, "error")
        XCTAssertEqual(InstalledAppBundle.validate(appBundleURL: app)?.version, "2.0.0")
    }
}
