import CTailRTC
import Foundation

/// The sign-in ended while its request was handled.
struct LoginEnded: Error {}

extension HostResponse {
    static func loginNeeded(ended: Bool) -> Self {
        .error(
            ended ? "You were signed out. Sign in to continue." : "Sign in to continue.",
            status: 401,
            code: ended ? "login-ended" : nil,
            authRequired: true
        )
    }

    /// Nil if the request may go on to its route.
    fileprivate static func refusal(_ check: LoginStore.Check) -> Self? {
        switch check.decision {
        case LOGIN_ALLOW: return nil
        case LOGIN_NEED_SIGN_IN: return .loginNeeded(ended: check.state.cookie_sent)
        case LOGIN_NEED_RECENT: return .error("Sign in again to change this.", status: 403, code: "login-recent")
        case LOGIN_TAILSCALE_ONLY: return .error("Tailnet access required.", status: 403, code: "tailscale-only")
        case LOGIN_DAMAGED:
            return .error("Sign-in is not available. Reset login on the computer.", status: 503, code: "login-damaged")
        default: return .error("Local access required.", status: 403)
        }
    }

    /// Why a sign-in failed.
    static func refusal(_ result: LoginStore.SignIn) -> Self {
        switch result {
        case .wait(let seconds):
            return .error("Too many tries. Try again in \(seconds) seconds.", status: 429, code: "login-wait", retryAfter: seconds)
        case .busy:
            return .error("The computer is busy. Try again in a moment.", status: 503, code: "login-busy", retryAfter: 2)
        case .refused(let reason): return .refusal(reason)
        case .ok: return .loginNeeded(ended: false)
        }
    }

    static func refusal(_ result: login_result_t) -> Self {
        switch result {
        case LOGIN_CODE_EXPIRED:
            return .error("This sign-in code no longer works. Create a new one on the computer.", status: 403, code: "login-code-expired")
        case LOGIN_PASSKEY_UNKNOWN:
            return .error("This passkey is not registered here. It may have been removed.", status: 403, code: "passkey-unknown")
        case LOGIN_PASSKEY_OLD_NAME:
            return .error(
                "This computer was renamed. Sign in with your password, then save a new passkey.",
                status: 403, code: "passkey-old-name"
            )
        case LOGIN_PASSKEY_FAILED, LOGIN_PASSKEY_FULL:
            return .error("The passkey could not be checked. Try again, or use your password.", status: 403, code: "passkey-failed")
        case LOGIN_PASSKEY_EXISTS:
            return .error("This device already has a passkey for this computer. Use it next time.", status: 409, code: "passkey-exists")
        case LOGIN_WRONG:
            // The upstream apps expect 401 here.
            return .error("That password or code is not right.", status: 401, code: "login-wrong", authRequired: true)
        default: return .loginNeeded(ended: false)
        }
    }
}

extension HostHTTPServer {
    struct Caller {
        let from: login_from_t
        let origin: String
        let clientIP: String?
        let host: String
        var address: String { clientIP ?? "" }
        var direct: Bool { from == LOGIN_FROM_DIRECT }
        var computer: Bool { from == LOGIN_FROM_COMPUTER }
    }

    /// The login gate and the login routes of both listeners. Call it after the network checks
    /// and before any route. Nil means that login is off and the request goes on as without it.
    func loginResponse(to request: HTTPRequest, from: login_from_t, origin: String, clientIP: String?, host: String) async -> HostResponse? {
        let caller = Caller(from: from, origin: origin, clientIP: clientIP, host: host)
        let check = login.check(from, method: request.method, path: request.path, cookie: request.headers["cookie"])
        let reply: HostResponse
        if let refused = HostResponse.refusal(check) {
            reply = refused
        } else if let own = await loginRoute(request, caller, check) {
            reply = own
        } else if !check.state.on {
            return nil
        } else if caller.direct && request.path == "/api/peers" {
            reply = .error("Tailnet access required.", status: 403)
        } else {
            reply = await page(request, caller, signIn: check.signIn)
        }
        return check.state.on ? clearingOldCookie(reply, request) : reply
    }

    private func page(_ request: HTTPRequest, _ caller: Caller, signIn: UInt64) async -> HostResponse {
        await response(
            to: request, local: caller.computer, direct: caller.direct, origin: caller.origin,
            clientIP: caller.clientIP, hostHeader: caller.host,
            inlineStatus: caller.computer || signIn != 0, signIn: signIn == 0 ? nil : signIn
        )
    }

    private func loginRoute(_ request: HTTPRequest, _ caller: Caller, _ check: LoginStore.Check) async -> HostResponse? {
        let path = request.path
        let needed = check.state.on && !caller.computer
        // The general Origin check runs later, in `response(to:)`.
        if request.method != "GET", path == "/api/auth" || path.hasPrefix("/api/auth/"),
           !originMatches(request.headers["origin"], expected: caller.origin) {
            return .error("Open this action from TailRemote.", status: 403)
        }
        switch (request.method, path) {
        case ("GET", "/api/auth/state"):
            return json(loginState(request, caller, check.state))
        case ("POST", "/api/auth") where needed:
            return await signIn(request, caller, check)
        case ("POST", "/api/auth/logout") where needed:
            login.endSignIn(check.signIn)
            return json(["ok": true], cookie: LoginStore.cookie(caller.from))
        case ("GET", "/api/auth/devices"):
            return json(login.lists(current: check.signIn))
        case ("DELETE", _) where path.hasPrefix("/api/auth/devices/"):
            guard login.endSignIn(login_id_parse(String(path.dropFirst("/api/auth/devices/".count)))) else {
                return .error("This device is not signed in.", status: 404)
            }
            return json(["ok": true])
        case ("GET", _) where needed && !path.hasPrefix("/api/"):
            return await openCodeLink(request, caller, check)
        default:
            return await passkeyRoute(request, caller, check)
        }
    }

    private func loginState(_ request: HTTPRequest, _ caller: Caller, _ state: login_state_t) -> [String: Any] {
        let signedIn: Bool
        var methods: [String] = []
        if !state.on {
            signedIn = !caller.direct || hasValidDirectCookie(request)
            if caller.direct { methods = ["accessCode"] }
        } else {
            signedIn = caller.computer || state.signed_in
            if !state.damaged {
                methods = caller.direct ? ["code", "password"] : (state.passkey_here ? ["passkey"] : []) + ["password", "code"]
            }
        }
        return [
            "login": state.on, "damaged": state.damaged, "signedIn": signedIn, "recent": state.recent,
            "listener": caller.direct ? "direct" : "tailscale", "methods": methods,
            "passkeys": state.on && !state.damaged && !caller.direct,
            "passkeyOldName": state.passkey_old_name && !caller.direct
        ]
    }

    private func signIn(_ request: HTTPRequest, _ caller: Caller, _ check: LoginStore.Check) async -> HostResponse {
        guard let data = try? await request.readBodyData(maxBytes: 4096),
              let typed = (try? JSONObject.decode(data))?["token"] as? String, !typed.isEmpty else {
            return .error("Enter the password or code.", status: 400)
        }
        let result = await login.signIn(typed, from: caller.from, address: caller.address, name: browserName(request))
        guard case .ok(let cookie, _) = result else { return .refusal(result) }
        endReplaced(check)
        return json(["ok": true], cookie: cookie)
    }

    /// The browser drops its old cookie for the new one, so the old sign-in ends too.
    func endReplaced(_ check: LoginStore.Check) {
        if check.signIn != 0 { login.endSignIn(check.signIn) }
    }

    /// `/T/{code}` and `/?token={code}`, as the access code had them.
    private func openCodeLink(_ request: HTTPRequest, _ caller: Caller, _ check: LoginStore.Check) async -> HostResponse? {
        let short = request.path.hasPrefix("/T/") || request.path.hasPrefix("/t/")
        let typed = short ? String(request.path.dropFirst(3)) : request.query["token"] ?? ""
        guard !typed.isEmpty, !short || !typed.contains("/") else { return nil }
        guard login_is_code(typed), !openedByAnotherSite(request) else { return short ? openPage() : nil }
        let result = await login.signIn(typed, from: caller.from, address: caller.address, name: browserName(request))
        switch result {
        case .ok(let cookie, let id):
            endReplaced(check)
            if short { return openPage(cookie: cookie) }
            return makeBootstrapResponse(base: await page(request, caller, signIn: id), path: request.path, cookie: cookie)
        case .wait: return .refusal(result)
        default: return short ? openPage() : nil
        }
    }

    /// Only a person who opens the link may use up a try. Browsers leave these headers out on plain HTTP.
    private func openedByAnotherSite(_ request: HTTPRequest) -> Bool {
        ["cross-site", "same-site"].contains(request.headers["sec-fetch-site"])
            || (request.headers["sec-fetch-dest"] ?? "document") != "document"
    }

    private func openPage(cookie: String? = nil) -> HostResponse {
        var headers = [
            "location": "/", "cache-control": "no-store", "referrer-policy": "no-referrer",
            "x-frame-options": "DENY", "x-content-type-options": "nosniff"
        ]
        headers["set-cookie"] = cookie
        return HostResponse(status: 302, headers: headers)
    }

    func json(_ value: [String: Any], cookie: String? = nil) -> HostResponse {
        (try? .json(value, extraHeaders: cookie.map { ["Set-Cookie": $0] } ?? [:])) ?? .error("Unexpected reply.", status: 500)
    }

    /// Cookies with the old access code mean nothing while login is on. A response holds only
    /// one Set-Cookie, and a new sign-in goes first.
    private func clearingOldCookie(_ reply: HostResponse, _ request: HTTPRequest) -> HostResponse {
        guard reply.headers["set-cookie"] == nil,
              let old = ["tr_direct", "tr_auth"].first(where: { extractCookie($0, request) != nil }) else { return reply }
        var headers = reply.headers
        headers["set-cookie"] = makeClearCookie(old)
        return HostResponse(status: reply.status, headers: headers, body: reply.body, file: reply.file)
    }

    /// "Safari, iPhone", for the device list.
    func browserName(_ request: HTTPRequest) -> String {
        let agent = request.headers["user-agent"] ?? ""
        func first(_ names: [(String, String)]) -> String? { names.first { agent.contains($0.0) }?.1 }
        let browser = first([
            ("Edg", "Edge"), ("Firefox", "Firefox"), ("FxiOS", "Firefox"), ("CriOS", "Chrome"), ("Chrome", "Chrome"), ("Safari", "Safari")
        ])
        let system = first([
            ("iPhone", "iPhone"), ("iPad", "iPad"), ("Android", "Android"), ("Windows", "Windows"), ("Macintosh", "Mac"), ("Linux", "Linux")
        ])
        let name = [browser, system].compactMap { $0 }.joined(separator: ", ")
        return name.isEmpty ? (agent.isEmpty ? "Unknown device" : agent) : name
    }
}

extension HostController {
    /// `POST /api/login`: what only the owner may do, on the computer itself.
    func handleLogin(_ req: HostRequest) async throws -> Any {
        guard req.local else { throw PlatformError("Local access required.", status: 403) }
        let body = try JSONObject.decode(req.body)
        let wasOn = login.isOn
        // The access code that was used before login came on must not work again.
        if wasOn, body["action"] as? String == "off" { await replaceAccessCode() }
        var reply = try login.perform(body)
        if !wasOn, login.isOn { await replaceAccessCode() }
        if let code = reply["code"] as? String {
            var origins: [String] = []
            if let access, access.online { origins.append(access.url.absoluteString) }
            if directConfig.enabled {
                origins += DirectNetwork.interfaces().map { DirectNetwork.baseURL(ip: $0.address, port: directConfig.port) }
            }
            reply["links"] = origins.map { $0 + "/#code=" + code }
        }
        return reply
    }

    private func replaceAccessCode() async {
        guard !directConfig.token.isEmpty else { return }
        await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
            updateDirect(rotateToken: true) { result in
                if case .failure(let error) = result {
                    NSLog("TailRemote login: could not replace the access code: %@", error.localizedDescription)
                }
                done.resume()
            }
        }
    }
}
