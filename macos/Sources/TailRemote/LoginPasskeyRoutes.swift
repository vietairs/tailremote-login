import CTailRTC
import Foundation

/// What the browser sent after a passkey prompt.
struct PasskeyReply {
    private(set) var client = login_client_data_t()
    let credential: [UInt8]
    let authData: [UInt8]

    init?(_ body: [String: Any]) {
        guard let bytes = Self.bytes(body, "clientDataJSON"), let page = try? JSONObject.decode(Data(bytes)),
              let credential = Self.bytes(body, "id"), let authData = Self.bytes(body, "authenticatorData") else { return nil }
        self.credential = credential
        self.authData = authData
        // The core reads text up to the first NUL.
        func text(_ key: String) -> String? { (page[key] as? String).flatMap { $0.utf8.contains(0) ? nil : $0 } }
        // Safari leaves crossOrigin out.
        let framed = page["crossOrigin"] != nil && JSONObject.bool(page, "crossOrigin") != false
        login_read_client_data(
            &client, bytes, bytes.count, text("type"), text("challenge"), text("origin"), framed, page["topOrigin"] != nil
        )
    }

    static func bytes(_ body: [String: Any], _ key: String) -> [UInt8]? {
        (body[key] as? String).flatMap(Data.init(base64url:)).map([UInt8].init)
    }
}

extension HostHTTPServer {
    /// The gate has already refused Direct Network, and changes without a recent sign-in.
    func passkeyRoute(_ request: HTTPRequest, _ caller: Caller, _ check: LoginStore.Check) async -> HostResponse? {
        let path = request.path, one = "/api/auth/passkeys/"
        do {
            if request.method == "DELETE", path.hasPrefix(one) {
                guard try login.removePasskey(login_id_parse(String(path.dropFirst(one.count)))) else {
                    return .error("This passkey is not saved.", status: 404)
                }
                return json(["ok": true])
            }
            guard request.method == "POST", check.state.on, !caller.computer else { return nil }
            switch path {
            case "/api/auth/passkey/options", "/api/auth/passkeys/options":
                let purpose = path.hasPrefix(one) ? LOGIN_TO_SAVE_PASSKEY : LOGIN_TO_USE_PASSKEY
                return login.passkeyOptions(purpose, address: caller.address).map { json($0) } ?? .refusal(LOGIN_PASSKEY_FAILED)
            case "/api/auth/passkey", "/api/auth/passkeys":
                guard let data = try? await request.readBodyData(maxBytes: 16384), let body = try? JSONObject.decode(data),
                      let reply = PasskeyReply(body) else { return .refusal(LOGIN_PASSKEY_FAILED) }
                if path == "/api/auth/passkey" {
                    guard let signature = PasskeyReply.bytes(body, "signature"),
                          let user = body["userHandle"] == nil ? [] : PasskeyReply.bytes(body, "userHandle") else {
                        return .refusal(LOGIN_PASSKEY_FAILED)
                    }
                    let result = login.signIn(reply, user: user, signature: signature, address: caller.address, name: browserName(request))
                    guard case .ok(let cookie, _) = result else { return .refusal(result) }
                    endReplaced(check)
                    return json(["ok": true], cookie: cookie)
                }
                guard let key = PasskeyReply.bytes(body, "publicKey"), let algorithm = JSONObject.int(body, "algorithm") else {
                    return .refusal(LOGIN_PASSKEY_FAILED)
                }
                let result = try login.savePasskey(
                    reply, key: key, algorithm: Int32(clamping: algorithm),
                    name: body["name"] as? String ?? browserName(request), signIn: check.signIn
                )
                switch result {
                case LOGIN_OK: return json(["ok": true])
                case LOGIN_UNAVAILABLE: return .loginNeeded(ended: true)
                default: return .refusal(result)
                }
            default: return nil
            }
        } catch {
            return .error(error.localizedDescription, status: 500)
        }
    }
}
