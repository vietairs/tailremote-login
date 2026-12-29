#include <winsock2.h>
#include "HostInternal.h"
#include <algorithm>

namespace tv::host_detail {
namespace {
constexpr size_t kPasskeyBody = 16384;
constexpr std::string_view kOne = "/api/auth/passkeys/";

void replyDone(Res& res) {
    auto doc = MutJsonDoc::object();
    doc.root().set("ok", true);
    reply(res, doc);
}

// The parsed body, or a reply that the passkey failed.
bool readReply(const Req& r, Res& res, JsonDoc& body, PasskeyReply& passkey) {
    if (!r.loginOn || r.computer) {
        res.status = 404;
        return false;
    }
    if (r.body.size() <= kPasskeyBody) body = parseBody(r.body);
    if (body.isObject() && passkey.read(body.root())) return true;
    replyRefused(res, LOGIN_PASSKEY_FAILED);
    return false;
}
} // namespace

// The gate has already refused Direct Network, and changes without a recent sign-in.
bool passkeyGate(const Req& r, Res& res, const std::string& address, HostState& state) {
    if (r.method == "DELETE" && r.path.starts_with(kOne)) {
        std::string error;
        const bool removed = state.login.removePasskey(login_id_parse(r.path.c_str() + kOne.size()), error);
        closeEndedDesktops(state);
        if (removed) replyDone(res);
        else if (error.empty()) replyError(res, "This passkey is not saved.", 404);
        else replyError(res, error, 500);
        return true;
    }
    if (r.method != "POST" || !r.loginOn || r.computer) return false;
    const bool toSave = r.path == "/api/auth/passkeys/options";
    if (!toSave && r.path != "/api/auth/passkey/options") return false;
    auto doc = MutJsonDoc::object();
    if (state.login.passkeyOptions(toSave ? LOGIN_TO_SAVE_PASSKEY : LOGIN_TO_USE_PASSKEY, address, doc.root())) reply(res, doc);
    else replyRefused(res, LOGIN_PASSKEY_FAILED);
    return true;
}

void registerPasskeyRoutes(http::Server& srv, HostState& state) {
    srv.Post("/api/auth/passkey", [&state](const Req& r, Res& res) {
        JsonDoc body;
        PasskeyReply passkey;
        if (!readReply(r, res, body, passkey)) return;
        Bytes signature, user;
        if (!base64urlField(body.root(), "signature", signature) ||
            (body.root().contains("userHandle") && !base64urlField(body.root(), "userHandle", user)))
            return replyRefused(res, LOGIN_PASSKEY_FAILED);
        replySignIn(r, res, state.login.signIn(passkey, user, signature, peerIP(r), browserName(r)), state);
    });
    srv.Post("/api/auth/passkeys", [&state](const Req& r, Res& res) {
        JsonDoc body;
        PasskeyReply passkey;
        if (!readReply(r, res, body, passkey)) return;
        Bytes key;
        const auto algorithm = body["algorithm"];
        if (!base64urlField(body.root(), "publicKey", key) || !algorithm.isInt()) return replyRefused(res, LOGIN_PASSKEY_FAILED);
        const auto name = body["name"].isString() ? body["name"].str() : browserName(r);
        std::string error;
        const auto result = state.login.savePasskey(
            passkey, key, static_cast<int32_t>(std::clamp<int64_t>(algorithm.i64(), INT32_MIN, INT32_MAX)), name, r.signIn, error);
        if (!error.empty()) replyError(res, error, 500);
        else if (result == LOGIN_OK) replyDone(res);
        else if (result == LOGIN_UNAVAILABLE) replyLoginNeeded(res, true);
        else replyRefused(res, result);
    });
}
} // namespace tv::host_detail
