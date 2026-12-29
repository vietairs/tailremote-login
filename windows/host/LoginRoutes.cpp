#include <winsock2.h>
#include "HostInternal.h"
#include "I18n.h"

namespace tv::host_detail {
using Handler = http::Server::HandlerResponse;
namespace {

constexpr size_t kPasswordBody = 4096;

void replyOk(Res& res) {
    auto doc = MutJsonDoc::object();
    doc.root().set("ok", true);
    reply(res, doc);
}

// False if the request may go on to its route.
bool refused(Res& res, const LoginStore::Check& check) {
    switch (check.decision) {
    case LOGIN_ALLOW: return false;
    case LOGIN_NEED_SIGN_IN: replyLoginNeeded(res, check.state.cookie_sent); break;
    case LOGIN_NEED_RECENT: replyLoginError(res, 403, "Sign in again to change this.", "login-recent"); break;
    case LOGIN_TAILSCALE_ONLY: replyLoginError(res, 403, "Tailnet access required.", "tailscale-only"); break;
    case LOGIN_DAMAGED:
        replyLoginError(res, 503, "Sign-in is not available. Reset login on the computer.", "login-damaged");
        break;
    default: replyError(res, "Local access required.", 403);
    }
    return true;
}

void replyState(const Req& r, Res& res, login_from_t from, const login_state_t& s, HostState& state) {
    const bool direct = from == LOGIN_FROM_DIRECT;
    auto doc = MutJsonDoc::object();
    auto out = doc.root();
    out.set("login", s.on).set("damaged", s.damaged)
        .set("signedIn", s.on ? from == LOGIN_FROM_COMPUTER || s.signed_in : !direct || hasValidDirectCookie(r, state))
        .set("recent", s.recent).set("listener", direct ? "direct" : "tailscale")
        .set("passkeys", s.on && !s.damaged && !direct).set("passkeyOldName", s.passkey_old_name && !direct);
    auto methods = out.addArr("methods");
    if (!s.on) {
        if (direct) methods.push("accessCode");
    } else if (!s.damaged) {
        if (direct) methods.push("code");
        else if (s.passkey_here) methods.push("passkey");
        methods.push("password");
        if (!direct) methods.push("code");
    }
    reply(res, doc);
}

// Only a person who opens the link may use up a try. Browsers leave these headers out on plain HTTP.
bool openedByAnotherSite(const Req& r) {
    const auto site = r.get_header_value("Sec-Fetch-Site"), dest = r.get_header_value("Sec-Fetch-Dest");
    return site == "cross-site" || site == "same-site" || (r.has_header("Sec-Fetch-Dest") && dest != "document");
}

// `/T/{code}` and `/?token={code}`, as the access code had them.
Handler openCodeLink(Req& r, Res& res, login_from_t from, const std::string& address, HostState& state) {
    const bool isShort = r.path.starts_with("/T/") || r.path.starts_with("/t/");
    const std::string typed = isShort ? r.path.substr(3) : r.get_param_value("token");
    if (typed.empty() || (isShort && typed.find('/') != std::string::npos)) return Handler::Unhandled;
    LoginStore::SignIn result;
    if (typed.find('\0') == std::string::npos && login_is_code(typed.c_str()) && !openedByAnotherSite(r)) {
        result = state.login.signIn(typed, from, address, browserName(r));
        if (result.kind == LoginStore::SignIn::Wait) {
            replySignIn(r, res, result, state);
            return Handler::Handled;
        }
        if (result.kind == LoginStore::SignIn::Ok) {
            if (r.signIn) state.login.endSignIn(r.signIn);
            closeEndedDesktops(state);
            r.signIn = result.id;
        }
    }
    const bool ok = result.kind == LoginStore::SignIn::Ok;
    if (isShort) {
        redirect(res, "/");
        res.set_header("Referrer-Policy", "no-referrer");
        if (ok) res.set_header("Set-Cookie", result.cookie);
        return Handler::Handled;
    }
    return ok ? openLinkedPage(r, res, result.cookie) : Handler::Unhandled;
}

// The account of a request from the computer itself. Asked for only if it counts.
Account callerOf(const Req& r, HostState& state) {
    if (!state.login.needsAccount()) return {};
    return state.accountOfCaller ? state.accountOfCaller(r.remote_port, state.port) : connectedAccount(r.remote_port, state.port);
}

bool isForTheOwner(const std::string& path) {
    return path == "/api/login" || path.starts_with("/api/auth/devices") || path.starts_with("/api/auth/passkeys");
}

// The routes that need no body. Unhandled if the path is another one.
Handler loginRoute(Req& r, Res& res, login_from_t from, const std::string& address, const login_state_t& s,
                   HostState& state) {
    const bool needed = s.on && from != LOGIN_FROM_COMPUTER;
    constexpr std::string_view device = "/api/auth/devices/";
    if (r.method == "GET" && r.path == "/api/auth/state") {
        replyState(r, res, from, s, state);
    } else if (r.method == "GET" && r.path == "/api/auth/devices") {
        auto doc = MutJsonDoc::object();
        state.login.lists(doc.root(), r.signIn);
        reply(res, doc);
    } else if (needed && r.method == "POST" && r.path == "/api/auth/logout") {
        state.login.endSignIn(r.signIn);
        closeEndedDesktops(state);
        res.set_header("Set-Cookie", LoginStore::cookie(from));
        replyOk(res);
    } else if (r.method == "DELETE" && r.path.starts_with(device)) {
        const bool ended = state.login.endSignIn(login_id_parse(r.path.c_str() + device.size()));
        closeEndedDesktops(state);
        if (ended) replyOk(res);
        else replyError(res, "This device is not signed in.", 404);
    } else if (needed && r.method == "GET" && !r.path.starts_with("/api/")) {
        return openCodeLink(r, res, from, address, state);
    } else {
        return passkeyGate(r, res, address, state) ? Handler::Handled : Handler::Unhandled;
    }
    return Handler::Handled;
}
} // namespace

void replyLoginError(Res& res, int status, std::string_view error, const char* code, bool authRequired, uint32_t retryAfter) {
    auto doc = MutJsonDoc::object();
    doc.root().set("error", error);
    if (code) doc.root().set("code", code);
    if (authRequired) doc.root().set("authRequired", true);
    if (retryAfter) {
        doc.root().set("retryAfter", static_cast<uint64_t>(retryAfter));
        res.set_header("Retry-After", std::to_string(retryAfter));
    }
    reply(res, doc, status);
}

void replyLoginNeeded(Res& res, bool ended) {
    replyLoginError(res, 401, ended ? "You were signed out. Sign in to continue." : "Sign in to continue.",
                    ended ? "login-ended" : nullptr, true);
}

void replyRefused(Res& res, login_result_t reason) {
    switch (reason) {
    case LOGIN_CODE_EXPIRED:
        return replyLoginError(res, 403, "This sign-in code no longer works. Create a new one on the computer.", "login-code-expired");
    case LOGIN_PASSKEY_UNKNOWN:
        return replyLoginError(res, 403, "This passkey is not registered here. It may have been removed.", "passkey-unknown");
    case LOGIN_PASSKEY_OLD_NAME:
        return replyLoginError(res, 403, "This computer was renamed. Sign in with your password, then save a new passkey.",
                               "passkey-old-name");
    case LOGIN_PASSKEY_FAILED:
    case LOGIN_PASSKEY_FULL:
        return replyLoginError(res, 403, "The passkey could not be checked. Try again, or use your password.", "passkey-failed");
    case LOGIN_PASSKEY_EXISTS:
        return replyLoginError(res, 409, "This device already has a passkey for this computer. Use it next time.", "passkey-exists");
    case LOGIN_WRONG:
        // The upstream apps expect 401 here.
        return replyLoginError(res, 401, "That password or code is not right.", "login-wrong", true);
    default: return replyLoginNeeded(res, false);
    }
}

void replySignIn(const Req& r, Res& res, const LoginStore::SignIn& result, HostState& state) {
    switch (result.kind) {
    case LoginStore::SignIn::Wait:
        return replyLoginError(res, 429, "Too many tries. Try again in " + std::to_string(result.seconds) + " seconds.",
                               "login-wait", false, result.seconds);
    case LoginStore::SignIn::Busy:
        return replyLoginError(res, 503, "The computer is busy. Try again in a moment.", "login-busy", false, 2);
    case LoginStore::SignIn::Refused: return replyRefused(res, result.reason);
    default: break;
    }
    // The browser drops its old cookie for the new one, so the old sign-in ends too.
    if (r.signIn) state.login.endSignIn(r.signIn);
    closeEndedDesktops(state);
    res.set_header("Set-Cookie", result.cookie);
    replyOk(res);
}

// "Safari, iPhone", for the device list.
std::string browserName(const Req& r) {
    const std::string agent = r.get_header_value("User-Agent");
    std::string name;
    const auto add = [&](std::initializer_list<std::pair<const char*, const char*>> names) {
        for (const auto& [text, shown] : names) {
            if (agent.find(text) == std::string::npos) continue;
            if (!name.empty()) name += ", ";
            name += shown;
            return;
        }
    };
    add({{"Edg", "Edge"}, {"Firefox", "Firefox"}, {"FxiOS", "Firefox"}, {"CriOS", "Chrome"}, {"Chrome", "Chrome"}, {"Safari", "Safari"}});
    add({{"iPhone", "iPhone"}, {"iPad", "iPad"}, {"Android", "Android"}, {"Windows", "Windows"}, {"Macintosh", "Mac"}, {"Linux", "Linux"}});
    if (!name.empty()) return name;
    // Bytes that are no UTF-8 would make every reply with this name unreadable.
    return agent.empty() ? "Unknown device" : i18n::toUtf8(i18n::toWide(agent));
}

http::Server::HandlerResponse loginGate(Req& r, Res& res, login_from_t from, const std::string& address,
                                        const std::string& origin, HostState& state) {
    const std::string cookie = r.get_header_value("Cookie");
    const auto check = state.login.check(from, r.method, r.path, r.has_header("Cookie") ? cookie.c_str() : nullptr);
    r.computer = from == LOGIN_FROM_COMPUTER;
    r.loginOn = check.state.on;
    r.signIn = check.signIn;
    r.openRoute = r.loginOn && !r.signIn;
    if (r.loginOn) {
        // Cookies with the old access code mean nothing now. A new sign-in replaces this header.
        std::string old;
        for (const char* name : {"tr_direct", "tr_auth"}) {
            if (!readCookie(r, name, old)) continue;
            res.set_header("Set-Cookie", clearedCookie(name));
            break;
        }
    }
    if (refused(res, check)) return Handler::Handled;
    // An update decides what runs on the computer, so while login is on it is for the owner too.
    const bool owners = isForTheOwner(r.path) || (r.loginOn && r.path == "/api/update/install");
    if (r.computer && owners && !state.login.mayManage(callerOf(r, state))) {
        replyError(res, LoginStore::kOtherAccount, 403);
        return Handler::Handled;
    }
    if (r.method != "GET" && (r.path == "/api/auth" || r.path.starts_with("/api/auth/"))) {
        r.openRoute = true;
        if (!originMatches(r.get_header_value("Origin"), origin)) {
            replyError(res, "Open this action from TailRemote.", 403);
            return Handler::Handled;
        }
    }
    if (loginRoute(r, res, from, address, check.state, state) == Handler::Handled) return Handler::Handled;
    if (r.loginOn && from == LOGIN_FROM_DIRECT && r.path == "/api/peers") {
        replyError(res, "Tailnet access required.", 403);
        return Handler::Handled;
    }
    return Handler::Unhandled;
}

void signInWithBody(const Req& r, Res& res, bool isDirect, HostState& state) {
    const auto body = r.body.size() <= kPasswordBody ? parseBody(r.body) : JsonDoc();
    const std::string typed = body.root().str("token");
    if (typed.empty()) return replyError(res, "Enter the password or code.", 400);
    const auto result = isDirect ? state.login.signIn(typed, LOGIN_FROM_DIRECT, directPeerIP(r), browserName(r))
                                 : state.login.signIn(typed, LOGIN_FROM_TAILSCALE, peerIP(r), browserName(r));
    replySignIn(r, res, result, state);
}

void registerLoginRoutes(http::Server& srv, bool isDirect, HostState& state) {
    // A slow body must not outlive its sign-in, and must not get past a login that came on.
    srv.set_after_body_handler([&state](const Req& r, Res& res) {
        if (r.computer || r.openRoute || state.login.isAlive(r.signIn)) return Handler::Unhandled;
        replyLoginNeeded(res, r.signIn != 0);
        return Handler::Handled;
    });
    if (isDirect) return; // registerDirectAuth has /api/auth there
    srv.Post("/api/auth", [&state](const Req& r, Res& res) {
        if (r.loginOn && !r.computer) signInWithBody(r, res, false, state);
        else res.status = 404;
    });
    registerPasskeyRoutes(srv, state);
    // What only the owner may do, on the computer itself.
    srv.Post("/api/login", [&state](const Req& r, Res& res) {
        if (!state.local(r)) return replyError(res, "Local access required.", 403);
        const auto bodyDoc = parseBody(r.body);
        const auto body = bodyDoc.root();
        if (!body.isObject()) return replyError(res, "Expected a JSON object", 400);
        const bool wasOn = state.login.isOn();
        // The access code that was used before login came on must not work again.
        if (wasOn && body.str("action") == "off" && state.replaceAccessCode) state.replaceAccessCode();
        auto done = state.login.perform(body, callerOf(r, state));
        if (!wasOn && state.login.isOn() && state.replaceAccessCode) state.replaceAccessCode();
        closeEndedDesktops(state);
        if (!done.error.empty()) return replyError(res, done.error, done.status);
        if (!done.code.empty()) {
            const std::string end = "/#code=" + done.code;
            auto links = done.body.root().addArr("links");
            DirectConfig direct;
            {
                std::lock_guard lock(state.mutex);
                direct = state.directCfg;
                if (!state.net.authority.empty()) links.push("https://" + state.net.authority + end);
            }
            if (direct.enabled) {
                for (const auto& item : listDirectInterfaces()) links.push(directBaseURL(item.address, direct.port) + end);
            }
        }
        reply(res, done.body);
    });
}

void closeEndedDesktops(HostState& state) {
    std::vector<std::shared_ptr<Session>> ended; // released outside the lock
    std::lock_guard lock(state.mutex);
    for (auto it = state.sessions.begin(); it != state.sessions.end();) {
        if (state.login.isAlive(it->second.signIn)) {
            ++it;
            continue;
        }
        ended.push_back(std::move(it->second.session));
        it = state.sessions.erase(it);
    }
}
} // namespace tv::host_detail
