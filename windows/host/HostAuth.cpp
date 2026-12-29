#include <winsock2.h>
#include "HostInternal.h"
#include "ProcessOwner.h"
#include <algorithm>
#include <cctype>
#include <vector>

namespace tv::host_detail {
using Clock = std::chrono::steady_clock;

static std::string trim(std::string s) {
    auto start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return {};
    return s.substr(start, s.find_last_not_of(" \t\r\n") - start + 1);
}
static std::string toLowerCopy(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}
std::string peerIP(const Req& req) {
    auto chain = req.get_header_value("X-Forwarded-For");
    auto pos = chain.find_last_of(',');
    if (pos != std::string::npos) chain.erase(0, pos + 1);
    return trim(chain);
}
std::string directPeerIP(const Req& req) {
    return req.remote_addr.empty() ? "unknown" : req.remote_addr;
}
bool readCookie(const Req& req, std::string_view name, std::string& out) {
    if (!req.has_header("Cookie")) return false;
    std::string header = req.get_header_value("Cookie");
    size_t pos = 0;
    while (pos <= header.size()) {
        size_t semi = header.find(';', pos);
        std::string part = trim(header.substr(pos, semi == std::string::npos ? std::string::npos : semi - pos));
        auto eq = part.find('=');
        if (eq != std::string::npos && std::string_view(part).substr(0, eq) == name) {
            out = part.substr(eq + 1);
            return true;
        }
        if (semi == std::string::npos) break;
        pos = semi + 1;
    }
    return false;
}
bool isDirectCookieValid(const Req& req, const std::string& token) {
    if (token.empty()) return false;
    std::string val;
    return readCookie(req, "tr_direct", val) && constantTimeEqual(val, token);
}

namespace {
void replyAuthError(Res& res, std::string_view msg, int status, int retryAfter = 0) {
    if (retryAfter > 0) res.set_header("Retry-After", std::to_string(retryAfter));
    auto doc = MutJsonDoc::object();
    doc.root().set("error", msg).set("authRequired", true);
    reply(res, doc, status);
}
constexpr size_t kMaxTrackedAuthPeers = 256;

int rateLimitRetryAfterLocked(AuthFailures& authFailures, const std::string& peer, Clock::time_point now) {
    constexpr auto kWindow = std::chrono::seconds(60);
    auto it = authFailures.byPeer.find(peer);
    if (it == authFailures.byPeer.end()) return 0;
    std::erase_if(it->second, [&](const auto& t) { return now - t >= kWindow; });
    if (it->second.empty()) {
        authFailures.byPeer.erase(it);
        return 0;
    }
    if (it->second.size() < 5) return 0;

    const auto oldest = it->second.front();
    auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(now - oldest).count();
    long long remSec = (60000 - elapsedMs + 999) / 1000;
    if (remSec < 1) remSec = 1;
    if (remSec > 60) remSec = 60;
    return static_cast<int>(remSec);
}
void recordAuthFailureLocked(AuthFailures& authFailures, const std::string& peer, Clock::time_point now) {
    constexpr auto kWindow = std::chrono::seconds(60);
    auto it = authFailures.byPeer.find(peer);
    if (it == authFailures.byPeer.end() && authFailures.byPeer.size() >= kMaxTrackedAuthPeers) {
        for (auto cur = authFailures.byPeer.begin(); cur != authFailures.byPeer.end();) {
            std::erase_if(cur->second, [&](const auto& t) { return now - t >= kWindow; });
            if (cur->second.empty()) cur = authFailures.byPeer.erase(cur);
            else ++cur;
        }
        if (authFailures.byPeer.size() >= kMaxTrackedAuthPeers) {
            auto oldestIt = authFailures.byPeer.begin();
            for (auto cur = authFailures.byPeer.begin(); cur != authFailures.byPeer.end(); ++cur) {
                if (cur->second.back() < oldestIt->second.back()) {
                    oldestIt = cur;
                }
            }
            authFailures.byPeer.erase(oldestIt);
        }
    }
    auto& list = authFailures.byPeer[peer];
    std::erase_if(list, [&](const auto& t) { return now - t >= kWindow; });
    list.push_back(now);
}
void clearAuthFailuresLocked(AuthFailures& authFailures, const std::string& peer) {
    authFailures.byPeer.erase(peer);
}
std::string makeDirectCookie(const std::string& token, bool secure) {
    std::string c = "tr_direct=" + token + "; HttpOnly; SameSite=Lax; Path=/; Max-Age=31536000";
    if (secure) c += "; Secure";
    return c;
}
bool checkBodyLimit(const Req& r, Res& res) {
    if (r.method == "GET" || r.method == "HEAD" || r.path == "/api/files/upload") return true;
    if (r.has_header("Transfer-Encoding") && !trim(r.get_header_value("Transfer-Encoding")).empty()) {
        replyError(res, "Chunked transfer encoding is not supported on this endpoint", 411);
        return false;
    }
    const size_t limit = r.path == "/api/clipboard" ? (4 * 1024 * 1024) : (512 * 1024);
    if (r.contentLength > limit) {
        replyError(res, "Request body too large", 413);
        return false;
    }
    return true;
}

enum class DirectAuthResult { Wrong, Ok, RateLimited };

DirectAuthResult attemptDirectTokenAuth(std::mutex& mutex, const DirectConfig& directCfg,
                                        AuthFailures& authFailures, const std::string& peer,
                                        const std::string& candidate, int& retryAfterOut,
                                        std::string& matchedTokenOut) {
    const auto now = Clock::now();
    std::lock_guard lock(mutex);
    retryAfterOut = rateLimitRetryAfterLocked(authFailures, peer, now);
    if (retryAfterOut > 0) return DirectAuthResult::RateLimited;
    if (directTokenMatches(candidate, directCfg.token)) {
        clearAuthFailuresLocked(authFailures, peer);
        matchedTokenOut = directCfg.token;
        return DirectAuthResult::Ok;
    }
    recordAuthFailureLocked(authFailures, peer, now);
    return DirectAuthResult::Wrong;
}
} // namespace

bool originMatches(const std::string& actual, const std::string& expected) {
    return !actual.empty() && toLowerCopy(actual) == toLowerCopy(expected);
}
std::string clearedCookie(const char* name) {
    return std::string(name) + "=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0";
}
bool hasValidDirectCookie(const Req& r, HostState& state) {
    std::string value;
    if (!readCookie(r, "tr_direct", value)) return false;
    const std::string peer = directPeerIP(r);
    const auto now = Clock::now();
    std::lock_guard lock(state.mutex);
    if (rateLimitRetryAfterLocked(state.authFailures, peer, now) > 0) return false;
    if (!state.directCfg.token.empty() && constantTimeEqual(value, state.directCfg.token)) return true;
    recordAuthFailureLocked(state.authFailures, peer, now);
    return false;
}
void redirect(Res& res, std::string location) {
    res.status = 302;
    res.set_header("Location", std::move(location));
    res.set_header("Cache-Control", "no-store");
    res.set_header("X-Frame-Options", "DENY");
    res.set_content("", "text/plain");
}
http::Server::HandlerResponse openLinkedPage(const Req& r, Res& res, std::string cookie) {
    res.set_header("Set-Cookie", std::move(cookie));
    if (r.path == "/" || r.path == "/index.html" || r.path.starts_with("/display/")) {
        res.set_header("Cache-Control", "no-store");
        res.set_header("Referrer-Policy", "no-referrer");
        return http::Server::HandlerResponse::Unhandled;
    }
    std::string safeLoc = "/";
    if (r.path.size() > 1 && r.path.starts_with("/") && !r.path.starts_with("//") &&
        r.path.find('\\') == std::string::npos) {
        safeLoc = r.path;
    }
    redirect(res, std::move(safeLoc));
    return http::Server::HandlerResponse::Handled;
}

void registerTailnetAuth(http::Server& server, HostState& state) {
    server.set_pre_routing_handler([&state](Req& r, Res& res) {
        bool hostLocal = state.local(r);
        auto host = r.get_header_value("Host");
        bool allowed = hostLocal;
        if (!allowed && !state.test && !r.has_header("Tailscale-Funnel-Request")) {
            const bool proxyOk = state.tailscaleProxyVerifier
                ? state.tailscaleProxyVerifier(r.remote_port, state.port)
                : isSystemProcess(connectedProcess(r.remote_port, state.port), L"Tailscale", L"tailscaled.exe");
            if (proxyOk) {
                std::lock_guard lock(state.mutex);
                if (host == state.net.authority && !host.empty()) {
                    auto ip = peerIP(r);
                    if (!ip.empty()) {
                        if (std::find(state.net.selfIps.begin(), state.net.selfIps.end(), ip) != state.net.selfIps.end()) {
                            allowed = true;
                        } else {
                            for (const auto& p : state.net.peers)
                                if (std::find(p.ips.begin(), p.ips.end(), ip) != p.ips.end()) {allowed = true; break;}
                        }
                    }
                }
            }
        }
        if (!allowed || r.has_header("Tailscale-Funnel-Request") ||
            (r.method != "GET" && r.method != "HEAD" && r.get_header_value("Origin") != (hostLocal ? "http://" : "https://") + host)) {
            replyError(res, "Private same-origin connection required", 403);
            return http::Server::HandlerResponse::Handled;
        }
        if (!checkBodyLimit(r, res)) {
            return http::Server::HandlerResponse::Handled;
        }
        return loginGate(r, res, hostLocal ? LOGIN_FROM_COMPUTER : LOGIN_FROM_TAILSCALE, hostLocal ? "" : peerIP(r),
                         (hostLocal ? "http://" : "https://") + host, state);
    });
}

void registerDirectAuth(http::Server& srv, HostState& state) {
    auto& mutex = state.mutex;
    auto& directCfg = state.directCfg;
    auto& authFailures = state.authFailures;
    srv.set_pre_routing_handler([&](Req& r, Res& res) {
        DirectConfig cfgCopy;
        {
            std::lock_guard lock(mutex);
            cfgCopy = directCfg;
        }
        if (!cfgCopy.enabled || cfgCopy.token.empty()) {
            replyError(res, "Direct Network is disabled.", 403);
            return http::Server::HandlerResponse::Handled;
        }
        auto host = r.get_header_value("Host");
        if (r.has_header("Tailscale-Funnel-Request") || host.empty()) {
            replyError(res, "Direct connection required.", 403);
            return http::Server::HandlerResponse::Handled;
        }
        const bool isHTTPS = false;
        const std::string origin = "http://" + host;
        const std::string peer = directPeerIP(r);

        if (loginGate(r, res, LOGIN_FROM_DIRECT, peer, origin, state) == http::Server::HandlerResponse::Handled) {
            return http::Server::HandlerResponse::Handled;
        }
        if (r.loginOn) {
            if (r.path.starts_with("/api/") && r.method != "GET" && r.method != "HEAD") {
                if (!originMatches(r.get_header_value("Origin"), origin)) {
                    replyError(res, "Open this action from TailRemote.", 403);
                    return http::Server::HandlerResponse::Handled;
                }
                if (!checkBodyLimit(r, res)) return http::Server::HandlerResponse::Handled;
            }
            return http::Server::HandlerResponse::Unhandled;
        }

        if (r.method == "GET" && (r.path.starts_with("/T/") || r.path.starts_with("/t/"))) {
            const std::string pathToken = r.path.substr(3);
            if (!pathToken.empty() && pathToken.find('/') == std::string::npos) {
                int retryAfter = 0;
                std::string matchedToken;
                const auto outcome =
                    attemptDirectTokenAuth(mutex, directCfg, authFailures, peer, pathToken, retryAfter, matchedToken);
                if (outcome == DirectAuthResult::RateLimited) {
                    replyAuthError(res, "Too many failed attempts. Try again in a minute.", 429, retryAfter);
                    return http::Server::HandlerResponse::Handled;
                }
                redirect(res, "/");
                if (outcome == DirectAuthResult::Ok) {
                    res.set_header("Referrer-Policy", "no-referrer");
                    res.set_header("Set-Cookie", makeDirectCookie(matchedToken, isHTTPS));
                }
                return http::Server::HandlerResponse::Handled;
            }
        }

        if (r.method == "GET" && !r.path.starts_with("/api/") && r.has_param("token")) {
            int retryAfter = 0;
            std::string matchedToken;
            const auto outcome = attemptDirectTokenAuth(mutex, directCfg, authFailures, peer,
                                                        r.get_param_value("token"), retryAfter, matchedToken);
            if (outcome == DirectAuthResult::RateLimited) {
                replyAuthError(res, "Too many failed attempts. Try again in a minute.", 429, retryAfter);
                return http::Server::HandlerResponse::Handled;
            }
            if (outcome == DirectAuthResult::Ok) return openLinkedPage(r, res, makeDirectCookie(matchedToken, isHTTPS));
        }

        if (r.path == "/api/auth" && r.method == "POST") {
            if (!originMatches(r.get_header_value("Origin"), origin)) {
                replyError(res, "Open this action from TailRemote.", 403);
                return http::Server::HandlerResponse::Handled;
            }
            if (!checkBodyLimit(r, res)) {
                return http::Server::HandlerResponse::Handled;
            }
            return http::Server::HandlerResponse::Unhandled;
        }

        if (r.path == "/api/direct" || r.path == "/api/settings" || r.path == "/api/peers") {
            replyError(res, "Local access required.", 403);
            return http::Server::HandlerResponse::Handled;
        }

        bool cookieAuth = false;
        std::string cookieVal;
        if (readCookie(r, "tr_direct", cookieVal)) {
            const auto now = Clock::now();
            int retryAfter = 0;
            bool invalidCookie = false;
            {
                std::lock_guard lock(mutex);
                retryAfter = rateLimitRetryAfterLocked(authFailures, peer, now);
                if (retryAfter == 0) {
                    if (!directCfg.token.empty() && constantTimeEqual(cookieVal, directCfg.token)) {
                        cookieAuth = true;
                    } else {
                        invalidCookie = true;
                        recordAuthFailureLocked(authFailures, peer, now);
                        retryAfter = rateLimitRetryAfterLocked(authFailures, peer, now);
                    }
                }
            }
            if (invalidCookie) {
                res.set_header("Set-Cookie", clearedCookie("tr_direct"));
            }
            if (retryAfter > 0) {
                replyAuthError(res, "Too many failed attempts. Try again in a minute.", 429, retryAfter);
                return http::Server::HandlerResponse::Handled;
            }
        }

        if (r.path.starts_with("/api/")) {
            if (!cookieAuth) {
                replyAuthError(res, "Authentication required.", 401);
                return http::Server::HandlerResponse::Handled;
            }
            if (r.method != "GET" && r.method != "HEAD") {
                if (!originMatches(r.get_header_value("Origin"), origin)) {
                    replyError(res, "Open this action from TailRemote.", 403);
                    return http::Server::HandlerResponse::Handled;
                }
                if (!checkBodyLimit(r, res)) {
                    return http::Server::HandlerResponse::Handled;
                }
            }
        }
        return http::Server::HandlerResponse::Unhandled;
    });

    srv.Post("/api/auth", [&](const Req& r, Res& res) {
        if (r.loginOn) return signInWithBody(r, res, true, state);
        const std::string peer = directPeerIP(r);
        auto bodyDoc = JsonDoc::parse(r.body);
        auto body = bodyDoc.root();
        const bool validBody = body.isObject() && body["token"].isString();
        if (!validBody) {
            int retryAfter = 0;
            {
                std::lock_guard lock(mutex);
                retryAfter = rateLimitRetryAfterLocked(authFailures, peer, Clock::now());
            }
            if (retryAfter > 0) {
                replyAuthError(res, "Too many failed attempts. Try again in a minute.", 429, retryAfter);
                return;
            }
            replyAuthError(res, "Enter the passcode to connect.", 400);
            return;
        }
        int retryAfter = 0;
        std::string matchedToken;
        const auto outcome = attemptDirectTokenAuth(mutex, directCfg, authFailures, peer, trim(body.str("token")),
                                                    retryAfter, matchedToken);
        if (outcome == DirectAuthResult::RateLimited) {
            replyAuthError(res, "Too many failed attempts. Try again in a minute.", 429, retryAfter);
            return;
        }
        if (outcome == DirectAuthResult::Wrong) {
            replyAuthError(res, "Incorrect passcode.", 401);
            return;
        }
        res.set_header("Set-Cookie", makeDirectCookie(matchedToken, false));
        auto okDoc = MutJsonDoc::object();
        okDoc.root().set("ok", true);
        reply(res, okDoc, 200);
    });
}

void expireAuthFailures(HostState& state) {
    const auto now = Clock::now();
    std::lock_guard lock(state.mutex);
    for (auto it = state.authFailures.byPeer.begin(); it != state.authFailures.byPeer.end();) {
        std::erase_if(it->second, [&](const auto& t) { return now - t >= std::chrono::seconds(60); });
        if (it->second.empty()) it = state.authFailures.byPeer.erase(it);
        else ++it;
    }
}
} // namespace tv::host_detail
