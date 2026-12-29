#pragma once
#include "DirectNetwork.h"
#include "LoginStore.h"
#include "rtc/Session.h"
#include "Tailnet.h"
#include "transfer/Transfer.h"
#include "updater/Updater.h"
#include "TailHTTP.h"
#include "SmallContainers.h"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace tv::host_detail {
using Req = http::Request;
using Res = http::Response;
// Tells the login once that a desktop is gone, however it was closed.
struct DesktopLease {
    LoginStore& login;
    uint64_t signIn;
    ~DesktopLease() { login.desktopClosed(signIn); }
};
struct Active {
    std::string owner, clientId;
    std::vector<std::string> hostIPs;
    bool direct = false;
    std::shared_ptr<Session> session;
    uint64_t signIn = 0;
    std::shared_ptr<DesktopLease> open;
};
using SessionMap = tv::FlatMap<std::string, Active>;
struct AuthFailures {
    tv::FlatMap<std::string, std::vector<std::chrono::steady_clock::time_point>> byPeer;
    void clear() {
        byPeer.clear();
    }
};
struct HostState {
    bool test = false;
    bool physicalModes = false;
    int port = 0;
    std::string localHost;
    std::string localKey;
    std::wstring web;
    std::mutex mutex;
    LoginStore login; // `mutex` may be held while calling it, never the other way round
    std::function<void()> replaceAccessCode;
    std::mutex displayModeMutex;
    Tailnet net;
    PeerCache peerCache;
    DirectConfig directCfg;
    std::string directError;
    std::string lastSessionError;
    std::string lastSessionErrorCode;
    uint64_t lastSessionErrorAtMs = 0;
    std::string lastVddInstallError;
    AuthFailures authFailures;
    Rtc rtc;
    Transfer transfer;
    updater::RemoteManager updaterMgr;
    SessionMap sessions;
    bool restorePending = false;
    std::optional<std::chrono::steady_clock::time_point> idleSince;
    std::function<bool(const Req&)> local;
    std::function<bool(int, int)> tailscaleProxyVerifier;
    std::function<Account(int, int)> accountOfCaller; // tests replace it
    std::function<bool(const std::string&, bool)> controlledBy = reverseActive; // tests replace it
    std::function<std::vector<Display>()> available;

    explicit HostState(std::wstring transferDir = {}) : transfer(std::move(transferDir)) {}
};
struct PeerNetworkInfo {
    std::string peerId;
    std::string networkPath;
};
inline PeerNetworkInfo lookupPeerNetworkInfo(const std::vector<TailnetPeer>& peers, std::string_view owner) {
    PeerNetworkInfo out;
    for (const auto& peer : peers) {
        for (const auto& ip : peer.ips) {
            if (ip == owner) {
                out.peerId = peer.id;
                out.networkPath = peer.networkPathValue();
                return out;
            }
        }
    }
    return out;
}
inline void recordSessionDiagLocked(HostState& state, const SessionDiag& d) {
    if (!d.error.empty()) {
        state.lastSessionError = d.error;
        state.lastSessionErrorCode = d.errorCode;
        state.lastSessionErrorAtMs = GetTickCount64();
    } else if (d.connectedAtMs > state.lastSessionErrorAtMs) {
        state.lastSessionError.clear();
        state.lastSessionErrorCode.clear();
    }
}
void reply(Res& res, const MutJsonDoc& body, int status = 200);
void replyEmpty(Res& res, int status = 200);
void replyError(Res& res, std::string_view msg, int status = 400);
void writeUpdateStatus(MutJsonVal out, const updater::RemoteSnapshot& s);
JsonDoc parseBody(const std::string& text);
std::string peerIP(const Req& req);
std::string directPeerIP(const Req& req);
bool isDirectCookieValid(const Req& req, const std::string& token);
// Whether the old cookie is valid. A wrong one counts as a failed attempt, as on every route.
bool hasValidDirectCookie(const Req& req, HostState& state);
bool readCookie(const Req& req, std::string_view name, std::string& out);
std::string clearedCookie(const char* name);
bool originMatches(const std::string& actual, const std::string& expected);
// The page after a link with a valid code: the page itself, or a redirect for other paths.
http::Server::HandlerResponse openLinkedPage(const Req& req, Res& res, std::string cookie);
void redirect(Res& res, std::string location);

// The login gate and the login routes without a body, on both listeners. Call it after the
// network checks and before any route. Unhandled means that the request goes on.
http::Server::HandlerResponse loginGate(Req& req, Res& res, login_from_t from, const std::string& address,
                                        const std::string& origin, HostState& state);
// The login routes with a body.
void registerLoginRoutes(http::Server& srv, bool isDirect, HostState& state);
void registerPasskeyRoutes(http::Server& srv, HostState& state);
bool passkeyGate(const Req& req, Res& res, const std::string& address, HostState& state);
void signInWithBody(const Req& req, Res& res, bool isDirect, HostState& state);
void replyLoginError(Res& res, int status, std::string_view error, const char* code = nullptr, bool authRequired = false,
                     uint32_t retryAfter = 0);
void replyLoginNeeded(Res& res, bool ended);
void replyRefused(Res& res, login_result_t reason);
void replySignIn(const Req& req, Res& res, const LoginStore::SignIn& result, HostState& state);
std::string browserName(const Req& req);
// Closes every desktop whose sign-in has ended. Each route that ends one calls this before it
// replies, because the loop of the host can be busy with Tailscale for many seconds.
void closeEndedDesktops(HostState& state);
void registerTailnetAuth(http::Server& server, HostState& state);
void registerDirectAuth(http::Server& srv, HostState& state);
void expireAuthFailures(HostState& state);
void registerSessionRoutes(http::Server& srv, bool isDirect, HostState& state);
void registerCommonRoutes(http::Server& srv, bool isDirect, HostState& state);
void registerPeersRoute(http::Server& server, HostState& state, std::function<void()> onLocalRequest = {});
} // namespace tv::host_detail
