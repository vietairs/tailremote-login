// The login in the real host, and with its real routes. The host listens on free ports, uses
// temporary folders, and stand-ins for saving Direct Network and for the firewall.
#include "login_test.h"
#include "own_settings.h"
#include "Host.h"

namespace {

std::string offer(const std::string& more = {}) { return R"({"displayID":"test-display","fps":60)" + more + "}"; }

// ---- The real routes ----

void testAnOfferWhoseSignInEndsAsksForASignIn() {
    Host host(true, {}, true);
    std::string cookie;
    const auto ask = [&] {
        auto reply = host.request("POST", "/api/offer", LOGIN_FROM_TAILSCALE, {.cookie = cookie, .body = offer()});
        SAME(openDesktops(host.state), 0, "desktops");
        return reply;
    };
    // During the question whether the other computer is controlled from here.
    int asked = 0;
    host.state.controlledBy = [&](const std::string&, bool) {
        ++asked;
        SAME(openDesktops(host.state), 1, "the offer waits");
        SAME(host.request("POST", "/api/auth/logout", LOGIN_FROM_TAILSCALE, {.cookie = cookie}).status, 200, "logout");
        SAME(openDesktops(host.state), 0, "the logout closes it");
        return false;
    };
    cookie = host.signIn(LOGIN_FROM_TAILSCALE);
    auto reply = ask();
    SAME(asked, 1, "asked");
    SAME(reply.status, 401, "ended");
    SAME(reply.code(), "login-ended", "ended");
    CHECK(reply.json.root().boolean("authRequired"));

    host.state.controlledBy = [](const std::string&, bool) { return false; };
    cookie = host.signIn(LOGIN_FROM_TAILSCALE);
    SAME(ask().status, 400, "no SDP");
    // Before the session is made.
    host.state.available = [&] {
        host.state.login.endSignIn(host.idOf(LOGIN_FROM_TAILSCALE, cookie));
        return std::vector<Display>{testDisplay()};
    };
    reply = ask();
    SAME(reply.status, 401, "ended");
    SAME(reply.code(), "login-ended", "ended");
}

// Other computers find this one, and do not sign in for that.
void testOtherComputersReachTheirRoutesWithoutASignIn() {
    Host host(true, {}, true);
    const auto device = host.get("/api/device", LOGIN_FROM_TAILSCALE);
    SAME(device.status, 200, "device");
    SAME(device.json.root().str("service"), "tailremote", "device");
    SAME(device.json.root().boolean("viewing", true), false, "device");
    for (const char* method : {"GET", "POST"}) {
        const auto control = host.request(method, "/api/control-state", LOGIN_FROM_TAILSCALE, {.body = "{}"});
        SAME(control.status, 200, method);
        SAME(control.body, R"({"viewing":false})", method);
    }
    // The route itself refuses this address. A good one would send a packet into the network.
    const auto wake = host.request("POST", "/api/wake", LOGIN_FROM_TAILSCALE, {.body = R"({"mac":"x"})"});
    SAME(wake.status, 400, "wake");
    CHECK(wake.json.root().str("error").starts_with("Invalid MAC address."));
    // Nothing else is open.
    for (const char* path : {"/api/status", "/api/clipboard", "/api/displays"}) SAME(host.get(path, LOGIN_FROM_TAILSCALE).status, 401, path);
}

// The list of computers can start a new search, and a running desktop can change its size limit.
void testSearchAndSizeLimitNeedASignIn() {
    Host host(true, {}, true);
    const std::string stream = "/api/sessions/a1/stream", size = R"({"updateMaxSize":true,"maxWidth":10,"maxHeight":10})";
    const auto cookie = host.signIn(LOGIN_FROM_TAILSCALE), direct = host.signIn(LOGIN_FROM_DIRECT);
    openDesktop(host.state, "a1", host.idOf(LOGIN_FROM_TAILSCALE, cookie), false, true);
    for (const char* path : {"/api/peers", "/api/peers?refresh=1"}) {
        SAME(host.get(path, LOGIN_FROM_TAILSCALE).status, 401, path);
        SAME(host.get(path, LOGIN_FROM_DIRECT).status, 401, path);
        SAME(host.get(path, LOGIN_FROM_DIRECT, direct).status, 403, path);
        auto list = host.get(path, LOGIN_FROM_TAILSCALE, cookie);
        SAME(list.status, 200, path);
        SAME(list.headers["x-discovery-complete"], "1", path);
        SAME(host.request("GET", path, LOGIN_FROM_TAILSCALE, {.cookie = cookie, .more = {"Tailscale-Funnel-Request: ?1"}}).status, 403, "Funnel");
    }
    SAME(host.request("POST", stream, LOGIN_FROM_TAILSCALE, {.body = size}).status, 401, "size limit");
    const auto wrong = host.request("POST", stream, LOGIN_FROM_TAILSCALE, {.cookie = cookie, .body = size});
    SAME(wrong.status, 400, "size limit");
    SAME(wrong.json.root().str("error"), "Invalid capture size", "size limit");
    SAME(host.request("POST", "/api/auth/logout", LOGIN_FROM_TAILSCALE, {.cookie = cookie}).status, 200, "logout");
    SAME(openDesktops(host.state), 0, "desktops");
}

void testThePageHoldsTheStatusOnlyAfterASignIn() {
    Host on(true, {}, true), off(false, {}, true);
    const auto hasStatus = [](const Reply& page) {
        SAME(page.status, 200, "page");
        CHECK(page.body.find("<!doctype html>") != std::string::npos);
        return page.body.find("__trInitialStatus") != std::string::npos;
    };
    for (const auto from : {LOGIN_FROM_TAILSCALE, LOGIN_FROM_DIRECT}) {
        for (const char* path : {"/", "/index.html", "/display/test-display"}) {
            for (const std::string cookie : {"", "tr_session=x; __Host-tr_session=x"}) CHECK(!hasStatus(on.get(path, from, cookie)));
        }
        CHECK(hasStatus(on.get("/", from, on.signIn(from))));
    }
    CHECK(hasStatus(off.get("/", LOGIN_FROM_TAILSCALE)));
    CHECK(!hasStatus(off.get("/", LOGIN_FROM_DIRECT)));
}

// ---- The real host ----

struct RunningHost {
    TempFolder folder;
    HostTestOptions options;
    std::atomic_bool quitting{false};
    std::atomic<int> port{0}, asked{0};
    HostState* state = nullptr;
    std::mutex mutex;
    std::vector<DirectConfig> saved;
    std::thread thread;

    RunningHost() {
        options.webDirOverride = makeWebFolder(folder);
        options.transferDirectory = folder.path;
        options.localKeyPath = folder.file(L"local.key");
        options.loginDirectory = folder.file(L"login");
        options.saveDirect = [this](const DirectConfig& config) {
            std::lock_guard lock(mutex);
            saved.push_back(config);
            return true;
        };
        // As in a process without administrator rights, if nobody answers the prompt.
        options.syncFirewall = [this](uint16_t) {
            ++asked;
            return false;
        };
        options.ready = [this](HostState& running) {
            prepare(running.login);
            state = &running;
        };
        options.listening = [this](int value) { port = value; };
        thread = std::thread([this] {
            std::string error;
            if (!serve(true, quitting, nullptr, nullptr, &options, &error)) std::fprintf(stderr, "%s\n", error.c_str());
            CHECK(error.empty());
            if (!error.empty()) port = -1;
        });
        while (!port) Sleep(10);
    }
    ~RunningHost() {
        quitting = true;
        thread.join();
    }
    DirectConfig config() {
        std::lock_guard lock(mutex);
        return saved.empty() ? DirectConfig{} : saved.back();
    }
    size_t saves() {
        std::lock_guard lock(mutex);
        return saved.size();
    }
    Reply post(const std::string& path, const std::string& body) {
        const std::string host = "127.0.0.1:" + std::to_string(port);
        Client client(port);
        client.write("POST " + path + " HTTP/1.1\r\nHost: " + host + "\r\nOrigin: http://" + host + "\r\nConnection: close\r\n" +
                     settings::kLocalKeyHeader + ": " + state->localKey + "\r\nContent-Length: " + std::to_string(body.size()) +
                     "\r\n\r\n" + body);
        return client.response();
    }
};

int freePort() {
    http::Server server;
    int port;
    do port = server.bind_to_any_port("127.0.0.1"); while (port > 0 && !isValidDirectPort(port));
    return port;
}

// A new firewall rule can ask at the screen, so the login must work without one.
void testANewAccessCodeLeavesTheFirewallAlone() {
    RunningHost host;
    const std::string port = std::to_string(freePort());
    const auto turn = [&](const std::string& body, const std::string& what) {
        const auto before = host.config();
        const size_t saves = host.saves();
        const int asked = host.asked;
        SAME(host.post("/api/login", body).status, 200, what);
        const auto after = host.config();
        SAME(host.asked, asked, what + ", firewall");
        SAME(host.saves(), saves + 1, what + ", saved");
        CHECK(isShortDirectToken(after.token) && after.token != before.token);
        SAME(after.enabled, before.enabled, what);
        SAME(after.port, before.port, what);
        std::lock_guard lock(host.state->mutex);
        SAME(host.state->directCfg.token, after.token, what);
    };
    // Without an access code there is nothing to replace.
    SAME(host.post("/api/login", passwordBody()).status, 200, "set");
    SAME(host.post("/api/login", R"({"action":"off"})").status, 200, "off");
    SAME(host.saves(), 0, "never used");

    // The rule could not be made, but Direct Network is on.
    SAME(host.post("/api/direct", R"({"enabled":true,"port":)" + port + "}").status, 500, "Direct Network on");
    SAME(host.asked, 1, "firewall");
    for (const bool enabled : {true, false}) {
        if (!enabled) host.post("/api/direct", R"({"enabled":false})");
        SAME(host.config().enabled, enabled, "Direct Network");
        turn(R"({"action":"on"})", "on");
        {
            Client client(std::atoi(port.c_str()));
            client.write("GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nConnection: close\r\n\r\n");
            SAME(client.response().status, enabled ? 401 : 0, "the listener stays as it is");
        }
        turn(R"({"action":"off"})", "off");
        turn(passwordBody(), "set-password");
        turn(R"({"action":"off"})", "off");
    }
    SAME(host.asked, 2, "firewall");
}

// The loop of the host closes what no route closed. Login must do it within two seconds.
void testTheHostClosesDesktopsOfEndedSignIns() {
    RunningHost host;
    SAME(host.post("/api/login", passwordBody()).status, 200, "set");
    auto& login = host.state->login;
    const auto one = login.signIn(kPassword, LOGIN_FROM_DIRECT, "a", "Test").id;
    const auto two = login.signIn(kPassword, LOGIN_FROM_TAILSCALE, "b", "Test").id;
    openDesktop(*host.state, "one", one, true, true);
    openDesktop(*host.state, "two", two, false, true);
    Sleep(1200);
    SAME(openDesktops(*host.state), 2, "desktops");
    CHECK(login.endSignIn(one));
    const ULONGLONG begin = GetTickCount64();
    while (openDesktops(*host.state) == 2 && GetTickCount64() - begin < 5000) Sleep(10);
    CHECK(GetTickCount64() - begin < 2000);
    std::lock_guard lock(host.state->mutex);
    CHECK(host.state->sessions.size() == 1 && host.state->sessions.contains("two"));
}

} // namespace

int main() {
    const OwnSettings ownSettings;
    testAnOfferWhoseSignInEndsAsksForASignIn();
    testOtherComputersReachTheirRoutesWithoutASignIn();
    testSearchAndSizeLimitNeedASignIn();
    testThePageHoldsTheStatusOnlyAfterASignIn();
    testANewAccessCodeLeavesTheFirewallAlone();
    testTheHostClosesDesktopsOfEndedSignIns();
    CHECK(ownSettings.wasUsed()); // the status of a host has the number of the computer
    CHECK(ownSettings.realFileIsUntouched());
    return finishTests("test_login_host");
}
