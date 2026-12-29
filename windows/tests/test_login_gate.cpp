#include "login_test.h"
#include "own_settings.h"
#include "login_vectors.h"
#include <mutex>

namespace {

constexpr login_from_t kBoth[] = {LOGIN_FROM_TAILSCALE, LOGIN_FROM_DIRECT};

std::unique_ptr<Host> damagedHost() {
    auto host = std::make_unique<Host>();
    DeleteFileW(LoginStore::loginPath(host->folder.path).c_str());
    host->state.login.open(host->folder.path);
    return host;
}

void testEveryRouteOnBothListeners() {
    Host on, off(false);
    const auto damaged = damagedHost();
    const uint64_t time = gClock;
    int checked = 0;
    const auto row = [&](const std::string& method, const std::string& path, const std::string& source, const std::string& login,
                         const std::string& signIn, const std::string& expected) {
        const auto from = source == "computer" ? LOGIN_FROM_COMPUTER : source == "direct" ? LOGIN_FROM_DIRECT : LOGIN_FROM_TAILSCALE;
        const auto other = from == LOGIN_FROM_DIRECT ? LOGIN_FROM_TAILSCALE : LOGIN_FROM_DIRECT;
        Host& host = login == "on" ? on : login == "off" ? off : *damaged;
        const std::string name = from == LOGIN_FROM_DIRECT ? "tr_session=" : "__Host-tr_session=";
        const auto value = [&](login_from_t listener) {
            const auto result = host.state.login.signIn(kPassword, listener, "a", "Test");
            CHECK(result.kind == LoginStore::SignIn::Ok);
            const auto start = result.cookie.find('=') + 1;
            return result.cookie.substr(start, result.cookie.find(';') - start);
        };
        Request r;
        if (signIn == "old") {
            gClock = time - 1000;
            r.cookie = name + value(from);
            gClock = time;
        } else if (signIn == "recent") {
            r.cookie = name + value(from);
        } else if (signIn == "other") {
            r.cookie = name + value(other);
        } else if (signIn == "ended") {
            r.cookie = name + std::string(43, 'A');
        }
        // Without login, Direct Network still asks for its access code.
        if (login == "off" && from == LOGIN_FROM_DIRECT) r.cookie = "tr_direct=" + kAccessCode;
        const auto reply = host.request(method, path, from, r);
        const std::string label = method + " " + path + " from " + source + ", login " + login + ", sign-in " + signIn;
        const std::string code = reply.code(), error = reply.json.root().str("error");
        std::string answer = "allow";
        if (reply.status == 401) answer = "need-sign-in";
        else if (reply.status == 403 && code == "login-recent") answer = "need-recent";
        else if (reply.status == 403 && error == "Local access required.") answer = "host-only";
        else if (reply.status == 403 && code == "tailscale-only" && error == "Tailnet access required.") answer = "tailscale-only";
        else if (reply.status == 503 && (code == "login-damaged" || method == "HEAD")) answer = "damaged";
        // Without login, Direct Network has its own list of routes that only the computer may use.
        const bool closed = login == "off" && from == LOGIN_FROM_DIRECT &&
            (path == "/api/peers" || path == "/api/settings" || path == "/api/direct");
        SAME(answer, closed ? "host-only" : expected, label);
        if (reply.status == 401 && method != "HEAD") {
            SAME(reply.json.root().boolean("authRequired"), true, label);
            SAME(code, signIn == "ended" || signIn == "other" ? "login-ended" : "", label);
        }
        ++checked;
    };
    // An HTTP request cannot have a path without "/" in front.
    for (const auto& r : ROUTE_ROWS)
        if (r.path[0] == '/') row(r.method, r.path, r.from, r.login, r.signIn, r.expect);
    row("GET", "/%61pi/status", "tailscale", "on", "none", "need-sign-in");
    row("GET", "/api%2Fstatus", "direct", "on", "none", "need-sign-in");
    // The server itself refuses a path with a NUL.
    SAME(on.get("/api/device%00", LOGIN_FROM_TAILSCALE).status, 400, "NUL");
    CHECK(checked > 600);
}

void testLoginActionsNeedTheLocalKey() {
    Host host(false);
    for (const bool on : {false, true}) {
        if (on) SAME(host.act(passwordBody()).status, 200, "set");
        for (const auto from : kBoth) {
            for (const auto& body : {passwordBody("reset", "stolen password 1"), std::string(R"({"action":"off"})")})
                SAME(host.request("POST", "/api/login", from, {.cookie = "tr_direct=" + kAccessCode, .body = body}).status, 403, "remote");
        }
        SAME(host.state.login.isOn(), on, "unchanged");
    }
    SAME(host.request("POST", "/api/login", LOGIN_FROM_COMPUTER, {.origin = "http://evil.example", .body = R"({"action":"off"})"}).status,
         403, "origin");
    CHECK(host.state.login.isOn());
}

void testCookiesAndOrigins() {
    Host host;
    const auto tailscale = host.signIn(LOGIN_FROM_TAILSCALE), direct = host.signIn(LOGIN_FROM_DIRECT);
    CHECK(tailscale.starts_with("__Host-tr_session="));
    CHECK(direct.starts_with("tr_session="));
    SAME(host.get("/api/status", LOGIN_FROM_TAILSCALE, tailscale).status, 200, "own");
    SAME(host.get("/api/status", LOGIN_FROM_DIRECT, direct).status, 200, "own");
    SAME(host.get("/api/status", LOGIN_FROM_DIRECT, tailscale).status, 401, "other");
    SAME(host.get("/api/status", LOGIN_FROM_TAILSCALE, direct).status, 401, "other");
    for (const auto from : kBoth) {
        const auto cookie = from == LOGIN_FROM_DIRECT ? direct : tailscale;
        for (const auto& [method, path] : {std::pair("POST", "/api/auth"), {"POST", "/api/auth/logout"}, {"DELETE", "/api/auth/devices/00000000000000a1"}}) {
            const auto reply = host.request(method, path, from,
                {.cookie = cookie, .origin = "https://evil.tail1234.ts.net:7443", .body = "{\"token\":\"" + kPassword + "\"}"});
            SAME(reply.status, 403, path);
            SAME(reply.setCookie(), "", path);
        }
        SAME(host.get("/api/status", from, cookie).status, 200, "still signed in");

        for (const std::string name : {"tr_direct", "tr_auth"}) {
            const auto page = host.get("/", from, name + "=" + kAccessCode);
            SAME(page.cookie(), name + "=", "old cookie");
            CHECK(page.setCookie().find("Max-Age=0") != std::string::npos);
            CHECK(host.post(kPassword, from, "100.64.0.9", name + "=x").cookie().find("tr_session=") != std::string::npos);
        }
        SAME(host.get("/", from).setCookie(), "", "no old cookie");
        for (int i = 0; i < 10; ++i)
            SAME(host.get("/api/status", from, "tr_session=x; __Host-tr_session=y").code(), "login-ended", "wrong cookie");
        SAME(host.post(kPassword, from).status, 200, "a wrong cookie is no failed attempt");
    }
}

void testRepliesOfTheSignInRoute() {
    Host host;
    const auto damaged = damagedHost();
    for (const auto from : kBoth) {
        SAME(host.post(kPassword, from).body, R"({"ok":true})", "good");
        const auto wrong = host.post("wrong horse battery", from);
        SAME(wrong.status, 401, "wrong");
        SAME(wrong.code(), "login-wrong", "wrong");
        SAME(wrong.json.root().boolean("authRequired"), true, "wrong");
        SAME(wrong.setCookie(), "", "wrong");
        SAME(host.post("", from).status, 400, "empty");
        SAME(host.post(std::string(5000, 'a'), from).status, 400, "too long");
        SAME(damaged->post(kPassword, from).code(), "login-damaged", "damaged");
    }
    SAME(damaged->get("/api/status", LOGIN_FROM_COMPUTER).status, 200, "the computer itself");
}

void testOneTimeCode() {
    Host host;
    const auto code = [&] {
        const auto reply = host.act(R"({"action":"code"})");
        SAME(reply.json.root().i64("expiresIn"), 600, "code");
        CHECK(reply.json["links"].size() > 0);
        reply.json["links"].forEachArray([&](JsonVal link) { CHECK(link.str().ends_with("/#code=" + reply.code())); });
        SAME(first(reply.json["links"]).str(), "https://" + host.site + "/#code=" + reply.code(), "link");
        return reply.code();
    };
    for (const auto from : kBoth) {
        const auto typed = code();
        std::string lower = typed;
        for (auto& c : lower) c = static_cast<char>(tolower(c));
        SAME(host.post(lower, from).status, 200, "code");
        const auto used = host.post(typed, from);
        SAME(used.status, 403, "used code");
        SAME(used.code(), "login-code-expired", "used code");
        CHECK(!used.json.root().contains("authRequired"));

        const auto shortCode = code();
        const auto link = host.get("/T/" + shortCode, from);
        SAME(link.status, 302, "link");
        SAME(link.headers.at("location"), "/", "link");
        SAME(host.get("/api/status", from, link.cookie()).status, 200, "link");
        const auto again = host.get("/T/" + shortCode, from);
        SAME(again.status, 302, "used link");
        SAME(again.setCookie(), "", "used link");
        CHECK(!host.get("/?token=" + code(), from).cookie().empty());

        const auto old = code();
        gClock += 600;
        SAME(host.post(old, from).code(), "login-code-expired", "old code");
        SAME(host.get("/T/" + kAccessCode, from).setCookie(), "", "access code");
        gClock += 60;
    }
}

void testAttemptsAreCountedByTheRealAddress() {
    Host host;
    for (int i = 0; i < 5; ++i)
        SAME(host.post("wrong horse battery", LOGIN_FROM_TAILSCALE, "10.0.0." + std::to_string(i) + ", 100.64.0.9").status, 401, "wrong");
    const auto wait = host.post(kPassword, LOGIN_FROM_TAILSCALE, "10.0.0.77, 100.64.0.9");
    SAME(wait.status, 429, "wait");
    SAME(wait.code(), "login-wait", "wait");
    SAME(wait.json.root().i64("retryAfter"), 60, "wait");
    SAME(wait.headers.at("retry-after"), "60", "wait");
    CHECK(!wait.json.root().contains("authRequired"));
    SAME(host.post(kPassword, LOGIN_FROM_TAILSCALE, "100.64.0.11").status, 200, "another device");

    // Direct Network takes the address of the socket, whatever the header says.
    for (int i = 0; i < 5; ++i) SAME(host.post("K0M1N2", LOGIN_FROM_DIRECT, "10.0.0." + std::to_string(i)).status, 401, "wrong");
    SAME(host.post(kPassword, LOGIN_FROM_DIRECT, "10.0.0.77").status, 429, "wait");
    SAME(host.get("/T/K0M1N2", LOGIN_FROM_DIRECT).status, 429, "wait");
    gClock += 60;
    SAME(host.post(kPassword, LOGIN_FROM_DIRECT).status, 200, "after a minute");
}

void testALinkOpenedByAnotherSiteUsesNoTry() {
    Host host;
    const auto open = [&](const std::string& path, const std::vector<std::string>& headers) {
        return host.request("GET", path, LOGIN_FROM_TAILSCALE, {.more = headers});
    };
    const auto code = host.newCode();
    const std::vector<std::vector<std::string>> refused = {
        {"Sec-Fetch-Site: cross-site", "Sec-Fetch-Dest: image"}, {"Sec-Fetch-Site: same-site", "Sec-Fetch-Dest: document"},
        {"Sec-Fetch-Site: cross-site", "Sec-Fetch-Dest: document"}, {"Sec-Fetch-Site: same-origin", "Sec-Fetch-Dest: iframe"}};
    for (const auto& headers : refused) {
        for (int i = 0; i < 3; ++i) {
            SAME(open("/T/K0M1N2", headers).status, 302, headers[0]);
            CHECK(open("/?token=K0M1N2", headers).status != 429);
        }
        SAME(open("/T/" + code, headers).setCookie(), "", headers[0]);
        SAME(open("/?token=" + code, headers).setCookie(), "", headers[0]);
    }
    SAME(host.post(kPassword, LOGIN_FROM_TAILSCALE).status, 200, "no try was used");
    // Typed, scanned or opened from another app.
    CHECK(open("/T/" + code, {"Sec-Fetch-Site: none", "Sec-Fetch-Dest: document"}).cookie().starts_with("__Host-tr_session="));
}

void testSigningInAgainReplacesTheOldSignIn() {
    Host host;
    const auto count = [&] { return lists(host.state.login)["signIns"].size(); };
    for (const auto from : kBoth) {
        const auto firstCookie = host.signIn(from), other = host.signIn(from);
        const auto before = count();
        auto cookie = firstCookie;
        for (int i = 0; i < 4; ++i) {
            SAME(host.post("wrong horse battery", from, "100.64.0.9", cookie).status, 401, "wrong");
            SAME(host.get("/api/status", from, cookie).status, 200, "a failed try ends nothing");
            const auto next = i == 0 ? host.post(kPassword, from, "100.64.0.9", cookie)
                : i == 1 ? host.post(host.newCode(), from, "100.64.0.9", cookie)
                : host.get((i == 2 ? "/T/" : "/?token=") + host.newCode(), from, cookie);
            CHECK(next.cookie().find("tr_session=") != std::string::npos);
            SAME(host.get("/api/status", from, cookie).code(), "login-ended", "old cookie");
            SAME(count(), before, "sign-ins");
            cookie = next.cookie();
            gClock += 60;
        }
        SAME(host.request("POST", "/api/auth/logout", from, {.cookie = cookie}).status, 200, "logout");
        for (const auto& ended : {firstCookie, cookie}) SAME(host.get("/api/status", from, ended).status, 401, "ended");
        SAME(host.get("/api/status", from, other).status, 200, "another browser stays signed in");
    }
}

void testHashesRunOneAtATimeAndFewWait() {
    static std::atomic<int> running, most, total;
    running = 0, most = 0, total = 0;
    Host host(true, [](LoginStore& store) {
        store.hash = [](const std::string& password, const uint8_t* salt, uint32_t rounds, uint8_t* out) {
            if (const int now = ++running; now > most) most = now;
            ++total;
            Sleep(300);
            --running;
            return testHash(password, salt, rounds, out);
        };
    });
    for (int i = 0; i < 12; ++i) host.addPeer("100.64.1." + std::to_string(i));
    const auto inParallel = [&](int count, const std::function<Reply(int)>& work) {
        std::vector<Reply> replies(static_cast<size_t>(count));
        std::vector<std::thread> threads;
        for (int i = 0; i < count; ++i) threads.emplace_back([&, i] { replies[static_cast<size_t>(i)] = work(i); });
        for (auto& thread : threads) thread.join();
        return replies;
    };
    const auto replies = inParallel(20, [&](int) { return host.post("wrong horse battery", LOGIN_FROM_TAILSCALE); });
    CHECK(total > 0 && total <= 5);
    SAME(most.load(), 1, "at a time");
    int busy = 0;
    for (const auto& reply : replies) {
        if (reply.status != 503) continue;
        ++busy;
        SAME(reply.code(), "login-busy", "busy");
        CHECK(reply.headers.contains("retry-after"));
    }
    CHECK(busy > 0);

    total = 0;
    const auto many = inParallel(12, [&](int i) { return host.post(kPassword, LOGIN_FROM_TAILSCALE, "100.64.1." + std::to_string(i)); });
    SAME(most.load(), 1, "at a time");
    // One runs and four wait. A late one can still find a free place.
    int good = 0;
    for (const auto& reply : many) good += reply.status == 200;
    CHECK(good >= 5 && good < 12);
}

// A password hash takes long. Pages and open desktops must not wait for it.
void testTheHostAnswersWhileAPasswordIsTried() {
    static std::atomic<bool> hashing;
    hashing = false;
    Host host(true, [](LoginStore& store) {
        store.hash = [](const std::string& password, const uint8_t* salt, uint32_t rounds, uint8_t* out) {
            hashing = true;
            Sleep(2000);
            hashing = false;
            return testHash(password, salt, rounds, out);
        };
    }, true);
    CHECK(perform(host.state.login, passwordBody()).error.empty());
    const auto cookie = host.post(host.newCode(), LOGIN_FROM_TAILSCALE).cookie();
    openDesktop(host.state, "a1", host.idOf(LOGIN_FROM_TAILSCALE, cookie), false, true);
    std::vector<std::thread> tries;
    for (int i = 0; i < 20; ++i) tries.emplace_back([&] { host.post("wrong horse battery", LOGIN_FROM_TAILSCALE); });
    while (!hashing) Sleep(1);
    const ULONGLONG begin = GetTickCount64();
    for (const auto from : kBoth) CHECK(host.get("/", from).status != 0);
    SAME(host.get("/api/sessions/a1/stats", LOGIN_FROM_TAILSCALE, cookie).status, 200, "the open desktop");
    CHECK(GetTickCount64() - begin < 500);
    CHECK(hashing.load());
    for (auto& thread : tries) thread.join();
}

void testStateRoute() {
    Host on, off(false);
    const auto damaged = damagedHost();
    const auto state = [](Host& host, login_from_t from, const std::string& cookie = {}) {
        const auto reply = host.get("/api/auth/state", from, cookie);
        SAME(reply.status, 200, "state");
        return reply.body;
    };
    const auto text = [](bool login, bool isDamaged, bool signedIn, const char* listener, bool passkeys, const char* methods) {
        const auto b = [](bool v) { return std::string(v ? "true" : "false"); };
        return "{\"login\":" + b(login) + ",\"damaged\":" + b(isDamaged) + ",\"signedIn\":" + b(signedIn) +
               ",\"recent\":false,\"listener\":\"" + listener + "\",\"passkeys\":" + b(passkeys) +
               ",\"passkeyOldName\":false,\"methods\":" + methods + "}";
    };
    SAME(state(on, LOGIN_FROM_TAILSCALE), text(true, false, false, "tailscale", true, R"(["password","code"])"), "on");
    SAME(state(on, LOGIN_FROM_DIRECT), text(true, false, false, "direct", false, R"(["code","password"])"), "on");
    SAME(state(*damaged, LOGIN_FROM_TAILSCALE), text(true, true, false, "tailscale", false, "[]"), "damaged");
    SAME(state(off, LOGIN_FROM_TAILSCALE), text(false, false, true, "tailscale", false, "[]"), "off");
    SAME(state(off, LOGIN_FROM_DIRECT), text(false, false, false, "direct", false, R"(["accessCode"])"), "off");
    SAME(state(off, LOGIN_FROM_DIRECT, "tr_direct=" + kAccessCode), text(false, false, true, "direct", false, R"(["accessCode"])"), "off");
    for (const auto from : kBoth) {
        const auto cookie = on.signIn(from);
        CHECK(state(on, from, cookie).find(R"("signedIn":true,"recent":true)") != std::string::npos);
        gClock += 300;
        CHECK(state(on, from, cookie).find(R"("signedIn":true,"recent":false)") != std::string::npos);
    }
    // Without login, a wrong access code counts here as on every other route.
    for (int i = 0; i < 5; ++i) state(off, LOGIN_FROM_DIRECT, "tr_direct=WRONG1");
    CHECK(state(off, LOGIN_FROM_DIRECT, "tr_direct=" + kAccessCode).find(R"("signedIn":false)") != std::string::npos);
    SAME(off.get("/api/status", LOGIN_FROM_DIRECT, "tr_direct=" + kAccessCode).status, 429, "wait");
}

void testDevicesAndSignOut() {
    Host host;
    const auto one = host.signIn(LOGIN_FROM_TAILSCALE);
    auto two = host.signIn(LOGIN_FROM_TAILSCALE);
    const auto devices = host.get("/api/auth/devices", LOGIN_FROM_TAILSCALE, two);
    const auto rows = devices.json["signIns"];
    SAME(rows.size(), 2, "devices");
    SAME(first(rows).boolean("current"), false, "current");
    SAME(first(rows, 1).boolean("current"), true, "current");
    SAME(first(rows).str("name"), "Safari, iPhone", "name");
    SAME(first(rows).str("address"), "100.64.0.9", "address");
    CHECK(devices.body.find(one.substr(one.find('=') + 1)) == std::string::npos);

    const std::string path = "/api/auth/devices/" + first(rows).str("id");
    const auto remove = [&] { return host.request("DELETE", path, LOGIN_FROM_TAILSCALE, {.cookie = two}); };
    gClock += 300;
    SAME(remove().code(), "login-recent", "an old sign-in");
    // A clock that is set back does not help. A new sign-in does.
    gClock -= 300;
    SAME(remove().code(), "login-recent", "a clock that was set back");
    two = host.signIn(LOGIN_FROM_TAILSCALE);
    SAME(remove().status, 200, "remove");
    SAME(remove().status, 404, "remove again");
    SAME(host.get("/api/status", LOGIN_FROM_TAILSCALE, one).code(), "login-ended", "removed");
    const auto out = host.request("POST", "/api/auth/logout", LOGIN_FROM_TAILSCALE, {.cookie = two});
    SAME(out.status, 200, "logout");
    SAME(out.cookie(), "__Host-tr_session=", "logout");
    CHECK(out.setCookie().find("Max-Age=0") != std::string::npos);
    SAME(host.get("/api/status", LOGIN_FROM_TAILSCALE, two).status, 401, "after the logout");
}

void testASlowBodyDoesNotOutliveItsSignIn() {
    Host host;
    for (const auto from : kBoth) {
        const auto cookie = host.signIn(from);
        const auto client = host.open("POST", "/api/clipboard", from, {.cookie = cookie, .length = 2});
        Sleep(200);
        SAME(host.request("POST", "/api/auth/logout", from, {.cookie = cookie}).status, 200, "logout");
        client->write("{}");
        const auto reply = client->response();
        SAME(reply.status, 401, "slow body");
        CHECK(!reply.json.root().contains("reached"));
    }
    // The same if login comes on while the body is on its way.
    Host off(false);
    for (const auto from : kBoth) {
        CHECK(perform(off.state.login, passwordBody("reset")).error.empty());
        CHECK(perform(off.state.login, R"({"action":"off"})").error.empty());
        const auto client = off.open("POST", "/api/clipboard", from, {.cookie = "tr_direct=" + kAccessCode, .length = 2});
        Sleep(200);
        CHECK(perform(off.state.login, passwordBody()).error.empty());
        client->write("{}");
        SAME(client->response().status, 401, "login came on");
    }
}

void testTurningLoginOnAndOffReplacesTheAccessCode() {
    Host host(false);
    const auto code = [&] {
        std::lock_guard lock(host.state.mutex);
        return host.state.directCfg.token;
    };
    SAME(host.post(kAccessCode, LOGIN_FROM_DIRECT).status, 200, "access code");
    SAME(host.act(passwordBody()).status, 200, "on");
    const auto during = code();
    CHECK(during != kAccessCode);
    SAME(host.post(during, LOGIN_FROM_DIRECT).status, 401, "access code while login is on");
    SAME(host.act(R"({"action":"off"})").status, 200, "off");
    CHECK(code() != during);
    SAME(host.get("/api/status", LOGIN_FROM_DIRECT, "tr_direct=" + kAccessCode).status, 401, "old access code");
    SAME(host.get("/api/status", LOGIN_FROM_DIRECT, "tr_direct=" + code()).status, 200, "new access code");
}

// A desktop belongs to the sign-in that opened it.
void testEndingASignInClosesItsDesktopOnly() {
    Host host;
    const auto one = host.state.login.signIn(kPassword, LOGIN_FROM_DIRECT, "a", "Test").id;
    const auto two = host.state.login.signIn(kPassword, LOGIN_FROM_DIRECT, "a", "Test").id;
    const auto open = [&](const char* key, uint64_t signIn) { openDesktop(host.state, key, signIn); };
    const auto left = [&] {
        closeEndedDesktops(host.state);
        std::lock_guard lock(host.state.mutex);
        return host.state.sessions.size();
    };
    open("one", one);
    open("two", two);
    SAME(left(), 2, "desktops");
    CHECK(host.state.login.endSignIn(one));
    CHECK(host.state.login.takeChanged());
    SAME(left(), 1, "desktops");
    CHECK(!host.state.login.desktopOpened(one));
    SAME(host.act(R"({"action":"sign-out-all"})").status, 200, "sign out");
    SAME(left(), 0, "desktops");

    // Turning login on closes the desktops that were open without it.
    Host off(false);
    CHECK(off.state.login.desktopOpened(0));
    off.state.sessions.emplace("old", Active{});
    SAME(off.act(passwordBody()).status, 200, "on");
    SAME(off.state.sessions.size(), 0, "desktops");
}

// Nothing but the route itself closes the desktop here, because no host loop runs.
void testARouteThatEndsASignInClosesItsDesktopBeforeItReplies() {
    Host host;
    // The device list is not open to Direct Network.
    const auto manager = host.signIn(LOGIN_FROM_TAILSCALE);
    for (const auto from : kBoth) {
        const auto owner = host.signIn(from);
        openDesktop(host.state, "owner", host.idOf(from, owner));
        const std::vector<std::pair<const char*, std::function<Reply(const std::string&, const std::string&)>>> ways = {
            {"logout", [&](const std::string& cookie, const std::string&) {
                return host.request("POST", "/api/auth/logout", from, {.cookie = cookie});
            }},
            {"device list", [&](const std::string&, const std::string& id) {
                return host.request("DELETE", "/api/auth/devices/" + id, LOGIN_FROM_TAILSCALE, {.cookie = manager});
            }},
            {"device list of the computer", [&](const std::string&, const std::string& id) {
                return host.request("DELETE", "/api/auth/devices/" + id, LOGIN_FROM_COMPUTER);
            }},
            {"command", [&](const std::string&, const std::string& id) {
                return host.act(R"({"action":"remove","id":")" + id + "\"}");
            }},
            {"new sign-in", [&](const std::string& cookie, const std::string&) {
                return host.post(kPassword, from, "100.64.0.9", cookie);
            }},
            {"link", [&](const std::string& cookie, const std::string&) { return host.get("/T/" + host.newCode(), from, cookie); }},
        };
        for (const auto& [what, end] : ways) {
            const auto cookie = host.signIn(from);
            const uint64_t signIn = host.idOf(from, cookie);
            char id[LOGIN_ID_SIZE];
            login_id_text(signIn, id);
            openDesktop(host.state, what, signIn);
            SAME(openDesktops(host.state), 2, what);
            CHECK(end(cookie, id).status < 400);
            SAME(openDesktops(host.state), 1, what);
        }
        SAME(host.request("POST", "/api/auth/logout", from, {.cookie = owner}).status, 200, "logout");
        SAME(openDesktops(host.state), 0, "owner");
    }
}

// A browser may send any bytes as its name.
void testTheDeviceListIsAlwaysReadable() {
    Host host;
    for (const std::string agent : {"caf\xE9", "x\xFF", "\xC3", "\xED\xA0\x80 tool", "\xE2\x82"})
        SAME(host.request("POST", "/api/auth", LOGIN_FROM_TAILSCALE, {.body = "{\"token\":\"" + kPassword + "\"}", .agent = agent}).status, 200, "sign-in");
    const auto good = host.request("POST", "/api/auth", LOGIN_FROM_TAILSCALE, {.body = "{\"token\":\"" + kPassword + "\"}", .agent = "caf\xC3\xA9"});
    for (const auto& reply : {host.act(R"({"action":"devices"})"), host.get("/api/auth/devices", LOGIN_FROM_TAILSCALE, good.cookie())}) {
        SAME(reply.json["signIns"].size(), 6, "sign-ins");
        SAME(first(reply.json["signIns"]).str("name"), "caf\xEF\xBF\xBD", "name");
        SAME(first(reply.json["signIns"], 5).str("name"), "caf\xC3\xA9", "good name");
    }
}

} // namespace

int main() {
    const OwnSettings ownSettings;
    testEveryRouteOnBothListeners();
    testLoginActionsNeedTheLocalKey();
    testCookiesAndOrigins();
    testRepliesOfTheSignInRoute();
    testOneTimeCode();
    testAttemptsAreCountedByTheRealAddress();
    testALinkOpenedByAnotherSiteUsesNoTry();
    testSigningInAgainReplacesTheOldSignIn();
    testHashesRunOneAtATimeAndFewWait();
    testTheHostAnswersWhileAPasswordIsTried();
    testStateRoute();
    testDevicesAndSignOut();
    testASlowBodyDoesNotOutliveItsSignIn();
    testTurningLoginOnAndOffReplacesTheAccessCode();
    testEndingASignInClosesItsDesktopOnly();
    testARouteThatEndsASignInClosesItsDesktopBeforeItReplies();
    testTheDeviceListIsAlwaysReadable();
    return finishTests("test_login_gate");
}
