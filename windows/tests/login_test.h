#pragma once
// One host with both listeners, and the small tools that the login tests share.
#include <winsock2.h>
#include <ws2tcpip.h>
#include "HostInternal.h"
#include "SettingsStore.h"
#include "WinFs.h"
#include "login_crypto.h"
#include <atomic>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <vector>

using namespace tv;
using namespace tv::host_detail;

inline std::atomic<int> gChecks{0}, gFailed{0};
inline std::string shown(const std::string& v) { return v; }
inline std::string shown(const char* v) { return v; }
inline std::string shown(bool v) { return v ? "true" : "false"; }
template <class T> std::string shown(const T& v) { return std::to_string(static_cast<long long>(v)); }
template <class A, class B> void checkSame(const A& a, const B& b, const std::string& what, const char* file, int line) {
    ++gChecks;
    if (shown(a) == shown(b)) return;
    ++gFailed;
    std::fprintf(stderr, "FAIL %s:%d: %s: got %s, expected %s\n", file, line, what.c_str(), shown(a).c_str(), shown(b).c_str());
}
#define SAME(a, b, what) checkSame((a), (b), (what), __FILE__, __LINE__)
#define CHECK(cond) checkSame(bool(cond), true, #cond, __FILE__, __LINE__)

inline int finishTests(const char* name) {
    std::printf("%s: %d checks, %d failed\n", name, gChecks.load(), gFailed.load());
    return gFailed ? 1 : 0;
}

inline std::atomic<uint64_t> gClock{1900000000};
inline const std::string kPassword = "correct horse battery", kAccessCode = "A3K9M7";
inline const std::string kPhone = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Version/18.0 Mobile/15E148 Safari/604.1";

// Quick stand-in for the real password hash.
inline bool testHash(const std::string& password, const uint8_t* salt, uint32_t, uint8_t* out) {
    const std::string all = std::string(reinterpret_cast<const char*>(salt), LOGIN_SALT_LEN) + password;
    return login_sha256(all.data(), all.size(), out);
}

inline Bytes unhex(const char* text) {
    Bytes out;
    const auto digit = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    for (; text[0] && text[1]; text += 2) out.push_back(static_cast<uint8_t>(digit(text[0]) << 4 | digit(text[1])));
    return out;
}
inline std::string base64url(const Bytes& bytes) { return tv::base64url(bytes.data(), bytes.size()); }
inline std::string textOf(const Bytes& bytes) { return {bytes.begin(), bytes.end()}; }

struct TempFolder {
    std::wstring path;
    TempFolder() {
        static std::atomic<int> next{0};
        wchar_t base[MAX_PATH]{};
        GetTempPathW(MAX_PATH, base);
        path = std::wstring(base) + L"TailRemote-login-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(next++);
        CreateDirectoryW(path.c_str(), nullptr);
    }
    ~TempFolder() { fs::removeAll(path); }
    TempFolder(const TempFolder&) = delete;
    TempFolder& operator=(const TempFolder&) = delete;
    std::wstring file(const wchar_t* name) const { return fs::join(path, name); }
    bool has(const wchar_t* name) const { return GetFileAttributesW(file(name).c_str()) != INVALID_FILE_ATTRIBUTES; }
};

// The body that sets a password, as the command line sends it.
inline std::string passwordBody(const std::string& action = "set-password", const std::string& password = kPassword) {
    uint8_t salt[LOGIN_SALT_LEN], hashed[LOGIN_HASH_LEN];
    LoginStore::systemRandom(salt, sizeof(salt));
    testHash(password, salt, LOGIN_ROUNDS, hashed);
    return "{\"action\":\"" + action + "\",\"salt\":\"" + tv::base64url(salt, sizeof(salt)) + "\",\"rounds\":" +
           std::to_string(LOGIN_ROUNDS) + ",\"hash\":\"" + tv::base64url(hashed, sizeof(hashed)) + "\"}";
}
inline LoginStore::Reply perform(LoginStore& store, const std::string& body) {
    const auto doc = JsonDoc::parse(body);
    return store.perform(doc.root());
}
inline JsonDoc lists(LoginStore& store) {
    auto doc = MutJsonDoc::object();
    store.lists(doc.root());
    return JsonDoc::parse(doc.dump());
}
inline JsonVal first(JsonVal rows, size_t index = 0) {
    JsonVal out;
    size_t i = 0;
    rows.forEachArray([&](JsonVal row) { if (i++ == index) out = row; });
    return out;
}
inline void prepare(LoginStore& store) {
    store.now = [] { return gClock.load(); };
    store.hash = testHash;
}

struct Reply {
    int status = 0;
    std::map<std::string, std::string> headers;
    std::string body;
    JsonDoc json;
    std::string code() const { return json.root().str("code"); }
    std::string setCookie() const { const auto it = headers.find("set-cookie"); return it == headers.end() ? "" : it->second; }
    std::string cookie() const { const auto all = setCookie(); return all.substr(0, all.find(';')); }
};

class Client {
public:
    explicit Client(int port) : fd_(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)) {
        sockaddr_in to{};
        to.sin_family = AF_INET;
        to.sin_port = htons(static_cast<uint16_t>(port));
        inet_pton(AF_INET, "127.0.0.1", &to.sin_addr);
        DWORD timeout = 20000;
        setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
        connect(fd_, reinterpret_cast<sockaddr*>(&to), sizeof(to));
    }
    ~Client() { closesocket(fd_); }
    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;
    void write(const std::string& data) {
        for (size_t sent = 0; sent < data.size();) {
            const int n = send(fd_, data.data() + sent, static_cast<int>(data.size() - sent), 0);
            if (n <= 0) return;
            sent += static_cast<size_t>(n);
        }
    }
    Reply response() {
        std::string raw;
        char buffer[8192];
        for (int n; (n = recv(fd_, buffer, sizeof(buffer), 0)) > 0;) raw.append(buffer, static_cast<size_t>(n));
        Reply out;
        const size_t end = raw.find("\r\n\r\n");
        if (end == std::string::npos) return out;
        out.status = std::atoi(raw.c_str() + raw.find(' ') + 1);
        for (size_t at = raw.find("\r\n"); at < end;) {
            const size_t next = raw.find("\r\n", at + 2);
            const std::string line = raw.substr(at + 2, next - at - 2);
            std::string name = line.substr(0, line.find(':'));
            for (auto& c : name) c = static_cast<char>(tolower(c));
            out.headers[name] = line.size() > name.size() + 2 ? line.substr(name.size() + 2) : "";
            at = next;
        }
        out.body = raw.substr(end + 4);
        out.json = JsonDoc::parse(out.body.starts_with('{') ? out.body : "{}");
        return out;
    }

private:
    SOCKET fd_;
};

struct Request {
    std::string cookie, forwarded = "100.64.0.9", origin, body, agent = kPhone;
    std::vector<std::string> more;
    size_t length = std::string::npos; // of a body that is sent later
};

inline Display testDisplay() {
    Display display{};
    display.id = "test-display";
    display.name = L"Test Display";
    display.bounds = {0, 0, 1920, 1080};
    return display;
}
// The host puts the status in front of the first script.
inline std::wstring makeWebFolder(const TempFolder& folder) {
    const auto web = folder.file(L"Web");
    CreateDirectoryW(web.c_str(), nullptr);
    HANDLE page = CreateFileW(fs::join(web, L"index.html").c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, 0, nullptr);
    constexpr char text[] = "<!doctype html><script></script>";
    DWORD n = 0;
    CHECK(WriteFile(page, text, sizeof(text) - 1, &n, nullptr));
    CloseHandle(page);
    return web;
}
// An open desktop of a sign-in, without a video session if `real` is false.
inline void openDesktop(HostState& state, const std::string& key, uint64_t signIn, bool isDirect = true, bool real = false) {
    CHECK(state.login.desktopOpened(signIn));
    auto session = real ? std::make_shared<Session>(state.rtc, testDisplay(), 60, 25000000) : nullptr;
    auto lease = std::make_shared<DesktopLease>(state.login, signIn);
    std::lock_guard lock(state.mutex);
    state.sessions.emplace(key, Active{"100.64.0.9", "", {}, isDirect, std::move(session), signIn, std::move(lease)});
}
inline size_t openDesktops(HostState& state) {
    std::lock_guard lock(state.mutex);
    return state.sessions.size();
}

struct Host {
    TempFolder folder;
    HostState state;
    http::Server main, direct;
    int port = 0, directPort = 0;
    std::string site;
    std::thread mainThread, directThread;

    // `real` registers the routes of the real host instead of the two stand-ins, with one display.
    explicit Host(bool on = true, const std::function<void(LoginStore&)>& change = {}, bool real = false) {
        prepare(state.login);
        if (change) change(state.login);
        state.login.open(folder.path);
        if (on) CHECK(perform(state.login, passwordBody()).error.empty());
        state.localKey = settings::generateLocalKey();
        state.net.selfIps = {"100.64.0.10"};
        for (const char* ip : {"100.64.0.9", "100.64.0.11", "100.64.0.12"}) addPeer(ip);
        rename("studio.tail1234.ts.net:7443");
        state.directCfg.enabled = true;
        state.directCfg.token = kAccessCode;
        state.replaceAccessCode = [this] {
            std::lock_guard lock(state.mutex);
            state.directCfg.token = generateDirectToken();
        };
        state.tailscaleProxyVerifier = [](int, int) { return true; };
        state.local = [this](const Req& r) {
            return r.get_header_value("Host") == state.localHost && !r.has_header("X-Forwarded-For") &&
                   constantTimeEqual(r.get_header_value("X-TailRemote-Local"), state.localKey);
        };
        state.port = port = main.bind_to_any_port("127.0.0.1");
        state.localHost = "127.0.0.1:" + std::to_string(port);
        directPort = direct.bind_to_any_port("127.0.0.1");
        state.directCfg.port = static_cast<uint16_t>(directPort);
        registerTailnetAuth(main, state);
        registerDirectAuth(direct, state);
        const auto reached = [](const Req&, Res& res) {
            auto doc = MutJsonDoc::object();
            doc.root().set("reached", true);
            reply(res, doc);
        };
        if (real) {
            state.net.ip = "127.0.0.1";
            state.available = [] { return std::vector<Display>{testDisplay()}; };
            state.web = makeWebFolder(folder);
        }
        // As in the real host, only this listener has the list of computers.
        if (real) registerPeersRoute(main, state);
        for (auto* server : {&main, &direct}) {
            if (real) {
                registerCommonRoutes(*server, server == &direct, state);
                continue;
            }
            registerLoginRoutes(*server, server == &direct, state);
            server->Get("/api/status", reached);
            server->Post("/api/clipboard", reached);
        }
        mainThread = std::thread([this] { main.listen_after_bind(); });
        directThread = std::thread([this] { direct.listen_after_bind(); });
    }
    ~Host() {
        main.stop();
        direct.stop();
        mainThread.join();
        directThread.join();
    }

    void addPeer(const std::string& ip) {
        TailnetPeer peer;
        peer.id = peer.name = ip;
        peer.online = true;
        peer.ips = {ip};
        state.net.peers.push_back(peer);
    }
    // Tailscale reports another name for this computer.
    void rename(const std::string& name) {
        site = name;
        {
            std::lock_guard lock(state.mutex);
            state.net.authority = name;
        }
        state.login.setSite(("https://" + name).c_str());
    }

    std::unique_ptr<Client> open(const std::string& method, const std::string& path, login_from_t from, const Request& r = {}) {
        const bool tailscale = from == LOGIN_FROM_TAILSCALE;
        const std::string host = tailscale ? site : "127.0.0.1:" + std::to_string(from == LOGIN_FROM_DIRECT ? directPort : port);
        std::string text = method + " " + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\nContent-Length: " +
            std::to_string(r.length == std::string::npos ? r.body.size() : r.length) + "\r\nOrigin: " +
            (r.origin.empty() ? (tailscale ? "https://" : "http://") + host : r.origin) + "\r\nUser-Agent: " + r.agent + "\r\n";
        if (from == LOGIN_FROM_COMPUTER) text += "X-TailRemote-Local: " + state.localKey + "\r\n";
        else text += "X-Forwarded-For: " + r.forwarded + "\r\n";
        if (!r.cookie.empty()) text += "Cookie: " + r.cookie + "\r\n";
        for (const auto& line : r.more) text += line + "\r\n";
        auto client = std::make_unique<Client>(from == LOGIN_FROM_DIRECT ? directPort : port);
        client->write(text + "\r\n" + r.body);
        return client;
    }
    Reply request(const std::string& method, const std::string& path, login_from_t from, const Request& r = {}) {
        return open(method, path, from, r)->response();
    }
    Reply get(const std::string& path, login_from_t from, const std::string& cookie = {}) {
        return request("GET", path, from, {.cookie = cookie});
    }
    Reply post(const std::string& typed, login_from_t from, const std::string& forwarded = "100.64.0.9", const std::string& cookie = {}) {
        return request("POST", "/api/auth", from, {.cookie = cookie, .forwarded = forwarded, .body = "{\"token\":\"" + typed + "\"}"});
    }
    // Signs in over HTTP and returns the Cookie header.
    std::string signIn(login_from_t from) {
        const auto reply = post(kPassword, from);
        SAME(reply.status, 200, "sign-in: " + reply.body);
        return reply.cookie();
    }
    Reply act(const std::string& body) { return request("POST", "/api/login", LOGIN_FROM_COMPUTER, {.body = body}); }
    uint64_t idOf(login_from_t from, const std::string& cookie) {
        return state.login.check(from, "GET", "/api/status", cookie.c_str()).signIn;
    }
    std::string newCode() { return perform(state.login, R"({"action":"code"})").code; }
};
