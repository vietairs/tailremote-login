#include "login_test.h"
#include "own_settings.h"
#include "login_vectors.h"
#include <bcrypt.h>

namespace {

const std::string kUse = "/api/auth/passkey", kSave = "/api/auth/passkeys";
const std::string kOrigin = "https://studio.tail1234.ts.net:7443";

std::string clientData(const char* type, const std::string& challenge, const std::string& origin, const std::string& extra = {}) {
    return std::string("{\"type\":\"") + type + "\",\"challenge\":\"" + challenge + "\",\"origin\":\"" + origin + "\"" + extra + "}";
}
Bytes sha256(const std::string& text) {
    Bytes out(32);
    login_sha256(text.data(), text.size(), out.data());
    return out;
}
Bytes authData(const std::string& site, uint8_t flags) {
    Bytes out = sha256(site);
    out.insert(out.end(), {flags, 0, 0, 0, 0});
    return out;
}

// A device with one passkey. It answers the options of the host as a browser does.
struct SoftPasskey {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    int number = LOGIN_ES256; // the algorithm that it names when it is saved
    const bool rs256;         // as Windows Hello makes it on some PCs
    Bytes id = Bytes(32), user, publicKey;

    explicit SoftPasskey(bool rsa = false) : rs256(rsa) {
        LoginStore::systemRandom(id.data(), id.size());
        if (rs256) {
            number = LOGIN_RS256;
            BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_RSA_ALGORITHM, nullptr, 0);
            BCryptGenerateKeyPair(algorithm, &key, 2048, 0);
            BCryptFinalizeKeyPair(key, 0);
            uint8_t blob[sizeof(BCRYPT_RSAKEY_BLOB) + 3 + 256]; // the header, the exponent, the modulus
            ULONG n = 0;
            CHECK(BCryptExportKey(key, nullptr, BCRYPT_RSAPUBLIC_BLOB, blob, sizeof(blob), &n, 0) == 0 && n == sizeof(blob));
            publicKey = unhex("30820122300d06092a864886f70d01010105000382010f003082010a0282010100");
            publicKey.insert(publicKey.end(), blob + sizeof(BCRYPT_RSAKEY_BLOB) + 3, blob + sizeof(blob));
            publicKey.insert(publicKey.end(), {2, 3, 1, 0, 1});
            return;
        }
        BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0);
        BCryptGenerateKeyPair(algorithm, &key, 256, 0);
        BCryptFinalizeKeyPair(key, 0);
        uint8_t blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64];
        ULONG n = 0;
        BCryptExportKey(key, nullptr, BCRYPT_ECCPUBLIC_BLOB, blob, sizeof(blob), &n, 0);
        publicKey = unhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004");
        publicKey.insert(publicKey.end(), blob + sizeof(BCRYPT_ECCKEY_BLOB), blob + sizeof(blob));
    }
    ~SoftPasskey() {
        BCryptDestroyKey(key);
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }
    SoftPasskey(const SoftPasskey&) = delete;
    SoftPasskey& operator=(const SoftPasskey&) = delete;

    Bytes sign(const Bytes& data) {
        auto hash = sha256(textOf(data));
        ULONG n = 0;
        if (rs256) {
            BCRYPT_PKCS1_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM};
            Bytes out(256);
            CHECK(BCryptSignHash(key, &padding, hash.data(), 32, out.data(), 256, &n, BCRYPT_PAD_PKCS1) == 0 && n == 256);
            return out;
        }
        uint8_t raw[64];
        BCryptSignHash(key, nullptr, hash.data(), 32, raw, sizeof(raw), &n, 0);
        Bytes out = {0x30, 0};
        for (const auto* part : {raw, raw + 32}) {
            size_t skip = 0;
            while (skip < 31 && part[skip] == 0) ++skip;
            const bool sign = part[skip] & 0x80;
            out.insert(out.end(), {2, static_cast<uint8_t>(32 - skip + sign)});
            if (sign) out.push_back(0);
            out.insert(out.end(), part + skip, part + 32);
        }
        out[1] = static_cast<uint8_t>(out.size() - 2);
        return out;
    }
    std::string save(JsonVal options, const std::string& origin) {
        fromBase64url(options["user"].str("id"), user);
        return "{\"id\":\"" + base64url(id) + "\",\"publicKey\":\"" + base64url(publicKey) + "\",\"algorithm\":" + std::to_string(number) +
               ",\"name\":\"iPhone\",\"clientDataJSON\":\"" +
               base64url(clientData("webauthn.create", options.str("challenge"), origin)) + "\",\"authenticatorData\":\"" +
               base64url(authData(options["rp"].str("id"), 5)) + "\"}";
    }
    std::string use(JsonVal options, const std::string& origin, const std::string& extra = {}, const std::string& site = {}, bool withUser = true) {
        auto auth = authData(site.empty() ? options.str("rpId") : site, 0x1d);
        const auto data = clientData("webauthn.get", options.str("challenge"), origin, extra);
        const std::string start = "{\"id\":\"" + base64url(id) + "\",\"clientDataJSON\":\"" + base64url(data) + "\",\"authenticatorData\":\"" + base64url(auth);
        const auto hash = sha256(data);
        auth.insert(auth.end(), hash.begin(), hash.end());
        return start + "\",\"signature\":\"" + base64url(sign(auth)) + (withUser ? "\",\"userHandle\":\"" + base64url(user) : "") + "\"}";
    }
    static std::string base64url(const std::string& text) { return tv::base64url(text.data(), text.size()); }
    static std::string base64url(const Bytes& bytes) { return ::base64url(bytes); }
};

Reply sendTo(Host& host, const std::string& route, const std::string& body, const std::string& cookie = {}) {
    return host.request("POST", route, LOGIN_FROM_TAILSCALE, {.cookie = cookie, .body = body});
}
JsonDoc options(Host& host, const std::string& route = kUse, const std::string& cookie = {}) {
    auto reply = sendTo(host, route + "/options", "{}", cookie);
    SAME(reply.status, 200, "options: " + reply.body);
    return std::move(reply.json);
}
void savePasskey(Host& host, SoftPasskey& passkey, const std::string& cookie) {
    const auto reply = sendTo(host, kSave, passkey.save(options(host, kSave, cookie).root(), "https://" + host.site), cookie);
    SAME(reply.status, 200, "save: " + reply.body);
    SAME(reply.body, R"({"ok":true})", "save");
}
Reply signIn(Host& host, SoftPasskey& passkey, const std::string& cookie = {}) {
    return sendTo(host, kUse, passkey.use(options(host).root(), "https://" + host.site), cookie);
}
void refusedAt(const Reply& reply, int status, const char* code, const std::string& what, int line) {
    checkSame(reply.status, status, what, __FILE__, line);
    checkSame(reply.code(), code, what, __FILE__, line);
    checkSame(reply.json.root().boolean("authRequired"), status == 401, what, __FILE__, line);
    checkSame(reply.setCookie(), "", what, __FILE__, line);
}
#define REFUSED(reply, status, code, what) refusedAt((reply), (status), (code), (what), __LINE__)
size_t passkeys(Host& host) { return lists(host.state.login)["passkeys"].size(); }
std::string methods(Host& host) {
    std::string out;
    const auto all = lists(host.state.login);
    all["signIns"].forEachArray([&](JsonVal row) { out += row.str("method") + " "; });
    return out;
}

void testSaveAPasskeyThenSignInWithIt() {
    Host host;
    const auto cookie = host.signIn(LOGIN_FROM_TAILSCALE);
    SoftPasskey passkey;
    savePasskey(host, passkey, cookie);
    CHECK(host.get("/api/auth/state", LOGIN_FROM_TAILSCALE).body.find(R"("methods":["passkey","password","code"])") != std::string::npos);
    CHECK(host.get("/api/auth/state", LOGIN_FROM_DIRECT).body.find(R"("methods":["code","password"])") != std::string::npos);

    const auto reply = signIn(host, passkey);
    SAME(reply.body, R"({"ok":true})", "sign-in");
    CHECK(reply.setCookie().find("HttpOnly; Secure; SameSite=Strict") != std::string::npos);
    SAME(host.get("/api/status", LOGIN_FROM_TAILSCALE, reply.cookie()).status, 200, "signed in");
    const auto devices = host.get("/api/auth/devices", LOGIN_FROM_TAILSCALE, reply.cookie()).json;
    const auto own = first(devices["signIns"], 1);
    SAME(own.boolean("current"), true, "own");
    SAME(own.str("method"), "passkey", "own");
    SAME(own.str("name"), "Safari, iPhone", "own");
    const auto listed = first(devices["passkeys"]);
    SAME(listed.str("name"), "iPhone", "listed");
    SAME(listed.boolean("currentName"), true, "listed");
    SAME(listed.i64("createdAt"), gClock.load(), "listed");
    // A browser may leave the user ID out.
    SAME(sendTo(host, kUse, passkey.use(options(host).root(), kOrigin, {}, {}, false)).status, 200, "no user ID");

    // Signing in again replaces the old sign-in. A failed try ends nothing.
    SoftPasskey unknown;
    REFUSED(signIn(host, unknown, cookie), 403, "passkey-unknown", "unknown");
    SAME(host.get("/api/status", LOGIN_FROM_TAILSCALE, cookie).status, 200, "a failed try ends nothing");
    const auto again = signIn(host, passkey, cookie);
    SAME(again.status, 200, "again");
    REFUSED(host.get("/api/status", LOGIN_FROM_TAILSCALE, cookie), 401, "login-ended", "old sign-in");
    SAME(host.get("/api/status", LOGIN_FROM_TAILSCALE, again.cookie()).status, 200, "again");
}

// Also the most and the longest that a host keeps: 16 passkeys, each with 255 bytes of ID.
void testRS256Passkeys() {
    Host host;
    const auto cookie = host.signIn(LOGIN_FROM_TAILSCALE);
    SoftPasskey passkey(true), other(true), elliptic;
    std::vector<Bytes> ids;
    const auto renew = [&] {
        passkey.id.resize(LOGIN_CREDENTIAL_MAX);
        LoginStore::systemRandom(passkey.id.data(), passkey.id.size());
    };
    for (int i = 0; i < 16; ++i) {
        renew();
        savePasskey(host, passkey, cookie);
        ids.push_back(passkey.id);
    }
    renew();
    REFUSED(sendTo(host, kSave, passkey.save(options(host, kSave, cookie).root(), kOrigin), cookie), 403, "passkey-failed", "a seventeenth");
    for (const bool restarted : {false, true}) {
        if (restarted) {
            host.state.login.open(host.folder.path);
            host.rename(host.site);
        }
        SAME(passkeys(host), 16, "passkeys");
        for (const size_t i : {size_t(0), size_t(15)}) {
            passkey.id = ids[i];
            const auto reply = signIn(host, passkey);
            SAME(reply.status, 200, reply.body);
            CHECK(!reply.setCookie().empty());
        }
    }

    // Another key with the ID of a saved one, of either kind. What a sign-in names as its algorithm counts for nothing.
    passkey.id = other.id = elliptic.id = ids[0];
    other.user = elliptic.user = passkey.user;
    for (const std::string named : {"", ",\"algorithm\":-7}", ",\"algorithm\":-257}"}) {
        const auto answer = [&](SoftPasskey& device) {
            auto body = device.use(options(host).root(), kOrigin);
            if (!named.empty()) body.replace(body.size() - 1, 1, named);
            return sendTo(host, kUse, body);
        };
        SAME(answer(passkey).status, 200, "good" + named);
        REFUSED(answer(other), 403, "passkey-failed", "another RS256 key" + named);
        REFUSED(answer(elliptic), 403, "passkey-failed", "ES256 key" + named);
    }

    // The named algorithm must fit the key.
    const auto id = first(lists(host.state.login)["passkeys"]).str("id");
    SAME(host.request("DELETE", kSave + "/" + id, LOGIN_FROM_TAILSCALE, {.cookie = cookie}).status, 200, "remove");
    other.number = LOGIN_ES256;
    elliptic.number = LOGIN_RS256;
    for (auto* device : {&other, &elliptic})
        REFUSED(sendTo(host, kSave, device->save(options(host, kSave, cookie).root(), kOrigin), cookie), 403, "passkey-failed", "wrong algorithm");
    SAME(passkeys(host), 15, "passkeys");
}

void testOptions() {
    Host host;
    const auto cookie = host.signIn(LOGIN_FROM_TAILSCALE);
    SoftPasskey passkey;
    savePasskey(host, passkey, cookie);
    auto use = sendTo(host, kUse + "/options", "{}").body, save = sendTo(host, kSave + "/options", "{}", cookie).body;
    std::string challenges[2];
    for (auto* text : {&use, &save}) {
        auto& challenge = challenges[text == &save];
        challenge = JsonDoc::parse(*text).root().str("challenge");
        Bytes bytes;
        CHECK(fromBase64url(challenge, bytes) && bytes.size() == 32);
        text->replace(text->find(challenge), challenge.size(), "C");
    }
    CHECK(challenges[0] != challenges[1]);
    SAME(use, R"({"challenge":"C","timeout":300000,"rpId":"studio.tail1234.ts.net","userVerification":"required"})", "use");
    const auto name = JsonDoc::parse(save)["rp"].str("name");
    CHECK(!name.empty());
    SAME(passkey.user.size(), 16, "user ID");
    SAME(save, R"({"challenge":"C","timeout":300000,"rp":{"id":"studio.tail1234.ts.net","name":")" + name + R"("},"user":{"id":")" +
         SoftPasskey::base64url(passkey.user) + R"(","name":")" + name + R"(","displayName":")" + name +
         R"("},"pubKeyCredParams":[{"type":"public-key","alg":-7},{"type":"public-key","alg":-257}],"excludeCredentials":[{"type":"public-key","id":")" +
         SoftPasskey::base64url(passkey.id) +
         R"("}],"authenticatorSelection":{"residentKey":"required","requireResidentKey":true,"userVerification":"required"},"attestation":"none"})", "save");
    // Without its own Tailscale address the host has no domain for passkeys.
    host.state.login.setSite(nullptr);
    REFUSED(sendTo(host, kUse + "/options", "{}"), 403, "passkey-failed", "no address");
}

void testAChallengeWorksOnceForItsPurposeAndFiveMinutes() {
    Host host;
    const auto cookie = host.signIn(LOGIN_FROM_TAILSCALE);
    SoftPasskey passkey, other;
    savePasskey(host, passkey, cookie);
    const auto answer = passkey.use(options(host).root(), kOrigin);
    SAME(sendTo(host, kUse, answer).status, 200, "first use");
    REFUSED(sendTo(host, kUse, answer), 403, "passkey-failed", "used twice");
    REFUSED(sendTo(host, kUse, passkey.use(options(host, kSave, cookie).root(), kOrigin, {}, "studio.tail1234.ts.net")), 403,
            "passkey-failed", "issued for saving");
    const auto forUse = options(host);
    auto wrong = MutJsonDoc::object();
    wrong.root().set("challenge", forUse.root().str("challenge"));
    wrong.root().addObj("rp").set("id", "studio.tail1234.ts.net");
    wrong.root().addObj("user").set("id", SoftPasskey::base64url(passkey.user));
    REFUSED(sendTo(host, kSave, other.save(JsonDoc::parse(wrong.dump()).root(), kOrigin), cookie), 403, "passkey-failed", "issued for a sign-in");

    // A wrong answer also uses the challenge up.
    const auto asked = options(host);
    REFUSED(sendTo(host, kUse, passkey.use(asked.root(), "https://evil.tail1234.ts.net:7443")), 403, "passkey-failed", "origin");
    REFUSED(sendTo(host, kUse, passkey.use(asked.root(), kOrigin)), 403, "passkey-failed", "used up");

    const auto inTime = passkey.use(options(host).root(), kOrigin), late = passkey.use(options(host).root(), kOrigin);
    gClock += 299;
    SAME(sendTo(host, kUse, inTime).status, 200, "in time");
    gClock += 1;
    REFUSED(sendTo(host, kUse, late), 403, "passkey-failed", "too old");
    SAME(passkeys(host), 1, "passkeys");
}

void testOnlyThisComputersPasskeysAndPageWork() {
    Host host;
    const auto cookie = host.signIn(LOGIN_FROM_TAILSCALE);
    SoftPasskey passkey, next;
    savePasskey(host, passkey, cookie);
    REFUSED(sendTo(host, kUse, passkey.use(options(host).root(), kOrigin, {}, "other.tail1234.ts.net")), 403, "passkey-failed", "site");
    for (const std::string extra : {R"(,"crossOrigin":true)", R"(,"crossOrigin":0)", R"(,"crossOrigin":null)", R"(,"topOrigin":"x")", R"(,"topOrigin":null)"})
        REFUSED(sendTo(host, kUse, passkey.use(options(host).root(), kOrigin, extra)), 403, "passkey-failed", extra);
    REFUSED(sendTo(host, kUse, passkey.use(options(host).root(), kOrigin + "\\u0000.example")), 403, "passkey-failed", "NUL");
    SAME(sendTo(host, kUse, passkey.use(options(host).root(), kOrigin, R"(,"crossOrigin":false)")).status, 200, "crossOrigin false");

    host.rename("studio-2.tail1234.ts.net:7443");
    const auto state = host.get("/api/auth/state", LOGIN_FROM_TAILSCALE).body;
    CHECK(state.find(R"("passkeyOldName":true,"methods":["password","code"])") != std::string::npos);
    REFUSED(signIn(host, passkey), 403, "passkey-old-name", "old name");
    // A new one for the new name works next to it.
    savePasskey(host, next, cookie);
    SAME(signIn(host, next).status, 200, "new name");
    const auto all = lists(host.state.login);
    SAME(first(all["passkeys"]).boolean("currentName"), false, "old name");
    SAME(first(all["passkeys"], 1).boolean("currentName"), true, "new name");
}

void testBadBodiesAreRefused() {
    Host host;
    const auto cookie = host.signIn(LOGIN_FROM_TAILSCALE);
    SoftPasskey passkey, next;
    savePasskey(host, passkey, cookie);
    for (const auto& route : {kUse, kSave}) {
        const bool use = route == kUse;
        const auto good = JsonDoc::parse(use ? passkey.use(options(host).root(), kOrigin) : next.save(options(host, route, cookie).root(), kOrigin));
        // `raw` replaces the value of `key`; empty leaves the key out.
        const auto with = [&](const std::string& key, const std::string& raw) {
            std::string out = "{";
            const auto add = [&](const std::string& name, const std::string& text) { out += (out.size() > 1 ? ",\"" : "\"") + name + "\":" + text; };
            good.root().forEachObject([&](std::string_view name, JsonVal value) {
                if (name != key) add(std::string(name), value.isString() ? "\"" + value.str() + "\"" : std::to_string(value.i64()));
            });
            if (!raw.empty()) add(key, raw);
            return out + "}";
        };
        std::vector<std::string> keys = {"id", "clientDataJSON", "authenticatorData"};
        if (use) keys.push_back("signature");
        else keys.insert(keys.end(), {"publicKey", "algorithm"});
        for (const auto& key : keys) {
            for (const std::string raw : {"", "\"%\"", "5", "null", "[\"a\"]"}) {
                if (key == "algorithm" && raw == "5") continue;
                REFUSED(sendTo(host, route, with(key, raw), cookie), 403, "passkey-failed", route + " " + key + " " + raw);
            }
        }
        for (const std::string data : {"", "[]", "{", "{\"type\":5}"})
            REFUSED(sendTo(host, route, with("clientDataJSON", "\"" + SoftPasskey::base64url(data) + "\""), cookie), 403, "passkey-failed", data);
        REFUSED(sendTo(host, route, with("more", "\"" + std::string(17000, 'a') + "\""), cookie), 403, "passkey-failed", "large");
        if (use) REFUSED(sendTo(host, route, with("userHandle", "5"), cookie), 403, "passkey-failed", "user");
        REFUSED(sendTo(host, route, "{}", cookie), 403, "passkey-failed", "empty");
    }
    SAME(passkeys(host), 1, "passkeys");
    SAME(methods(host), "password ", "sign-ins");
}

void testWhoMayUseThePasskeyRoutes() {
    Host host, off(false);
    const auto cookie = host.signIn(LOGIN_FROM_TAILSCALE), direct = host.signIn(LOGIN_FROM_DIRECT);
    SoftPasskey passkey, next;
    savePasskey(host, passkey, cookie);
    const auto all = lists(host.state.login);
    const auto one = kSave + "/" + first(all["passkeys"]).str("id");
    const auto answer = passkey.use(options(host).root(), kOrigin);
    for (const auto& [method, path] : {std::pair<std::string, std::string>("POST", kUse + "/options"), {"POST", kUse}, {"POST", kSave + "/options"}, {"POST", kSave}, {"DELETE", one}}) {
        for (const auto& sent : {std::string(), direct})
            REFUSED(host.request(method, path, LOGIN_FROM_DIRECT, {.cookie = sent, .body = answer}), 403, "tailscale-only", path);
        REFUSED(off.request(method, path, LOGIN_FROM_DIRECT, {.cookie = "tr_direct=" + kAccessCode, .body = answer}), 403, "", path);
        REFUSED(off.request(method, path, LOGIN_FROM_TAILSCALE, {.body = answer}), 403, "", path);
        REFUSED(host.request(method, path, LOGIN_FROM_TAILSCALE, {.cookie = cookie, .origin = "https://evil.tail1234.ts.net:7443", .body = answer}), 403, "", path);
    }
    // None of these used the challenge.
    SAME(sendTo(host, kUse, answer).status, 200, "good");

    // Changes need a recent sign-in.
    const auto body = next.save(options(host, kSave, cookie).root(), kOrigin);
    gClock += 300;
    for (const auto& [method, path] : {std::pair<std::string, std::string>("POST", kSave + "/options"), {"POST", kSave}, {"DELETE", one}}) {
        REFUSED(host.request(method, path, LOGIN_FROM_TAILSCALE, {.body = body}), 401, "", path);
        REFUSED(host.request(method, path, LOGIN_FROM_TAILSCALE, {.cookie = cookie, .body = body}), 403, "login-recent", path);
    }
    SAME(passkeys(host), 1, "passkeys");
}

void testASignInThatEndsWhileSavingSavesNothing() {
    Host host;
    const auto cookie = host.signIn(LOGIN_FROM_TAILSCALE);
    SoftPasskey passkey;
    const auto body = passkey.save(options(host, kSave, cookie).root(), kOrigin);
    const auto client = host.open("POST", kSave, LOGIN_FROM_TAILSCALE, {.cookie = cookie, .length = body.size()});
    Sleep(200);
    SAME(host.request("POST", "/api/auth/logout", LOGIN_FROM_TAILSCALE, {.cookie = cookie}).status, 200, "logout");
    client->write(body);
    REFUSED(client->response(), 401, "login-ended", "ended");
    SAME(passkeys(host), 0, "passkeys");
}

void testKeepingAndRemoving() {
    Host host;
    const auto cookie = host.signIn(LOGIN_FROM_TAILSCALE);
    SoftPasskey one, two;
    savePasskey(host, one, cookie);
    savePasskey(host, two, cookie);
    const auto gone = signIn(host, one).cookie(), kept = signIn(host, two).cookie();
    const auto all = lists(host.state.login);
    const auto remove = [&](const std::string& id) { return host.request("DELETE", kSave + "/" + id, LOGIN_FROM_TAILSCALE, {.cookie = cookie}); };
    // The ID of a sign-in is not the ID of a passkey.
    for (const std::string id : {std::string(), std::string("0000000000000000"), std::string("x"), first(all["signIns"], 2).str("id")})
        SAME(remove(id).status, 404, id);
    const auto id = first(all["passkeys"]).str("id");
    openDesktop(host.state, "gone", host.idOf(LOGIN_FROM_TAILSCALE, gone), false);
    openDesktop(host.state, "kept", host.idOf(LOGIN_FROM_TAILSCALE, kept), false);
    SAME(remove(id).body, R"({"ok":true})", "remove");
    SAME(openDesktops(host.state), 1, "only the desktop of its sign-in is closed");
    CHECK(host.state.sessions.contains("kept"));
    SAME(remove(id).status, 404, "remove again");
    REFUSED(host.get("/api/status", LOGIN_FROM_TAILSCALE, gone), 401, "login-ended", "its sign-in");
    SAME(host.get("/api/status", LOGIN_FROM_TAILSCALE, kept).status, 200, "another passkey");
    REFUSED(signIn(host, one), 403, "passkey-unknown", "removed");

    // A new password keeps it, also after a restart.
    CHECK(perform(host.state.login, passwordBody("set-password", "another long password")).error.empty());
    SAME(methods(host), "", "sign-ins");
    SAME(signIn(host, two).status, 200, "after a new password");
    host.state.login.open(host.folder.path);
    SAME(methods(host), "passkey ", "after a restart");
    host.rename(host.site);
    SAME(signIn(host, two).status, 200, "after a restart");

    // One that cannot be written is not kept.
    SoftPasskey next;
    const auto again = host.post("another long password", LOGIN_FROM_TAILSCALE).cookie();
    const auto body = next.save(options(host, kSave, again).root(), kOrigin);
    const auto path = LoginStore::loginPath(host.folder.path);
    HANDLE held = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    CHECK(held != INVALID_HANDLE_VALUE);
    SAME(sendTo(host, kSave, body, again).status, 500, "cannot be written");
    CloseHandle(held);
    SAME(passkeys(host), 1, "passkeys");

    CHECK(perform(host.state.login, passwordBody("reset")).error.empty());
    SAME(passkeys(host), 0, "after a reset");
    REFUSED(signIn(host, two), 403, "passkey-unknown", "after a reset");
}

// Every shared passkey row, with its own challenge and signature, through the routes.
void testSharedPasskeyRows() {
    gClock = VECTOR_NOW;
    int rows = 0;
    for (const auto& row : PASSKEYS) {
        ++rows;
        const std::string name = row.name;
        const bool use = std::string(row.kind) == "use";
        // Random bytes to give out, by their number. The rest come from the system.
        std::map<size_t, Bytes> fixed = {{LOGIN_USER_ID_LEN, unhex(row.storedUser)}};
        Host host(true, [&](LoginStore& store) {
            store.random = [&fixed](uint8_t* out, size_t n) {
                const auto it = fixed.find(n);
                if (it == fixed.end()) return LoginStore::systemRandom(out, n);
                std::memcpy(out, it->second.data(), n);
                return true;
            };
        });
        const std::string https = "https://", savedFor = row.savedFor, site = row.site;
        host.rename(savedFor.substr(https.size()));
        const auto cookie = host.signIn(LOGIN_FROM_TAILSCALE);
        SoftPasskey saved;
        saved.id = unhex(row.savedCredential);
        saved.publicKey = unhex(use ? row.key : ES256[0].key);
        if (use) saved.number = row.algorithm;
        SAME(sendTo(host, kSave, saved.save(options(host, kSave, cookie).root(), savedFor), cookie).status, 200, name);
        CHECK(saved.user == unhex(row.storedUser));

        host.rename(site.substr(https.size()));
        fixed = {{LOGIN_CHALLENGE_LEN, unhex(row.challenge)}};
        SAME(options(host, std::string(row.issuedFor) == "use" ? kUse : kSave, cookie).root().str("challenge"), base64url(unhex(row.challenge)), name);
        fixed.clear();
        std::string body = "{\"id\":\"" + base64url(unhex(row.credential)) + "\",\"clientDataJSON\":\"" + base64url(unhex(row.clientData)) +
                           "\",\"authenticatorData\":\"" + base64url(unhex(row.authData)) + "\"";
        if (use) {
            body += ",\"signature\":\"" + base64url(unhex(row.signature)) + "\"";
            if (row.user[0]) body += ",\"userHandle\":\"" + base64url(unhex(row.user)) + "\"";
        } else {
            body += ",\"publicKey\":\"" + base64url(unhex(row.key)) + "\",\"algorithm\":" + std::to_string(row.algorithm);
        }
        const auto reply = sendTo(host, use ? kUse : kSave, body + "}", use ? "" : cookie);
        const std::string expected = row.expect;
        SAME(reply.status, expected == "ok" ? 200 : expected == "exists" ? 409 : 403, name);
        SAME(reply.code(), expected == "ok" ? "" : "passkey-" + expected, name);
        SAME(!reply.setCookie().empty(), use && expected == "ok", name);
    }
    CHECK(rows > 40);
}

} // namespace

int main() {
    const OwnSettings ownSettings;
    testSaveAPasskeyThenSignInWithIt();
    testRS256Passkeys();
    testOptions();
    testAChallengeWorksOnceForItsPurposeAndFiveMinutes();
    testOnlyThisComputersPasskeysAndPageWork();
    testBadBodiesAreRefused();
    testWhoMayUseThePasskeyRoutes();
    testASignInThatEndsWhileSavingSavesNothing();
    testKeepingAndRemoving();
    testSharedPasskeyRows();
    return finishTests("test_login_passkey");
}
