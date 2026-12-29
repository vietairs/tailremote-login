/* Runs the shared login test data against shared/login_core.c and shared/login_crypto.c.
 * The same data runs through Swift on the Mac (LoginCoreTests.swift). */
#include "login_core.h"
#include "login_crypto.h"
#include "login_vectors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__has_include)
#if __has_include("device_replies.h")
#include "device_replies.h"
#define HAVE_DEVICE_REPLIES 1
#endif
#endif

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define BYTES_MAX 8192

static int g_failed, g_checks;
static login_core_t *g_core;

static void check(bool ok, const char *what, const char *name) {
    g_checks++;
    if (ok) return;
    g_failed++;
    fprintf(stderr, "FAILED: %s: %s\n", what, name);
}

static void checkText(const char *got, const char *want, const char *what, const char *name) {
    check(!strcmp(got, want), what, name);
    if (strcmp(got, want)) fprintf(stderr, "        got \"%s\", want \"%s\"\n", got, want);
}

/* Returns an allocation of exactly the right size, so that a memory checker sees any
 * read past the end. */
typedef struct { uint8_t *p; size_t n; } bytes_t;

static bytes_t hex(const char *text) {
    bytes_t b = { NULL, strlen(text) / 2 };
    b.p = malloc(b.n ? b.n : 1);
    if (!b.p) abort();
    for (size_t i = 0; i < b.n; i++) {
        unsigned v = 0;
        if (sscanf(text + 2 * i, "%2x", &v) != 1) abort();
        b.p[i] = (uint8_t)v;
    }
    return b;
}

static const char *resultName(login_result_t r) {
    static const char *const names[] = { "ok", "wrong", "expired", "unknown", "old-name", "failed", "exists",
                                         "full", "unavailable" };
    return names[r];
}

static const char *decisionName(login_decision_t d) {
    static const char *const names[] = { "allow", "need-sign-in", "need-recent", "host-only", "tailscale-only",
                                         "damaged" };
    return names[d];
}

static login_from_t fromName(const char *name) {
    return !strcmp(name, "computer") ? LOGIN_FROM_COMPUTER
        : !strcmp(name, "tailscale") ? LOGIN_FROM_TAILSCALE : LOGIN_FROM_DIRECT;
}

/* ---- Setup shared by the tests ---- */

static const uint8_t SALT[LOGIN_SALT_LEN] = {1};
static const uint8_t HASH[LOGIN_HASH_LEN] = {2};
static const uint8_t USER[LOGIN_USER_ID_LEN] = {3};
static const char SITE[] = "https://studio.tail1234.ts.net:7443";

static void turnOn(uint64_t now) {
    login_load(g_core, LOGIN_FILE_NOT_FOUND, NULL, 0, false);
    check(login_set_password(g_core, SALT, LOGIN_ROUNDS, HASH, false, USER, now) == LOGIN_OK, "setup", "password");
    check(login_set_site(g_core, SITE), "setup", "site");
}

static login_result_t signIn(login_from_t from, const char *address, int label, uint64_t now, char *token, uint64_t *id) {
    uint8_t random[LOGIN_SIGN_IN_RANDOM];
    memset(random, label, sizeof(random));
    return login_use_password(g_core, from, address, "Test browser", HASH, random, now, token, id);
}

static const char *cookieHeader(login_from_t from, const char *token) {
    static char out[LOGIN_COOKIE_SIZE + 64];
    login_set_cookie(from, token, out);
    *strchr(out, ';') = '\0';
    return out;
}

/* What the cookie of this label looks like, without a sign-in. */
static void tokenFor(int label, char token[LOGIN_TOKEN_SIZE]) {
    static login_core_t *other;
    uint8_t random[LOGIN_SIGN_IN_RANDOM];
    uint64_t id;
    if (!other && !(other = calloc(1, login_core_size()))) abort();
    memset(random, label, sizeof(random));
    login_load(other, LOGIN_FILE_NOT_FOUND, NULL, 0, false);
    login_set_password(other, SALT, LOGIN_ROUNDS, HASH, false, USER, 1);
    login_use_password(other, LOGIN_FROM_TAILSCALE, "", "", HASH, random, 1, token, &id);
}

static uint64_t idFor(int label) {
    uint64_t id = 0;
    for (int i = 0; i < 8; i++) id = id << 8 | (uint8_t)label;
    return id;
}

/* ---- The shared data ---- */

static void testCrypto(void) {
    for (size_t i = 0; i < COUNT(SHA256); i++) {
        bytes_t data = hex(SHA256[i].data), want = hex(SHA256[i].hash);
        uint8_t got[32];
        check(login_sha256(data.p, data.n, got) && !memcmp(got, want.p, 32), "sha256", SHA256[i].data);
        free(data.p); free(want.p);
    }
    for (size_t i = 0; i < COUNT(PBKDF2); i++) {
        bytes_t salt = hex(PBKDF2[i].salt), want = hex(PBKDF2[i].hash);
        uint8_t got[32];
        check(login_pbkdf2(PBKDF2[i].password, strlen(PBKDF2[i].password), salt.p, PBKDF2[i].rounds, got)
              && !memcmp(got, want.p, 32), "pbkdf2", PBKDF2[i].password);
        free(salt.p); free(want.p);
    }
    uint8_t out[32];
    check(!login_pbkdf2("x", 1, SALT, 0, out), "pbkdf2", "no rounds");
    for (size_t i = 0; i < COUNT(ES256); i++) {
        bytes_t key = hex(ES256[i].key), msg = hex(ES256[i].message), sig = hex(ES256[i].signature);
        check(login_es256_key_ok(key.p, key.n) == ES256[i].keyOk, "es256 key", ES256[i].name);
        check(login_es256_verify(key.p, key.n, msg.p, msg.n, sig.p, sig.n) == ES256[i].ok, "es256", ES256[i].name);
        check(!ES256[i].keyOk || !login_rs256_key_ok(key.p, key.n), "es256 key as rs256", ES256[i].name);
        check(!ES256[i].ok || !login_rs256_verify(key.p, key.n, msg.p, msg.n, sig.p, sig.n), "es256 as rs256", ES256[i].name);
        free(key.p); free(msg.p); free(sig.p);
    }
    for (size_t i = 0; i < COUNT(RS256); i++) {
        bytes_t key = hex(RS256[i].key), msg = hex(RS256[i].message), sig = hex(RS256[i].signature);
        check(login_rs256_key_ok(key.p, key.n) == RS256[i].keyOk, "rs256 key", RS256[i].name);
        check(login_rs256_verify(key.p, key.n, msg.p, msg.n, sig.p, sig.n) == RS256[i].ok, "rs256", RS256[i].name);
        check(!RS256[i].keyOk || !login_es256_key_ok(key.p, key.n), "rs256 key as es256", RS256[i].name);
        check(!RS256[i].ok || !login_es256_verify(key.p, key.n, msg.p, msg.n, sig.p, sig.n), "rs256 as es256", RS256[i].name);
        free(key.p); free(msg.p); free(sig.p);
    }
    check(!login_rs256_key_ok(NULL, 0) && !login_rs256_verify(NULL, 0, NULL, 0, NULL, 0), "rs256", "nothing");
}

/* `flip` changes one bit: 1 in the client data, 2 in the authenticator data, 3 in the signature. */
#define RUN_PASSKEY(row, flip, out) do { \
    bytes_t challenge = hex((row).challenge), client = hex((row).clientData), credential = hex((row).credential), \
        saved = hex((row).savedCredential), stored = hex((row).storedUser), user = hex((row).user), \
        auth = hex((row).authData), key = hex((row).key), sig = hex((row).signature), good_key = hex(ES256[0].key); \
    const bool use = !strcmp((row).kind, "use"); \
    if ((flip) == 1) client.p[client.n / 2] ^= 1; \
    if ((flip) == 2) auth.p[auth.n - 1] ^= 1; \
    if ((flip) == 3) sig.p[sig.n - 1] ^= 1; \
    login_load(g_core, LOGIN_FILE_NOT_FOUND, NULL, 0, false); \
    login_set_password(g_core, SALT, LOGIN_ROUNDS, HASH, false, stored.p, VECTOR_NOW); \
    login_set_site(g_core, (row).savedFor); \
    savePasskey((row).savedFor, saved, use ? key : good_key, use ? (row).algorithm : LOGIN_ES256); \
    login_set_site(g_core, (row).site); \
    login_client_data_t data; \
    char text[LOGIN_TOKEN_SIZE], token[LOGIN_TOKEN_SIZE]; \
    uint8_t random[LOGIN_SIGN_IN_RANDOM] = {9}; \
    uint64_t id; \
    login_make_challenge(g_core, !strcmp((row).issuedFor, "use") ? LOGIN_TO_USE_PASSKEY : LOGIN_TO_SAVE_PASSKEY, \
                         "100.64.0.9", challenge.p, VECTOR_NOW, text); \
    login_read_client_data(&data, client.p, client.n, (row).type, (row).answered, (row).origin, \
                           (row).crossOrigin, (row).topOrigin); \
    (out) = resultName(use \
        ? login_use_passkey(g_core, "100.64.0.9", "Test", &data, credential.p, credential.n, user.p, user.n, \
                            auth.p, auth.n, sig.p, sig.n, random, VECTOR_NOW, token, &id) \
        : login_save_passkey(g_core, "Test", &data, credential.p, credential.n, key.p, key.n, \
                             (row).algorithm, auth.p, auth.n, random, VECTOR_NOW)); \
    free(challenge.p); free(client.p); free(credential.p); free(saved.p); free(stored.p); free(user.p); \
    free(auth.p); free(key.p); free(sig.p); free(good_key.p); \
} while (0)

/* Saves a passkey for the site that is set now, which must be `origin`. */
static login_result_t savePasskeyAs(const char *origin, bytes_t credential, bytes_t key, int32_t algorithm, int label) {
    login_client_data_t data;
    char text[LOGIN_TOKEN_SIZE];
    uint8_t random[LOGIN_CHALLENGE_LEN], auth[37] = {0};
    memset(random, label, sizeof(random));
    const char *name = login_site_name(g_core);
    login_sha256(name, strlen(name), auth);
    auth[32] = 0x45;
    if (!login_make_challenge(g_core, LOGIN_TO_SAVE_PASSKEY, "x", random, VECTOR_NOW, text)) return LOGIN_UNAVAILABLE;
    login_read_client_data(&data, random, sizeof(random), "webauthn.create", text, origin, false, false);
    return login_save_passkey(g_core, "iPhone", &data, credential.p, credential.n, key.p, key.n, algorithm,
                              auth, sizeof(auth), random, VECTOR_NOW);
}

static void savePasskey(const char *origin, bytes_t credential, bytes_t key, int32_t algorithm) {
    check(savePasskeyAs(origin, credential, key, algorithm, 7) == LOGIN_OK, "setup", "passkey");
}

static void testPasskeys(void) {
    const char *got;
    for (size_t i = 0; i < COUNT(PASSKEYS); i++) {
        RUN_PASSKEY(PASSKEYS[i], 0, got);
        checkText(got, PASSKEYS[i].expect, "passkey", PASSKEYS[i].name);
        if (strcmp(PASSKEYS[i].kind, "use") || strcmp(PASSKEYS[i].expect, "ok")) continue;
        for (int flip = 1; flip <= 3; flip++) {
            RUN_PASSKEY(PASSKEYS[i], flip, got);
            checkText(got, "failed", "passkey with one changed bit", PASSKEYS[i].name);
        }
    }
#if defined(HAVE_DEVICE_REPLIES)
    for (size_t i = 0; i < COUNT(DEVICE_REPLIES); i++) {
        RUN_PASSKEY(DEVICE_REPLIES[i], 0, got);
        checkText(got, "ok", "device reply", DEVICE_REPLIES[i].name);
        if (strcmp(DEVICE_REPLIES[i].kind, "use")) continue;
        for (int flip = 1; flip <= 3; flip++) {
            RUN_PASSKEY(DEVICE_REPLIES[i], flip, got);
            checkText(got, "failed", "device reply with one changed bit", DEVICE_REPLIES[i].name);
        }
    }
#else
    printf("SKIPPED: replies of real devices. tests/vectors/device-replies.json is not there.\n");
#endif
}

static void testRoutes(void) {
    for (size_t i = 0; i < COUNT(ROUTE_ROWS); i++) {
        const login_from_t from = fromName(ROUTE_ROWS[i].from);
        const login_from_t other = from == LOGIN_FROM_DIRECT ? LOGIN_FROM_TAILSCALE : LOGIN_FROM_DIRECT;
        const char *login = ROUTE_ROWS[i].login, *state = ROUTE_ROWS[i].signIn, *cookie = NULL;
        char token[LOGIN_TOKEN_SIZE], name[300];
        uint64_t id = 0, seen = 1;
        turnOn(VECTOR_NOW - 1000);
        if (!strcmp(login, "off")) login_set_on(g_core, false, VECTOR_NOW - 1000);
        if (!strcmp(login, "damaged")) login_load(g_core, LOGIN_FILE_UNREADABLE, NULL, 0, true);
        const bool valid = !strcmp(state, "old") || !strcmp(state, "recent");
        if (valid || !strcmp(state, "other")) {
            signIn(valid ? from : other, "a", 'a', !strcmp(state, "recent") ? VECTOR_NOW : VECTOR_NOW - 1000, token, &id);
            cookie = cookieHeader(from, token);
        } else if (!strcmp(state, "ended")) {
            tokenFor('z', token);
            cookie = cookieHeader(from, token);
        }
        snprintf(name, sizeof(name), "%s %s from %s, login %s, sign-in %s", ROUTE_ROWS[i].method,
                 ROUTE_ROWS[i].path, ROUTE_ROWS[i].from, login, state);
        checkText(decisionName(login_check(g_core, from, ROUTE_ROWS[i].method, ROUTE_ROWS[i].path, cookie,
                                           VECTOR_NOW, &seen)), ROUTE_ROWS[i].expect, "route", name);
        const bool stops = !strcmp(ROUTE_ROWS[i].expect, "host-only");
        check(seen == (valid && !stops ? id : 0), "sign-in ID", name);
    }
}

static void testFiles(void) {
    static uint8_t out[LOGIN_FILE_MAX];
    for (size_t i = 0; i < COUNT(LOGIN_FILES); i++) {
        bytes_t bytes = hex(LOGIN_FILES[i].bytes);
        const char *found = LOGIN_FILES[i].found;
        login_state_t state;
        login_load(g_core, !strcmp(found, "bytes") ? LOGIN_FILE_BYTES : !strcmp(found, "unreadable")
                   ? LOGIN_FILE_UNREADABLE : LOGIN_FILE_NOT_FOUND, bytes.p, bytes.n, LOGIN_FILES[i].marker);
        login_state(g_core, LOGIN_FROM_TAILSCALE, NULL, VECTOR_NOW, &state);
        checkText(state.damaged ? "damaged" : state.on ? "on" : "off", LOGIN_FILES[i].expect, "login.dat", LOGIN_FILES[i].name);
        check(!state.damaged || (state.on && !state.password_set), "damaged asks for a sign-in", LOGIN_FILES[i].name);
        const size_t n = login_save(g_core, out, sizeof(out));
        const bool good = !state.damaged && !strcmp(found, "bytes");
        check(n == (good ? bytes.n : 0) && (!good || !memcmp(out, bytes.p, n)), "login.dat round trip", LOGIN_FILES[i].name);
        if (good) check(!login_save(g_core, out, n - 1), "login.dat into a small buffer", LOGIN_FILES[i].name);
        free(bytes.p);
    }
    for (size_t i = 0; i < COUNT(SIGN_IN_FILES); i++) {
        bytes_t login = hex(SIGN_IN_FILES[i].login), bytes = hex(SIGN_IN_FILES[i].bytes);
        login_sign_in_t s;
        int n = 0;
        login_load(g_core, LOGIN_FILE_BYTES, login.p, login.n, true);
        const bool ok = login_load_sign_ins(g_core, bytes.p, bytes.n);
        while (login_sign_in_at(g_core, (size_t)n, VECTOR_NOW, &s)) n++;
        check(ok == (SIGN_IN_FILES[i].expect >= 0) && n == (ok ? SIGN_IN_FILES[i].expect : 0), "sign-ins.dat", SIGN_IN_FILES[i].name);
        if (ok && !login_sign_ins_unsaved(g_core, VECTOR_NOW)) {
            const size_t size = login_save_sign_ins(g_core, VECTOR_NOW, out, sizeof(out));
            check(size == bytes.n && !memcmp(out, bytes.p, size), "sign-ins.dat round trip", SIGN_IN_FILES[i].name);
            check(!login_save_sign_ins(g_core, VECTOR_NOW, out, size - 1), "sign-ins.dat into a small buffer", SIGN_IN_FILES[i].name);
        }
        free(login.p); free(bytes.p);
    }
}

/* One step of a scenario. A label is one letter that stands for a sign-in or challenge. */
static const char *runStep(size_t i, uint64_t now) {
    static char number[16];
    const char *action = STEPS[i].action, *text = STEPS[i].text, *address = STEPS[i].address;
    const login_from_t from = fromName(STEPS[i].from);
    const int label = text[0];
    char token[LOGIN_TOKEN_SIZE], out[LOGIN_TOKEN_SIZE];
    uint8_t random[LOGIN_SIGN_IN_RANDOM];
    uint64_t id;
    memset(random, label, sizeof(random));

    if (!strcmp(action, "make-code")) {
        static const char digits[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        for (int k = 0; k < LOGIN_CODE_LEN; k++) random[k] = (uint8_t)(strchr(digits, text[k]) - digits + 0xE0);
        const login_result_t r = login_make_code(g_core, random, now, out);
        check(strcmp(out, r == LOGIN_OK ? text : "") == 0, "code text", text);
        return resultName(r);
    }
    if (!strcmp(action, "use-code")) return resultName(login_use_code(g_core, from, address, "Test", text, random, now, token, &id));
    if (!strcmp(action, "attempt")) {
        snprintf(number, sizeof(number), "%u", (unsigned)login_begin_attempt(g_core, from, address, now));
        return number;
    }
    if (!strcmp(action, "count-attempts")) {
        int allowed = 0;
        for (int k = 0; k < STEPS[i].times; k++) allowed += login_begin_attempt(g_core, from, address, now) == 0;
        snprintf(number, sizeof(number), "%d", allowed);
        return number;
    }
    if (!strcmp(action, "give-back")) return login_give_back_attempt(g_core, from, address), "";
    if (!strcmp(action, "set-password")) return resultName(login_set_password(g_core, SALT, LOGIN_ROUNDS, HASH, false, USER, now));
    if (!strcmp(action, "on") || !strcmp(action, "off")) return resultName(login_set_on(g_core, action[1] == 'n', now));
    if (!strcmp(action, "sign-in")) return resultName(signIn(from, address, label, now, token, &id));
    if (!strcmp(action, "sign-out")) return login_end_sign_in(g_core, idFor(label)) ? "yes" : "no";
    if (!strcmp(action, "status") || !strcmp(action, "change")) { /* a signed-in route, and one that needs a recent sign-in */
        const bool change = action[0] == 'c';
        tokenFor(label, token);
        return decisionName(login_check(g_core, from, change ? "POST" : "GET", change ? "/api/auth/passkeys" : "/api/status",
                                        cookieHeader(from, token), now, &id));
    }
    if (!strcmp(action, "alive")) return login_sign_in_alive(g_core, idFor(label)) ? "yes" : "no";
    if (!strcmp(action, "open-desktop")) return login_desktop_opened(g_core, idFor(label)) ? "yes" : "no";
    if (!strcmp(action, "close-desktop")) return login_desktop_closed(g_core, idFor(label), now), "";
    if (!strcmp(action, "make-challenge")) {
        return login_make_challenge(g_core, LOGIN_TO_USE_PASSKEY, address, random, now, out) ? "yes" : "no";
    }
    if (!strcmp(action, "answer")) { /* with a passkey that nobody saved */
        login_client_data_t data;
        tokenFor(label, out); /* the same bytes give the same text */
        login_read_client_data(&data, random, 1, "webauthn.get", out, SITE, false, false);
        return resultName(login_use_passkey(g_core, address, "Test", &data, random, 32, NULL, 0, random, 37,
                                            random, 8, random, now, token, &id));
    }
    return "no such step";
}

static void testScenarios(void) {
    for (size_t i = 0; i < COUNT(STEPS); i++) {
        if (!i || strcmp(STEPS[i].scenario, STEPS[i - 1].scenario)) turnOn(VECTOR_NOW);
        const int times = strcmp(STEPS[i].action, "count-attempts") ? STEPS[i].times : 1;
        for (int k = 0; k < times; k++) {
            checkText(runStep(i, VECTOR_NOW + (uint64_t)STEPS[i].at), STEPS[i].expect, STEPS[i].action, STEPS[i].scenario);
        }
    }
}

/* ---- What the shared data does not cover ---- */

static void testCookies(void) {
    char token[LOGIN_TOKEN_SIZE], other[LOGIN_TOKEN_SIZE], text[LOGIN_COOKIE_SIZE], header[400];
    uint64_t id;
    login_state_t state;
    turnOn(VECTOR_NOW);
    signIn(LOGIN_FROM_TAILSCALE, "a", 'a', VECTOR_NOW, token, &id);
    tokenFor('b', other);
    check(strlen(token) == LOGIN_TOKEN_SIZE - 1 && id == idFor('a'), "cookie", "token and ID");
    snprintf(header, sizeof(header), "__Host-tr_session=%s; Path=/; Max-Age=7776000; HttpOnly; Secure; SameSite=Strict", token);
    login_set_cookie(LOGIN_FROM_TAILSCALE, token, text);
    checkText(text, header, "cookie", "Tailscale");
    login_set_cookie(LOGIN_FROM_DIRECT, NULL, text);
    checkText(text, "tr_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict", "cookie", "cleared");

    const struct { const char *format; bool sent, valid; } rows[] = {
        { "__Host-tr_session=%s", true, true }, { "a=b;  __Host-tr_session=%s ; c=d", true, true },
        { "a=b;__Host-tr_session=%s;", true, true }, { "__Host-tr_session=x; __Host-tr_session=%s", true, true },
        { "__Host-tr_session=%s; __Host-tr_session=x", true, true },
        { "tr_session=%s", false, false }, { "x__Host-tr_session=%s", false, false }, { "__Host-tr_sessionx=%s", false, false },
        { "__Host-tr_session=%sA", true, false }, { "__Host-tr_session=\"%s\"", true, false },
        { "__host-tr_session=%s", false, false }, { "%s", false, false }, { ";;; =%s", false, false },
        { "__Host-tr_session=", false, false }, { "__Host-tr_session", false, false }, { "", false, false },
    };
    for (size_t i = 0; i < COUNT(rows); i++) {
        snprintf(header, sizeof(header), rows[i].format, token);
        login_state(g_core, LOGIN_FROM_TAILSCALE, header, VECTOR_NOW, &state);
        check(state.cookie_sent == rows[i].sent && state.signed_in == rows[i].valid && state.recent == rows[i].valid, "cookie header", rows[i].format);
    }
    login_state(g_core, LOGIN_FROM_TAILSCALE, cookieHeader(LOGIN_FROM_TAILSCALE, other), VECTOR_NOW, &state);
    check(state.cookie_sent && !state.signed_in, "cookie header", "unknown value");
    login_state(g_core, LOGIN_FROM_TAILSCALE, cookieHeader(LOGIN_FROM_TAILSCALE, token), VECTOR_NOW + 300, &state);
    check(state.signed_in && !state.recent, "cookie header", "five minutes later");
}

static void testShownText(void) {
    static const struct { const char *in, *out; } rows[] = {
        { "Safari on iPhone", "Safari on iPhone" }, { "", "" }, { NULL, "" },
        { "red \x1b[31m\x7f\n", "red  [31m  " }, { "c1 \xC2\x9B!", "c1   !" }, { "\xC2\xA9 kept", "\xC2\xA9 kept" },
        { "1234567890123456789012345678901234567890123456789012345678901234567890",
          "1234567890123456789012345678901234567890123456789012345678901234" },
        { "12345678901234567890123456789012345678901234567890123456789012\xE2\x82\xAC",
          "12345678901234567890123456789012345678901234567890123456789012" },
    };
    uint8_t random[LOGIN_SIGN_IN_RANDOM] = {5};
    char token[LOGIN_TOKEN_SIZE];
    uint64_t id;
    login_sign_in_t s;
    for (size_t i = 0; i < COUNT(rows); i++) {
        turnOn(VECTOR_NOW);
        login_use_password(g_core, LOGIN_FROM_DIRECT, "fe80::1", rows[i].in, HASH, random, VECTOR_NOW, token, &id);
        check(login_sign_in_at(g_core, 0, VECTOR_NOW, &s), "shown name", "listed");
        checkText(s.name, rows[i].out, "shown name", rows[i].out);
        check(id == 1 && s.id == 1 && s.from == LOGIN_FROM_DIRECT && s.method == LOGIN_BY_PASSWORD
              && !strcmp(s.address, "fe80::1") && s.created_at == VECTOR_NOW, "shown sign-in", rows[i].out);
    }
}

static void testSmallCalls(void) {
    static const struct { const char *in, *name; } sites[] = {
        { "https://studio.tail1234.ts.net:7443", "studio.tail1234.ts.net" }, { "https://Studio.ts.net/", "studio.ts.net" },
        { "https://studio.ts.net:443", "studio.ts.net" }, { "http://studio.ts.net", "" }, { "https://", "" },
        { "https://a.b/c", "" }, { "https://a.b:", "" }, { "https://a.b:123456", "" }, { "https://user@a.b", "" },
        { "https://[fd7a::1]:7443", "" }, { "https://a.b:7443x", "" }, { NULL, "" },
    };
    char id[LOGIN_ID_SIZE], long_site[400];
    uint8_t salt[LOGIN_SALT_LEN], user[LOGIN_USER_ID_LEN];
    uint32_t rounds;
    turnOn(VECTOR_NOW);
    for (size_t i = 0; i < COUNT(sites); i++) {
        check(login_set_site(g_core, sites[i].in) == (sites[i].name[0] != 0), "site", sites[i].in ? sites[i].in : "none");
        checkText(login_site_name(g_core), sites[i].name, "site", sites[i].in ? sites[i].in : "none");
    }
    memset(long_site, 'a', sizeof(long_site));
    memcpy(long_site, "https://", 8);
    long_site[8 + 254] = '\0';
    check(!login_set_site(g_core, long_site), "site", "254 characters");
    memcpy(long_site + 8 + 253, ":12345", 7);
    check(login_set_site(g_core, long_site), "site", "253 characters");

    login_id_text(0x0123456789ABCDEFULL, id);
    checkText(id, "0123456789abcdef", "ID", "as text");
    check(login_id_parse(id) == 0x0123456789ABCDEFULL, "ID", "from text");
    check(!login_id_parse("0123456789abcde") && !login_id_parse("0123456789abcdef0") && !login_id_parse("0123456789ABCDEF")
          && !login_id_parse("0123456789abcdeg") && !login_id_parse("") && !login_id_parse(NULL), "ID", "bad text");

    check(login_is_code("K0M1N2") && login_is_code("k0m-1n2") && login_is_code(" K0 M1 N2 "), "typed text", "code");
    check(!login_is_code("K0M1N") && !login_is_code("K0M1N23") && !login_is_code("") && !login_is_code(NULL)
          && !login_is_code("K 0 M 1 - - N 2") && !login_is_code("a long pass phrase"), "typed text", "password");

    check(login_password_params(g_core, salt, &rounds) && !memcmp(salt, SALT, sizeof(salt)) && rounds == LOGIN_ROUNDS, "password", "salt");
    check(login_user_id(g_core, user) && !memcmp(user, USER, sizeof(user)), "user ID", "first");
}

static void testPassword(void) {
    char token[LOGIN_TOKEN_SIZE];
    uint8_t wrong[LOGIN_HASH_LEN], other_user[LOGIN_USER_ID_LEN] = {8}, user[LOGIN_USER_ID_LEN], random[LOGIN_SIGN_IN_RANDOM] = {1}, salt[LOGIN_SALT_LEN];
    uint32_t rounds;
    uint64_t id = 9;
    login_state_t state;
    turnOn(VECTOR_NOW);
    memcpy(wrong, HASH, sizeof(wrong));
    wrong[31] ^= 1;
    check(login_use_password(g_core, LOGIN_FROM_DIRECT, "a", "", wrong, random, VECTOR_NOW, token, &id) == LOGIN_WRONG
          && !id && !token[0], "password", "wrong");
    check(login_use_password(g_core, LOGIN_FROM_COMPUTER, "a", "", HASH, random, VECTOR_NOW, token, &id) == LOGIN_UNAVAILABLE, "password", "not a listener");
    check(login_set_password(g_core, SALT, LOGIN_ROUNDS - 1, wrong, false, USER, VECTOR_NOW) == LOGIN_UNAVAILABLE
          && login_use_password(g_core, LOGIN_FROM_DIRECT, "a", "", HASH, random, VECTOR_NOW, token, &id) == LOGIN_OK, "password", "too few rounds change nothing");
    check(login_set_password(g_core, SALT, LOGIN_ROUNDS, wrong, true, other_user, VECTOR_NOW) == LOGIN_OK
          && login_user_id(g_core, user) && !memcmp(user, USER, sizeof(user)), "password", "user ID stays");
    check(login_use_password(g_core, LOGIN_FROM_DIRECT, "a", "", HASH, random, VECTOR_NOW, token, &id) == LOGIN_WRONG, "password", "old one after a change");

    login_load(g_core, LOGIN_FILE_NOT_FOUND, NULL, 0, false);
    check(login_set_on(g_core, true, VECTOR_NOW) == LOGIN_UNAVAILABLE && login_set_on(g_core, false, VECTOR_NOW) == LOGIN_OK
          && login_sign_out_all(g_core, VECTOR_NOW) == LOGIN_UNAVAILABLE && !login_password_params(g_core, salt, &rounds)
          && !login_user_id(g_core, user) && login_sign_in_alive(g_core, 0) && login_desktop_opened(g_core, 0), "never set up", "calls");

    login_load(g_core, LOGIN_FILE_UNREADABLE, NULL, 0, false);
    check(login_set_on(g_core, false, VECTOR_NOW) == LOGIN_UNAVAILABLE && login_set_on(g_core, true, VECTOR_NOW) == LOGIN_UNAVAILABLE
          && login_set_password(g_core, SALT, LOGIN_ROUNDS, HASH, false, USER, VECTOR_NOW) == LOGIN_UNAVAILABLE
          && login_use_password(g_core, LOGIN_FROM_DIRECT, "a", "", (const uint8_t[32]){0}, random, VECTOR_NOW, token, &id) == LOGIN_UNAVAILABLE
          && !login_password_params(g_core, salt, &rounds) && !login_sign_in_alive(g_core, 0) && !login_desktop_opened(g_core, 0), "damaged", "calls");
    check(login_set_password(g_core, SALT, LOGIN_ROUNDS, HASH, true, USER, VECTOR_NOW) == LOGIN_OK, "damaged", "reset");
    login_state(g_core, LOGIN_FROM_DIRECT, NULL, VECTOR_NOW, &state);
    check(state.on && !state.damaged && state.password_set, "damaged", "state after a reset");
}

static void testSavedSignIns(void) {
    static uint8_t login[LOGIN_FILE_MAX], old[LOGIN_FILE_MAX], now_file[LOGIN_FILE_MAX];
    char token[LOGIN_TOKEN_SIZE];
    uint64_t id;
    login_sign_in_t s;
    turnOn(VECTOR_NOW);
    login_save_sign_ins(g_core, VECTOR_NOW, old, sizeof(old));
    check(!login_sign_ins_unsaved(g_core, VECTOR_NOW), "saving", "nothing new");
    signIn(LOGIN_FROM_TAILSCALE, "100.64.0.9", 'a', VECTOR_NOW, token, &id);
    check(login_sign_ins_unsaved(g_core, VECTOR_NOW), "saving", "sign-in");
    const size_t old_n = login_save_sign_ins(g_core, VECTOR_NOW, old, sizeof(old));
    login_check(g_core, LOGIN_FROM_TAILSCALE, "GET", "/api/status", cookieHeader(LOGIN_FROM_TAILSCALE, token), VECTOR_NOW + 3599, &id);
    check(!login_sign_ins_unsaved(g_core, VECTOR_NOW + 3599) && login_sign_ins_unsaved(g_core, VECTOR_NOW + 3600), "saving", "use, once an hour");

    size_t n = login_save(g_core, login, sizeof(login));
    login_load(g_core, LOGIN_FILE_BYTES, login, n, true);
    check(login_load_sign_ins(g_core, old, old_n) && login_sign_in_at(g_core, 0, VECTOR_NOW, &s) && s.id == idFor('a'), "restart", "sign-in stays");
    check(login_check(g_core, LOGIN_FROM_TAILSCALE, "GET", "/api/status", cookieHeader(LOGIN_FROM_TAILSCALE, token), VECTOR_NOW, &id) == LOGIN_ALLOW, "restart", "cookie works");

    /* Every way of ending all sign-ins makes the old file useless, even within one second. */
    for (int i = 0; i < 4; i++) {
        login_load(g_core, LOGIN_FILE_BYTES, login, n, true);
        login_load_sign_ins(g_core, old, old_n);
        if (i == 0) login_set_password(g_core, SALT, LOGIN_ROUNDS, HASH, false, USER, VECTOR_NOW);
        if (i == 1) login_set_password(g_core, SALT, LOGIN_ROUNDS, HASH, true, USER, VECTOR_NOW);
        if (i == 2) login_sign_out_all(g_core, VECTOR_NOW);
        if (i == 3) { login_set_on(g_core, false, VECTOR_NOW); login_set_on(g_core, true, VECTOR_NOW); }
        check(!login_sign_in_at(g_core, 0, VECTOR_NOW, &s) && login_sign_ins_unsaved(g_core, VECTOR_NOW), "end all", "list is empty");
        const size_t changed = login_save(g_core, now_file, sizeof(now_file));
        login_load(g_core, LOGIN_FILE_BYTES, now_file, changed, true);
        check(!login_load_sign_ins(g_core, old, old_n), "end all", "old copy is refused");
    }

    turnOn(VECTOR_NOW);
    signIn(LOGIN_FROM_TAILSCALE, "a", 'a', VECTOR_NOW, token, &id);
    signIn(LOGIN_FROM_DIRECT, "b", 'b', VECTOR_NOW, token, &id);
    login_end_listener(g_core, LOGIN_FROM_DIRECT);
    check(login_sign_in_alive(g_core, idFor('a')) && !login_sign_in_alive(g_core, idFor('b')), "end one listener", "Direct Network");
}

static void testPasskeyList(const char *key_text, int32_t algorithm) {
    static uint8_t file[LOGIN_FILE_MAX];
    bytes_t key = hex(key_text);
    uint8_t credential[LOGIN_CREDENTIAL_MAX] = {0};
    login_passkey_t k;
    login_state_t state;
    turnOn(VECTOR_NOW);
    for (int i = 0; i <= LOGIN_MAX_PASSKEYS; i++) {
        credential[0] = (uint8_t)i;
        const login_result_t r = savePasskeyAs(SITE, (bytes_t){ credential, sizeof(credential) }, key, algorithm, i + 1);
        check(r == (i < LOGIN_MAX_PASSKEYS ? LOGIN_OK : LOGIN_PASSKEY_FULL), "passkey list", "16 fit");
    }
    check(login_passkey_at(g_core, 15, &k) && k.id == idFor(16) && k.credential_n == 255 && k.credential[0] == 15
          && k.current_name && !strcmp(k.name, "iPhone") && k.created_at == VECTOR_NOW && !login_passkey_at(g_core, 16, &k), "passkey list", "last entry");
    const size_t n = login_save(g_core, file, sizeof(file));
    check(n > 0, "passkey list", "full file fits");

    login_set_site(g_core, "https://new-name.ts.net");
    login_state(g_core, LOGIN_FROM_TAILSCALE, NULL, VECTOR_NOW, &state);
    check(login_passkey_at(g_core, 0, &k) && !k.current_name && !state.passkey_here && state.passkey_old_name, "passkey list", "after a rename");
    login_set_site(g_core, SITE);
    login_state(g_core, LOGIN_FROM_TAILSCALE, NULL, VECTOR_NOW, &state);
    check(state.passkey_here && !state.passkey_old_name, "passkey list", "current name");
    check(login_remove_passkey(g_core, idFor(1)) && !login_remove_passkey(g_core, idFor(1)) && login_passkey_at(g_core, 14, &k)
          && !login_passkey_at(g_core, 15, &k) && login_passkey_at(g_core, 0, &k) && k.id == idFor(2), "passkey list", "remove");
    login_set_password(g_core, SALT, LOGIN_ROUNDS, HASH, false, USER, VECTOR_NOW);
    check(login_passkey_at(g_core, 14, &k), "passkey list", "stays after a password change");
    login_set_password(g_core, SALT, LOGIN_ROUNDS, HASH, true, USER, VECTOR_NOW);
    check(!login_passkey_at(g_core, 0, &k), "passkey list", "empty after a reset");
    login_state(g_core, LOGIN_FROM_TAILSCALE, NULL, VECTOR_NOW, &state);
    check(!state.passkey_here && !state.passkey_old_name, "passkey list", "state after a reset");

    login_load(g_core, LOGIN_FILE_BYTES, file, n, true);
    check(login_passkey_at(g_core, 15, &k) && k.id == idFor(16), "passkey list", "after a restart");
    free(key.p);

    /* A passkey sign-in ends with its passkey. */
    const char *got;
    login_sign_in_t s;
    RUN_PASSKEY(PASSKEYS[0], 0, got);
    checkText(got, "ok", "passkey sign-in", "good");
    check(login_sign_in_at(g_core, 0, VECTOR_NOW, &s) && s.method == LOGIN_BY_PASSKEY && s.from == LOGIN_FROM_TAILSCALE
          && login_passkey_at(g_core, 0, &k), "passkey sign-in", "listed");
    check(login_remove_passkey(g_core, k.id) && !login_sign_in_alive(g_core, s.id), "passkey sign-in", "ends with its passkey");
}

/* A signature by the key of a shared row, on a file that was loaded again. */
static const char *useSaved(const uint8_t *file, size_t n, const char *name) {
    for (size_t i = 0; i < COUNT(PASSKEYS); i++) {
        if (strcmp(PASSKEYS[i].name, name)) continue;
        bytes_t challenge = hex(PASSKEYS[i].challenge), client = hex(PASSKEYS[i].clientData), auth = hex(PASSKEYS[i].authData),
            credential = hex(PASSKEYS[i].credential), sig = hex(PASSKEYS[i].signature);
        login_client_data_t data;
        char text[LOGIN_TOKEN_SIZE];
        uint8_t random[LOGIN_SIGN_IN_RANDOM] = {9};
        uint64_t id;
        login_load(g_core, LOGIN_FILE_BYTES, file, n, true);
        login_set_site(g_core, SITE);
        login_make_challenge(g_core, LOGIN_TO_USE_PASSKEY, "a", challenge.p, VECTOR_NOW, text);
        login_read_client_data(&data, client.p, client.n, "webauthn.get", text, SITE, false, false);
        const char *got = resultName(login_use_passkey(g_core, "a", "Test", &data, credential.p, credential.n, NULL, 0,
                                                       auth.p, auth.n, sig.p, sig.n, random, VECTOR_NOW, text, &id));
        free(challenge.p); free(client.p); free(auth.p); free(credential.p); free(sig.p);
        return got;
    }
    return "no such row";
}

/* An RS256 passkey changes the form of login.dat, and only while it is there. */
static void testKeysInTheFile(void) {
    static uint8_t before[LOGIN_FILE_MAX], with[LOGIN_FILE_MAX], after[LOGIN_FILE_MAX];
    bytes_t es256 = hex(ES256[0].key), rs256 = hex(RS256[0].key), saved = hex(PASSKEYS[0].savedCredential);
    uint8_t other[] = {1, 2, 3};
    turnOn(VECTOR_NOW);
    check(savePasskeyAs(SITE, saved, es256, LOGIN_ES256, 1) == LOGIN_OK, "keys in the file", "ES256");
    const size_t before_n = login_save(g_core, before, sizeof(before));
    check(before_n && before[4] == 1, "keys in the file", "ES256 only is version 1");
    check(!strcmp(useSaved(before, before_n, "good"), "ok"), "keys in the file", "ES256 after a restart");
    login_load(g_core, LOGIN_FILE_BYTES, before, before_n, true);
    login_set_site(g_core, SITE);
    check(savePasskeyAs(SITE, (bytes_t){ other, sizeof(other) }, rs256, LOGIN_RS256, 2) == LOGIN_OK, "keys in the file", "RS256");
    const size_t with_n = login_save(g_core, with, sizeof(with));
    check(with_n && with[4] == 2, "keys in the file", "RS256 is version 2");
    check(!strcmp(useSaved(with, with_n, "good"), "ok"), "keys in the file", "ES256 next to RS256");
    login_load(g_core, LOGIN_FILE_BYTES, with, with_n, true);
    check(login_remove_passkey(g_core, idFor(2)), "keys in the file", "remove");
    const size_t after_n = login_save(g_core, after, sizeof(after));
    check(after_n == before_n && !memcmp(after, before, before_n), "keys in the file", "same bytes as before");

    /* The number of the algorithm in the file decides nothing by itself. */
    for (int rsa = 0; rsa < 2; rsa++) {
        const char *row = rsa ? "RS256: good" : "good";
        turnOn(VECTOR_NOW);
        check(savePasskeyAs(SITE, saved, rsa ? rs256 : es256, rsa ? LOGIN_RS256 : LOGIN_ES256, 1) == LOGIN_OK, "changed algorithm", "save");
        const size_t n = login_save(g_core, after, sizeof(after));
        check(!strcmp(useSaved(after, n, row), "ok"), "changed algorithm", "not changed yet");
        const uint32_t number = (uint32_t)(rsa ? LOGIN_ES256 : LOGIN_RS256);
        for (int i = 0; i < 4; i++) after[4 + 1 + 1 + 8 + 4 + 16 + 32 + 16 + 1 + 8 + 8 + i] = (uint8_t)(number >> (8 * i));
        login_sha256(after, n - 32, after + n - 32);
        checkText(useSaved(after, n, row), "failed", "changed algorithm", row);
    }
    free(es256.p); free(rs256.p); free(saved.p);
}

int main(void) {
    g_core = calloc(1, login_core_size());
    if (!g_core) return 1;
    testCrypto();
    testRoutes();
    testFiles();
    testScenarios();
    testPasskeys();
    testCookies();
    testShownText();
    testSmallCalls();
    testPassword();
    testSavedSignIns();
    testPasskeyList(ES256[0].key, LOGIN_ES256);
    testPasskeyList(RS256[0].key, LOGIN_RS256);
    testKeysInTheFile();
    free(g_core);
    printf("test_login: %d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}
