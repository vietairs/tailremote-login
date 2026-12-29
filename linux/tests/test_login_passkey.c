#include "login_host.h"
#include "login_crypto.h"
#include "tr_login_cli.h"

#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <sys/stat.h>

#define USE  "/api/auth/passkey"
#define SAVE "/api/auth/passkeys"
#define SITE "https://linux.ts.net:7443"

/* One JSON body. A value is JSON text; "" leaves the field out. */
typedef struct {
    int n;
    struct { char key[24], value[3000]; } field[8];
} body_t;

/* A device with one passkey. It answers the options of the host as a browser does. */
typedef struct {
    EVP_PKEY *key; /* ES256, or RS256 as Windows Hello makes it on some PCs */
    uint8_t id[LOGIN_CREDENTIAL_MAX], user[LOGIN_USER_ID_LEN];
    size_t id_n;
    char user_text[48];
} passkey_t;

static void put_text(body_t *b, const char *key, const char *value) {
    for (int i = 0; i <= b->n; ++i) {
        if (i < b->n && strcmp(b->field[i].key, key) != 0) continue;
        if (i == b->n) b->n++;
        assert(b->n <= 8);
        snprintf(b->field[i].key, sizeof(b->field[i].key), "%s", key);
        snprintf(b->field[i].value, sizeof(b->field[i].value), "%s", value);
        return;
    }
}

static void put_bytes(body_t *b, const char *key, const void *data, size_t n) {
    char text[3000] = "\"";
    assert(n <= 2000);
    tr_base64url_encode((const uint8_t *)data, n, text + 1);
    strcat(text, "\"");
    put_text(b, key, text);
}

static const char *render(const body_t *b) {
    static char out[16000];
    size_t n = 0;
    for (int i = 0; i < b->n; ++i) {
        if (!b->field[i].value[0]) continue;
        n += (size_t)snprintf(out + n, sizeof(out) - n, "%s\"%s\":%s", n ? "," : "{", b->field[i].key, b->field[i].value);
    }
    snprintf(out + n, sizeof(out) - n, "%s}", n ? "" : "{");
    return out;
}

static passkey_t passkey_with(EVP_PKEY *key, size_t id_n) {
    passkey_t p;
    memset(&p, 0, sizeof(p));
    p.key = key;
    p.id_n = id_n;
    assert(p.key && tr_login_random(p.id, id_n));
    return p;
}

static passkey_t new_passkey(void) { return passkey_with(EVP_EC_gen("P-256"), 32); }
static bool is_rs256(const passkey_t *p) { return EVP_PKEY_is_a(p->key, "RSA") == 1; }

static size_t client_data(char out[600], const char *type, const char *options, const char *origin, const char *extra) {
    return (size_t)snprintf(out, 600, "{\"type\":\"%s\",\"challenge\":\"%s\",\"origin\":\"%s\"%s}",
                            type, t_field(options, "challenge"), origin, extra);
}

/* The start of the authenticator data: the site and the flags. */
static size_t auth_data(uint8_t *out, const char *site, uint8_t flags) {
    assert(login_sha256((const uint8_t *)site, strlen(site), out));
    memset(out + 32, 0, 5);
    out[32] = flags;
    return 37;
}

/* The key as the authenticator writes it. No host reads it, but it makes the reply longer. */
static size_t cose_key(const passkey_t *p, const uint8_t *der, uint8_t *out) {
    static const uint8_t es256[] = { 0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 0x20 };
    static const uint8_t rs256[] = { 0xa4, 1, 3, 3, 0x39, 1, 0, 0x20, 0x59, 1, 0 };
    if (is_rs256(p)) {
        memcpy(out, rs256, sizeof(rs256));
        memcpy(out + 11, der + 33, 256);
        memcpy(out + 267, "\x21\x43\x01\x00\x01", 5);
        return 272;
    }
    memcpy(out, es256, sizeof(es256));
    memcpy(out + 10, der + 27, 32);
    memcpy(out + 42, "\x22\x58\x20", 3);
    memcpy(out + 45, der + 59, 32);
    return 77;
}

static body_t answer_save(passkey_t *p, const char *options, const char *origin) {
    body_t b = {0};
    uint8_t auth[700], *der = NULL;
    char text[600];
    size_t user_n = 0;
    /* The ID of the site comes first, then the one of the user. */
    const char *rp = strstr(options, "\"rp\":{"), *user = strstr(options, "\"user\":{");
    assert(rp && user);
    snprintf(p->user_text, sizeof(p->user_text), "%s", t_field(user, "id"));
    assert(tr_base64url_decode(p->user_text, p->user, &user_n) && user_n == LOGIN_USER_ID_LEN);
    size_t n = auth_data(auth, t_field(rp, "id"), 0x5d);
    memset(auth + n, 0, 17);
    auth[n + 17] = (uint8_t)p->id_n;
    memcpy(auth + n + 18, p->id, p->id_n);
    n += 18 + p->id_n;
    const int der_n = i2d_PUBKEY(p->key, &der);
    assert(der_n == (is_rs256(p) ? 294 : 91));
    n += cose_key(p, der, auth + n);
    put_bytes(&b, "id", p->id, p->id_n);
    put_bytes(&b, "publicKey", der, (size_t)der_n);
    put_text(&b, "algorithm", is_rs256(p) ? "-257" : "-7");
    put_text(&b, "name", "\"iPhone \xc2\xb7 Safari\"");
    put_bytes(&b, "clientDataJSON", text, client_data(text, "webauthn.create", options, origin, ""));
    put_bytes(&b, "authenticatorData", auth, n);
    OPENSSL_free(der);
    return b;
}

static body_t answer_use(const passkey_t *p, const char *options, const char *origin, const char *site, const char *extra) {
    body_t b = {0};
    uint8_t message[37 + LOGIN_HASH_LEN], signature[256];
    char text[600];
    size_t signature_n = sizeof(signature);
    const size_t n = auth_data(message, site ? site : t_field(options, "rpId"), 0x1d);
    const size_t client_n = client_data(text, "webauthn.get", options, origin, extra ? extra : "");
    assert(login_sha256((const uint8_t *)text, client_n, message + n));
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    assert(ctx && EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, p->key) == 1);
    assert(EVP_DigestSign(ctx, signature, &signature_n, message, sizeof(message)) == 1);
    EVP_MD_CTX_free(ctx);
    put_bytes(&b, "id", p->id, p->id_n);
    put_bytes(&b, "clientDataJSON", text, client_n);
    put_bytes(&b, "authenticatorData", message, n);
    put_bytes(&b, "signature", signature, signature_n);
    put_bytes(&b, "userHandle", p->user, sizeof(p->user));
    return b;
}

static reply_t post(const char *path, const char *cookie, const body_t *b) {
    return t_call(TAILSCALE, "POST", path, cookie, b ? render(b) : "{}");
}

static reply_t options(const char *route, const char *cookie) {
    char path[64];
    snprintf(path, sizeof(path), "%s/options", route);
    const reply_t r = post(path, cookie, NULL);
    assert(r.status == 200 && strlen(t_field(r.body, "challenge")) == 43);
    return r;
}

static const char *origin(void) {
    static char text[200];
    snprintf(text, sizeof(text), "https://%s", t_site);
    return text;
}

/* Tailscale reports another name for this computer. */
static void rename_computer(const char *site) {
    snprintf(t_site, sizeof(t_site), "%s", site);
    pthread_mutex_lock(&t_host->mu);
    snprintf(t_host->ts.url, sizeof(t_host->ts.url), "https://%s", site);
    pthread_mutex_unlock(&t_host->mu);
}

static passkey_t save_this(passkey_t p, const char *cookie) {
    const reply_t asked = options(SAVE, cookie);
    const body_t b = answer_save(&p, asked.body, origin());
    const reply_t r = post(SAVE, cookie, &b);
    assert(r.status == 200 && strcmp(r.body, "{\"ok\":true}") == 0 && !r.cookie[0]);
    return p;
}
static passkey_t saved_passkey(const char *cookie) { return save_this(new_passkey(), cookie); }

static reply_t use_with(const passkey_t *p, const char *cookie, const char *from, const char *site, const char *extra) {
    const reply_t asked = options(USE, NULL);
    const body_t b = answer_use(p, asked.body, from, site, extra);
    return post(USE, cookie, &b);
}
static reply_t use(const passkey_t *p) { return use_with(p, NULL, origin(), NULL, NULL); }

static void check_refused(const reply_t *r, int status, const char *code) {
    if (r->status != status || strcmp(t_field(r->body, "code"), code) != 0) {
        fprintf(stderr, "%d %s\nnot %d %s\n", r->status, r->body, status, code);
        abort();
    }
    assert(t_has(r, "\"authRequired\":true") == (status == 401) && !r->cookie[0]);
}

static tr_jv_t *lists(void) {
    const reply_t r = t_call(COMPUTER, "POST", "/api/login", NULL, "{\"action\":\"devices\"}");
    assert(r.status == 200);
    return tr_json_parse(r.body, strlen(r.body));
}

static size_t count(const char *list) {
    tr_jv_t *all = lists();
    const size_t n = tr_jv_len(tr_jv_get(all, list));
    tr_json_free(all);
    return n;
}

static const char *value(const char *list, size_t i, const char *key) {
    static char out[4][80];
    static int turn;
    turn = (turn + 1) % 4;
    tr_jv_t *all = lists();
    snprintf(out[turn], sizeof(out[0]), "%s", tr_jv_str(tr_jv_get(tr_jv_at(tr_jv_get(all, list), i), key), ""));
    tr_json_free(all);
    return out[turn];
}

static void begin(char cookie[128]) {
    snprintf(t_site, sizeof(t_site), "linux.ts.net:7443");
    t_new_folder();
    t_start(false);
    t_set_password("set-password", PASSWORD);
    if (cookie) t_sign_in(TAILSCALE, cookie);
}

static void end(void) {
    t_stop();
    t_remove_folder();
}

/* ---- Saving and signing in ---- */

static void test_save_a_passkey_then_sign_in_with_it(void) {
    char cookie[128], new[128];
    begin(cookie);
    passkey_t p = saved_passkey(cookie);
    reply_t r = t_call(TAILSCALE, "GET", "/api/auth/state", NULL, NULL);
    assert(t_has(&r, "\"methods\":[\"passkey\",\"password\",\"code\"]") && t_has(&r, "\"passkeyOldName\":false"));
    r = t_call(DIRECT, "GET", "/api/auth/state", NULL, NULL);
    assert(t_has(&r, "\"methods\":[\"code\",\"password\"]"));

    r = use(&p);
    assert(r.status == 200 && strcmp(r.body, "{\"ok\":true}") == 0);
    assert(strstr(r.head, "HttpOnly; Secure; SameSite=Strict") && strcmp(r.cookie, cookie) != 0);
    snprintf(new, sizeof(new), "%s", r.cookie);
    assert(t_call(TAILSCALE, "GET", "/api/status", new, NULL).status == 200);
    r = t_call(TAILSCALE, "GET", "/api/auth/state", new, NULL);
    assert(t_has(&r, "\"signedIn\":true,\"recent\":true"));
    assert(strcmp(value("signIns", 1, "method"), "passkey") == 0 && strcmp(value("signIns", 1, "name"), "Safari, iPhone") == 0);
    assert(strcmp(value("signIns", 1, "address"), "100.64.0.9") == 0);
    assert(count("passkeys") == 1 && strcmp(value("passkeys", 0, "name"), "iPhone \xc2\xb7 Safari") == 0);
    r = t_call(TAILSCALE, "GET", "/api/auth/devices", new, NULL);
    assert(t_has(&r, "\"createdAt\":1800000000,\"currentName\":true}]"));

    /* A browser may leave the user ID out. */
    r = options(USE, NULL);
    body_t b = answer_use(&p, r.body, SITE, NULL, NULL);
    put_text(&b, "userHandle", "");
    assert(post(USE, NULL, &b).status == 200);
    EVP_PKEY_free(p.key);
    end();
}

/* Also the most and the longest that a host keeps: 16 passkeys, each with 255 bytes of ID. */
static void test_rs256_passkeys(void) {
    static const char *const named[] = { "", "-7", "-257" };
    char cookie[128], one[96];
    EVP_PKEY *key = EVP_RSA_gen(2048), *other_key = EVP_RSA_gen(2048);
    passkey_t saved[16];
    begin(cookie);
    for (int i = 0; i < 16; ++i) saved[i] = save_this(passkey_with(key, LOGIN_CREDENTIAL_MAX), cookie);
    passkey_t more = passkey_with(key, LOGIN_CREDENTIAL_MAX);
    reply_t r = options(SAVE, cookie);
    body_t b = answer_save(&more, r.body, SITE);
    r = post(SAVE, cookie, &b);
    check_refused(&r, 403, "passkey-failed");
    for (int restarted = 0; restarted < 2; ++restarted) {
        assert(count("passkeys") == 16 && use(&saved[0]).status == 200 && use(&saved[15]).status == 200);
        if (restarted) break;
        t_stop();
        t_start(false);
    }

    /* Another key with the ID of a saved one, of either kind. What a sign-in names as its algorithm
     * counts for nothing. */
    passkey_t other[2] = { passkey_with(other_key, 32), new_passkey() };
    for (int i = 0; i < 3; ++i) {
        r = options(USE, NULL);
        b = answer_use(&saved[0], r.body, SITE, NULL, NULL);
        put_text(&b, "algorithm", named[i]);
        assert(post(USE, NULL, &b).status == 200);
        for (int k = 0; k < 2; ++k) {
            passkey_t wrong = saved[0];
            wrong.key = other[k].key;
            r = options(USE, NULL);
            b = answer_use(&wrong, r.body, SITE, NULL, NULL);
            put_text(&b, "algorithm", named[i]);
            r = post(USE, NULL, &b);
            check_refused(&r, 403, "passkey-failed");
        }
    }

    /* The named algorithm must fit the key. */
    snprintf(one, sizeof(one), SAVE "/%s", value("passkeys", 0, "id"));
    assert(t_call(TAILSCALE, "DELETE", one, cookie, NULL).status == 200);
    for (int k = 0; k < 2; ++k) {
        r = options(SAVE, cookie);
        b = answer_save(&other[k], r.body, SITE);
        put_text(&b, "algorithm", k ? "-257" : "-7");
        r = post(SAVE, cookie, &b);
        check_refused(&r, 403, "passkey-failed");
    }
    assert(count("passkeys") == 15);
    EVP_PKEY_free(key);
    EVP_PKEY_free(other_key);
    EVP_PKEY_free(other[1].key);
    end();
}

static void test_options(void) {
    char cookie[128], expect[1200], id[48];
    begin(cookie);
    passkey_t p = saved_passkey(cookie);
    reply_t r = options(USE, NULL);
    snprintf(expect, sizeof(expect), "{\"challenge\":\"%s\",\"timeout\":300000,\"rpId\":\"linux.ts.net\",\"userVerification\":\"required\"}",
             t_field(r.body, "challenge"));
    assert(strcmp(r.body, expect) == 0);
    const reply_t save = options(SAVE, cookie);
    assert(strcmp(t_field(save.body, "challenge"), t_field(r.body, "challenge")) != 0);
    tr_base64url_encode(p.id, p.id_n, id);
    snprintf(expect, sizeof(expect),
             "{\"challenge\":\"%s\",\"timeout\":300000,\"rp\":{\"id\":\"linux.ts.net\",\"name\":\"%s\"},"
             "\"user\":{\"id\":\"%s\",\"name\":\"%s\",\"displayName\":\"%s\"},"
             "\"pubKeyCredParams\":[{\"type\":\"public-key\",\"alg\":-7},{\"type\":\"public-key\",\"alg\":-257}],"
             "\"excludeCredentials\":[{\"type\":\"public-key\",\"id\":\"%s\"}],"
             "\"authenticatorSelection\":{\"residentKey\":\"required\",\"requireResidentKey\":true,\"userVerification\":\"required\"},"
             "\"attestation\":\"none\"}",
             t_field(save.body, "challenge"), t_host->hostname, p.user_text, t_host->hostname, t_host->hostname, id);
    assert(t_host->hostname[0] && strcmp(save.body, expect) == 0);

    /* Without its own Tailscale address the host has no domain for passkeys. */
    tr_jb_t jb;
    tr_jb_init(&jb, 64);
    tr_login_set_site(t_host->login, NULL);
    assert(!tr_login_passkey_options(t_host->login, LOGIN_TO_USE_PASSKEY, "a", "Test", &jb));
    tr_jb_free(&jb);
    EVP_PKEY_free(p.key);
    end();
}

static void test_a_challenge_works_once_for_its_purpose_and_five_minutes(void) {
    char cookie[128];
    begin(cookie);
    passkey_t p = saved_passkey(cookie), other = new_passkey();
    reply_t asked = options(USE, NULL), save = options(SAVE, cookie), r;
    body_t b = answer_use(&p, asked.body, SITE, NULL, NULL);
    assert(post(USE, NULL, &b).status == 200);
    r = post(USE, NULL, &b);
    check_refused(&r, 403, "passkey-failed");

    /* Issued for the other purpose. */
    b = answer_use(&p, save.body, SITE, "linux.ts.net", NULL);
    r = post(USE, NULL, &b);
    check_refused(&r, 403, "passkey-failed");
    save = options(SAVE, cookie);
    asked = options(USE, NULL);
    char *at = strstr(save.body, "\"challenge\":\"");
    memcpy(at + 13, t_field(asked.body, "challenge"), 43);
    b = answer_save(&other, save.body, SITE);
    r = post(SAVE, cookie, &b);
    check_refused(&r, 403, "passkey-failed");

    /* A wrong answer also uses the challenge up. */
    asked = options(USE, NULL);
    b = answer_use(&p, asked.body, "https://evil.ts.net:7443", NULL, NULL);
    r = post(USE, NULL, &b);
    check_refused(&r, 403, "passkey-failed");
    b = answer_use(&p, asked.body, SITE, NULL, NULL);
    r = post(USE, NULL, &b);
    check_refused(&r, 403, "passkey-failed");

    asked = options(USE, NULL);
    const body_t in_time = answer_use(&p, asked.body, SITE, NULL, NULL);
    asked = options(USE, NULL);
    const body_t late = answer_use(&p, asked.body, SITE, NULL, NULL);
    atomic_fetch_add(&t_now, 299);
    assert(post(USE, NULL, &in_time).status == 200);
    atomic_fetch_add(&t_now, 1);
    r = post(USE, NULL, &late);
    check_refused(&r, 403, "passkey-failed");
    assert(count("passkeys") == 1);
    EVP_PKEY_free(p.key);
    EVP_PKEY_free(other.key);
    end();
}

static void test_only_this_computers_passkeys_and_page_work(void) {
    static const char *const extra[] = {
        ",\"crossOrigin\":true", ",\"crossOrigin\":0", ",\"crossOrigin\":null",
        ",\"topOrigin\":\"" SITE "\"", ",\"topOrigin\":null",
    };
    char cookie[128];
    begin(cookie);
    passkey_t p = saved_passkey(cookie), unknown = new_passkey();
    reply_t r = use(&unknown);
    check_refused(&r, 403, "passkey-unknown");
    r = use_with(&p, NULL, SITE, "other.ts.net", NULL);
    check_refused(&r, 403, "passkey-failed");
    for (int i = 0; i < 5; ++i) {
        r = use_with(&p, NULL, SITE, NULL, extra[i]);
        check_refused(&r, 403, "passkey-failed");
    }
    r = use_with(&p, NULL, SITE "\\u0000.example", NULL, NULL);
    check_refused(&r, 403, "passkey-failed");
    assert(use_with(&p, NULL, SITE, NULL, ",\"crossOrigin\":false").status == 200);

    rename_computer("linux-2.ts.net:7443");
    r = t_call(TAILSCALE, "GET", "/api/auth/state", NULL, NULL);
    assert(t_has(&r, "\"passkeyOldName\":true") && t_has(&r, "\"methods\":[\"password\",\"code\"]"));
    r = use(&p);
    check_refused(&r, 403, "passkey-old-name");
    r = t_call(TAILSCALE, "GET", "/api/auth/devices", cookie, NULL);
    assert(t_has(&r, "\"currentName\":false") && !t_has(&r, "\"currentName\":true"));

    /* A new one for the new name works next to it. */
    passkey_t second = saved_passkey(cookie);
    assert(use(&second).status == 200);
    r = t_call(TAILSCALE, "GET", "/api/auth/devices", cookie, NULL);
    assert(t_has(&r, "\"currentName\":false") && t_has(&r, "\"currentName\":true"));
    EVP_PKEY_free(p.key);
    EVP_PKEY_free(unknown.key);
    EVP_PKEY_free(second.key);
    end();
}

static void test_bad_bodies_are_refused(void) {
    static const char *const bad[] = { "", "\"%\"", "5", "null", "[\"a\"]" };
    static const char *const pages[] = { "", "[]", "{", "{\"type\":5}" };
    char cookie[128];
    begin(cookie);
    passkey_t p = saved_passkey(cookie), other = new_passkey();
    for (int saving = 0; saving < 2; ++saving) {
        const char *route = saving ? SAVE : USE;
        const char *needed[] = { "id", "clientDataJSON", "authenticatorData", saving ? "publicKey" : "signature", "algorithm" };
        reply_t r = options(route, cookie);
        const body_t good = saving ? answer_save(&other, r.body, SITE) : answer_use(&p, r.body, SITE, NULL, NULL);
        for (int k = 0; k < 4 + saving; ++k) {
            for (int v = 0; v < 5; ++v) {
                body_t b = good;
                /* 5 is a number, but not the right algorithm. */
                put_text(&b, needed[k], bad[v]);
                r = post(route, cookie, &b);
                check_refused(&r, 403, "passkey-failed");
            }
        }
        for (int i = 0; i < 4; ++i) {
            body_t b = good;
            put_bytes(&b, "clientDataJSON", pages[i], strlen(pages[i]));
            r = post(route, cookie, &b);
            check_refused(&r, 403, "passkey-failed");
        }
        if (!saving) {
            body_t b = good;
            put_text(&b, "userHandle", "5");
            r = post(route, cookie, &b);
            check_refused(&r, 403, "passkey-failed");
        }
        char *large = (char *)malloc(20000);
        assert(large);
        const int n = snprintf(large, 20000, "%s", render(&good));
        memcpy(large + n - 1, ",\"more\":\"", 9);
        memset(large + n + 8, 'a', 17000);
        memcpy(large + n + 17008, "\"}", 3);
        r = t_call(TAILSCALE, "POST", route, cookie, large);
        check_refused(&r, 403, "passkey-failed");
        free(large);
        r = post(route, cookie, NULL);
        check_refused(&r, 403, "passkey-failed");
        r = t_call(TAILSCALE, "POST", route, cookie, "nonsense");
        check_refused(&r, 403, "passkey-failed");
    }
    assert(count("passkeys") == 1 && count("signIns") == 1);
    EVP_PKEY_free(p.key);
    EVP_PKEY_free(other.key);
    end();
}

/* ---- Who may use the routes ---- */

static void test_passkey_routes_need_tailscale(void) {
    char cookie[128], direct[128], one[64], code[64];
    begin(cookie);
    t_sign_in(DIRECT, direct);
    passkey_t p = saved_passkey(cookie);
    snprintf(one, sizeof(one), SAVE "/%s", value("passkeys", 0, "id"));
    const char *routes[][2] = { { "POST", USE "/options" }, { "POST", USE }, { "POST", SAVE "/options" }, { "POST", SAVE }, { "DELETE", one } };
    reply_t r = options(USE, NULL);
    const body_t b = answer_use(&p, r.body, SITE, NULL, NULL);
    for (int i = 0; i < 5; ++i) {
        for (int c = 0; c < 2; ++c) {
            r = t_call(DIRECT, routes[i][0], routes[i][1], c ? direct : NULL, render(&b));
            check_refused(&r, 403, "tailscale-only");
        }
        t_origin = "https://evil.ts.net:7443";
        r = t_call(TAILSCALE, routes[i][0], routes[i][1], cookie, render(&b));
        t_origin = NULL;
        check_refused(&r, 403, "");
    }
    assert(count("passkeys") == 1);
    /* None of these used the challenge. */
    assert(post(USE, NULL, &b).status == 200);
    EVP_PKEY_free(p.key);
    assert(t_call(COMPUTER, "POST", "/api/login", NULL, "{\"action\":\"off\"}").status == 200);
    snprintf(code, sizeof(code), "tr_auth=%s", t_host->direct_token);
    for (int i = 0; i < 5; ++i) {
        r = t_call(DIRECT, routes[i][0], routes[i][1], code, "{}");
        check_refused(&r, 403, "");
        r = t_call(TAILSCALE, routes[i][0], routes[i][1], NULL, "{}");
        check_refused(&r, 403, "");
    }
    end();
}

static void test_changes_need_a_recent_sign_in(void) {
    char cookie[128], one[64];
    begin(cookie);
    passkey_t p = saved_passkey(cookie), other = new_passkey();
    snprintf(one, sizeof(one), SAVE "/%s", value("passkeys", 0, "id"));
    const char *routes[][2] = { { "POST", SAVE "/options" }, { "POST", SAVE }, { "DELETE", one } };
    reply_t r = options(SAVE, cookie);
    const body_t b = answer_save(&other, r.body, SITE);
    for (int late = 0; late < 2; ++late) {
        if (late) atomic_fetch_add(&t_now, 300);
        for (int i = 0; i < 3; ++i) {
            r = t_call(TAILSCALE, routes[i][0], routes[i][1], late ? cookie : NULL, render(&b));
            check_refused(&r, late ? 403 : 401, late ? "login-recent" : "");
        }
    }
    assert(count("passkeys") == 1);
    EVP_PKEY_free(p.key);
    EVP_PKEY_free(other.key);
    end();
}

static char g_leaving[128];
static void leave(void) { assert(t_call(TAILSCALE, "POST", "/api/auth/logout", g_leaving, NULL).status == 200); }

static void test_a_sign_in_that_ends_while_saving_saves_nothing(void) {
    begin(g_leaving);
    passkey_t p = new_passkey();
    reply_t r = options(SAVE, g_leaving);
    const body_t b = answer_save(&p, r.body, SITE);
    t_before_body = leave;
    r = post(SAVE, g_leaving, &b);
    check_refused(&r, 401, "login-ended");
    assert(count("passkeys") == 0);
    EVP_PKEY_free(p.key);
    end();
}

/* ---- Keeping and removing ---- */

static void test_a_passkey_survives_a_new_password_but_not_a_reset(void) {
    char cookie[128];
    begin(cookie);
    passkey_t p = saved_passkey(cookie);
    assert(use(&p).status == 200);
    t_set_password("set-password", "another long password");
    assert(count("signIns") == 0 && count("passkeys") == 1);
    assert(use(&p).status == 200);
    t_stop();
    t_start(false);
    assert(count("signIns") == 1 && strcmp(value("signIns", 0, "method"), "passkey") == 0);
    assert(use(&p).status == 200);
    t_set_password("reset", PASSWORD);
    assert(count("signIns") == 0 && count("passkeys") == 0);
    const reply_t r = use(&p);
    check_refused(&r, 403, "passkey-unknown");
    EVP_PKEY_free(p.key);
    end();
}

static int desktops(void) {
    int n = 0;
    pthread_mutex_lock(&t_host->mu);
    for (int i = 0; i < TR_MAX_SESSIONS; ++i) n += t_host->sessions[i] != NULL;
    pthread_mutex_unlock(&t_host->mu);
    return n;
}

static reply_t remove_one(const char *id, const char *cookie) {
    char path[64];
    snprintf(path, sizeof(path), SAVE "/%s", id);
    return t_call(TAILSCALE, "DELETE", path, cookie, NULL);
}

static void test_removing_a_passkey_ends_its_sign_ins_only(void) {
    static const char offer[] = "{\"sdp\":\"v=0\",\"displayID\":\"1\"}";
    char cookie[128], gone[128], kept[128], first_id[32], body[80];
    begin(cookie);
    passkey_t first = saved_passkey(cookie), second = saved_passkey(cookie);
    snprintf(gone, sizeof(gone), "%s", use(&first).cookie);
    snprintf(kept, sizeof(kept), "%s", use(&second).cookie);
    const char *all[] = { cookie, gone, kept };
    for (int i = 0; i < 3; ++i) assert(t_call(TAILSCALE, "POST", "/api/offer", all[i], offer).status == 200);
    assert(desktops() == 3);

    /* The ID of a sign-in is not the ID of a passkey. */
    const char *wrong[] = { "", "0000000000000000", "x", value("signIns", 2, "id") };
    for (int i = 0; i < 4; ++i) assert(remove_one(wrong[i], cookie).status == 404);
    snprintf(first_id, sizeof(first_id), "%s", value("passkeys", 0, "id"));
    const reply_t done = remove_one(first_id, cookie);
    assert(done.status == 200 && strcmp(done.body, "{\"ok\":true}") == 0);
    assert(desktops() == 2 && remove_one(first_id, cookie).status == 404);
    reply_t r = t_call(TAILSCALE, "GET", "/api/status", gone, NULL);
    check_refused(&r, 401, "login-ended");
    assert(t_call(TAILSCALE, "GET", "/api/status", kept, NULL).status == 200);
    r = use(&first);
    check_refused(&r, 403, "passkey-unknown");
    assert(use(&second).status == 200);

    snprintf(body, sizeof(body), "{\"action\":\"remove\",\"id\":\"%s\"}", value("passkeys", 0, "id"));
    r = t_call(COMPUTER, "POST", "/api/login", NULL, body);
    assert(r.status == 200 && t_has(&r, "\"passkeys\":[]"));
    assert(count("signIns") == 1 && strcmp(value("signIns", 0, "method"), "password") == 0 && desktops() == 1);
    t_stop();
    t_start(false);
    assert(count("passkeys") == 0);
    EVP_PKEY_free(first.key);
    EVP_PKEY_free(second.key);
    end();
}

static void test_signing_in_again_with_a_passkey_replaces_the_old_sign_in(void) {
    char cookie[128];
    begin(cookie);
    passkey_t p = saved_passkey(cookie), unknown = new_passkey();
    reply_t r = use_with(&unknown, cookie, SITE, NULL, NULL);
    check_refused(&r, 403, "passkey-unknown");
    assert(count("signIns") == 1); /* a failed try ends nothing */
    const reply_t done = use_with(&p, cookie, SITE, NULL, NULL);
    assert(done.status == 200 && count("signIns") == 1 && strcmp(value("signIns", 0, "method"), "passkey") == 0);
    r = t_call(TAILSCALE, "GET", "/api/status", cookie, NULL);
    check_refused(&r, 401, "login-ended");
    assert(t_call(TAILSCALE, "GET", "/api/status", done.cookie, NULL).status == 200);
    EVP_PKEY_free(p.key);
    EVP_PKEY_free(unknown.key);
    end();
}

static void test_a_passkey_that_cannot_be_written_is_not_kept(void) {
    char cookie[128];
    begin(cookie);
    passkey_t kept = saved_passkey(cookie), p = new_passkey();
    reply_t r = options(SAVE, cookie);
    const body_t b = answer_save(&p, r.body, SITE);
    assert(remove(t_path("login.dat")) == 0 && mkdir(t_path("login.dat"), 0700) == 0);
    r = post(SAVE, cookie, &b);
    check_refused(&r, 500, "");
    assert(count("passkeys") == 1);
    assert(remove_one(value("passkeys", 0, "id"), cookie).status == 500);
    assert(count("passkeys") == 1 && use(&kept).status == 200);
    EVP_PKEY_free(kept.key);
    EVP_PKEY_free(p.key);
    end();
}

/* ---- Shared data ---- */

static uint8_t g_fixed_user[LOGIN_USER_ID_LEN], g_fixed_challenge[LOGIN_CHALLENGE_LEN];
static atomic_bool g_fix_user, g_fix_challenge;

static bool fixed_random(uint8_t *out, size_t n) {
    if (n == sizeof(g_fixed_user) && atomic_load(&g_fix_user)) memcpy(out, g_fixed_user, n);
    else if (n == sizeof(g_fixed_challenge) && atomic_load(&g_fix_challenge)) memcpy(out, g_fixed_challenge, n);
    else return tr_login_random(out, n);
    return true;
}

static size_t hex(const tr_jv_t *row, const char *key, uint8_t *out) {
    const char *text = tr_jv_str(tr_jv_get(row, key), NULL);
    assert(text);
    const size_t n = strlen(text) / 2;
    for (size_t i = 0; i < n; ++i) {
        unsigned v = 0;
        assert(sscanf(text + 2 * i, "%2x", &v) == 1);
        out[i] = (uint8_t)v;
    }
    return n;
}

static void put_hex(body_t *b, const char *key, const tr_jv_t *row, const char *from) {
    uint8_t data[2000];
    put_bytes(b, key, data, hex(row, from, data));
}

/* Every shared passkey row, with its own challenge and signature, through the routes. */
static void test_shared_passkey_rows(void) {
    size_t n = 0;
    char *text = t_read_file(TR_VECTORS_DIR "/login-vectors.json", &n);
    tr_jv_t *root = tr_json_parse(text ? text : "", n);
    const tr_jv_t *rows = tr_jv_get(root, "passkeys"), *good = tr_jv_at(tr_jv_get(root, "es256"), 0);
    assert(tr_jv_len(rows) > 40);
    atomic_store(&t_now, (uint64_t)tr_jv_i64(tr_jv_get(root, "now"), 0));
    t_random = fixed_random;
    for (size_t i = 0; i < tr_jv_len(rows); ++i) {
        const tr_jv_t *row = tr_jv_at(rows, i);
        const char *name = tr_jv_str(tr_jv_get(row, "name"), ""), *expect = tr_jv_str(tr_jv_get(row, "expect"), "");
        const char *saved_for = tr_jv_str(tr_jv_get(row, "savedFor"), "");
        const bool uses = strcmp(tr_jv_str(tr_jv_get(row, "kind"), ""), "use") == 0;
        const bool for_use = strcmp(tr_jv_str(tr_jv_get(row, "issuedFor"), ""), "use") == 0;
        char cookie[128], challenge[48];
        assert(hex(row, "storedUser", g_fixed_user) == LOGIN_USER_ID_LEN && hex(row, "challenge", g_fixed_challenge) == LOGIN_CHALLENGE_LEN);
        atomic_store(&g_fix_user, true);
        begin(NULL);
        rename_computer(saved_for + 8);
        t_sign_in(TAILSCALE, cookie);
        reply_t r = options(SAVE, cookie);
        passkey_t first = new_passkey();
        body_t b = answer_save(&first, r.body, saved_for);
        assert(memcmp(first.user, g_fixed_user, sizeof(first.user)) == 0);
        EVP_PKEY_free(first.key);
        put_hex(&b, "id", row, "savedCredential");
        put_hex(&b, "publicKey", uses ? row : good, "key");
        char algorithm[24];
        snprintf(algorithm, sizeof(algorithm), "%lld", (long long)tr_jv_i64(tr_jv_get(row, "algorithm"), 0));
        put_text(&b, "algorithm", uses ? algorithm : "-7");
        assert(post(SAVE, cookie, &b).status == 200);

        rename_computer(tr_jv_str(tr_jv_get(row, "site"), "") + 8);
        atomic_store(&g_fix_challenge, true);
        r = options(for_use ? USE : SAVE, cookie);
        tr_base64url_encode(g_fixed_challenge, sizeof(g_fixed_challenge), challenge);
        assert(strcmp(t_field(r.body, "challenge"), challenge) == 0);
        atomic_store(&g_fix_challenge, false);
        atomic_store(&g_fix_user, false);
        memset(&b, 0, sizeof(b));
        put_hex(&b, "id", row, "credential");
        put_hex(&b, "clientDataJSON", row, "clientData");
        put_hex(&b, "authenticatorData", row, "authData");
        if (uses) {
            put_hex(&b, "signature", row, "signature");
            if (tr_jv_str(tr_jv_get(row, "user"), "")[0]) put_hex(&b, "userHandle", row, "user");
        } else {
            put_hex(&b, "publicKey", row, "key");
            put_text(&b, "algorithm", algorithm);
        }
        r = post(uses ? USE : SAVE, uses ? NULL : cookie, &b);
        const bool ok = strcmp(expect, "ok") == 0;
        char code[32] = "";
        if (!ok) snprintf(code, sizeof(code), "passkey-%s", expect);
        if (r.status != (ok ? 200 : strcmp(expect, "exists") == 0 ? 409 : 403) || strcmp(t_field(r.body, "code"), code) != 0 ||
            (r.cookie[0] != 0) != (uses && ok)) {
            fprintf(stderr, "%s: %d %s, not %s\n", name, r.status, r.body, expect);
            abort();
        }
        end();
    }
    t_random = NULL;
    tr_json_free(root);
    free(text);
}

static void put_reply(body_t *b, const tr_jv_t *reply) {
    static const char *const fields[] = { "id", "publicKey", "clientDataJSON", "authenticatorData", "signature", "userHandle" };
    memset(b, 0, sizeof(*b));
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        const char *text = tr_jv_str(tr_jv_get(reply, fields[i]), NULL);
        char quoted[3000];
        if (!text) continue;
        snprintf(quoted, sizeof(quoted), "\"%s\"", text);
        put_text(b, fields[i], quoted);
    }
    if (tr_jv_get(reply, "algorithm")) {
        char algorithm[24];
        snprintf(algorithm, sizeof(algorithm), "%lld", (long long)tr_jv_i64(tr_jv_get(reply, "algorithm"), 0));
        put_text(b, "algorithm", algorithm);
    }
}

static void fix_random(const tr_jv_t *reply, const char *key, uint8_t *out, size_t n, atomic_bool *on) {
    const char *text = tr_jv_str(tr_jv_get(reply, key), "");
    uint8_t data[64];
    size_t got = 0;
    assert(strlen(text) < 80 && tr_base64url_decode(text, data, &got) && got == n);
    memcpy(out, data, n);
    atomic_store(on, true);
}

static void test_recorded_replies_of_real_devices(void) {
    size_t n = 0;
    char *text = t_read_file(TR_VECTORS_DIR "/device-replies.json", &n);
    if (!text) {
        printf("SKIPPED: replies of real devices. tests/vectors/device-replies.json is not there.\n");
        return;
    }
    tr_jv_t *root = tr_json_parse(text, n);
    assert(tr_jv_len(root) > 0);
    t_random = fixed_random;
    for (size_t i = 0; i < tr_jv_len(root); ++i) {
        const tr_jv_t *saved = tr_jv_at(root, i);
        const char *site = tr_jv_str(tr_jv_get(saved, "origin"), ""), *id = tr_jv_str(tr_jv_get(saved, "id"), "");
        char cookie[128];
        body_t b;
        if (strcmp(tr_jv_str(tr_jv_get(saved, "kind"), ""), "save") != 0 || strncmp(site, "https://", 8) != 0) continue;
        fix_random(saved, "user", g_fixed_user, sizeof(g_fixed_user), &g_fix_user);
        begin(NULL);
        rename_computer(site + 8);
        t_sign_in(TAILSCALE, cookie);
        fix_random(saved, "challenge", g_fixed_challenge, sizeof(g_fixed_challenge), &g_fix_challenge);
        (void)options(SAVE, cookie);
        put_reply(&b, saved);
        assert(post(SAVE, cookie, &b).status == 200);
        for (size_t j = 0; j < tr_jv_len(root); ++j) {
            const tr_jv_t *used = tr_jv_at(root, j);
            if (strcmp(tr_jv_str(tr_jv_get(used, "kind"), ""), "use") != 0 || strcmp(tr_jv_str(tr_jv_get(used, "id"), ""), id) != 0) continue;
            fix_random(used, "challenge", g_fixed_challenge, sizeof(g_fixed_challenge), &g_fix_challenge);
            (void)options(USE, NULL);
            put_reply(&b, used);
            assert(post(USE, NULL, &b).status == 200);
        }
        atomic_store(&g_fix_user, false);
        atomic_store(&g_fix_challenge, false);
        end();
    }
    t_random = NULL;
    tr_json_free(root);
    free(text);
}

/* The window and the command ask before any browser has told the host its address. */
static void test_a_restarted_host_knows_the_name_of_its_passkeys(void) {
    static const char devices[] = "{\"action\":\"devices\"}";
    char cookie[128], action[] = "devices", option[] = "--port", port[] = "1", *args[] = { action, option, port };
    begin(cookie);
    const passkey_t p = saved_passkey(cookie);
    EVP_PKEY_free(p.key);
    t_stop();
    t_start(false);
    reply_t r = t_call(COMPUTER, "POST", "/api/login", NULL, devices);
    assert(r.status == 200 && t_has(&r, "\"currentName\":true"));
    t_stop();
    snprintf(t_site, sizeof(t_site), "renamed.ts.net:7443");
    t_start(false);
    r = t_call(COMPUTER, "POST", "/api/login", NULL, devices);
    assert(r.status == 200 && t_has(&r, "\"currentName\":false"));

    /* A command that works on the files cannot know the name, so it says nothing about it. */
    t_listen();
    const int code = tr_login_cli_main(3, args);
    const char *heard = t_heard();
    assert(code == 0 && strstr(heard, "Passkeys:\n") && !strstr(heard, "another computer name"));
    end();
}

int main(void) {
    test_save_a_passkey_then_sign_in_with_it();
    test_rs256_passkeys();
    test_options();
    test_a_challenge_works_once_for_its_purpose_and_five_minutes();
    test_only_this_computers_passkeys_and_page_work();
    test_bad_bodies_are_refused();
    test_passkey_routes_need_tailscale();
    test_changes_need_a_recent_sign_in();
    test_a_sign_in_that_ends_while_saving_saves_nothing();
    test_a_passkey_survives_a_new_password_but_not_a_reset();
    test_removing_a_passkey_ends_its_sign_ins_only();
    test_signing_in_again_with_a_passkey_replaces_the_old_sign_in();
    test_a_passkey_that_cannot_be_written_is_not_kept();
    test_a_restarted_host_knows_the_name_of_its_passkeys();
    test_shared_passkey_rows();
    test_recorded_replies_of_real_devices();
    printf("test_login_passkey: PASS\n");
    return 0;
}
