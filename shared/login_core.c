#include "login_core.h"
#include "login_crypto.h"

#include <stdio.h>
#include <string.h>

#define SIGN_IN_UNUSED_SECONDS (30ULL * 86400)
#define SIGN_IN_SECONDS (90ULL * 86400)
#define CLOCK_SLACK_SECONDS 60
#define SAVE_USE_SECONDS 3600
#define CODE_WRONG_TRIES 50
#define ATTEMPTS 5
#define ATTEMPT_SECONDS 60
#define MAX_ADDRESSES 256
#define MAX_CHALLENGES 64
#define MAX_CHALLENGES_EACH 4
#define SITE_NAME_SIZE 254
#define FILE_VERSION 1
#define LONG_KEY_VERSION 2 /* login.dat with a key above SHORT_KEY_MAX. Older hosts refuse it. */
#define SHORT_KEY_MAX 200

typedef struct {
    login_passkey_t shown; /* current_name is worked out when it is read */
    char site[SITE_NAME_SIZE];
    int32_t algorithm;
    uint32_t counter; /* never blocks a sign-in: synced passkeys report 0 */
    uint16_t key_n;
    uint8_t key[LOGIN_KEY_MAX];
} passkey_t;

typedef struct {
    login_sign_in_t shown;
    uint8_t hash[LOGIN_HASH_LEN];
    uint64_t passkey_id;
    uint32_t desktops;
    bool late; /* was seen after its first minutes, or after the clock went back. Not saved */
} sign_in_t;

typedef struct {
    uint8_t purpose; /* 0 = free */
    char text[LOGIN_TOKEN_SIZE];
    char address[LOGIN_ADDRESS_SIZE];
    uint64_t made_at;
} challenge_t;

typedef struct {
    char address[LOGIN_ADDRESS_SIZE];
    uint8_t n;
    uint64_t at[ATTEMPTS]; /* oldest first */
} attempts_t;

struct login_core {
    bool on, damaged, has_password;
    uint64_t epoch; /* goes up when every sign-in must end */
    uint32_t rounds;
    uint8_t salt[LOGIN_SALT_LEN];
    uint8_t hash[LOGIN_HASH_LEN];
    uint8_t user_id[LOGIN_USER_ID_LEN];
    uint8_t passkey_n, sign_in_n;
    passkey_t passkeys[LOGIN_MAX_PASSKEYS];
    sign_in_t sign_ins[LOGIN_MAX_SIGN_INS];
    bool changed, used; /* sign-ins since the last save */
    uint64_t saved_at;
    char origin[LOGIN_ORIGIN_SIZE];
    char site[SITE_NAME_SIZE];
    struct {
        char text[LOGIN_CODE_SIZE];
        bool live;
        uint8_t wrong;
        uint64_t made_at;
    } code;
    challenge_t challenges[MAX_CHALLENGES];
    attempts_t attempts[2][MAX_ADDRESSES]; /* Tailscale, Direct Network */
};

/* ---- Small helpers ---- */

static bool same(const void *a, const void *b, size_t n) {
    const volatile uint8_t *x = a, *y = b;
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= (uint8_t)(x[i] ^ y[i]);
    return diff == 0;
}

static uint64_t elapsed(uint64_t since, uint64_t now) {
    return now > since ? now - since : 0;
}

/* For short limits. A stamp from the future moves to now, so that a clock that jumped back
 * cannot stretch the limit. */
static uint64_t age(uint64_t *stamp, uint64_t now) {
    if (*stamp > now) *stamp = now;
    return now - *stamp;
}

static uint64_t readId(const uint8_t *p) {
    uint64_t id = 0;
    for (int i = 0; i < 8; i++) id = id << 8 | p[i];
    return id ? id : 1;
}

/* For text that people see. Never splits a character. */
static void copyShown(char *out, size_t cap, const char *in) {
    size_t n = 0;
    memset(out, 0, cap);
    if (!in) return;
    while (in[n] && n < cap - 1) n++;
    if (in[n]) while (n && ((uint8_t)in[n] & 0xC0) == 0x80) n--;
    for (size_t i = 0; i < n; i++) {
        const uint8_t c = (uint8_t)in[i];
        const bool c1 = c == 0xC2 && i + 1 < n && (uint8_t)in[i + 1] < 0xA0;
        out[i] = c < 0x20 || c == 0x7F || c1 ? ' ' : (char)c;
        if (c1) out[++i] = ' ';
    }
}

/* For text that is compared. Too long becomes "", which matches nothing. */
static void copyExact(char *out, size_t cap, const char *in) {
    const size_t n = in ? strlen(in) : 0;
    memset(out, 0, cap);
    if (n < cap) memcpy(out, in ? in : "", n);
}

static void toText(const uint8_t in[32], char out[LOGIN_TOKEN_SIZE]) {
    static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    uint32_t bits = 0;
    int have = 0, n = 0;
    for (int i = 0; i < 33; i++) { /* one zero byte of padding, cut below */
        bits = bits << 8 | (i < 32 ? in[i] : 0);
        for (have += 8; have >= 6 && n < LOGIN_TOKEN_SIZE - 1; have -= 6) {
            out[n++] = digits[bits >> (have - 6) & 63];
        }
    }
    out[n] = '\0';
}

/* ---- Files ----
 * Magic, version, fields, then SHA-256 of everything before it. Numbers are little-endian,
 * text and data have a length byte in front. One function per file both reads and writes.
 *
 * login.dat has version 2 while it holds an RS256 passkey, and version 1 otherwise. The only
 * other difference is that the length of each key takes two bytes. A host from before RS256
 * takes version 2 for a damaged file: it refuses remote access and leaves the file alone. */

typedef struct {
    uint8_t *p;
    size_t at, n;
    bool write, ok;
} io_t;

static void ioBytes(io_t *f, void *v, size_t n) {
    if (!f->ok || n > f->n - f->at) {
        f->ok = false;
        return;
    }
    if (f->write) memcpy(f->p + f->at, v, n);
    else memcpy(v, f->p + f->at, n);
    f->at += n;
}

static uint64_t ioInt(io_t *f, uint64_t v, int width) {
    uint8_t b[8] = {0};
    for (int i = 0; i < width; i++) b[i] = (uint8_t)(v >> (8 * i));
    ioBytes(f, b, (size_t)width);
    v = 0;
    for (int i = width; i-- > 0;) v = v << 8 | b[i];
    return v;
}

/* `width` is the number of bytes that hold the length. */
static uint16_t ioLongData(io_t *f, uint8_t *v, uint16_t n, size_t max, int width) {
    n = (uint16_t)ioInt(f, n, width);
    if (n > max) f->ok = false;
    ioBytes(f, v, n);
    return n;
}

static uint8_t ioData(io_t *f, uint8_t *v, uint8_t n, size_t max) {
    return (uint8_t)ioLongData(f, v, n, max, 1);
}

static void ioText(io_t *f, char *v, size_t cap) {
    const uint8_t n = ioData(f, (uint8_t *)v, f->write ? (uint8_t)strlen(v) : 0, cap - 1);
    if (f->ok && !f->write) {
        v[n] = '\0';
        if (strlen(v) != n) f->ok = false;
    }
}

/* Writes `version`, or reads one from 1 up to it. Returns the version of the file, 0 on error. */
static uint8_t ioBegin(io_t *f, const char *magic, uint8_t version, const void *bytes, size_t n, bool write) {
    uint8_t hash[32], head[4];
    *f = (io_t){ .p = (uint8_t *)(uintptr_t)bytes, .n = n, .write = write, .ok = true };
    if (!bytes || n < sizeof(hash)) return 0;
    f->n -= sizeof(hash);
    if (!write && (!login_sha256(bytes, f->n, hash) || !same(hash, f->p + f->n, sizeof(hash)))) {
        return 0;
    }
    memcpy(head, magic, sizeof(head));
    ioBytes(f, head, sizeof(head));
    const uint8_t found = (uint8_t)ioInt(f, version, 1);
    return f->ok && found <= version && !memcmp(head, magic, sizeof(head)) ? found : 0;
}

static size_t ioEnd(io_t *f) {
    if (!f->ok || (!f->write && f->at != f->n)) return 0;
    if (f->write && !login_sha256(f->p, f->at, f->p + f->at)) return 0;
    return f->at + 32;
}

static uint8_t loginFileVersion(const login_core_t *c) {
    for (int i = 0; i < c->passkey_n; i++) {
        if (c->passkeys[i].key_n > SHORT_KEY_MAX) return LONG_KEY_VERSION;
    }
    return FILE_VERSION;
}

static size_t loginFile(login_core_t *c, const void *bytes, size_t n, bool write) {
    io_t f;
    const uint8_t version = ioBegin(&f, "TRLG", write ? loginFileVersion(c) : LONG_KEY_VERSION, bytes, n, write);
    if (!version) return 0;
    const bool long_keys = version == LONG_KEY_VERSION;
    const uint64_t on = ioInt(&f, c->on, 1);
    c->on = on == 1;
    c->epoch = ioInt(&f, c->epoch, 8);
    c->rounds = (uint32_t)ioInt(&f, c->rounds, 4);
    ioBytes(&f, c->salt, sizeof(c->salt));
    ioBytes(&f, c->hash, sizeof(c->hash));
    ioBytes(&f, c->user_id, sizeof(c->user_id));
    c->passkey_n = (uint8_t)ioInt(&f, c->passkey_n, 1);
    if (on > 1 || c->rounds < LOGIN_ROUNDS || c->rounds > LOGIN_ROUNDS * 10
        || c->passkey_n > LOGIN_MAX_PASSKEYS) return 0;
    for (int i = 0; i < c->passkey_n && f.ok; i++) {
        passkey_t *k = &c->passkeys[i];
        k->shown.id = ioInt(&f, k->shown.id, 8);
        k->shown.created_at = ioInt(&f, k->shown.created_at, 8);
        k->algorithm = (int32_t)(uint32_t)ioInt(&f, (uint32_t)k->algorithm, 4);
        k->counter = (uint32_t)ioInt(&f, k->counter, 4);
        ioText(&f, k->site, sizeof(k->site));
        k->shown.credential_n = ioData(&f, k->shown.credential, k->shown.credential_n, LOGIN_CREDENTIAL_MAX);
        k->key_n = ioLongData(&f, k->key, k->key_n, long_keys ? LOGIN_KEY_MAX : SHORT_KEY_MAX, long_keys ? 2 : 1);
        ioText(&f, k->shown.name, sizeof(k->shown.name));
        if (!k->shown.id || !k->shown.credential_n) return 0;
    }
    /* The same passkeys always make the same bytes. */
    return f.ok && loginFileVersion(c) == version ? ioEnd(&f) : 0;
}

static size_t signInFile(login_core_t *c, const void *bytes, size_t n, bool write) {
    io_t f;
    if (!ioBegin(&f, "TRSI", FILE_VERSION, bytes, n, write) || ioInt(&f, c->epoch, 8) != c->epoch) return 0;
    c->sign_in_n = (uint8_t)ioInt(&f, c->sign_in_n, 1);
    if (c->sign_in_n > LOGIN_MAX_SIGN_INS) return 0;
    for (int i = 0; i < c->sign_in_n && f.ok; i++) {
        sign_in_t *s = &c->sign_ins[i];
        s->shown.id = ioInt(&f, s->shown.id, 8);
        ioBytes(&f, s->hash, sizeof(s->hash));
        s->shown.created_at = ioInt(&f, s->shown.created_at, 8);
        s->shown.last_used_at = ioInt(&f, s->shown.last_used_at, 8);
        s->passkey_id = ioInt(&f, s->passkey_id, 8);
        s->shown.from = (login_from_t)ioInt(&f, (uint64_t)s->shown.from, 1);
        s->shown.method = (login_method_t)ioInt(&f, (uint64_t)s->shown.method, 1);
        ioText(&f, s->shown.address, sizeof(s->shown.address));
        ioText(&f, s->shown.name, sizeof(s->shown.name));
        if (!s->shown.id
            || (s->shown.from != LOGIN_FROM_TAILSCALE && s->shown.from != LOGIN_FROM_DIRECT)
            || s->shown.method < LOGIN_BY_PASSWORD || s->shown.method > LOGIN_BY_PASSKEY
            || (s->shown.method == LOGIN_BY_PASSKEY) != (s->passkey_id != 0)) return 0;
    }
    return ioEnd(&f);
}

/* ---- State ---- */

size_t login_core_size(void) { return sizeof(login_core_t); }

void login_load(login_core_t *c, login_file_t found, const void *bytes, size_t n, bool marker_exists) {
    memset(c, 0, sizeof(*c));
    if (found == LOGIN_FILE_NOT_FOUND) {
        c->damaged = marker_exists;
    } else if (found == LOGIN_FILE_BYTES && loginFile(c, bytes, n, false)) {
        c->has_password = true;
    } else {
        memset(c, 0, sizeof(*c));
        c->damaged = true;
    }
}

size_t login_save(const login_core_t *c, uint8_t *out, size_t cap) {
    /* Writing reads every field and stores the same value again. */
    return c->has_password ? loginFile((login_core_t *)(uintptr_t)c, out, cap, true) : 0;
}

static void dropSignIn(login_core_t *c, int i) {
    c->sign_in_n--;
    memmove(&c->sign_ins[i], &c->sign_ins[i + 1], (size_t)(c->sign_in_n - i) * sizeof(c->sign_ins[0]));
    c->changed = true;
}

static passkey_t *passkeyById(login_core_t *c, uint64_t id) {
    for (int i = 0; i < c->passkey_n; i++) {
        if (c->passkeys[i].shown.id == id) return &c->passkeys[i];
    }
    return NULL;
}

bool login_load_sign_ins(login_core_t *c, const void *bytes, size_t n) {
    memset(c->sign_ins, 0, sizeof(c->sign_ins));
    if (!c->on || !signInFile(c, bytes, n, false)) {
        c->sign_in_n = 0;
        return false;
    }
    for (int i = c->sign_in_n; i-- > 0;) {
        const uint64_t id = c->sign_ins[i].passkey_id;
        if (id && !passkeyById(c, id)) dropSignIn(c, i);
    }
    return true;
}

size_t login_save_sign_ins(login_core_t *c, uint64_t now, uint8_t *out, size_t cap) {
    if (!c->has_password) return 0;
    c->changed = c->used = false;
    c->saved_at = now;
    return signInFile(c, out, cap, true);
}

bool login_sign_ins_unsaved(const login_core_t *c, uint64_t now) {
    return c->changed || (c->used && elapsed(c->saved_at, now) >= SAVE_USE_SECONDS);
}

static void endEverySignIn(login_core_t *c, uint64_t now) {
    c->epoch = c->epoch >= now ? c->epoch + 1 : now;
    c->sign_in_n = 0;
    c->changed = true;
    memset(&c->code, 0, sizeof(c->code));
    memset(c->challenges, 0, sizeof(c->challenges));
}

login_result_t login_set_password(login_core_t *c, const uint8_t salt[LOGIN_SALT_LEN],
                                  uint32_t rounds, const uint8_t hash[LOGIN_HASH_LEN], bool reset,
                                  const uint8_t new_user_id[LOGIN_USER_ID_LEN], uint64_t now) {
    if ((c->damaged && !reset) || rounds < LOGIN_ROUNDS || rounds > LOGIN_ROUNDS * 10) {
        return LOGIN_UNAVAILABLE;
    }
    if (!c->has_password) memcpy(c->user_id, new_user_id, sizeof(c->user_id));
    memcpy(c->salt, salt, sizeof(c->salt));
    memcpy(c->hash, hash, sizeof(c->hash));
    c->rounds = rounds;
    if (reset) c->passkey_n = 0;
    c->damaged = false;
    c->has_password = c->on = true;
    endEverySignIn(c, now);
    return LOGIN_OK;
}

login_result_t login_set_on(login_core_t *c, bool on, uint64_t now) {
    if (c->damaged || (on && !c->has_password)) return LOGIN_UNAVAILABLE;
    if (on != c->on) {
        c->on = on;
        endEverySignIn(c, now);
    }
    return LOGIN_OK;
}

login_result_t login_sign_out_all(login_core_t *c, uint64_t now) {
    if (!c->on) return LOGIN_UNAVAILABLE;
    endEverySignIn(c, now);
    return LOGIN_OK;
}

/* ---- Sign-ins ---- */

static bool expired(const sign_in_t *s, uint64_t now) {
    return elapsed(s->shown.last_used_at, now) >= SIGN_IN_UNUSED_SECONDS
        || elapsed(s->shown.created_at, now) >= SIGN_IN_SECONDS;
}

/* A clock that was set back must not make an old sign-in recent again. The last use shows the latest
 * time that was seen. Requests can overtake each other, and a clock may be corrected a little. */
static bool isRecent(const sign_in_t *s, uint64_t now) {
    const uint64_t last = s->shown.last_used_at, seen = last > now ? last : now;
    return !s->late && seen - now <= CLOCK_SLACK_SECONDS && elapsed(s->shown.created_at, seen) < LOGIN_RECENT_SECONDS;
}

static void markUsed(login_core_t *c, sign_in_t *s, uint64_t now) {
    if (now > s->shown.last_used_at) {
        s->shown.last_used_at = now;
        c->used = true;
    }
}

static void dropExpired(login_core_t *c, uint64_t now) {
    for (int i = c->sign_in_n; i-- > 0;) {
        if (c->sign_ins[i].desktops) markUsed(c, &c->sign_ins[i], now);
        else if (expired(&c->sign_ins[i], now)) dropSignIn(c, i);
    }
}

static int signInById(const login_core_t *c, uint64_t id) {
    for (int i = 0; i < c->sign_in_n; i++) {
        if (c->sign_ins[i].shown.id == id) return i;
    }
    return -1;
}

static const char *cookieName(login_from_t from) {
    return from == LOGIN_FROM_TAILSCALE ? "__Host-tr_session" : "tr_session";
}

/* Tries every cookie with the right name, because a browser may send more than one. */
static int signInByCookie(const login_core_t *c, login_from_t from, const char *cookie,
                          uint64_t now, bool *sent) {
    const char *name = cookieName(from);
    const size_t name_n = strlen(name);
    int found = -1;
    *sent = false;
    for (const char *p = cookie; p && *p; p += *p == ';') {
        while (*p == ' ' || *p == '\t') p++;
        const char *start = p;
        while (*p && *p != ';') p++;
        size_t n = (size_t)(p - start);
        while (n && (start[n - 1] == ' ' || start[n - 1] == '\t')) n--;
        if (n <= name_n + 1 || start[name_n] != '=' || memcmp(start, name, name_n)) continue;
        *sent = true;
        uint8_t hash[32];
        n -= name_n + 1;
        if (n != LOGIN_TOKEN_SIZE - 1 || !login_sha256(start + name_n + 1, n, hash)) continue;
        for (int i = 0; i < c->sign_in_n; i++) {
            const sign_in_t *s = &c->sign_ins[i];
            if (same(s->hash, hash, sizeof(hash)) && s->shown.from == from && !expired(s, now)) found = i;
        }
    }
    return found;
}

static login_result_t startSignIn(login_core_t *c, login_from_t from, const char *address,
                                  const char *name, login_method_t method, uint64_t passkey_id,
                                  const uint8_t random[LOGIN_SIGN_IN_RANDOM], uint64_t now,
                                  char token[LOGIN_TOKEN_SIZE], uint64_t *sign_in_id) {
    sign_in_t s = { .passkey_id = passkey_id };
    toText(random, token);
    if (!login_sha256(token, LOGIN_TOKEN_SIZE - 1, s.hash)) return LOGIN_UNAVAILABLE;
    s.shown.id = readId(random + 32);
    s.shown.created_at = s.shown.last_used_at = now;
    s.shown.from = from;
    s.shown.method = method;
    copyShown(s.shown.address, sizeof(s.shown.address), address);
    copyShown(s.shown.name, sizeof(s.shown.name), name);
    dropExpired(c, now);
    if (c->sign_in_n == LOGIN_MAX_SIGN_INS) {
        int oldest = 0;
        for (int i = 1; i < c->sign_in_n; i++) {
            if (c->sign_ins[i].shown.last_used_at < c->sign_ins[oldest].shown.last_used_at) oldest = i;
        }
        dropSignIn(c, oldest);
    }
    c->sign_ins[c->sign_in_n++] = s;
    c->changed = true;
    *sign_in_id = s.shown.id;
    return LOGIN_OK;
}

void login_state(const login_core_t *c, login_from_t from, const char *cookie, uint64_t now,
                 login_state_t *out) {
    *out = (login_state_t){ .on = c->on || c->damaged, .damaged = c->damaged, .password_set = c->has_password };
    for (int i = 0; i < c->passkey_n; i++) {
        if (c->site[0] && !strcmp(c->passkeys[i].site, c->site)) out->passkey_here = true;
    }
    out->passkey_old_name = c->passkey_n && c->site[0] && !out->passkey_here;
    const int i = signInByCookie(c, from, cookie, now, &out->cookie_sent);
    out->signed_in = i >= 0;
    out->recent = i >= 0 && isRecent(&c->sign_ins[i], now);
}

bool login_sign_in_at(login_core_t *c, size_t i, uint64_t now, login_sign_in_t *out) {
    dropExpired(c, now);
    if (i >= c->sign_in_n) return false;
    *out = c->sign_ins[i].shown;
    return true;
}

bool login_end_sign_in(login_core_t *c, uint64_t id) {
    const int i = signInById(c, id);
    if (i >= 0) dropSignIn(c, i);
    return i >= 0;
}

void login_end_listener(login_core_t *c, login_from_t from) {
    for (int i = c->sign_in_n; i-- > 0;) {
        if (c->sign_ins[i].shown.from == from) dropSignIn(c, i);
    }
}

bool login_sign_in_alive(const login_core_t *c, uint64_t id) {
    return id ? signInById(c, id) >= 0 : !c->on && !c->damaged;
}

bool login_desktop_opened(login_core_t *c, uint64_t id) {
    const int i = signInById(c, id);
    if (i >= 0) c->sign_ins[i].desktops++;
    return login_sign_in_alive(c, id);
}

void login_desktop_closed(login_core_t *c, uint64_t id, uint64_t now) {
    const int i = signInById(c, id);
    if (i < 0 || !c->sign_ins[i].desktops) return;
    c->sign_ins[i].desktops--;
    markUsed(c, &c->sign_ins[i], now);
}

void login_id_text(uint64_t id, char out[LOGIN_ID_SIZE]) {
    for (int i = 0; i < 16; i++) out[i] = "0123456789abcdef"[id >> (60 - 4 * i) & 15];
    out[16] = '\0';
}

uint64_t login_id_parse(const char *text) {
    uint64_t id = 0;
    if (!text || strlen(text) != 16) return 0;
    for (int i = 0; i < 16; i++) {
        const char ch = text[i];
        const int digit = ch >= '0' && ch <= '9' ? ch - '0' : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10 : -1;
        if (digit < 0) return 0;
        id = id << 4 | (uint64_t)digit;
    }
    return id;
}

void login_set_cookie(login_from_t from, const char *token, char out[LOGIN_COOKIE_SIZE]) {
    snprintf(out, LOGIN_COOKIE_SIZE, "%s=%.43s; Path=/; Max-Age=%d; HttpOnly;%s SameSite=Strict",
             cookieName(from), token ? token : "", token ? (int)SIGN_IN_SECONDS : 0,
             from == LOGIN_FROM_TAILSCALE ? " Secure;" : "");
}

/* ---- The gate ---- */

typedef enum {
    ROUTE_OPEN,        /* pages and the login state */
    ROUTE_COMPUTER,    /* the computer only, also while login is off */
    ROUTE_SETTINGS,    /* the computer only while login is on */
    ROUTE_SIGN_IN,
    ROUTE_PASSKEY,     /* sign in with a passkey: Tailscale only */
    ROUTE_CHANGE,      /* signed in a moment ago: Tailscale only */
    ROUTE_PEER,        /* used by other TailRemote computers: open on Tailscale */
    ROUTE_SIGNED_IN
} route_t;

/* An empty method matches all. A path that ends in "/" matches everything below it. */
static const struct { const char *method, *path; route_t route; } ROUTES[] = {
    { "", "/api/update/install", ROUTE_CHANGE },
    { "", "/api/login", ROUTE_COMPUTER },
    { "", "/api/direct", ROUTE_SETTINGS },
    { "", "/api/settings", ROUTE_SETTINGS },
    { "", "/api/update/check", ROUTE_SETTINGS },
    { "GET", "/api/auth/state", ROUTE_OPEN },
    { "POST", "/api/auth", ROUTE_SIGN_IN },
    { "POST", "/api/auth/passkey", ROUTE_PASSKEY },
    { "POST", "/api/auth/passkey/options", ROUTE_PASSKEY },
    { "POST", "/api/auth/passkeys", ROUTE_CHANGE },
    { "POST", "/api/auth/passkeys/options", ROUTE_CHANGE },
    { "DELETE", "/api/auth/passkeys/", ROUTE_CHANGE },
    { "DELETE", "/api/auth/devices/", ROUTE_CHANGE },
    { "GET", "/api/device", ROUTE_PEER },
    { "GET", "/api/control-state", ROUTE_PEER },
    { "POST", "/api/control-state", ROUTE_PEER },
    { "POST", "/api/wake", ROUTE_PEER },
};

static route_t routeFor(const char *method, const char *path) {
    if (!method || !path || *path != '/') return ROUTE_SIGNED_IN;
    for (size_t i = 0; i < sizeof(ROUTES) / sizeof(ROUTES[0]); i++) {
        const char *want = ROUTES[i].path;
        const size_t n = strlen(want);
        if (*ROUTES[i].method && strcmp(method, ROUTES[i].method)) continue;
        if (want[n - 1] == '/' ? !strncmp(path, want, n) : !strcmp(path, want)) return ROUTES[i].route;
    }
    /* Anything that could be read as an API path needs a sign-in, however it is spelled. */
    for (const char *p = path; *p; p++) {
        if (*p == '/' && (p[1] | 32) == 'a' && (p[2] | 32) == 'p' && (p[3] | 32) == 'i'
            && (!p[4] || p[4] == '/')) return ROUTE_SIGNED_IN;
    }
    return ROUTE_OPEN;
}

login_decision_t login_check(login_core_t *c, login_from_t from, const char *method,
                             const char *path, const char *cookie, uint64_t now,
                             uint64_t *sign_in_id) {
    const route_t route = routeFor(method, path);
    const bool required = c->on || c->damaged;
    const bool tailscale = from == LOGIN_FROM_TAILSCALE;
    *sign_in_id = 0;
    if (from == LOGIN_FROM_COMPUTER) return LOGIN_ALLOW;
    if (route == ROUTE_COMPUTER || (route == ROUTE_SETTINGS && required)) return LOGIN_HOST_ONLY;
    if (!required) {
        const bool manages = route != ROUTE_OPEN && path && !strncmp(path, "/api/auth/", 10);
        return manages ? LOGIN_HOST_ONLY : LOGIN_ALLOW;
    }

    bool sent;
    dropExpired(c, now);
    const int i = signInByCookie(c, from, cookie, now, &sent);
    if (i >= 0) {
        if (!isRecent(&c->sign_ins[i], now)) c->sign_ins[i].late = true;
        markUsed(c, &c->sign_ins[i], now);
        *sign_in_id = c->sign_ins[i].shown.id;
    }
    if (route == ROUTE_OPEN) return LOGIN_ALLOW;
    if (c->damaged) return LOGIN_DAMAGED;
    if (!tailscale && (route == ROUTE_PASSKEY || route == ROUTE_CHANGE)) return LOGIN_TAILSCALE_ONLY;
    if (route == ROUTE_SIGN_IN || route == ROUTE_PASSKEY || (route == ROUTE_PEER && tailscale)) return LOGIN_ALLOW;
    if (i < 0) return LOGIN_NEED_SIGN_IN;
    if (route == ROUTE_CHANGE && c->sign_ins[i].late) return LOGIN_NEED_RECENT;
    return LOGIN_ALLOW;
}

/* ---- Attempts, codes and passwords ---- */

static attempts_t *attemptsFor(login_core_t *c, login_from_t from, const char *address, bool make) {
    attempts_t *list = c->attempts[from == LOGIN_FROM_DIRECT], *pick = &list[0];
    char key[LOGIN_ADDRESS_SIZE];
    copyShown(key, sizeof(key), address);
    for (int i = 0; i < MAX_ADDRESSES; i++) {
        attempts_t *a = &list[i];
        if (a->n && !strcmp(a->address, key)) return a;
        /* Otherwise a free place, or the one with the oldest last try. */
        if (pick->n && (!a->n || a->at[a->n - 1] < pick->at[pick->n - 1])) pick = a;
    }
    if (!make) return NULL;
    memset(pick, 0, sizeof(*pick));
    memcpy(pick->address, key, sizeof(key));
    return pick;
}

uint32_t login_begin_attempt(login_core_t *c, login_from_t from, const char *address, uint64_t now) {
    attempts_t *a = attemptsFor(c, from, address, true);
    int keep = 0;
    for (int i = 0; i < a->n; i++) {
        if (age(&a->at[i], now) < ATTEMPT_SECONDS) a->at[keep++] = a->at[i];
    }
    a->n = (uint8_t)keep;
    if (keep == ATTEMPTS) return (uint32_t)(ATTEMPT_SECONDS - (now - a->at[0]));
    a->at[a->n++] = now;
    return 0;
}

void login_give_back_attempt(login_core_t *c, login_from_t from, const char *address) {
    attempts_t *a = attemptsFor(c, from, address, false);
    if (a) a->n--;
}

/* People may type a code in lower case, with spaces or dashes, or O for 0 and I or L for 1. */
static bool readCode(const char *text, char out[LOGIN_CODE_SIZE]) {
    size_t n = 0;
    memset(out, 0, LOGIN_CODE_SIZE);
    if (!text || strlen(text) >= LOGIN_PASSWORD_MIN) return false;
    for (; *text; text++) {
        char ch = *text;
        if (ch == ' ' || ch == '-' || ch == '\t' || ch == '\r' || ch == '\n') continue;
        if (ch >= 'a' && ch <= 'z') ch = (char)(ch - 32);
        if (ch == 'O') ch = '0';
        if (ch == 'I' || ch == 'L') ch = '1';
        if (n == LOGIN_CODE_LEN) return false;
        out[n++] = ch;
    }
    return n == LOGIN_CODE_LEN;
}

bool login_is_code(const char *text) {
    char code[LOGIN_CODE_SIZE];
    return readCode(text, code);
}

login_result_t login_make_code(login_core_t *c, const uint8_t random[LOGIN_CODE_LEN], uint64_t now,
                               char out[LOGIN_CODE_SIZE]) {
    memset(out, 0, LOGIN_CODE_SIZE);
    if (!c->on) return LOGIN_UNAVAILABLE;
    for (int i = 0; i < LOGIN_CODE_LEN; i++) out[i] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"[random[i] & 31];
    memcpy(c->code.text, out, LOGIN_CODE_SIZE);
    c->code.live = true;
    c->code.wrong = 0;
    c->code.made_at = now;
    return LOGIN_OK;
}

login_result_t login_use_code(login_core_t *c, login_from_t from, const char *address,
                              const char *name, const char *text,
                              const uint8_t random[LOGIN_SIGN_IN_RANDOM], uint64_t now,
                              char token[LOGIN_TOKEN_SIZE], uint64_t *sign_in_id) {
    char typed[LOGIN_CODE_SIZE];
    token[0] = '\0';
    *sign_in_id = 0;
    if (!c->on || from == LOGIN_FROM_COMPUTER) return LOGIN_UNAVAILABLE;
    if (c->code.live && age(&c->code.made_at, now) >= LOGIN_CODE_SECONDS) c->code.live = false;
    if (!readCode(text, typed) || !same(typed, c->code.text, sizeof(typed))) {
        if (c->code.live && ++c->code.wrong >= CODE_WRONG_TRIES) c->code.live = false;
        return LOGIN_WRONG;
    }
    if (!c->code.live) return LOGIN_CODE_EXPIRED;
    c->code.live = false;
    login_give_back_attempt(c, from, address);
    return startSignIn(c, from, address, name, LOGIN_BY_CODE, 0, random, now, token, sign_in_id);
}

bool login_password_params(const login_core_t *c, uint8_t salt[LOGIN_SALT_LEN], uint32_t *rounds) {
    if (!c->on) return false;
    memcpy(salt, c->salt, sizeof(c->salt));
    *rounds = c->rounds;
    return true;
}

login_result_t login_use_password(login_core_t *c, login_from_t from, const char *address,
                                  const char *name, const uint8_t hash[LOGIN_HASH_LEN],
                                  const uint8_t random[LOGIN_SIGN_IN_RANDOM], uint64_t now,
                                  char token[LOGIN_TOKEN_SIZE], uint64_t *sign_in_id) {
    token[0] = '\0';
    *sign_in_id = 0;
    if (!c->on || from == LOGIN_FROM_COMPUTER) return LOGIN_UNAVAILABLE;
    if (!same(hash, c->hash, sizeof(c->hash))) return LOGIN_WRONG;
    login_give_back_attempt(c, from, address);
    return startSignIn(c, from, address, name, LOGIN_BY_PASSWORD, 0, random, now, token, sign_in_id);
}

/* ---- Passkeys ---- */

bool login_set_site(login_core_t *c, const char *origin) {
    size_t name_n = 0, port_n = 0;
    memset(c->origin, 0, sizeof(c->origin));
    memset(c->site, 0, sizeof(c->site));
    if (!origin || strncmp(origin, "https://", 8)) return false;
    char name[SITE_NAME_SIZE] = {0};
    const char *p = origin + 8;
    for (; *p && *p != ':' && *p != '/'; p++) {
        const char ch = *p >= 'A' && *p <= 'Z' ? (char)(*p + 32) : *p;
        const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '-';
        if (!ok || name_n == sizeof(name) - 1) return false;
        name[name_n++] = ch;
    }
    const char *port = p;
    if (*p == ':') {
        for (p++; *p >= '0' && *p <= '9'; p++) port_n++;
        if (!port_n || port_n > 5) return false;
    }
    if (!name_n || strcmp(p, *p == '/' ? "/" : "")) return false;
    /* Browsers leave out the default port. */
    const int shown = !port_n || (port_n == 3 && !strncmp(port, ":443", 4)) ? 0 : (int)port_n + 1;
    memcpy(c->site, name, sizeof(name));
    snprintf(c->origin, sizeof(c->origin), "https://%s%.*s", name, shown, port);
    return true;
}

const char *login_site_name(const login_core_t *c) { return c->site; }

bool login_user_id(const login_core_t *c, uint8_t out[LOGIN_USER_ID_LEN]) {
    memcpy(out, c->user_id, sizeof(c->user_id));
    return c->has_password;
}

bool login_make_challenge(login_core_t *c, login_purpose_t purpose, const char *address,
                          const uint8_t random[LOGIN_CHALLENGE_LEN], uint64_t now,
                          char out[LOGIN_TOKEN_SIZE]) {
    char key[LOGIN_ADDRESS_SIZE];
    int mine = 0;
    challenge_t *oldest = &c->challenges[0], *my_oldest = NULL;
    out[0] = '\0';
    if (!c->on || !c->site[0]) return false;
    copyShown(key, sizeof(key), address);
    for (int i = 0; i < MAX_CHALLENGES; i++) {
        challenge_t *ch = &c->challenges[i];
        if (ch->purpose && age(&ch->made_at, now) >= LOGIN_CHALLENGE_SECONDS) ch->purpose = 0;
        if (oldest->purpose && (!ch->purpose || ch->made_at < oldest->made_at)) oldest = ch;
        if (!ch->purpose || strcmp(ch->address, key)) continue;
        mine++;
        if (!my_oldest || ch->made_at < my_oldest->made_at) my_oldest = ch;
    }
    if (mine >= MAX_CHALLENGES_EACH) oldest = my_oldest;
    oldest->purpose = (uint8_t)purpose;
    oldest->made_at = now;
    memcpy(oldest->address, key, sizeof(key));
    toText(random, oldest->text);
    memcpy(out, oldest->text, sizeof(oldest->text));
    return true;
}

void login_read_client_data(login_client_data_t *out, const uint8_t *bytes, size_t n,
                            const char *type, const char *challenge, const char *origin,
                            bool cross_origin, bool top_origin) {
    memset(out, 0, sizeof(*out));
    if (!bytes || !login_sha256(bytes, n, out->hash)) return;
    if (type && !strcmp(type, "webauthn.get")) out->purpose = LOGIN_TO_USE_PASSKEY;
    if (type && !strcmp(type, "webauthn.create")) out->purpose = LOGIN_TO_SAVE_PASSKEY;
    copyExact(out->challenge, sizeof(out->challenge), challenge);
    copyExact(out->origin, sizeof(out->origin), origin);
    out->framed = cross_origin || top_origin;
}

/* The page: type, challenge, origin, not inside a frame. */
static bool clientOk(login_core_t *c, const login_client_data_t *client, login_purpose_t purpose,
                     uint64_t now) {
    bool known = false;
    for (int i = 0; i < MAX_CHALLENGES; i++) {
        challenge_t *ch = &c->challenges[i];
        if (!ch->purpose || strcmp(ch->text, client->challenge)) continue;
        known = ch->purpose == purpose && age(&ch->made_at, now) < LOGIN_CHALLENGE_SECONDS;
        ch->purpose = 0;
    }
    return known && client->purpose == purpose
        && c->origin[0] && !strcmp(client->origin, c->origin) && !client->framed;
}

/* The device: made for this computer's name, and the person was present and verified. */
static bool deviceOk(const login_core_t *c, const uint8_t *auth_data, size_t n) {
    uint8_t hash[32];
    return auth_data && n >= 37 && login_sha256(c->site, strlen(c->site), hash)
        && same(auth_data, hash, sizeof(hash)) && (auth_data[32] & 0x05) == 0x05;
}

static passkey_t *passkeyByCredential(login_core_t *c, const uint8_t *credential, size_t n) {
    for (int i = 0; i < c->passkey_n; i++) {
        login_passkey_t *k = &c->passkeys[i].shown;
        if (credential && k->credential_n == n && !memcmp(k->credential, credential, n)) return &c->passkeys[i];
    }
    return NULL;
}

/* What a key can be used for: LOGIN_ES256, LOGIN_RS256, or 0 for any other key. */
static int32_t keyAlgorithm(const uint8_t *key, size_t n) {
    return login_es256_key_ok(key, n) ? LOGIN_ES256 : login_rs256_key_ok(key, n) ? LOGIN_RS256 : 0;
}

/* The key decides how its signature is checked. The saved number must agree. */
static bool signatureOk(const passkey_t *k, const uint8_t *msg, size_t msg_n, const uint8_t *sig, size_t sig_n) {
    const int32_t algorithm = keyAlgorithm(k->key, k->key_n);
    if (!algorithm || k->algorithm != algorithm) return false;
    return algorithm == LOGIN_RS256 ? login_rs256_verify(k->key, k->key_n, msg, msg_n, sig, sig_n)
                                    : login_es256_verify(k->key, k->key_n, msg, msg_n, sig, sig_n);
}

login_result_t login_use_passkey(login_core_t *c, const char *address, const char *name,
                                 const login_client_data_t *client,
                                 const uint8_t *credential, size_t credential_n,
                                 const uint8_t *user, size_t user_n,
                                 const uint8_t *auth_data, size_t auth_data_n,
                                 const uint8_t *signature, size_t signature_n,
                                 const uint8_t random[LOGIN_SIGN_IN_RANDOM], uint64_t now,
                                 char token[LOGIN_TOKEN_SIZE], uint64_t *sign_in_id) {
    uint8_t signed_data[LOGIN_AUTH_DATA_MAX + LOGIN_HASH_LEN];
    token[0] = '\0';
    *sign_in_id = 0;
    if (!c->on) return LOGIN_UNAVAILABLE;
    if (!clientOk(c, client, LOGIN_TO_USE_PASSKEY, now)) return LOGIN_PASSKEY_FAILED;
    passkey_t *k = passkeyByCredential(c, credential, credential_n);
    if (!k) return LOGIN_PASSKEY_UNKNOWN;
    if (strcmp(k->site, c->site)) return LOGIN_PASSKEY_OLD_NAME;
    if (!deviceOk(c, auth_data, auth_data_n) || auth_data_n > LOGIN_AUTH_DATA_MAX) return LOGIN_PASSKEY_FAILED;
    if (user_n && (!user || user_n != sizeof(c->user_id) || !same(user, c->user_id, user_n))) {
        return LOGIN_PASSKEY_FAILED;
    }
    memcpy(signed_data, auth_data, auth_data_n);
    memcpy(signed_data + auth_data_n, client->hash, LOGIN_HASH_LEN);
    if (!signatureOk(k, signed_data, auth_data_n + LOGIN_HASH_LEN, signature, signature_n)) return LOGIN_PASSKEY_FAILED;
    const uint8_t *n = auth_data + 33;
    k->counter = (uint32_t)n[0] << 24 | (uint32_t)n[1] << 16 | (uint32_t)n[2] << 8 | n[3];
    return startSignIn(c, LOGIN_FROM_TAILSCALE, address, name, LOGIN_BY_PASSKEY, k->shown.id,
                       random, now, token, sign_in_id);
}

login_result_t login_save_passkey(login_core_t *c, const char *name,
                                  const login_client_data_t *client,
                                  const uint8_t *credential, size_t credential_n,
                                  const uint8_t *key, size_t key_n, int32_t algorithm,
                                  const uint8_t *auth_data, size_t auth_data_n,
                                  const uint8_t random[LOGIN_PASSKEY_RANDOM], uint64_t now) {
    if (!c->on) return LOGIN_UNAVAILABLE;
    if (!clientOk(c, client, LOGIN_TO_SAVE_PASSKEY, now) || !deviceOk(c, auth_data, auth_data_n)
        || !credential || !credential_n || credential_n > LOGIN_CREDENTIAL_MAX
        || !algorithm || key_n > LOGIN_KEY_MAX || keyAlgorithm(key, key_n) != algorithm) {
        return LOGIN_PASSKEY_FAILED;
    }
    if (passkeyByCredential(c, credential, credential_n)) return LOGIN_PASSKEY_EXISTS;
    if (c->passkey_n == LOGIN_MAX_PASSKEYS) return LOGIN_PASSKEY_FULL;
    passkey_t *k = &c->passkeys[c->passkey_n++];
    memset(k, 0, sizeof(*k));
    k->shown.id = readId(random);
    k->shown.created_at = now;
    k->shown.credential_n = (uint8_t)credential_n;
    memcpy(k->shown.credential, credential, credential_n);
    copyShown(k->shown.name, sizeof(k->shown.name), name);
    memcpy(k->site, c->site, sizeof(k->site));
    k->algorithm = algorithm;
    k->key_n = (uint16_t)key_n;
    memcpy(k->key, key, key_n);
    return LOGIN_OK;
}

bool login_passkey_at(const login_core_t *c, size_t i, login_passkey_t *out) {
    if (i >= c->passkey_n) return false;
    *out = c->passkeys[i].shown;
    out->current_name = c->site[0] && !strcmp(c->passkeys[i].site, c->site);
    return true;
}

bool login_remove_passkey(login_core_t *c, uint64_t id) {
    passkey_t *k = passkeyById(c, id);
    if (!k) return false;
    c->passkey_n--;
    memmove(k, k + 1, (size_t)(&c->passkeys[c->passkey_n] - k) * sizeof(*k));
    for (int i = c->sign_in_n; i-- > 0;) {
        if (c->sign_ins[i].passkey_id == id) dropSignIn(c, i);
    }
    return true;
}
