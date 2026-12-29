#include "login_host.h"
#include "cli/tr_cli.h"
#include "panel/tr_panel_update_install.h"
#include "panel/tr_panel_view.h"
#include "tr_login_cli.h"

#include <arpa/inet.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>

static const login_from_t BOTH[] = { TAILSCALE, DIRECT };
#define EACH_LISTENER(from) for (int b_ = 0; b_ < 2; ++b_) for (login_from_t from = BOTH[b_], *once_ = &from; once_; once_ = NULL)
#define SESSION(from) ((from) == DIRECT ? "tr_session=" : "__Host-tr_session=")

static const char *is(const reply_t *r, const char *code) { return strcmp(t_field(r->body, "code"), code) == 0 ? code : NULL; }

static void begin(bool on) {
    t_new_folder();
    t_start(false);
    if (on) t_set_password("set-password", PASSWORD);
}

static void end(void) {
    t_stop();
    t_remove_folder();
}

static void damage(void) {
    tr_login_hooks_t hooks = { NULL, NULL, t_hash };
    assert(rename(t_path("login.dat"), t_path("moved")) == 0);
    tr_login_close(t_host->login);
    t_host->login = tr_login_open(t_folder, &hooks);
    assert(t_host->login && tr_login_is_on(t_host->login));
    assert(tr_host_login_open(t_host));
}

static reply_t login_action(const char *action) {
    char body[64];
    snprintf(body, sizeof(body), "{\"action\":\"%s\"}", action);
    return t_call(COMPUTER, "POST", "/api/login", NULL, body);
}

static const char *new_code(char out[16]) {
    const reply_t r = login_action("code");
    assert(r.status == 200 && t_has(&r, "\"expiresIn\":600"));
    snprintf(out, 16, "%s", t_field(r.body, "code"));
    assert(strlen(out) == LOGIN_CODE_LEN);
    return out;
}

static int count(const char *text, const char *part) {
    int n = 0;
    for (; (text = strstr(text, part)); text++) n++;
    return n;
}

static int sign_in_count(void) { const reply_t r = login_action("devices"); return count(r.body, "\"listener\":"); }

/* ---- Every route ---- */

static const char *answer(const reply_t *r, const char *method) {
    const char *error = t_field(r->body, "error");
    /* With login off, the route itself says that the access code is wrong. */
    if (strcmp(error, "Invalid access token.") == 0) return "allow";
    if (r->status == 401) return "need-sign-in";
    if (r->status == 403 && is(r, "login-recent")) return "need-recent";
    if (r->status == 403 && strcmp(error, "Local access required.") == 0) return "host-only";
    if (r->status == 403 && is(r, "tailscale-only") && strcmp(error, "Tailnet access required.") == 0) return "tailscale-only";
    if (r->status == 503 && is(r, "login-damaged")) return "damaged";
    /* A reply to HEAD has no body. */
    if (r->status == 503 && strcmp(method, "HEAD") == 0) return "damaged";
    return "allow";
}

static void check_row(const char *method, const char *path, login_from_t from, const char *state,
                      const char *sign_in, const char *expect) {
    const uint64_t time = atomic_load(&t_now);
    const bool other = strcmp(sign_in, "other") == 0, ended = strcmp(sign_in, "ended") == 0;
    char cookie[128] = "";
    if (strcmp(sign_in, "none") != 0 && !ended) {
        const login_from_t made_on = !other ? from : from == DIRECT ? TAILSCALE : DIRECT;
        if (strcmp(sign_in, "old") == 0) atomic_store(&t_now, time - 1000);
        const tr_login_reply_t reply = tr_login_sign_in(t_host->login, PASSWORD, made_on, "a", "Test");
        atomic_store(&t_now, time);
        /* The value of the other listener under the name of this one. */
        if (reply.result == LOGIN_OK) {
            snprintf(cookie, sizeof(cookie), "%s%.43s", SESSION(from), strchr(reply.cookie, '=') + 1);
        }
    } else if (ended) {
        snprintf(cookie, sizeof(cookie), "%sAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", SESSION(from));
    }
    /* Without login, Direct Network still asks for its access code. */
    if (strcmp(state, "off") == 0 && from == DIRECT) snprintf(cookie, sizeof(cookie), "tr_auth=%s", t_host->direct_token);
    const reply_t r = t_call(from, method, path, cookie[0] ? cookie : NULL, NULL);
    const char *got = answer(&r, method);
    /* With login off, this route refuses other computers itself, as it always did. */
    if (strcmp(state, "off") == 0 && strcmp(path, "/api/direct") == 0 && strcmp(got, "host-only") == 0) got = "allow";
    if (strcmp(got, expect) != 0) {
        fprintf(stderr, "%s %s from %d, login %s, sign-in %s: %s, not %s (%d %s)\n",
                method, path, (int)from, state, sign_in, got, expect, r.status, r.body);
        abort();
    }
    if (r.status == 401 && strcmp(method, "HEAD") != 0) {
        assert(t_has(&r, "\"authRequired\":true"));
        assert(strcmp(t_field(r.body, "code"), other || ended ? "login-ended" : "") == 0);
    }
}

static void test_every_route(void) {
    size_t n = 0;
    char *text = t_read_file(TR_VECTORS_DIR "/login-routes.json", &n);
    assert(text);
    tr_jv_t *root = tr_json_parse(text, n);
    const tr_jv_t *rows = tr_jv_get(root, "rows");
    static const char *const states[] = { "on", "off", "damaged" };
    int checked = 0;
    for (int s = 0; s < 3; ++s) {
        begin(s != 1);
        if (s == 2) damage();
        for (size_t i = 0; i < tr_jv_len(rows); ++i) {
            const char *cell[6];
            for (size_t c = 0; c < 6; ++c) cell[c] = tr_jv_str(tr_jv_at(tr_jv_at(rows, i), c), NULL);
            const login_from_t from = strcmp(cell[2], "computer") == 0 ? COMPUTER : strcmp(cell[2], "direct") == 0 ? DIRECT : TAILSCALE;
            /* An HTTP request cannot have a path without "/" in front. */
            if (strcmp(cell[3], states[s]) != 0 || cell[1][0] != '/') continue;
            checked++;
            /* This server refuses other spellings of a method before it looks at the path. */
            if (cell[0][0] >= 'a') assert(t_call(from, cell[0], cell[1], NULL, NULL).status == 400);
            else check_row(cell[0], cell[1], from, cell[3], cell[4], cell[5]);
        }
        if (s == 0) {
            check_row("GET", "/%61pi/status", TAILSCALE, "on", "none", "need-sign-in");
            check_row("GET", "/api%2Fstatus", DIRECT, "on", "none", "need-sign-in");
            assert(t_call(TAILSCALE, "GET", "/api/device%00", NULL, NULL).status == 400);
        }
        end();
    }
    assert(checked > 600);
    tr_json_free(root);
    free(text);
}

/* Unlocking the desktop, a copied file and the list of screens. None of them may answer without a sign-in. */
static void test_unlock_and_downloads_need_a_sign_in(void) {
    static const char *const routes[][3] = {
        { "POST", "/api/unlock", "{\"password\":\"x\"}" },
        { "GET", "/api/files/download?token=x", NULL },
        { "GET", "/api/displays", NULL },
        { "GET", "/api/peers?refresh=1", NULL },
    };
    char cookie[128];
    for (int damaged = 0; damaged < 2; ++damaged) {
        begin(true);
        EACH_LISTENER(from) {
            if (!damaged) t_sign_in(from, cookie);
            for (size_t i = 0; i < sizeof(routes) / sizeof(routes[0]); ++i) {
                const char *const *a = routes[i];
                if (damaged && i == 0 && from == TAILSCALE) damage();
                reply_t r = t_call(from, a[0], a[1], NULL, a[2]);
                assert(r.status == (damaged ? 503 : 401) && (damaged || t_has(&r, "\"authRequired\":true")));
                t_extra = "Tailscale-Funnel-Request: ?1\r\n";
                r = t_call(from, a[0], a[1], damaged ? NULL : cookie, a[2]);
                t_extra = NULL;
                assert(r.status == 403);
                if (damaged) continue;
                r = t_call(from, a[0], a[1], cookie, a[2]);
                if (i == 0) assert(r.status == 409 && is(&r, "unlock-unavailable"));
                else if (i == 1) assert(r.status == 404 && t_has(&r, "File is no longer available."));
                else assert(r.status == (i == 3 && from == DIRECT ? 403 : 200));
            }
            if (damaged) continue;
            t_origin = "https://evil.ts.net:7443";
            const reply_t r = t_call(from, "POST", "/api/unlock", cookie, routes[0][2]);
            t_origin = NULL;
            assert(r.status == 403);
        }
        end();
    }
    begin(false);
    const reply_t r = t_call(TAILSCALE, "POST", "/api/unlock", NULL, "{}");
    assert(r.status == 400 && is(&r, "unlock-password"));
    assert(t_call(DIRECT, "POST", "/api/unlock", NULL, routes[0][2]).status == 401);
    assert(t_call(DIRECT, "GET", "/api/files/download?token=x", NULL, NULL).status == 401);
    end();
}

/* ---- Pages, keys, cookies and origins ---- */

static void test_signed_out_page_holds_no_status(void) {
    char cookie[128];
    for (int damaged = 0; damaged < 2; ++damaged) {
        begin(true);
        if (damaged) damage();
        EACH_LISTENER(from) {
            for (int i = 0; i < 4; ++i) {
                snprintf(cookie, sizeof(cookie), "tr_auth=%s", t_host->direct_token);
                const reply_t page = t_call(from, "GET", i & 1 ? "/" : "/display/1", i & 2 ? cookie : NULL, NULL);
                assert(page.status == 200 && t_has(&page, "app.js") && !t_has(&page, "__trInitialStatus"));
            }
            if (damaged) continue;
            const reply_t page = t_call(from, "GET", "/", t_sign_in(from, cookie), NULL);
            assert(page.status == 200 && t_has(&page, "__trInitialStatus") && t_has(&page, "\"login\":true"));
        }
        end();
    }
}

static void test_login_actions_need_the_local_key(void) {
    begin(false);
    for (int on = 0; on < 2; ++on) {
        if (on) t_set_password("set-password", PASSWORD);
        EACH_LISTENER(from) {
            char old[128];
            snprintf(old, sizeof(old), "tr_auth=%s", t_host->direct_token);
            assert(t_call(from, "POST", "/api/login", old, "{\"action\":\"reset\"}").status == 403);
            assert(t_call(from, "POST", "/api/login", old, "{\"action\":\"off\"}").status == 403);
        }
        assert(tr_login_is_on(t_host->login) == on);
    }
    t_origin = "http://evil.example";
    assert(login_action("off").status == 403);
    t_origin = NULL;
    assert(tr_login_is_on(t_host->login));
    assert(t_call(COMPUTER, "POST", "/api/login", NULL, "[]").status == 400);
    assert(login_action("dance").status == 400);
    assert(t_call(COMPUTER, "POST", "/api/login", NULL, "{\"action\":\"set-password\",\"salt\":\"AAAA\",\"rounds\":600000,\"hash\":\"AAAA\"}").status == 400);
    assert(t_call(COMPUTER, "POST", "/api/login", NULL, "{\"action\":\"remove\",\"id\":\"00000000000000a1\"}").status == 404);
    end();
}

static void test_cookies_work_on_their_own_listener(void) {
    char tail[128], direct[128], swapped[160];
    begin(true);
    assert(strncmp(t_sign_in(TAILSCALE, tail), "__Host-tr_session=", 18) == 0);
    assert(strncmp(t_sign_in(DIRECT, direct), "tr_session=", 11) == 0);
    assert(t_call(TAILSCALE, "GET", "/api/status", tail, NULL).status == 200);
    assert(t_call(DIRECT, "GET", "/api/status", direct, NULL).status == 200);
    assert(t_call(TAILSCALE, "GET", "/api/status", direct, NULL).status == 401);
    assert(t_call(DIRECT, "GET", "/api/status", tail, NULL).status == 401);
    snprintf(swapped, sizeof(swapped), "tr_session=%s", tail + 18);
    assert(t_call(DIRECT, "GET", "/api/status", swapped, NULL).status == 401);
    snprintf(swapped, sizeof(swapped), "__Host-tr_session=%s", direct + 11);
    assert(t_call(TAILSCALE, "GET", "/api/status", swapped, NULL).status == 401);
    const reply_t r = t_post_password(TAILSCALE, PASSWORD);
    assert(strstr(r.head, "Secure") && strstr(r.head, "HttpOnly") && strstr(r.head, "SameSite=Strict"));
    end();
}

static void test_wrong_or_missing_origin(void) {
    static const char *const routes[][2] = {
        { "POST", "/api/auth" }, { "POST", "/api/auth/logout" }, { "DELETE", "/api/auth/devices/00000000000000a1" },
    };
    char cookie[128];
    begin(true);
    EACH_LISTENER(from) {
        t_sign_in(from, cookie);
        for (int i = 0; i < 6; ++i) {
            /* The last route is for Tailscale only. */
            if (from == DIRECT && i / 2 == 2) continue;
            t_origin = i % 2 ? "" : "https://evil.ts.net:7443";
            const reply_t r = t_call(from, routes[i / 2][0], routes[i / 2][1], cookie, "{\"token\":\"" PASSWORD "\"}");
            t_origin = NULL;
            assert(r.status == 403 && !r.cookie[0]);
        }
        assert(t_call(from, "GET", "/api/status", cookie, NULL).status == 200);
    }
    end();
}

static void test_other_computers_need_no_cookie(void) {
    begin(true);
    reply_t r = t_call(TAILSCALE, "GET", "/api/device", NULL, NULL);
    assert(r.status == 200 && t_has(&r, "\"service\":\"tailremote\"") && t_has(&r, "\"lan\":"));
    r = t_call(TAILSCALE, "GET", "/api/control-state", NULL, NULL);
    assert(r.status == 200 && t_has(&r, "\"viewing\":false"));
    r = t_call(TAILSCALE, "POST", "/api/control-state", NULL, "{}");
    assert(r.status == 200 && t_has(&r, "\"viewing\":false"));
    /* A bad address shows that the route was reached, without sending a packet. */
    assert(t_call(TAILSCALE, "POST", "/api/wake", NULL, "{\"mac\":\"no\"}").status == 400);
    end();
}

/* ---- Signing in ---- */

static void test_replies_of_the_sign_in_route(void) {
    char big[1400];
    begin(true);
    EACH_LISTENER(from) {
        reply_t r = t_post_password(from, PASSWORD);
        assert(r.status == 200 && strcmp(r.body, "{\"ok\":true}") == 0);
        r = t_post_password(from, "wrong horse battery");
        assert(r.status == 401 && is(&r, "login-wrong") && t_has(&r, "\"authRequired\":true") && !r.cookie[0]);
        assert(t_post_password(from, "").status == 400);
        assert(t_call(from, "POST", "/api/auth", NULL, "nonsense").status == 400);
        assert(t_call(from, "POST", "/api/auth", NULL, "{\"token\":7}").status == 400);
        char *body = (char *)calloc(1, 5100);
        assert(body);
        memset(body, 'a', 5050);
        memcpy(body, "{\"token\":\"", 10);
        memcpy(body + 5048, "\"}", 2);
        assert(t_call(from, "POST", "/api/auth", NULL, body).status == 400);
        free(body);
    }
    memset(big, 'a', 1200);
    big[1000] = '\0';
    assert(t_post_password(TAILSCALE, big).status == 401);
    damage();
    EACH_LISTENER(from) {
        const reply_t r = t_post_password(from, PASSWORD);
        assert(r.status == 503 && is(&r, "login-damaged"));
    }
    assert(t_call(COMPUTER, "GET", "/api/status", NULL, NULL).status == 200);
    end();
}

static void test_one_time_code(void) {
    char code[16], lower[16], path[64], end_of_link[32], cookie[128];
    begin(true);
    EACH_LISTENER(from) {
        const reply_t made = login_action("code");
        snprintf(end_of_link, sizeof(end_of_link), "/#code=%s\"", t_field(made.body, "code"));
        assert(t_has(&made, "\"https://linux.ts.net:7443/#code=") && t_has(&made, "\"http://192.168.1.20:"));
        assert(count(made.body, end_of_link) == 2);
        new_code(code);
        for (int i = 0; i <= LOGIN_CODE_LEN; ++i) lower[i] = code[i] >= 'A' && code[i] <= 'Z' ? (char)(code[i] + 32) : code[i];
        assert(t_post_password(from, lower).status == 200);
        const reply_t used = t_post_password(from, code);
        assert(used.status == 403 && is(&used, "login-code-expired") && !t_has(&used, "authRequired"));

        snprintf(path, sizeof(path), "/T/%s", new_code(code));
        const reply_t link = t_call(from, "GET", path, NULL, NULL);
        assert(link.status == 302 && strstr(link.head, "Location: /\r\n") && strstr(link.head, "no-referrer"));
        snprintf(cookie, sizeof(cookie), "%s", link.cookie);
        assert(t_call(from, "GET", "/api/device", cookie, NULL).status == 200);
        const reply_t again = t_call(from, "GET", path, NULL, NULL);
        assert(again.status == 302 && !again.cookie[0]);

        snprintf(path, sizeof(path), "/?token=%s", new_code(code));
        const reply_t page = t_call(from, "GET", path, NULL, NULL);
        assert(page.status == 200 && t_has(&page, "__trInitialStatus") && page.cookie[0]);

        new_code(code);
        atomic_fetch_add(&t_now, 600);
        const reply_t old = t_post_password(from, code);
        assert(old.status == 403 && is(&old, "login-code-expired"));
        snprintf(path, sizeof(path), "/t/%s", t_host->direct_token);
        assert(!t_call(from, "GET", path, NULL, NULL).cookie[0]);
        atomic_fetch_add(&t_now, 60);
    }
    end();
}

static void test_attempts_are_counted_by_the_real_address(void) {
    begin(true);
    for (int i = 0; i < 5; ++i) assert(t_post_password(TAILSCALE, "wrong horse battery").status == 401);
    const reply_t wait = t_post_password(TAILSCALE, PASSWORD);
    assert(wait.status == 429 && is(&wait, "login-wait") && t_has(&wait, "\"retryAfter\":60"));
    assert(strstr(wait.head, "Retry-After: 60\r\n") && !t_has(&wait, "authRequired"));
    snprintf(t_address, sizeof(t_address), "100.64.0.10");
    assert(t_post_password(TAILSCALE, PASSWORD).status == 200);

    /* Direct Network takes the address of the socket, whatever the header says. */
    for (int i = 0; i < 5; ++i) {
        snprintf(t_address, sizeof(t_address), "10.0.0.%d", i);
        assert(t_post_password(DIRECT, "K0M1N2").status == 401);
    }
    assert(t_post_password(DIRECT, PASSWORD).status == 429);
    assert(t_call(DIRECT, "GET", "/T/K0M1N2", NULL, NULL).status == 429);
    assert(t_call(DIRECT, "GET", "/?token=K0M1N2", NULL, NULL).status == 429);
    snprintf(t_address, sizeof(t_address), "127.0.0.2");
    assert(t_post_password(DIRECT, PASSWORD).status == 200);
    snprintf(t_address, sizeof(t_address), "100.64.0.9");
    atomic_fetch_add(&t_now, 60);
    assert(t_post_password(DIRECT, PASSWORD).status == 200);
    end();
}

static void test_a_link_opened_by_another_site_uses_no_try(void) {
    static const char *const refused[] = {
        "Sec-Fetch-Site: cross-site\r\nSec-Fetch-Dest: image\r\n", "Sec-Fetch-Site: same-site\r\nSec-Fetch-Dest: document\r\n",
        "Sec-Fetch-Site: cross-site\r\nSec-Fetch-Dest: document\r\n", "Sec-Fetch-Site: same-origin\r\nSec-Fetch-Dest: iframe\r\n",
    };
    char code[16], link[32], query[32];
    begin(true);
    new_code(code);
    snprintf(link, sizeof(link), "/T/%s", code);
    snprintf(query, sizeof(query), "/?token=%s", code);
    for (int h = 0; h < 4; ++h) {
        t_extra = refused[h];
        for (int i = 0; i < 3; ++i) {
            assert(t_call(TAILSCALE, "GET", "/T/K0M1N2", NULL, NULL).status == 302);
            assert(t_call(TAILSCALE, "GET", "/?token=K0M1N2", NULL, NULL).status == 200);
        }
        assert(!t_call(TAILSCALE, "GET", link, NULL, NULL).cookie[0]);
        assert(!t_call(TAILSCALE, "GET", query, NULL, NULL).cookie[0]);
    }
    t_extra = NULL;
    assert(t_post_password(TAILSCALE, PASSWORD).status == 200);
    /* Typed, scanned or opened from another app. */
    t_extra = "Sec-Fetch-Site: none\r\nSec-Fetch-Dest: document\r\n";
    assert(strncmp(t_call(TAILSCALE, "GET", link, NULL, NULL).cookie, "__Host-tr_session=", 18) == 0);
    t_extra = NULL;
    end();
}

static void test_signing_in_again_replaces_the_old_sign_in(void) {
    char first[128], other[128], cookie[128], code[16], text[64];
    begin(true);
    EACH_LISTENER(from) {
        t_sign_in(from, first);
        t_sign_in(from, other);
        const int before = sign_in_count();
        snprintf(cookie, sizeof(cookie), "%s", first);
        for (int way = 0; way < 4; ++way) {
            assert(t_call(from, "POST", "/api/auth", cookie, "{\"token\":\"wrong horse battery\"}").status == 401);
            assert(t_call(from, "GET", "/api/status", cookie, NULL).status == 200);
            snprintf(text, sizeof(text), way == 0 ? "{\"token\":\"" PASSWORD "\"}" : way == 1 ? "{\"token\":\"%s\"}"
                     : way == 2 ? "/T/%s" : "/?token=%s", new_code(code));
            const reply_t next = way < 2 ? t_call(from, "POST", "/api/auth", cookie, text) : t_call(from, "GET", text, cookie, NULL);
            assert(strstr(next.cookie, "tr_session="));
            const reply_t gone = t_call(from, "GET", "/api/status", cookie, NULL);
            assert(gone.status == 401 && is(&gone, "login-ended"));
            assert(sign_in_count() == before);
            snprintf(cookie, sizeof(cookie), "%s", next.cookie);
            atomic_fetch_add(&t_now, 60);
        }
        assert(t_call(from, "POST", "/api/auth/logout", cookie, NULL).status == 200);
        assert(t_call(from, "GET", "/api/status", first, NULL).status == 401);
        assert(t_call(from, "GET", "/api/status", cookie, NULL).status == 401);
        assert(t_call(from, "GET", "/api/status", other, NULL).status == 200);
    }
    end();
}

static void test_a_wrong_cookie_is_not_a_failed_attempt(void) {
    begin(true);
    EACH_LISTENER(from) {
        for (int i = 0; i < 10; ++i) {
            const reply_t r = t_call(from, "GET", "/api/status", "tr_session=x; __Host-tr_session=y", NULL);
            assert(r.status == 401 && is(&r, "login-ended"));
        }
        assert(t_post_password(from, PASSWORD).status == 200);
    }
    end();
}

typedef struct {
    login_from_t from;
    char address[64];
    const char *typed;
    int status;
    bool busy;
} try_t;

static void *try_thread(void *arg) {
    try_t *t = (try_t *)arg;
    snprintf(t_address, sizeof(t_address), "%s", t->address);
    const reply_t r = t_post_password(t->from, t->typed);
    t->status = r.status;
    t->busy = is(&r, "login-busy") && strstr(r.head, "Retry-After: 2\r\n");
    return NULL;
}

static void start_tries(int n, try_t *tries, pthread_t *threads, const char *typed, const char *address) {
    for (int i = 0; i < n; ++i) {
        tries[i] = (try_t){ .from = TAILSCALE, .typed = typed };
        snprintf(tries[i].address, sizeof(tries[i].address), address, i);
        assert(pthread_create(&threads[i], NULL, try_thread, &tries[i]) == 0);
    }
}

static double seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void test_hashes_run_one_at_a_time_and_few_wait(void) {
    try_t tries[20];
    pthread_t threads[20];
    begin(true);
    atomic_store(&t_hash_ms, 300);
    atomic_store(&t_hashes, 0);
    atomic_store(&t_most_hashes_at_once, 0);
    start_tries(20, tries, threads, "wrong horse battery", "100.64.0.9");
    int busy = 0, fine = 0;
    for (int i = 0; i < 20; ++i) {
        pthread_join(threads[i], NULL);
        assert(tries[i].status == 401 || tries[i].status == 429 || tries[i].busy);
        busy += tries[i].busy;
    }
    assert(atomic_load(&t_hashes) >= 1 && atomic_load(&t_hashes) <= 5 && busy > 0);
    assert(atomic_load(&t_most_hashes_at_once) == 1);

    atomic_store(&t_hashes, 0);
    start_tries(12, tries, threads, PASSWORD, "100.64.1.%d");
    for (int i = 0; i < 12; ++i) {
        pthread_join(threads[i], NULL);
        fine += tries[i].status == 200;
    }
    assert(atomic_load(&t_most_hashes_at_once) == 1);
    /* One runs and four wait. A late one can still find a free place. */
    assert(atomic_load(&t_hashes) >= 5 && atomic_load(&t_hashes) <= 7 && fine == atomic_load(&t_hashes));

    /* A full Tailscale line leaves the places of Direct Network free, and pages stay fast. */
    start_tries(8, tries, threads, PASSWORD, "100.64.2.%d");
    usleep(150000);
    const double began = seconds();
    assert(t_call(TAILSCALE, "GET", "/", NULL, NULL).status == 200);
    assert(seconds() - began < 0.25);
    assert(t_post_password(DIRECT, PASSWORD).status == 200);
    for (int i = 0; i < 8; ++i) pthread_join(threads[i], NULL);
    atomic_store(&t_hash_ms, 0);
    end();
}

/* ---- State, devices and signing out ---- */

static void check_state(login_from_t from, const char *cookie, const char *expect) {
    const reply_t r = t_call(from, "GET", "/api/auth/state", cookie, NULL);
    if (r.status != 200 || strcmp(r.body, expect) != 0) {
        fprintf(stderr, "%d %s\nnot %s\n", r.status, r.body, expect);
        abort();
    }
}

static void test_state_route(void) {
    char cookie[128];
    begin(true);
    check_state(TAILSCALE, NULL, "{\"login\":true,\"damaged\":false,\"signedIn\":false,\"recent\":false,\"listener\":\"tailscale\","
                                 "\"methods\":[\"password\",\"code\"],\"passkeys\":true,\"passkeyOldName\":false}");
    check_state(DIRECT, NULL, "{\"login\":true,\"damaged\":false,\"signedIn\":false,\"recent\":false,\"listener\":\"direct\","
                              "\"methods\":[\"code\",\"password\"],\"passkeys\":false,\"passkeyOldName\":false}");
    EACH_LISTENER(from) {
        t_sign_in(from, cookie);
        reply_t r = t_call(from, "GET", "/api/auth/state", cookie, NULL);
        assert(t_has(&r, "\"signedIn\":true,\"recent\":true"));
        atomic_fetch_add(&t_now, 300);
        r = t_call(from, "GET", "/api/auth/state", cookie, NULL);
        assert(t_has(&r, "\"signedIn\":true,\"recent\":false"));
    }
    damage();
    check_state(TAILSCALE, NULL, "{\"login\":true,\"damaged\":true,\"signedIn\":false,\"recent\":false,\"listener\":\"tailscale\","
                                 "\"methods\":[],\"passkeys\":false,\"passkeyOldName\":false}");
    end();
    begin(false);
    check_state(TAILSCALE, NULL, "{\"login\":false,\"damaged\":false,\"signedIn\":true,\"recent\":false,\"listener\":\"tailscale\","
                                 "\"methods\":[],\"passkeys\":false,\"passkeyOldName\":false}");
    snprintf(cookie, sizeof(cookie), "tr_auth=%s", t_host->direct_token);
    const char *off = "{\"login\":false,\"damaged\":false,\"signedIn\":%s,\"recent\":false,\"listener\":\"direct\","
                      "\"methods\":[\"accessCode\"],\"passkeys\":false,\"passkeyOldName\":false}";
    char expect[256];
    for (int i = 0; i < 3; ++i) {
        snprintf(expect, sizeof(expect), off, i == 1 ? "true" : "false");
        check_state(DIRECT, i == 0 ? NULL : i == 1 ? cookie : "tr_auth=WRONG1", expect);
    }
    /* A wrong access code counts here as on every other route. */
    for (int i = 0; i < 4; ++i) t_call(DIRECT, "GET", "/api/auth/state", "tr_auth=WRONG1", NULL);
    snprintf(expect, sizeof(expect), off, "false");
    check_state(DIRECT, cookie, expect);
    assert(t_call(DIRECT, "GET", "/api/status", cookie, NULL).status == 429);
    end();
}

static void test_devices_and_sign_out(void) {
    char first[128], second[128], path[64];
    begin(true);
    t_sign_in(TAILSCALE, first);
    t_sign_in(TAILSCALE, second);
    reply_t r = t_call(TAILSCALE, "GET", "/api/auth/devices", second, NULL);
    assert(r.status == 200 && count(r.body, "\"current\":false") == 1 && count(r.body, "\"current\":true") == 1);
    assert(strcmp(t_field(r.body, "name"), "Safari, iPhone") == 0 && strcmp(t_field(r.body, "address"), "100.64.0.9") == 0);
    assert(strcmp(t_field(r.body, "method"), "password") == 0 && t_has(&r, "\"passkeys\":[]"));
    assert(!t_has(&r, first + 18) && !t_has(&r, second + 18));
    snprintf(path, sizeof(path), "/api/auth/devices/%s", t_field(r.body, "id"));
    atomic_fetch_add(&t_now, 300);
    r = t_call(TAILSCALE, "DELETE", path, second, NULL);
    assert(r.status == 403 && is(&r, "login-recent"));
    /* A clock that is set back does not help. A new sign-in does. */
    atomic_fetch_sub(&t_now, 300);
    r = t_call(TAILSCALE, "DELETE", path, second, NULL);
    assert(r.status == 403 && is(&r, "login-recent"));
    t_sign_in(TAILSCALE, second);
    assert(t_call(TAILSCALE, "DELETE", path, second, NULL).status == 200);
    assert(t_call(TAILSCALE, "DELETE", path, second, NULL).status == 404);
    r = t_call(TAILSCALE, "GET", "/api/status", first, NULL);
    assert(r.status == 401 && is(&r, "login-ended"));
    r = t_call(TAILSCALE, "POST", "/api/auth/logout", second, NULL);
    assert(r.status == 200 && strcmp(r.cookie, "__Host-tr_session=") == 0 && strstr(r.head, "Max-Age=0"));
    assert(t_call(TAILSCALE, "GET", "/api/status", second, NULL).status == 401);
    end();
}

static void test_old_cookies_are_cleared_but_never_with_a_new_one(void) {
    static const char *const names[] = { "tr_direct=", "tr_auth=" };
    static const char *const paths[] = { "/", "/display/1", "/api/auth/state", "/api/status", "/none.js" };
    char cookie[32];
    begin(true);
    EACH_LISTENER(from) {
        for (int i = 0; i < 2; ++i) {
            snprintf(cookie, sizeof(cookie), "%sx", names[i]);
            for (int p = 0; p < 5; ++p) {
                const reply_t page = t_call(from, "GET", paths[p], cookie, NULL);
                assert(strcmp(page.cookie, names[i]) == 0 && strstr(page.head, "Max-Age=0"));
            }
            const reply_t r = t_call(from, "POST", "/api/auth", cookie, "{\"token\":\"" PASSWORD "\"}");
            assert(r.status == 200 && strstr(r.cookie, "tr_session="));
        }
        assert(!t_call(from, "GET", "/", NULL, NULL).cookie[0]);
    }
    end();
}

/* Another website must not show the page in a frame, however its address is written. */
static void test_every_spelling_of_the_page_refuses_frames(void) {
    static const char *const pages[] = {
        "/", "/index.html", "/display/1", "/?x=1", "/index.html?x=1", "//", "///", "//?x=1", "//index.html",
        "///index.html", "//index.html?x=1", "/./index.html", "/.//index.html", "/%2findex.html", "/%2Findex.html",
        "/%2e/index.html", "/%69ndex.html", "//%69ndex.html", "/index%2ehtml", "//index%2Ehtml", "/display/../index.html",
    };
    static const char *const others[] = {
        "/x/../index.html", "//../index.html", "/%2e%2e/web/index.html", "/index.html/", "/index.html%3fx=1", "/.",
        "//display/1", "/%5cindex.html", "/INDEX.HTML",
    };
    static const char *const methods[] = { "GET", "HEAD" };
    static const login_from_t callers[] = { COMPUTER, TAILSCALE, DIRECT };
    for (int on = 0; on < 2; ++on) {
        begin(on == 1);
        FILE *f = fopen(t_path("web/app.js"), "w");
        assert(f && fputs("go();", f) >= 0 && fclose(f) == 0);
        for (int c = 0; c < 3; ++c) {
            for (int m = 0; m < 2; ++m) {
                for (size_t i = 0; i < sizeof(pages) / sizeof(*pages); ++i) {
                    const reply_t r = t_call(callers[c], methods[m], pages[i], NULL, NULL);
                    const bool good = r.status == 200 && strstr(r.head, "Content-Type: text/html") &&
                                      (m == 1 || t_has(&r, "<!doctype html>")) &&
                                      count(r.head, "X-Frame-Options: DENY\r\n") == 1 &&
                                      count(r.head, "Content-Security-Policy: frame-ancestors 'none'\r\n") == 1;
                    if (!good) fprintf(stderr, "%s %s:\n%s\n", methods[m], pages[i], r.head);
                    assert(good);
                }
                for (size_t i = 0; i < sizeof(others) / sizeof(*others); ++i) {
                    const reply_t r = t_call(callers[c], methods[m], others[i], NULL, NULL);
                    if (r.status < 400) fprintf(stderr, "%s %s:\n%s\n", methods[m], others[i], r.head);
                    assert(r.status >= 400 && !t_has(&r, "<!doctype"));
                }
            }
            const reply_t script = t_call(callers[c], "GET", "/app.js", NULL, NULL);
            assert(script.status == 200 && strcmp(script.body, "go();") == 0);
            assert(count(script.head, "X-Frame-Options: DENY\r\n") == 1);
        }
        end();
    }
}

static login_from_t g_leaving_from;
static char g_leaving[128];
static void leave(void) { assert(t_call(g_leaving_from, "POST", "/api/auth/logout", g_leaving, NULL).status == 200); }

static void test_a_slow_body_does_not_outlive_its_sign_in(void) {
    begin(true);
    EACH_LISTENER(from) {
        t_sign_in(from, g_leaving);
        g_leaving_from = from;
        t_before_body = leave;
        const reply_t r = t_call(from, "POST", "/api/clipboard", g_leaving, "{}");
        assert(r.status == 401 && is(&r, "login-ended"));
    }
    end();
}

/* ---- Access code and Direct Network ---- */

static void test_turning_login_on_and_off_replaces_the_access_code(void) {
    char before[65], during[65], cookie[128];
    tr_direct_settings_t saved;
    begin(false);
    snprintf(before, sizeof(before), "%s", t_host->direct_token);
    assert(t_post_password(DIRECT, before).status == 200);
    t_set_password("set-password", PASSWORD);
    snprintf(during, sizeof(during), "%s", t_host->direct_token);
    assert(strcmp(before, during) != 0);
    /* Nothing was saved before, so Direct Network keeps turning on by itself. */
    tr_settings_load_direct(&saved);
    assert(!saved.has_enabled && !saved.token[0]);
    reply_t r = t_call(COMPUTER, "GET", "/api/status", NULL, NULL);
    assert(r.status == 200 && t_has(&r, "\"direct\":{") && !t_has(&r, "\"token\"") && !t_has(&r, during));
    r = t_call(COMPUTER, "POST", "/api/direct", NULL, "{\"rotate\":true}");
    assert(r.status == 200 && !t_has(&r, "token"));
    assert(t_post_password(DIRECT, during).status == 401);

    /* Now the code is saved. */
    tr_settings_load_direct(&saved);
    snprintf(during, sizeof(during), "%s", saved.token);
    assert(during[0] && strcmp(during, t_host->direct_token) == 0);
    assert(login_action("off").status == 200);
    assert(strcmp(during, t_host->direct_token) != 0);
    tr_settings_load_direct(&saved);
    assert(strcmp(saved.token, t_host->direct_token) == 0 && saved.enabled);
    snprintf(cookie, sizeof(cookie), "tr_auth=%s", during);
    assert(t_call(DIRECT, "GET", "/api/device", cookie, NULL).status == 401);
    snprintf(cookie, sizeof(cookie), "tr_auth=%s", saved.token);
    assert(t_call(DIRECT, "GET", "/api/device", cookie, NULL).status == 200);
    r = t_call(COMPUTER, "GET", "/api/status", NULL, NULL);
    assert(t_has(&r, saved.token));
    end();
}

static void test_turning_direct_network_off_ends_its_sign_ins(void) {
    char cookie[128];
    begin(true);
    t_sign_in(TAILSCALE, cookie);
    t_sign_in(DIRECT, cookie);
    assert(sign_in_count() == 2);
    assert(t_call(COMPUTER, "POST", "/api/direct", NULL, "{\"enabled\":false}").status == 200);
    const reply_t r = login_action("devices");
    assert(count(r.body, "\"listener\":") == 1 && t_has(&r, "\"listener\":\"tailscale\""));
    end();
}

static void test_login_off_changes_no_reply(void) {
    char cookie[128], path[32];
    begin(false);
    reply_t r = t_call(TAILSCALE, "GET", "/api/status", NULL, NULL);
    assert(r.status == 200 && !t_has(&r, "\"login\""));
    r = t_call(TAILSCALE, "GET", "/", NULL, NULL);
    assert(r.status == 200 && t_has(&r, "__trInitialStatus") && !r.cookie[0]);
    r = t_call(DIRECT, "GET", "/", NULL, NULL);
    assert(r.status == 200 && !t_has(&r, "__trInitialStatus"));
    assert(t_call(TAILSCALE, "POST", "/api/auth", NULL, "{\"token\":\"x\"}").status == 404);
    snprintf(path, sizeof(path), "/T/%s", t_host->direct_token);
    r = t_call(DIRECT, "GET", path, NULL, NULL);
    snprintf(cookie, sizeof(cookie), "tr_auth=%s", t_host->direct_token);
    assert(r.status == 302 && strcmp(r.cookie, cookie) == 0 && strstr(r.head, "SameSite=Lax"));
    r = t_call(DIRECT, "GET", "/api/status", cookie, NULL);
    assert(r.status == 200 && !t_has(&r, "\"login\""));
    r = t_call(DIRECT, "GET", "/api/status", "tr_auth=WRONG1", NULL);
    assert(r.status == 401 && strcmp(r.body, "{\"error\":\"Authentication required.\",\"authRequired\":true}") == 0);
    assert(strcmp(r.cookie, "tr_auth=") == 0);
    r = t_call(COMPUTER, "GET", "/api/status", NULL, NULL);
    assert(t_has(&r, t_host->direct_token));
    assert(access(t_path("login.dat"), F_OK) != 0 && access(t_path("login.required"), F_OK) != 0);
    assert(access(t_path("sign-ins.dat"), F_OK) != 0);
    end();
}

/* ---- Starting ---- */

static tr_login_sent_t not_running(const tr_login_cli_t *cli, const char *json, tr_jv_t **reply, char *error) {
    (void)cli; (void)json; (void)reply; (void)error;
    return TR_LOGIN_NOT_RUNNING;
}
static bool type_password(char *out, size_t cap) { snprintf(out, cap, "%s", PASSWORD); return true; }

static int command(const char *a, const char *b) {
    char *args[] = { (char *)a, (char *)b };
    const tr_login_cli_t cli = { 1, not_running, NULL, type_password, t_hash };
    return tr_login_cli_run(&cli, b ? 2 : 1, args);
}

/* The host reads the login files before it listens. A command may change them in between. */
static tr_host_t *made_early(void) {
    static const tr_login_hooks_t hooks = { NULL, NULL, t_hash };
    tr_host_config_t cfg = { .no_serve = true };
    tr_host_t *host = tr_host_create(&cfg);
    assert(host);
    host->cfg.port = 0;
    host->direct_want_enabled = false;
    host->login = tr_login_open(t_folder, &hooks);
    assert(host->login);
    return host;
}

static void test_a_change_before_the_host_listens_counts(void) {
    char cookie[128];
    t_new_folder();
    atomic_store(&t_now, (uint64_t)time(NULL));
    t_host = made_early();
    assert(!tr_login_is_on(t_host->login));
    assert(command("set-password", "--stdin") == 0);
    assert(tr_host_start(t_host) == 0 && tr_login_is_on(t_host->login));
    assert(t_call(TAILSCALE, "GET", "/api/status", NULL, NULL).status == 401);

    /* The same for a sign-in that a command ended, and the next save must not undo the change. */
    t_sign_in(TAILSCALE, cookie);
    t_stop();
    t_host = made_early();
    assert(command("sign-out-all", NULL) == 0);
    assert(tr_host_start(t_host) == 0);
    assert(t_call(TAILSCALE, "GET", "/api/status", cookie, NULL).status == 401);
    t_sign_in(TAILSCALE, cookie);
    assert(sign_in_count() == 1);

    /* A file that is gone changes nothing in a running host. */
    assert(rename(t_path("login.dat"), t_path("moved")) == 0);
    assert(t_call(TAILSCALE, "GET", "/api/status", cookie, NULL).status == 200);
    end();
}

static void test_direct_mode_takes_over_a_password(void) {
    char cookie[128];
    t_new_folder();
    assert(command("set-password", "--stdin") == 0);
    t_start(true);
    assert(tr_host_login_is_on(t_host) && !strstr(tr_host_url(t_host), "A3K9M7"));
    assert(t_call(DIRECT, "GET", "/api/status", NULL, NULL).status == 401);
    assert(t_call(DIRECT, "GET", "/api/status", "tr_auth=A3K9M7", NULL).status == 401);
    assert(t_post_password(DIRECT, "A3K9M7").status == 401);
    t_sign_in(DIRECT, cookie);
    assert(t_call(DIRECT, "GET", "/api/status", cookie, NULL).status == 200);
    /* Nobody is "the computer" here, whatever key is sent. */
    assert(t_call(COMPUTER, "POST", "/api/login", cookie, "{\"action\":\"off\"}").status == 403);
    end();
    t_new_folder();
    t_start(true);
    assert(!tr_host_login_is_on(t_host) && strstr(tr_host_url(t_host), "A3K9M7"));
    assert(t_call(DIRECT, "GET", "/api/status", "tr_auth=A3K9M7", NULL).status == 200);
    end();
}

/* ---- Direct Network goes off while no host runs ---- */

/* The sign-ins that the files hold, read without a host. */
static int saved_sign_ins(const char *listener) {
    static const char list[] = "{\"action\":\"devices\"}";
    char want[64], code[LOGIN_CODE_SIZE], error[TR_LOGIN_ERROR_SIZE];
    snprintf(want, sizeof(want), "\"listener\":\"%s\"", listener);
    tr_login_store_t *s = tr_login_open(t_folder, NULL);
    tr_jv_t *body = tr_json_parse(list, strlen(list));
    tr_jb_t jb;
    size_t len = 0;
    assert(s && body);
    tr_jb_init(&jb, 256);
    tr_jb_obj_begin(&jb);
    assert(tr_login_perform(s, body, &jb, code, error) == 200);
    tr_jb_obj_end(&jb);
    char *json = tr_jb_take(&jb, &len);
    assert(json);
    const int n = count(json, want);
    free(json);
    tr_json_free(body);
    tr_login_close(s);
    return n;
}

static int direct_command(const char *a, const char *b) {
    char *args[] = { (char *)a, (char *)b };
    /* Nothing listens on that port. */
    assert(setenv("TAILREMOTE_HOST_PORT", "1", 1) == 0);
    const int result = tr_cli_cmd_direct(b ? 2 : 1, args);
    assert(unsetenv("TAILREMOTE_HOST_PORT") == 0);
    return result;
}

static void test_direct_off_without_a_host_ends_its_sign_ins(void) {
    char cookie[128];
    begin(true);
    atomic_store(&t_now, (uint64_t)time(NULL));
    t_sign_in(TAILSCALE, cookie);
    t_sign_in(DIRECT, cookie);
    t_stop();
    assert(direct_command("on", NULL) == 0 && direct_command("port", "7555") == 0);
    assert(saved_sign_ins("direct") == 1 && saved_sign_ins("tailscale") == 1);
    assert(direct_command("off", NULL) == 0);
    assert(saved_sign_ins("direct") == 0 && saved_sign_ins("tailscale") == 1);
    end();
}

static void test_direct_off_says_if_the_sign_ins_stay(void) {
    char cookie[128];
    begin(true);
    atomic_store(&t_now, (uint64_t)time(NULL));
    t_sign_in(DIRECT, cookie);
    t_stop();
    /* The lock of the login files cannot be opened. */
    assert(rename(t_path("local.key.lock"), t_path("moved")) == 0 && mkdir(t_path("local.key.lock"), 0700) == 0);
    t_listen();
    const int result = direct_command("off", NULL);
    assert(strstr(t_heard(), "could not end its sign-ins") && result == 1);
    assert(saved_sign_ins("direct") == 1);
    t_remove_folder();
}

/* The setting can also change without a command, for example when Tailscale is installed. */
static void test_a_start_without_direct_network_ends_its_sign_ins(void) {
    char cookie[128];
    begin(true);
    atomic_store(&t_now, (uint64_t)time(NULL));
    t_sign_in(TAILSCALE, cookie);
    t_sign_in(DIRECT, cookie);
    for (int on = 1; on >= 0; --on) {
        t_stop();
        t_host = made_early();
        t_host->direct_want_enabled = on;
        assert(tr_host_start(t_host) == 0);
        assert(saved_sign_ins("direct") == on && saved_sign_ins("tailscale") == 1);
    }
    end();

    /* `up --direct` does not use that setting. */
    t_new_folder();
    assert(command("set-password", "--stdin") == 0);
    t_start(true);
    t_sign_in(DIRECT, cookie);
    t_stop();
    t_start(true);
    assert(t_call(DIRECT, "GET", "/api/status", cookie, NULL).status == 200);
    end();
}

/* A request that arrives before the host has finished starting must see the new files too. */
static void test_the_first_request_sees_changed_files(void) {
    t_new_folder();
    t_host = made_early();
    assert(tr_host_login_open(t_host));
    assert(command("set-password", "--stdin") == 0 && !tr_login_is_on(t_host->login));
    t_host->direct_http = tr_host_start_direct_listener(t_host, 0);
    assert(t_host->direct_http);
    const reply_t r = t_call(DIRECT, "GET", "/api/status", NULL, NULL);
    assert(r.status == 401 && t_has(&r, "Sign in to continue."));
    end();
}

/* ---- Files that another process changes while the host runs ---- */

static void test_direct_mode_follows_changed_files(void) {
    char cookie[128];
    t_new_folder();
    atomic_store(&t_now, (uint64_t)time(NULL));
    t_start(true);
    assert(t_call(DIRECT, "GET", "/api/status", "tr_auth=A3K9M7", NULL).status == 200);
    assert(command("set-password", "--stdin") == 0);
    assert(t_call(DIRECT, "GET", "/api/status", "tr_auth=A3K9M7", NULL).status == 401);
    assert(tr_host_login_is_on(t_host) && !strstr(tr_host_url(t_host), "A3K9M7"));
    t_sign_in(DIRECT, cookie);
    assert(command("sign-out-all", NULL) == 0);
    assert(t_call(DIRECT, "GET", "/api/status", cookie, NULL).status == 401);
    /* A code from the command line stays. */
    assert(command("off", NULL) == 0);
    assert(t_call(DIRECT, "GET", "/api/status", "tr_auth=A3K9M7", NULL).status == 200);
    assert(strstr(tr_host_url(t_host), "A3K9M7"));

    /* Any other code is replaced, and the new one is printed. */
    t_host->cfg.direct_token = NULL;
    assert(command("on", NULL) == 0);
    assert(t_call(DIRECT, "GET", "/api/status", "tr_auth=A3K9M7", NULL).status == 401);
    /* The host also looks at the files by itself every few seconds. So it can print before the next request. */
    t_listen();
    assert(command("off", NULL) == 0);
    (void)t_call(DIRECT, "GET", "/api/status", NULL, NULL);
    const bool printed = t_wait_to_hear("Login is off. Viewer URL: ");
    const int status = t_call(DIRECT, "GET", "/api/status", "tr_auth=A3K9M7", NULL).status;
    const char *heard = strstr(t_heard(), "Login is off. Viewer URL: ");
    assert(status == 401 && strcmp(t_host->direct_token, "A3K9M7") != 0);
    assert(printed && heard && strstr(heard, t_host->direct_token));
    assert(strstr(tr_host_url(t_host), t_host->direct_token));
    snprintf(cookie, sizeof(cookie), "tr_auth=%s", t_host->direct_token);
    assert(t_call(DIRECT, "GET", "/api/status", cookie, NULL).status == 200);
    end();
}

/* ---- The command and the running host ---- */

static int real_command(const char *a, const char *b, const char *c, const char *typed) {
    char *args[] = { (char *)a, (char *)b, (char *)c };
    int ends[2], input = dup(0);
    assert(input >= 0 && pipe(ends) == 0 && write(ends[1], typed ? typed : "", typed ? strlen(typed) : 0) >= 0);
    close(ends[1]);
    assert(dup2(ends[0], 0) == 0);
    close(ends[0]);
    clearerr(stdin);
    t_listen();
    const int code = tr_login_cli_main(!b ? 1 : !c ? 2 : 3, args);
    assert(dup2(input, 0) == 0);
    close(input);
    return code;
}

static void test_the_command_reaches_the_running_host(void) {
    char port[8], code[16], body[64], other_key[TR_LOCAL_KEY_HEX_LEN + 1];
    t_new_folder();
    atomic_store(&t_now, (uint64_t)time(NULL));
    t_start(false);
    /* It finds the port, which is never the usual one here. */
    assert(tr_settings_read_local_port() == tailhttp_port(t_host->http));
    assert(real_command("status", NULL, NULL, NULL) == 0 && strstr(t_heard(), "Login:    off\n"));
    assert(real_command("set-password", "--stdin", NULL, PASSWORD "\n") == 0);
    assert(strstr(t_heard(), "The password is set and login is on.") && tr_login_is_on(t_host->login));
    /* Only the running host can make a code. */
    snprintf(port, sizeof(port), "%u", (unsigned)tailhttp_port(t_host->http));
    assert(real_command("code", "--port", port, NULL) == 0);
    const char *heard = strstr(t_heard(), "Sign-in code: ");
    assert(heard && sscanf(heard, "Sign-in code: %15s", code) == 1);
    snprintf(body, sizeof(body), "{\"token\":\"%s\"}", code);
    assert(t_call(DIRECT, "POST", "/api/auth", NULL, body).status == 200 && sign_in_count() == 1);

    /* A host that refuses the command keeps its files. */
    memset(other_key, 'a', TR_LOCAL_KEY_HEX_LEN);
    other_key[TR_LOCAL_KEY_HEX_LEN] = '\0';
    assert(tr_settings_write_local_key(other_key));
    assert(real_command("off", NULL, NULL, NULL) == 1);
    assert(strstr(t_heard(), "Private connection required."));
    assert(tr_login_is_on(t_host->login) && tr_login_files_on());
    assert(tr_settings_write_local_key(t_host->local_key));

    /* Nothing answers on that port. The host takes the change over from the files. */
    assert(real_command("off", "--port", "1", NULL) == 0);
    (void)t_heard();
    assert(t_call(TAILSCALE, "GET", "/api/status", NULL, NULL).status == 200);
    assert(!tr_login_is_on(t_host->login));
    assert(real_command("on", NULL, NULL, NULL) == 0);
    (void)t_heard();
    assert(tr_login_is_on(t_host->login));

    t_stop();
    assert(tr_settings_read_local_port() == 0);
    assert(real_command("code", NULL, NULL, NULL) == 1 && strstr(t_heard(), "TailRemote is not running."));
    assert(real_command("off", NULL, NULL, NULL) == 0);
    (void)t_heard();
    assert(!tr_login_files_on());
    t_remove_folder();
}

/* Goes on in another settings folder, as `sudo` does. False: goes back. */
static void use_another_folder(bool other) {
    static char folder[64];
    char path[128];
    if (other) {
        snprintf(folder, sizeof(folder), "%s/other", t_folder);
        assert(mkdir(folder, 0700) == 0 || errno == EEXIST);
        snprintf(path, sizeof(path), "%s/settings.json", folder);
    } else {
        snprintf(path, sizeof(path), "%s", t_path("settings.json"));
    }
    assert(setenv("TAILREMOTE_SETTINGS_PATH", path, 1) == 0);
}

static void refused_in_another_folder(const char *a, const char *b, uint16_t port, bool old_key) {
    char key[TR_LOCAL_KEY_HEX_LEN + 1];
    memset(key, 'a', TR_LOCAL_KEY_HEX_LEN);
    key[TR_LOCAL_KEY_HEX_LEN] = '\0';
    use_another_folder(true);
    if (old_key) assert(tr_settings_write_local_key(key));
    else tr_settings_remove_local_key(NULL);
    assert(tr_settings_write_local_port(port));
    const int code = real_command(a, b, NULL, PASSWORD "\n");
    const char *heard = t_heard();
    assert(code == 1 && strstr(heard, "does not use this login") && !strstr(heard, "is on") && !strstr(heard, "Login:"));
    use_another_folder(false);
}

static void test_the_command_does_not_vouch_for_a_host_with_other_files(void) {
    for (int i = 0; i < 8; ++i) {
        const bool direct = i & 1, on = i & 2, old_key = i & 4;
        t_new_folder();
        atomic_store(&t_now, (uint64_t)time(NULL));
        t_start(direct);
        if (on) t_set_password("set-password", PASSWORD);
        const uint16_t port = tailhttp_port(t_host->http);
        refused_in_another_folder("set-password", "--stdin", port, old_key);
        assert(tr_login_is_on(t_host->login) == on);
        /* The other folder has a login of its own. */
        use_another_folder(true);
        assert(!tr_login_files_on() && command("set-password", "--stdin") == 0);
        refused_in_another_folder("status", NULL, port, old_key);
        refused_in_another_folder("on", NULL, port, old_key);
        assert(tr_login_is_on(t_host->login) == on);
        end();
    }
}

/* Answers every request with the same text, as an older version or another program does. */
typedef struct { int fd; const char *text; } parrot_t;
static void *run_parrot(void *arg) {
    const parrot_t *p = (const parrot_t *)arg;
    char in[4096];
    int fd;
    while ((fd = accept(p->fd, NULL, NULL)) >= 0) {
        size_t n = 0;
        ssize_t got;
        in[0] = '\0';
        while (n < sizeof(in) - 1 && !strstr(in, "\r\n\r\n") && (got = recv(fd, in + n, sizeof(in) - 1 - n, 0)) > 0) {
            in[n += (size_t)got] = '\0';
        }
        assert(send(fd, p->text, strlen(p->text), MSG_NOSIGNAL) > 0);
        shutdown(fd, SHUT_WR);
        while (recv(fd, in, sizeof(in), 0) > 0) {}
        close(fd);
    }
    return NULL;
}

static void test_an_answer_without_a_proof_is_not_enough(void) {
    static const char *const texts[] = {
        "HTTP/1.1 401 Unauthorized\r\n\r\n{\"error\":\"Authentication required.\",\"authRequired\":true}",
        "HTTP/1.1 404 Not Found\r\n\r\nnothing here",
        "HTTP/1.1 200 OK\r\n\r\n{\"login\":true,\"damaged\":false,\"listener\":\"direct\"}",
        "HTTP/1.1 200 OK\r\n\r\n{\"login\":true,\"damaged\":false,\"listener\":\"direct\",\"sameFiles\":false}",
    };
    for (size_t i = 0; i < sizeof(texts) / sizeof(texts[0]); ++i) {
        struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
        socklen_t n = sizeof(addr);
        parrot_t parrot = { socket(AF_INET, SOCK_STREAM, 0), texts[i] };
        pthread_t thread;
        t_new_folder();
        assert(parrot.fd >= 0 && bind(parrot.fd, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(parrot.fd, 4) == 0);
        assert(getsockname(parrot.fd, (struct sockaddr *)&addr, &n) == 0);
        assert(pthread_create(&thread, NULL, run_parrot, &parrot) == 0);
        assert(tr_settings_write_local_port(ntohs(addr.sin_port)));
        assert(real_command("set-password", "--stdin", NULL, PASSWORD "\n") == 1);
        const char *heard = t_heard();
        assert(strstr(heard, "does not use this login") && !strstr(heard, "is on"));
        assert(!tr_login_files_on());
        shutdown(parrot.fd, SHUT_RDWR);
        pthread_join(thread, NULL);
        close(parrot.fd);
        t_remove_folder();
    }
}

static void test_the_command_works_beside_a_direct_host(void) {
    char cookie[128], key[TR_LOCAL_KEY_HEX_LEN + 1];
    memset(key, 'a', TR_LOCAL_KEY_HEX_LEN);
    key[TR_LOCAL_KEY_HEX_LEN] = '\0';
    for (int old_key = 0; old_key < 2; ++old_key) {
        t_new_folder();
        atomic_store(&t_now, (uint64_t)time(NULL));
        t_start(true);
        /* A host that crashed left its key behind. */
        if (old_key) assert(tr_settings_write_local_key(key));
        assert(tr_settings_write_local_port(tailhttp_port(t_host->http)));
        assert(real_command("status", NULL, NULL, NULL) == 0 && strstr(t_heard(), "Login:    off\n"));
        assert(real_command("set-password", "--stdin", NULL, PASSWORD "\n") == 0);
        assert(strstr(t_heard(), "The password is set and login is on.") && tr_login_is_on(t_host->login));
        assert(t_call(DIRECT, "GET", "/api/status", "tr_auth=A3K9M7", NULL).status == 401);
        /* The command used the real hash, which this host does not. */
        t_set_password("set-password", PASSWORD);
        t_sign_in(DIRECT, cookie);
        assert(real_command("sign-out-all", NULL, NULL, NULL) == 0);
        (void)t_heard();
        assert(t_call(DIRECT, "GET", "/api/status", cookie, NULL).status == 401);
        assert(real_command("off", NULL, NULL, NULL) == 0);
        (void)t_heard();
        assert(!tr_login_is_on(t_host->login));
        assert(real_command("on", NULL, NULL, NULL) == 0 && strstr(t_heard(), "Login:    on\n"));
        assert(tr_login_is_on(t_host->login));
        end();
    }
}

/* ---- The key of the computer itself ---- */

static void same_as_before(const char *name, const struct stat *before, const char *bytes) {
    struct stat now;
    size_t n = 0;
    char *text = t_read_file(t_path(name), &n);
    assert(text && strcmp(text, bytes) == 0);
    assert(stat(t_path(name), &now) == 0 && now.st_ino == before->st_ino);
    free(text);
}

static void test_a_second_host_on_the_same_port_leaves_the_first_alone(void) {
    struct stat key_stat, port_stat;
    size_t n = 0;
    begin(true);
    char *key = t_read_file(t_path("local.key"), &n), *port = t_read_file(t_path("local.port"), &n);
    assert(key && port && stat(t_path("local.key"), &key_stat) == 0 && stat(t_path("local.port"), &port_stat) == 0);
    tr_host_t *second = made_early();
    second->cfg.port = tailhttp_port(t_host->http);
    assert(tr_host_start(second) != 0);
    same_as_before("local.key", &key_stat, key);
    same_as_before("local.port", &port_stat, port);
    tr_host_destroy(second);
    same_as_before("local.key", &key_stat, key);
    same_as_before("local.port", &port_stat, port);
    assert(real_command("code", NULL, NULL, NULL) == 0 && strstr(t_heard(), "Sign-in code: "));
    free(key);
    free(port);
    end();
}

static int g_early;
static void call_early(void) {
    assert(access(t_path("local.key"), F_OK) != 0);
    assert(login_action("status").status == 200);
    assert(t_call(TAILSCALE, "POST", "/api/login", NULL, "{\"action\":\"off\"}").status == 403);
    char key[sizeof(t_host->local_key)];
    memcpy(key, t_host->local_key, sizeof(key));
    char *wrong = strdup(key);
    assert(wrong);
    wrong[0] = wrong[0] == 'a' ? 'b' : 'a';
    t_key = wrong;
    assert(login_action("off").status == 403);
    t_key = "";
    assert(login_action("off").status == 403);
    t_key = NULL;
    free(wrong);
    g_early++;
}

static void test_a_request_during_the_start_needs_the_key(void) {
    t_new_folder();
    t_host = made_early();
    /* The host replaces the access code as soon as it listens. */
    assert(command("set-password", "--stdin") == 0);
    t_during_serve_check = call_early;
    g_early = 0;
    assert(tr_host_start(t_host) == 0 && g_early == 1 && tr_login_is_on(t_host->login));
    assert(access(t_path("local.key"), F_OK) == 0 && tr_settings_read_local_port() == tailhttp_port(t_host->http));
    end();
}

static void test_a_host_without_a_key_file_does_not_run(void) {
    t_new_folder();
    assert(mkdir(t_path("local.key"), 0700) == 0);
    t_host = made_early();
    assert(tr_host_start(t_host) != 0 && !t_host->http && tr_settings_read_local_port() == 0);
    end();
}

static void test_without_a_settings_folder_the_host_does_not_start(void) {
    const pid_t child = fork();
    if (child == 0) {
        static tr_host_t host;
        unsetenv("TAILREMOTE_SETTINGS_PATH");
        unsetenv("XDG_CONFIG_HOME");
        unsetenv("HOME");
        /* Only root can take on an account that does not exist. */
        if (geteuid() != 0) _exit(3);
        t_listen();
        if (setgid(54321) != 0 || setuid(54321) != 0) _exit(2);
        const bool opened = tr_host_login_open(&host);
        const bool told = strstr(t_heard(), "Set HOME") != NULL;
        _exit(!opened && told && tr_login_files_on() ? 0 : 1);
    }
    int status = 0;
    assert(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status));
    if (WEXITSTATUS(status) == 3) printf("SKIPPED: an account without a home folder needs root.\n");
    else assert(WEXITSTATUS(status) == 0);
}

/* ---- Direct Network and Tailscale addresses ---- */

static void test_turning_login_on_does_not_start_direct_network(void) {
    char before[65];
    tr_direct_settings_t saved;
    struct sockaddr_in addr = { .sin_family = AF_INET };
    socklen_t n = sizeof(addr);
    const int other = socket(AF_INET, SOCK_STREAM, 0);
    assert(other >= 0 && bind(other, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(other, 1) == 0);
    assert(getsockname(other, (struct sockaddr *)&addr, &n) == 0);
    t_new_folder();
    memset(&saved, 0, sizeof(saved));
    saved.enabled = saved.has_enabled = true;
    saved.port = ntohs(addr.sin_port);
    snprintf(saved.token, sizeof(saved.token), "A3K9M7");
    assert(tr_settings_save_direct(&saved));
    t_host = made_early();
    t_host->direct_want_enabled = true;
    assert(tr_host_start(t_host) == 0 && !t_host->direct_http && t_host->direct_error[0]);
    close(other);
    for (int on = 1; on >= 0; --on) {
        snprintf(before, sizeof(before), "%s", t_host->direct_token);
        if (on) t_set_password("set-password", PASSWORD);
        else assert(login_action("off").status == 200);
        /* Only the code is new. What the user chose stays, and so does the error. */
        assert(!t_host->direct_http && t_host->direct_error[0] && t_host->direct_want_enabled);
        tr_settings_load_direct(&saved);
        assert(saved.enabled && saved.port == ntohs(addr.sin_port));
        assert(strcmp(saved.token, before) != 0 && strcmp(saved.token, t_host->direct_token) == 0);
    }
    end();
}

static void test_a_tailscale_address_that_stays_up_is_reported(void) {
    t_serve = true;
    for (int i = 0; i < 4; ++i) {
        const bool on = i & 1, fails = i & 2;
        t_serve_stops = 0;
        t_serve_stop_result = fails ? -1 : 0;
        begin(on);
        t_listen();
        t_stop();
        const bool told = strstr(t_heard(), "could not take its Tailscale address down") != NULL;
        t_remove_folder();
        assert(t_serve_stops == 1 && told == (on && fails));
    }
    t_serve = false;
    t_serve_stop_result = 0;
}

/* ---- Remote desktops ---- */

static const char OFFER[] = "{\"sdp\":\"v=0\",\"displayID\":\"1\"}";

static int desktops(void) {
    int n = 0;
    pthread_mutex_lock(&t_host->mu);
    for (int i = 0; i < TR_MAX_SESSIONS; ++i) n += t_host->sessions[i] != NULL;
    pthread_mutex_unlock(&t_host->mu);
    return n;
}

static void test_ending_a_sign_in_closes_its_desktop_only(void) {
    char first[128], second[128];
    begin(true);
    EACH_LISTENER(from) {
        t_sign_in(from, first);
        t_sign_in(from, second);
        assert(t_call(from, "POST", "/api/offer", first, OFFER).status == 200);
        assert(t_call(from, "POST", "/api/offer", second, OFFER).status == 200);
        assert(t_call(from, "POST", "/api/offer", NULL, OFFER).status == 401);
        assert(desktops() == 2);
        const int closed = atomic_load(&t_media_closed);
        assert(t_call(from, "POST", "/api/auth/logout", first, NULL).status == 200);
        assert(desktops() == 1 && atomic_load(&t_media_closed) == closed + 1);
        assert(login_action("sign-out-all").status == 200);
        assert(desktops() == 0 && atomic_load(&t_media_closed) == closed + 2);
    }
    end();
}

/* The person at the other end may send nothing more, so the host has to look by itself. */
static void test_a_desktop_closes_after_its_sign_in_ends_in_the_files(void) {
    char first[128], second[128], id[LOGIN_ID_SIZE];
    begin(true);
    atomic_store(&t_now, (uint64_t)time(NULL));
    t_sign_in(TAILSCALE, first);
    const reply_t listed = login_action("devices");
    snprintf(id, sizeof(id), "%s", t_field(listed.body, "id"));
    t_sign_in(DIRECT, second);
    assert(t_call(TAILSCALE, "POST", "/api/offer", first, OFFER).status == 200);
    assert(t_call(DIRECT, "POST", "/api/offer", second, OFFER).status == 200);
    assert(command("remove", id) == 0);
    for (int i = 0; i < 100 && desktops() == 2; ++i) usleep(100000);
    assert(desktops() == 1);
    assert(t_call(DIRECT, "GET", "/api/status", second, NULL).status == 200);
    assert(t_call(TAILSCALE, "GET", "/api/status", first, NULL).status == 401);
    end();
}

static void test_an_open_desktop_answers_while_passwords_are_tried(void) {
    try_t tries[20];
    pthread_t threads[20];
    char cookie[128];
    begin(true);
    t_sign_in(TAILSCALE, cookie);
    assert(t_call(TAILSCALE, "POST", "/api/offer", cookie, OFFER).status == 200);
    atomic_store(&t_hash_ms, 300);
    start_tries(20, tries, threads, "wrong horse battery", "100.64.3.%d");
    for (int i = 0; i < 10; ++i) {
        const double began = seconds();
        assert(t_call(TAILSCALE, "GET", "/api/status", cookie, NULL).status == 200);
        assert(t_call(TAILSCALE, "GET", "/", NULL, NULL).status == 200);
        assert(seconds() - began < 1.0);
        usleep(50000);
    }
    for (int i = 0; i < 20; ++i) {
        pthread_join(threads[i], NULL);
        assert(tries[i].status == 401 || tries[i].busy);
    }
    atomic_store(&t_hash_ms, 0);
    assert(desktops() == 1);
    assert(login_action("sign-out-all").status == 200 && desktops() == 0);
    end();
}

static void test_turning_login_on_closes_open_desktops(void) {
    begin(false);
    t_host->cfg.allow_local_offer = true;
    assert(t_call(COMPUTER, "POST", "/api/offer", NULL, OFFER).status == 200);
    assert(t_call(TAILSCALE, "POST", "/api/offer", NULL, OFFER).status == 200);
    assert(desktops() == 2);
    t_set_password("set-password", PASSWORD);
    /* Only the one that the computer itself opened stays. */
    assert(desktops() == 1);
    assert(t_call(TAILSCALE, "POST", "/api/offer", NULL, OFFER).status == 401);
    assert(t_call(COMPUTER, "POST", "/api/offer", NULL, OFFER).status == 200);
    assert(desktops() == 2);
    end();
}

static void sign_everyone_out(void) {
    char code[LOGIN_CODE_SIZE], error[TR_LOGIN_ERROR_SIZE];
    static const char json[] = "{\"action\":\"sign-out-all\"}";
    tr_jv_t *body = tr_json_parse(json, sizeof(json) - 1);
    tr_jb_t jb;
    tr_jb_init(&jb, 64);
    tr_jb_obj_begin(&jb);
    assert(tr_login_perform(t_host->login, body, &jb, code, error) == 200);
    tr_jb_free(&jb);
    tr_json_free(body);
}

static void turn_login_on(void) {
    uint8_t salt[LOGIN_SALT_LEN] = {1}, hash[LOGIN_HASH_LEN];
    char salt_text[32], hash_text[48], json[256], code[LOGIN_CODE_SIZE], error[TR_LOGIN_ERROR_SIZE];
    assert(t_hash(PASSWORD, strlen(PASSWORD), salt, LOGIN_ROUNDS, hash));
    tr_base64url_encode(salt, sizeof(salt), salt_text);
    tr_base64url_encode(hash, sizeof(hash), hash_text);
    snprintf(json, sizeof(json), "{\"action\":\"set-password\",\"salt\":\"%s\",\"rounds\":%d,\"hash\":\"%s\"}", salt_text, LOGIN_ROUNDS, hash_text);
    tr_jv_t *body = tr_json_parse(json, strlen(json));
    tr_jb_t jb;
    tr_jb_init(&jb, 64);
    tr_jb_obj_begin(&jb);
    assert(tr_login_perform(t_host->login, body, &jb, code, error) == 200);
    tr_jb_free(&jb);
    tr_json_free(body);
}

static void test_a_sign_in_that_ends_during_its_offer_leaves_no_desktop(void) {
    char cookie[128];
    begin(true);
    EACH_LISTENER(from) {
        t_sign_in(from, cookie);
        t_during_offer = sign_everyone_out;
        const reply_t r = t_call(from, "POST", "/api/offer", cookie, OFFER);
        t_during_offer = NULL;
        assert(r.status == 401 && is(&r, "login-ended") && desktops() == 0);
    }
    end();
    begin(false);
    t_during_offer = turn_login_on;
    const reply_t r = t_call(TAILSCALE, "POST", "/api/offer", NULL, OFFER);
    t_during_offer = NULL;
    assert(r.status == 401 && is(&r, "login-ended") && desktops() == 0);
    end();
}

/* Asks for an update that does not start, and gives the reason that the page shows. */
static void failed_update(void (*meanwhile)(void), char error[128]) {
    error[0] = '\0';
    begin(false);
    t_installs = 0;
    pthread_mutex_lock(&t_host->mu);
    t_host->update.available = true;
    snprintf(t_host->update.latest, sizeof(t_host->update.latest), "99.0.0");
    t_host->update_checked_ms = 0;
    pthread_mutex_unlock(&t_host->mu);
    /* The host looks for the version again before it installs, and that takes a while. */
    t_during_update_check = meanwhile;
    assert(t_call(TAILSCALE, "POST", "/api/update/install", NULL, NULL).status == 200);
    /* A host that has just started may take 5 seconds until it looks at the request. */
    for (int i = 0; i < 400 && !error[0]; ++i) {
        usleep(50000);
        pthread_mutex_lock(&t_host->mu);
        snprintf(error, 128, "%s", t_host->update_error);
        pthread_mutex_unlock(&t_host->mu);
    }
    end();
}

static void test_an_update_that_does_not_start_names_the_reason(void) {
    char error[128];
    t_update = true;
    /* Login that comes on after the request does not stop the update. */
    failed_update(turn_login_on, error);
    assert(t_installs == 1 && strcmp(error, "Could not open a terminal on the host.") == 0);
    failed_update(NULL, error);
    assert(t_installs == 1 && strcmp(error, "Could not open a terminal on the host.") == 0);

    /* The list has no file of ours for this computer. */
    t_update_command = false;
    failed_update(NULL, error);
    assert(strcmp(error, "Automatic updates are not available on this system. Download the latest release from GitHub.") == 0);
    t_update_command = true;

    /* The offer is no longer in the list. */
    t_update = false;
    failed_update(NULL, error);
    assert(t_installs == 0 && strcmp(error, "No update available.") == 0);
}

static void expect_install(login_from_t from, const char *cookie, int status, const char *code) {
    const reply_t r = t_call(from, "POST", "/api/update/install", cookie, NULL);
    if (r.status != status || strcmp(t_field(r.body, "code"), code) != 0) {
        fprintf(stderr, "update from %d: %d %s, not %d %s\n", (int)from, r.status, r.body, status, code);
        abort();
    }
    assert(t_has(&r, "\"ok\":true") == (status == 200));
}

/* With login on, an update starts from the computer itself, or over Tailscale just after a sign-in. */
static void test_who_may_start_an_update(void) {
    const uint64_t time = atomic_load(&t_now);
    static const char *const states[] = { "on", "off", "damaged" };
    char cookie[128], local[128], code[64];
    t_update = true;
    for (int s = 0; s < 3; ++s) {
        begin(s != 1);
        if (s == 2) damage();
        pthread_mutex_lock(&t_host->mu);
        t_host->update.available = true;
        snprintf(t_host->update.latest, sizeof(t_host->update.latest), "99.0.0");
        pthread_mutex_unlock(&t_host->mu);
        snprintf(code, sizeof(code), "tr_auth=%s", t_host->direct_token);
        if (strcmp(states[s], "off") == 0) {
            expect_install(TAILSCALE, NULL, 200, "");
            expect_install(DIRECT, code, 200, "");
        } else if (strcmp(states[s], "damaged") == 0) {
            EACH_LISTENER(from) expect_install(from, NULL, 503, "login-damaged");
        } else {
            expect_install(TAILSCALE, NULL, 401, "");
            t_sign_in(DIRECT, local);
            expect_install(DIRECT, NULL, 403, "tailscale-only");
            expect_install(DIRECT, code, 403, "tailscale-only");
            expect_install(DIRECT, local, 403, "tailscale-only");
            t_sign_in(TAILSCALE, cookie);
            atomic_fetch_add(&t_now, 299);
            expect_install(TAILSCALE, cookie, 200, "");
            atomic_fetch_add(&t_now, 1);
            expect_install(TAILSCALE, cookie, 403, "login-recent");
            expect_install(TAILSCALE, t_sign_in(TAILSCALE, cookie), 200, "");
            /* Another site cannot use the sign-in of the browser, also not without saying who it is. */
            static const char *const origins[] = { "https://evil.example", "https://other.tail1234.ts.net:7443", "null", "" };
            for (int i = 0; i < 4; ++i) {
                t_origin = origins[i];
                const reply_t r = t_call(TAILSCALE, "POST", "/api/update/install", cookie, NULL);
                const reply_t own = t_call(COMPUTER, "POST", "/api/update/install", NULL, NULL);
                t_origin = NULL;
                if (r.status != 403 || own.status != 403) {
                    fprintf(stderr, "update with origin '%s': %d %s, computer: %d\n", origins[i], r.status, r.body, own.status);
                    abort();
                }
            }
        }
        expect_install(COMPUTER, NULL, 200, "");
        end();
        atomic_store(&t_now, time);
    }
    t_update = false;
}

/* A locked screen ends the desktops, and the login must learn that they are gone. */
static void test_a_closed_desktop_is_no_longer_counted(void) {
    const uint64_t UNUSED_SECONDS = 31 * 86400, time = atomic_load(&t_now);
    char cookie[128];
    begin(true);
    EACH_LISTENER(from) {
        t_sign_in(from, cookie);
        reply_t r = t_call(from, "POST", "/api/offer", cookie, OFFER);
        assert(r.status == 200 && desktops() == 1);
        /* An open desktop keeps its sign-in alive. */
        atomic_fetch_add(&t_now, UNUSED_SECONDS);
        assert(sign_in_count() == 1);
        pthread_mutex_lock(&t_host->mu);
        tr_session_t *s = NULL;
        for (int i = 0; i < TR_MAX_SESSIONS; ++i) if (t_host->sessions[i]) s = t_host->sessions[i];
        t_host->session_locked = true;
        assert(tr_host_detach_session_locked(t_host, s));
        pthread_mutex_unlock(&t_host->mu);
        tr_host_teardown_session_resources(s);
        r = t_call(from, "POST", "/api/offer", cookie, OFFER);
        assert(r.status == 409 && is(&r, "session-locked") && desktops() == 0);
        assert(t_call(from, "POST", "/api/offer", NULL, OFFER).status == 401);
        t_host->session_locked = false;
        atomic_fetch_add(&t_now, UNUSED_SECONDS);
        assert(sign_in_count() == 0);
    }
    atomic_store(&t_now, time);
    end();
}

static atomic_int g_told;
static void (*g_next)(void *userdata);
static void tell(void *userdata) {
    atomic_fetch_add(&g_told, 1);
    g_next(userdata);
}

static void test_a_full_disk_does_not_keep_the_host_busy(void) {
    char cookie[128], other[128];
    begin(true);
    t_sign_in(TAILSCALE, cookie);
    t_sign_in(TAILSCALE, other);
    assert(t_call(TAILSCALE, "POST", "/api/offer", cookie, OFFER).status == 200);
    assert(t_call(TAILSCALE, "POST", "/api/offer", cookie, OFFER).status == 200);
    g_next = tr_login_on_changed(t_host->login, tell, t_host);
    assert(remove(t_path("sign-ins.dat")) == 0 && mkdir(t_path("sign-ins.dat"), 0700) == 0);
    assert(t_call(TAILSCALE, "POST", "/api/auth/logout", other, NULL).status == 200);
    const int told = atomic_load(&g_told);
    assert(told > 0);
    for (int i = 0; i < 20; ++i) {
        atomic_fetch_add(&t_now, 5);
        (void)tr_login_check(t_host->login, TAILSCALE, "GET", "/", NULL);
    }
    assert(atomic_load(&g_told) == told && desktops() == 2);
    end();
}

static void test_the_window_installs_while_login_is_on(void) {
    char toast[96];
    begin(false);
    t_installs = t_copies = 0;
    tr_panel_start_update_install("99.0.0", "https://x.example/a.deb", "", toast, sizeof(toast));
    assert(t_installs == 1 && t_copies == 1 && strcmp(toast, "Copied update command") == 0);
    t_set_password("set-password", PASSWORD);
    for (int damaged = 0; damaged < 2; ++damaged) {
        tr_panel_start_update_install("99.0.0", "https://x.example/a.deb", "", toast, sizeof(toast));
        assert(t_installs == 2 + damaged && t_copies == 2 + damaged);
        assert(strcmp(toast, "Copied update command") == 0);
        assert(rename(t_path("login.dat"), t_path("moved")) == 0 || damaged);
    }
    assert(rename(t_path("moved"), t_path("login.dat")) == 0);
    assert(login_action("off").status == 200);
    tr_panel_start_update_install("99.0.0", "https://x.example/a.deb", "", toast, sizeof(toast));
    assert(t_installs == 4 && t_copies == 4);
    end();
}

/* Reads the state as the window does. */
static void look(tr_panel_state_t *shown) {
    tr_panel_state_t *fresh = (tr_panel_state_t *)calloc(1, sizeof(*fresh));
    assert(fresh);
    tr_panel_init_state_defaults(fresh);
    tr_panel_refresh_live_state(fresh, tailhttp_port(t_host->http), true);
    assert(fresh->host_running && fresh->direct_enabled);
    tr_panel_merge_live_state(shown, fresh);
    shown->share_tab = TR_TAB_DIRECT;
    free(fresh);
}

static tr_hit_kind_t hit(const tr_panel_state_t *st, bool rotate) {
    tr_layout_t l;
    int w = 0, h = 0;
    tr_panel_preferred_size(st, &w, &h);
    tr_panel_compute_layout(NULL, w, h, st, &l);
    const tr_rect_t r = rotate ? l.direct_rotate : l.direct_copy;
    return tr_panel_hit_test(&l, st, 0, r.x + r.w / 2, r.y + r.h / 2).kind;
}

/* The Tab key reaches the same buttons as the mouse. */
static bool tab_reaches(const tr_panel_state_t *st, tr_hit_kind_t kind) {
    tr_layout_t l;
    tr_hit_t target;
    tr_rect_t rect;
    bool body;
    int w = 0, h = 0;
    tr_panel_preferred_size(st, &w, &h);
    tr_panel_compute_layout(NULL, w, h, st, &l);
    for (int i = 0; tr_panel_focus_target(&l, st, i, &target, &rect, &body); ++i) if (target.kind == kind) return true;
    return false;
}

static void test_the_window_shows_the_address_without_a_code_while_login_is_on(void) {
    tr_panel_state_t *st = (tr_panel_state_t *)calloc(1, sizeof(*st));
    char plain[128], error[128] = "";
    assert(st);
    begin(false);
    tr_panel_init_state_defaults(st);
    snprintf(plain, sizeof(plain), "http://192.168.1.20:%u", (unsigned)tailhttp_port(t_host->direct_http));
    look(st);
    assert(!st->login_on && strncmp(st->direct_url, plain, strlen(plain)) == 0 && strstr(st->direct_url, t_host->direct_token));
    assert(hit(st, false) == TR_HIT_DIRECT_COPY && hit(st, true) == TR_HIT_DIRECT_ROTATE);
    assert(tab_reaches(st, TR_HIT_DIRECT_COPY) && tab_reaches(st, TR_HIT_DIRECT_ROTATE));
    t_set_password("set-password", PASSWORD);
    look(st);
    assert(st->login_on && strcmp(st->direct_url, plain) == 0 && st->direct_qr_valid && !st->direct_token[0]);
    assert(hit(st, false) == TR_HIT_DIRECT_COPY && hit(st, true) != TR_HIT_DIRECT_ROTATE);
    assert(tab_reaches(st, TR_HIT_DIRECT_COPY) && !tab_reaches(st, TR_HIT_DIRECT_ROTATE));
    /* The reply to a click says it too. */
    st->login_on = false;
    assert(tr_panel_post_local_direct(tailhttp_port(t_host->http), "{\"enabled\":true}", st, error, sizeof(error)));
    assert(st->login_on && strcmp(st->direct_url, plain) == 0);
    assert(login_action("off").status == 200);
    look(st);
    assert(!st->login_on && strstr(st->direct_url, t_host->direct_token) && hit(st, true) == TR_HIT_DIRECT_ROTATE);
    free(st);
    end();
}

/* A version of this copy is longer than one of the original. A letter of this text is 6.6 wide. */
static void test_the_window_has_room_for_the_full_version(void) {
    static const char k_long[] = "v2.10.10-login.100";
    tr_panel_state_t *st = (tr_panel_state_t *)calloc(1, sizeof(*st));
    tr_layout_t l;
    int w = 0, h = 0;
    assert(st);
    tr_panel_init_state_defaults(st);
    tr_panel_preferred_size(st, &w, &h);
    tr_panel_compute_layout(NULL, w, h, st, &l);
    assert(l.footer_version.w >= 6.0 + 6.7 * (double)strlen(k_long));
    assert(l.footer_version.x + l.footer_version.w < l.launch_login_hit.x);
    free(st);
}

int main(void) {
    test_the_window_has_room_for_the_full_version();
    test_every_route();
    test_unlock_and_downloads_need_a_sign_in();
    test_signed_out_page_holds_no_status();
    test_login_actions_need_the_local_key();
    test_cookies_work_on_their_own_listener();
    test_wrong_or_missing_origin();
    test_other_computers_need_no_cookie();
    test_replies_of_the_sign_in_route();
    test_one_time_code();
    test_attempts_are_counted_by_the_real_address();
    test_a_link_opened_by_another_site_uses_no_try();
    test_signing_in_again_replaces_the_old_sign_in();
    test_a_wrong_cookie_is_not_a_failed_attempt();
    test_hashes_run_one_at_a_time_and_few_wait();
    test_state_route();
    test_devices_and_sign_out();
    test_old_cookies_are_cleared_but_never_with_a_new_one();
    test_every_spelling_of_the_page_refuses_frames();
    test_a_slow_body_does_not_outlive_its_sign_in();
    test_turning_login_on_and_off_replaces_the_access_code();
    test_turning_direct_network_off_ends_its_sign_ins();
    test_login_off_changes_no_reply();
    test_a_change_before_the_host_listens_counts();
    test_direct_mode_takes_over_a_password();
    test_direct_off_without_a_host_ends_its_sign_ins();
    test_direct_off_says_if_the_sign_ins_stay();
    test_a_start_without_direct_network_ends_its_sign_ins();
    test_the_first_request_sees_changed_files();
    test_direct_mode_follows_changed_files();
    test_the_command_reaches_the_running_host();
    test_the_command_does_not_vouch_for_a_host_with_other_files();
    test_an_answer_without_a_proof_is_not_enough();
    test_the_command_works_beside_a_direct_host();
    test_a_second_host_on_the_same_port_leaves_the_first_alone();
    test_a_request_during_the_start_needs_the_key();
    test_a_host_without_a_key_file_does_not_run();
    test_without_a_settings_folder_the_host_does_not_start();
    test_turning_login_on_does_not_start_direct_network();
    test_a_tailscale_address_that_stays_up_is_reported();
    test_ending_a_sign_in_closes_its_desktop_only();
    test_a_desktop_closes_after_its_sign_in_ends_in_the_files();
    test_an_open_desktop_answers_while_passwords_are_tried();
    test_turning_login_on_closes_open_desktops();
    test_a_sign_in_that_ends_during_its_offer_leaves_no_desktop();
    test_who_may_start_an_update();
    test_an_update_that_does_not_start_names_the_reason();
    test_a_closed_desktop_is_no_longer_counted();
    test_a_full_disk_does_not_keep_the_host_busy();
    test_the_window_installs_while_login_is_on();
    test_the_window_shows_the_address_without_a_code_while_login_is_on();
    printf("test_login_gate: PASS\n");
    return 0;
}
