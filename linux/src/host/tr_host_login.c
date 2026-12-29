#include "tr_host_internal.h"
#include "tr_settings.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_SIGN_IN_BODY 4096

static bool starts_with(const char *text, const char *start) {
    return strncmp(text, start, strlen(start)) == 0;
}

/* ---- Replies ---- */

static void send_error(tailhttp_conn_t *conn, int status, const char *message, const char *code,
                       bool auth_required, uint32_t retry_after) {
    char header[48] = "";
    tr_jb_t jb;
    tr_jb_init(&jb, 256);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_str(&jb, "error", message);
    if (code) tr_jb_kv_str(&jb, "code", code);
    if (auth_required) tr_jb_kv_bool(&jb, "authRequired", true);
    if (retry_after > 0) {
        tr_jb_kv_uint(&jb, "retryAfter", retry_after);
        snprintf(header, sizeof(header), "Retry-After: %u\r\n", (unsigned)retry_after);
    }
    tr_jb_obj_end(&jb);
    size_t len = 0;
    char *json = tr_jb_take(&jb, &len);
    tailhttp_send_json(conn, status, json, len, header);
    free(json);
}

void tr_host_login_needed(tailhttp_conn_t *conn, bool ended) {
    send_error(conn, 401, ended ? "You were signed out. Sign in to continue." : "Sign in to continue.",
               ended ? "login-ended" : NULL, true, 0);
}

/* False if the request may go on to its route. */
static bool refuse(tailhttp_conn_t *conn, const tr_login_check_t *check) {
    switch (check->decision) {
    case LOGIN_ALLOW:
        return false;
    case LOGIN_NEED_SIGN_IN:
        tr_host_login_needed(conn, check->state.cookie_sent);
        break;
    case LOGIN_NEED_RECENT:
        send_error(conn, 403, "Sign in again to change this.", "login-recent", false, 0);
        break;
    case LOGIN_TAILSCALE_ONLY:
        send_error(conn, 403, "Tailnet access required.", "tailscale-only", false, 0);
        break;
    case LOGIN_DAMAGED:
        send_error(conn, 503, "Sign-in is not available. Reset login on the computer.", "login-damaged", false, 0);
        break;
    default:
        send_error(conn, 403, "Local access required.", NULL, false, 0);
        break;
    }
    return true;
}

void tr_host_login_failed(tailhttp_conn_t *conn, login_result_t result) {
    switch (result) {
    case LOGIN_CODE_EXPIRED:
        send_error(conn, 403, "This sign-in code no longer works. Create a new one on the computer.",
                   "login-code-expired", false, 0);
        break;
    case LOGIN_PASSKEY_UNKNOWN:
        send_error(conn, 403, "This passkey is not registered here. It may have been removed.",
                   "passkey-unknown", false, 0);
        break;
    case LOGIN_PASSKEY_OLD_NAME:
        send_error(conn, 403, "This computer was renamed. Sign in with your password, then save a new passkey.",
                   "passkey-old-name", false, 0);
        break;
    case LOGIN_PASSKEY_FAILED:
    case LOGIN_PASSKEY_FULL:
        send_error(conn, 403, "The passkey could not be checked. Try again, or use your password.",
                   "passkey-failed", false, 0);
        break;
    case LOGIN_PASSKEY_EXISTS:
        send_error(conn, 409, "This device already has a passkey for this computer. Use it next time.",
                   "passkey-exists", false, 0);
        break;
    case LOGIN_WRONG:
        /* The upstream apps expect 401 here. */
        send_error(conn, 401, "That password or code is not right.", "login-wrong", true, 0);
        break;
    default:
        tr_host_login_needed(conn, false);
        break;
    }
}

static void send_wait(tailhttp_conn_t *conn, uint32_t seconds) {
    char text[80];
    snprintf(text, sizeof(text), "Too many tries. Try again in %u seconds.", (unsigned)seconds);
    send_error(conn, 429, text, "login-wait", false, seconds);
}

void tr_host_login_send_ok(tailhttp_conn_t *conn, const char *cookie) {
    char header[LOGIN_COOKIE_SIZE + 32] = "";
    if (cookie) snprintf(header, sizeof(header), "Set-Cookie: %s\r\n", cookie);
    tailhttp_send_json(conn, 200, "{\"ok\":true}", 11, header);
}

void tr_host_login_send_object(tailhttp_conn_t *conn, tr_jb_t *jb) {
    size_t len = 0;
    char *json = tr_jb_take(jb, &len);
    if (json) tailhttp_send_json(conn, 200, json, len, NULL);
    else tailhttp_send_error(conn, 500, "Out of memory", NULL, false);
    free(json);
}

/* ---- Routes of the gate ---- */

/* "Safari, iPhone", for the device list. */
void tr_host_browser_name(const tailhttp_req_t *req, char *out, size_t cap) {
    static const char *const browsers[][2] = {
        { "Edg", "Edge" }, { "Firefox", "Firefox" }, { "FxiOS", "Firefox" },
        { "CriOS", "Chrome" }, { "Chrome", "Chrome" }, { "Safari", "Safari" },
    };
    static const char *const systems[][2] = {
        { "iPhone", "iPhone" }, { "iPad", "iPad" }, { "Android", "Android" },
        { "Windows", "Windows" }, { "Macintosh", "Mac" }, { "Linux", "Linux" },
    };
    const char *agent = tailhttp_header(req, "User-Agent"), *browser = NULL, *system = NULL;
    if (!agent) agent = "";
    for (size_t i = 0; i < 6 && !browser; ++i) {
        if (strstr(agent, browsers[i][0])) browser = browsers[i][1];
    }
    for (size_t i = 0; i < 6 && !system; ++i) {
        if (strstr(agent, systems[i][0])) system = systems[i][1];
    }
    if (browser && system) snprintf(out, cap, "%s, %s", browser, system);
    else snprintf(out, cap, "%s", browser ? browser : system ? system : agent[0] ? agent : "Unknown device");
}

static void send_state(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req,
                       login_from_t from, const login_state_t *state) {
    const bool direct = from == LOGIN_FROM_DIRECT;
    const bool signed_in = !state->on ? !direct || tr_host_direct_cookie_ok(host, req)
                                      : from == LOGIN_FROM_COMPUTER || state->signed_in;
    tr_jb_t jb;
    tr_jb_init(&jb, 256);
    tr_jb_obj_begin(&jb);
    tr_jb_kv_bool(&jb, "login", state->on);
    tr_jb_kv_bool(&jb, "damaged", state->damaged);
    tr_jb_kv_bool(&jb, "signedIn", signed_in);
    tr_jb_kv_bool(&jb, "recent", state->recent);
    tr_jb_kv_str(&jb, "listener", direct ? "direct" : "tailscale");
    tr_jb_kv_arr_begin(&jb, "methods");
    if (!state->on) {
        if (direct) tr_jb_str(&jb, "accessCode");
    } else if (!state->damaged) {
        if (!direct && state->passkey_here) tr_jb_str(&jb, "passkey");
        tr_jb_str(&jb, direct ? "code" : "password");
        tr_jb_str(&jb, direct ? "password" : "code");
    }
    tr_jb_arr_end(&jb);
    tr_jb_kv_bool(&jb, "passkeys", state->on && !state->damaged && !direct);
    tr_jb_kv_bool(&jb, "passkeyOldName", state->passkey_old_name && !direct);
    /* `tailremote login` asks this before it says that a change protects this host. */
    const char *mark = direct && strcmp(req->peer_ip, "127.0.0.1") == 0 ? tailhttp_header(req, TR_LOGIN_MARK_HEADER) : NULL;
    if (mark) tr_jb_kv_bool(&jb, "sameFiles", tr_login_has_mark(host->login, mark));
    tr_jb_obj_end(&jb);
    tr_host_login_send_object(conn, &jb);
}

/* The browser drops its old cookie for the new one, so the old sign-in ends too. */
void tr_host_login_end_replaced(tr_host_t *host, const tr_login_check_t *check) {
    if (check->sign_in != 0) (void)tr_login_end(host->login, check->sign_in);
}

static void sign_in(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req,
                    login_from_t from, const char *address, const tr_login_check_t *check) {
    tr_jv_t *body = req->body && req->body_len <= MAX_SIGN_IN_BODY ? tr_json_parse(req->body, req->body_len) : NULL;
    const char *typed = tr_login_text(body, "token");
    if (!typed || !typed[0]) {
        tr_json_free(body);
        send_error(conn, 400, "Enter the password or code.", NULL, false, 0);
        return;
    }
    char name[512];
    tr_host_browser_name(req, name, sizeof(name));
    const tr_login_reply_t reply = tr_login_sign_in(host->login, typed, from, address, name);
    tr_json_free(body);
    if (reply.wait > 0) {
        send_wait(conn, reply.wait);
    } else if (reply.busy) {
        send_error(conn, 503, "The computer is busy. Try again in a moment.", "login-busy", false, 2);
    } else if (reply.result != LOGIN_OK) {
        tr_host_login_failed(conn, reply.result);
    } else {
        tr_host_login_end_replaced(host, check);
        tr_host_login_send_ok(conn, reply.cookie);
    }
}

/* Only a person who opens the link may use up a try. Browsers leave these headers out on plain HTTP. */
static bool opened_by_another_site(const tailhttp_req_t *req) {
    const char *site = tailhttp_header(req, "Sec-Fetch-Site"), *dest = tailhttp_header(req, "Sec-Fetch-Dest");
    return (site && (strcmp(site, "cross-site") == 0 || strcmp(site, "same-site") == 0)) ||
           (dest && strcmp(dest, "document") != 0);
}

static void open_page(tailhttp_conn_t *conn, const char *cookie) {
    char header[LOGIN_COOKIE_SIZE + 160];
    snprintf(header, sizeof(header),
             "Location: /\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n"
             "X-Frame-Options: DENY\r\n%s%s%s",
             cookie ? "Set-Cookie: " : "", cookie ? cookie : "", cookie ? "\r\n" : "");
    tailhttp_send_bytes(conn, 302, "text/plain", "", 0, header);
}

/* `/T/{code}` and `/?token={code}`, as the access code had them. False: show the normal page. */
static bool open_code_link(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req,
                           login_from_t from, const char *address, const tr_login_check_t *check) {
    const bool in_path = starts_with(req->path, "/T/") || starts_with(req->path, "/t/");
    char query[64] = "";
    const char *typed = req->path + 3;
    if (!in_path) {
        if (!tailhttp_query_param(req, "token", query, sizeof(query))) return false;
        typed = query;
    }
    if (!typed[0] || (in_path && strchr(typed, '/'))) return false;
    if (login_is_code(typed) && !opened_by_another_site(req)) {
        char name[512];
        tr_host_browser_name(req, name, sizeof(name));
        const tr_login_reply_t reply = tr_login_sign_in(host->login, typed, from, address, name);
        if (reply.wait > 0) {
            send_wait(conn, reply.wait);
            return true;
        }
        if (reply.result == LOGIN_OK) {
            tr_host_login_end_replaced(host, check);
            if (in_path) {
                open_page(conn, reply.cookie);
            } else {
                char header[LOGIN_COOKIE_SIZE + 96];
                snprintf(header, sizeof(header),
                         "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nSet-Cookie: %s\r\n",
                         reply.cookie);
                tr_host_handle_index_html(host, conn, req, from == LOGIN_FROM_DIRECT, true, header);
            }
            return true;
        }
    }
    if (in_path) open_page(conn, NULL);
    return in_path;
}

static bool login_route(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req,
                        login_from_t from, const char *origin, const tr_login_check_t *check) {
    static const char devices[] = "/api/auth/devices";
    const bool get = strcmp(req->method, "GET") == 0, post = strcmp(req->method, "POST") == 0;
    const bool needed = check->state.on && from != LOGIN_FROM_COMPUTER;
    char address[64];
    tr_host_get_caller_ip(host, req, from == LOGIN_FROM_DIRECT, address, sizeof(address));

    /* The general Origin check lets a request without this header through. */
    if (!get && ((check->state.on && (strcmp(req->path, "/api/auth") == 0 || strcmp(req->path, "/api/update/install") == 0)) ||
                 starts_with(req->path, "/api/auth/"))) {
        const char *sent = tailhttp_header(req, "Origin");
        if (!sent || !sent[0] || !tailhttp_origin_matches(sent, origin)) {
            send_error(conn, 403, "Open this action from TailRemote.", NULL, false, 0);
            return true;
        }
    }
    if (get && strcmp(req->path, "/api/auth/state") == 0) {
        send_state(host, conn, req, from, &check->state);
    } else if (post && needed && strcmp(req->path, "/api/auth") == 0) {
        sign_in(host, conn, req, from, address, check);
    } else if (post && needed && strcmp(req->path, "/api/auth/logout") == 0) {
        char cookie[LOGIN_COOKIE_SIZE];
        (void)tr_login_end(host->login, check->sign_in);
        login_set_cookie(from, NULL, cookie);
        tr_host_login_send_ok(conn, cookie);
    } else if (get && strcmp(req->path, devices) == 0) {
        tr_jb_t jb;
        tr_jb_init(&jb, 1024);
        tr_jb_obj_begin(&jb);
        tr_login_write_lists(host->login, check->sign_in, &jb);
        tr_jb_obj_end(&jb);
        tr_host_login_send_object(conn, &jb);
    } else if (strcmp(req->method, "DELETE") == 0 && starts_with(req->path, "/api/auth/devices/")) {
        if (tr_login_end(host->login, login_id_parse(req->path + sizeof(devices)))) tr_host_login_send_ok(conn, NULL);
        else send_error(conn, 404, "This device is not signed in.", NULL, false, 0);
    } else if (get && needed && !starts_with(req->path, "/api/")) {
        return open_code_link(host, conn, req, from, address, check);
    } else {
        return tr_host_passkey_route(host, conn, req, from, address, check);
    }
    return true;
}

bool tr_host_login_gate(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req,
                        login_from_t from, const char *origin, tr_login_check_t *check) {
    if (from == LOGIN_FROM_TAILSCALE) tr_login_set_site(host->login, origin);
    *check = tr_login_check(host->login, from, req->method, req->path, tailhttp_header(req, "Cookie"));
    if (check->state.on) {
        /* Cookies with the old access code mean nothing while login is on. */
        static const char *const old[] = { "tr_direct", "tr_auth" };
        char value[2048];
        for (size_t i = 0; i < 2; ++i) {
            if (!tailhttp_cookie(req, old[i], value, sizeof(value))) continue;
            tailhttp_clear_cookie(conn, old[i]);
            break;
        }
    }
    if (refuse(conn, check) || login_route(host, conn, req, from, origin, check)) return true;
    if (check->state.on && from == LOGIN_FROM_DIRECT && strcmp(req->path, "/api/peers") == 0) {
        send_error(conn, 403, "Tailnet access required.", NULL, false, 0);
        return true;
    }
    return false;
}

/* ---- The owner, on the computer itself ---- */

static void write_links(tr_host_t *host, const char *code, tr_jb_t *jb) {
    char url[384], ts_url[sizeof(host->ts.url)] = "";
    pthread_mutex_lock(&host->mu);
    if (host->ts.running && !host->ts.error[0]) snprintf(ts_url, sizeof(ts_url), "%s", host->ts.url);
    const uint16_t port = host->direct_http ? tailhttp_port(host->direct_http) : 0;
    pthread_mutex_unlock(&host->mu);

    tr_jb_kv_arr_begin(jb, "links");
    if (ts_url[0]) {
        snprintf(url, sizeof(url), "%s/#code=%s", ts_url, code);
        tr_jb_str(jb, url);
    }
    if (port > 0) {
        char ips[8][64];
        const size_t n = tr_tailscale_local_ipv4s(ips, 8);
        for (size_t i = 0; i < n; ++i) {
            snprintf(url, sizeof(url), "http://%s:%u/#code=%s", ips[i], (unsigned)port, code);
            tr_jb_str(jb, url);
        }
    }
    tr_jb_arr_end(jb);
}

void tr_host_handle_login(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req, bool local) {
    if (!local) {
        send_error(conn, 403, "Local access required.", NULL, false, 0);
        return;
    }
    tr_jv_t *body = tr_json_parse(req->body ? req->body : "", req->body_len);
    if (!tr_jv_is_obj(body)) {
        tr_json_free(body);
        send_error(conn, 400, "Invalid JSON object.", NULL, false, 0);
        return;
    }
    char code[LOGIN_CODE_SIZE], error[TR_LOGIN_ERROR_SIZE];
    tr_jb_t jb;
    tr_jb_init(&jb, 1024);
    tr_jb_obj_begin(&jb);
    const int status = tr_login_perform(host->login, body, &jb, code, error);
    tr_json_free(body);
    if (status != 200) {
        tr_jb_free(&jb);
        send_error(conn, status, error, NULL, false, 0);
        return;
    }
    if (code[0]) write_links(host, code, &jb);
    tr_jb_obj_end(&jb);
    tr_host_login_send_object(conn, &jb);
}

/* ---- The store of the host ---- */

static void login_changed(void *userdata) {
    tr_host_t *host = (tr_host_t *)userdata;
    tr_session_t *ended[TR_MAX_SESSIONS];
    int count = 0;
    bool need_wake = false;
    pthread_mutex_lock(&host->mu);
    const bool on = tr_login_is_on(host->login), switched = on != host->login_on;
    host->login_on = on;
    for (int i = 0; i < TR_MAX_SESSIONS; ++i) {
        tr_session_t *s = host->sessions[i];
        if (!s || s->from_computer || tr_login_alive(host->login, s->sign_in)) continue;
        tr_host_detach_session_locked(host, s);
        ended[count++] = s;
    }
    if (count > 0) {
        tr_host_refresh_idle_inhibit_locked(host);
        need_wake = tr_host_update_idle_state_locked(host);
    }
    pthread_mutex_unlock(&host->mu);
    if (count > 0) tr_host_sync_sleep_inhibit(host);
    for (int i = 0; i < count; ++i) tr_host_teardown_session_resources(ended[i]);
    if (need_wake) tr_host_wake_reaper(host);
    /* The access code that was used before login came on must not work again. */
    if (switched) tr_host_replace_access_code(host);
}

bool tr_host_login_open(tr_host_t *host) {
    if (!host->login) {
        char folder[PATH_MAX];
        /* Without it, nobody can tell whether a sign-in is needed. */
        if (!tr_login_folder(folder, sizeof(folder))) {
            fprintf(stderr, "There is no settings folder. Set HOME.\n");
            return false;
        }
        host->login = tr_login_open(folder, NULL);
    }
    if (!host->login) return false;
    host->login_on = tr_login_is_on(host->login);
    tr_login_on_changed(host->login, login_changed, host);
    return true;
}

void tr_host_login_refresh(tr_host_t *host) {
    char url[sizeof(host->ts.url)];
    pthread_mutex_lock(&host->mu);
    snprintf(url, sizeof(url), "%s", host->ts.url);
    pthread_mutex_unlock(&host->mu);
    /* While Tailscale is away, the last name still counts. */
    if (url[0]) tr_login_set_site(host->login, url);
    tr_login_follow_files(host->login);
}

bool tr_host_login_is_on(const tr_host_t *host) {
    return host && host->login && tr_login_is_on(host->login);
}
