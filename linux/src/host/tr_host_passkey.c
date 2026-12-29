#include "tr_host_internal.h"

#include <stdlib.h>
#include <string.h>

#define MAX_PASSKEY_BODY 16384

/* Decodes a field into `buf`, which holds one whole request, and moves `used` on. */
static const uint8_t *read_bytes(const tr_jv_t *body, const char *key, uint8_t *buf, size_t *used, size_t *n) {
    const char *text = tr_login_text(body, key);
    uint8_t *out = buf + *used;
    *n = 0;
    if (!text || !tr_base64url_decode(text, out, n)) return NULL;
    *used += *n;
    return out;
}

static bool read_reply(const tr_jv_t *body, uint8_t *buf, size_t *used, tr_login_passkey_reply_t *out) {
    size_t client_n = 0;
    const uint8_t *client = read_bytes(body, "clientDataJSON", buf, used, &client_n);
    out->credential = read_bytes(body, "id", buf, used, &out->credential_n);
    out->auth_data = read_bytes(body, "authenticatorData", buf, used, &out->auth_data_n);
    if (!client || !out->credential || !out->auth_data) return false;
    tr_jv_t *page = tr_json_parse((const char *)client, client_n);
    const bool ok = tr_jv_is_obj(page);
    if (ok) {
        /* Safari leaves crossOrigin out. */
        const tr_jv_t *cross = tr_jv_get(page, "crossOrigin");
        const bool framed = cross && !(tr_jv_is_bool(cross) && !cross->u.b);
        login_read_client_data(&out->client, client, client_n, tr_login_text(page, "type"),
                               tr_login_text(page, "challenge"), tr_login_text(page, "origin"),
                               framed, tr_jv_get(page, "topOrigin") != NULL);
    }
    tr_json_free(page);
    return ok;
}

static void use_passkey(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req, const char *address,
                        const tr_login_check_t *check, const tr_jv_t *body, uint8_t *buf, size_t used,
                        const tr_login_passkey_reply_t *reply) {
    size_t signature_n = 0, user_n = 0;
    const uint8_t *signature = read_bytes(body, "signature", buf, &used, &signature_n);
    const uint8_t *user = read_bytes(body, "userHandle", buf, &used, &user_n);
    if (!signature || (!user && tr_jv_get(body, "userHandle"))) {
        tr_host_login_failed(conn, LOGIN_PASSKEY_FAILED);
        return;
    }
    char name[512];
    tr_host_browser_name(req, name, sizeof(name));
    const tr_login_reply_t done = tr_login_use_passkey(host->login, reply, user ? user : buf, user_n,
                                                       signature, signature_n, address, name);
    if (done.result != LOGIN_OK) {
        tr_host_login_failed(conn, done.result);
        return;
    }
    tr_host_login_end_replaced(host, check);
    tr_host_login_send_ok(conn, done.cookie);
}

static void save_passkey(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req,
                         const tr_login_check_t *check, const tr_jv_t *body, uint8_t *buf, size_t used,
                         const tr_login_passkey_reply_t *reply) {
    size_t key_n = 0;
    const uint8_t *key = read_bytes(body, "publicKey", buf, &used, &key_n);
    const tr_jv_t *algorithm_v = tr_jv_get(body, "algorithm");
    const int64_t algorithm = tr_jv_i64(algorithm_v, 0);
    if (!key || !tr_jv_is_int(algorithm_v)) {
        tr_host_login_failed(conn, LOGIN_PASSKEY_FAILED);
        return;
    }
    char browser[512], error[TR_LOGIN_ERROR_SIZE];
    const char *name = tr_login_text(body, "name");
    tr_host_browser_name(req, browser, sizeof(browser));
    const login_result_t result = tr_login_save_passkey(
        host->login, reply, key, key_n,
        algorithm < INT32_MIN ? INT32_MIN : algorithm > INT32_MAX ? INT32_MAX : (int32_t)algorithm,
        name ? name : browser, check->sign_in, error);
    if (error[0]) tailhttp_send_error(conn, 500, error, NULL, false);
    else if (result == LOGIN_OK) tr_host_login_send_ok(conn, NULL);
    else if (result == LOGIN_UNAVAILABLE) tr_host_login_needed(conn, true);
    else tr_host_login_failed(conn, result);
}

static void send_options(tr_host_t *host, tailhttp_conn_t *conn, login_purpose_t purpose, const char *address) {
    char name[sizeof(host->hostname)];
    pthread_mutex_lock(&host->mu);
    memcpy(name, host->hostname, sizeof(name));
    pthread_mutex_unlock(&host->mu);
    tr_jb_t jb;
    tr_jb_init(&jb, 1024);
    if (tr_login_passkey_options(host->login, purpose, address, name, &jb)) {
        tr_host_login_send_object(conn, &jb);
    } else {
        tr_jb_free(&jb);
        tr_host_login_failed(conn, LOGIN_PASSKEY_FAILED);
    }
}

bool tr_host_passkey_route(tr_host_t *host, tailhttp_conn_t *conn, const tailhttp_req_t *req,
                           login_from_t from, const char *address, const tr_login_check_t *check) {
    static const char one[] = "/api/auth/passkeys/";
    if (strcmp(req->method, "DELETE") == 0 && strncmp(req->path, one, sizeof(one) - 1) == 0) {
        char error[TR_LOGIN_ERROR_SIZE];
        const uint64_t id = login_id_parse(req->path + sizeof(one) - 1);
        const login_result_t result = tr_login_remove_passkey(host->login, id, error);
        if (error[0]) tailhttp_send_error(conn, 500, error, NULL, false);
        else if (result == LOGIN_OK) tr_host_login_send_ok(conn, NULL);
        else tailhttp_send_error(conn, 404, "This passkey is not saved.", NULL, false);
        return true;
    }
    if (strcmp(req->method, "POST") != 0 || !check->state.on || from == LOGIN_FROM_COMPUTER) return false;
    if (strcmp(req->path, "/api/auth/passkey/options") == 0) {
        send_options(host, conn, LOGIN_TO_USE_PASSKEY, address);
        return true;
    }
    if (strcmp(req->path, "/api/auth/passkeys/options") == 0) {
        send_options(host, conn, LOGIN_TO_SAVE_PASSKEY, address);
        return true;
    }
    const bool use = strcmp(req->path, "/api/auth/passkey") == 0;
    if (!use && strcmp(req->path, "/api/auth/passkeys") != 0) return false;

    /* Together the decoded fields are shorter than the body. */
    tr_jv_t *body = req->body && req->body_len <= MAX_PASSKEY_BODY ? tr_json_parse(req->body, req->body_len) : NULL;
    uint8_t *buf = body ? (uint8_t *)malloc(req->body_len + 16) : NULL;
    size_t used = 0;
    tr_login_passkey_reply_t reply;
    memset(&reply, 0, sizeof(reply));
    if (!buf || !read_reply(body, buf, &used, &reply)) tr_host_login_failed(conn, LOGIN_PASSKEY_FAILED);
    else if (use) use_passkey(host, conn, req, address, check, body, buf, used, &reply);
    else save_passkey(host, conn, req, check, body, buf, used, &reply);
    free(buf);
    tr_json_free(body);
    return true;
}
