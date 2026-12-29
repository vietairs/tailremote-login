#pragma once

#include "login_core.h"
#include "tr_json.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The login of this computer: the shared core behind one lock, and its three files.
 * Another TailRemote process may change the files at any time. Each call that takes the lock
 * takes such a change over first, so a running host never works with an old password or list.
 *
 * Only tr_login_is_on and tr_login_alive may be called while `host->mu` is held. The others
 * can run the `changed` hook, which takes that lock. */
typedef struct tr_login_store tr_login_store_t;

/* Tests replace these. NULL uses the real one. */
typedef struct {
    uint64_t (*now)(void);
    bool (*random)(uint8_t *out, size_t n);
    bool (*hash)(const char *password, size_t n, const uint8_t salt[LOGIN_SALT_LEN],
                 uint32_t rounds, uint8_t out[LOGIN_HASH_LEN]);
} tr_login_hooks_t;

typedef struct {
    login_decision_t decision;
    login_state_t state;
    uint64_t sign_in; /* the valid sign-in of the caller, else 0 */
} tr_login_check_t;

typedef struct {
    login_result_t result;
    uint32_t wait; /* seconds until the next try, else 0 */
    bool busy;
    uint64_t id;
    char cookie[LOGIN_COOKIE_SIZE];
} tr_login_reply_t;

/* What the browser sent after a passkey prompt. */
typedef struct {
    login_client_data_t client;
    const uint8_t *credential, *auth_data;
    size_t credential_n, auth_data_n;
} tr_login_passkey_reply_t;

/* Without a folder the login is off and nothing is saved. NULL if there is no memory. */
tr_login_store_t *tr_login_open(const char *folder, const tr_login_hooks_t *hooks);
/* The same, and no other process can change the files until it is closed. NULL if that fails. */
tr_login_store_t *tr_login_open_alone(const char *folder);
void tr_login_close(tr_login_store_t *s);
/* `changed` runs after sign-ins began or ended or login went on or off, without the lock.
 * Returns the one before. */
typedef void (*tr_login_changed_t)(void *userdata);
tr_login_changed_t tr_login_on_changed(tr_login_store_t *s, tr_login_changed_t changed, void *userdata);
/* Takes over what another process wrote to the files. A missing or damaged file changes nothing. */
void tr_login_follow_files(tr_login_store_t *s);

/* The folder of the settings, also without HOME, or false. */
bool tr_login_folder(char *out, size_t cap);
/* Keeps other TailRemote processes from changing the files. Release with tr_settings_lock_release. */
int tr_login_lock_files(const char *folder);
/* True if a sign-in is needed, read from the files. */
bool tr_login_files_on(void);
/* Ends the sign-ins of Direct Network in the files, for a command that found no host. */
bool tr_login_files_end_direct(void);
/* Two processes get the same text only if they use the same folder and the same `login.dat`.
 * The command asks an `up --direct` host with it, because that host accepts no local key. */
#define TR_LOGIN_MARK_HEADER "X-TailRemote-Login-Files"
#define TR_LOGIN_MARK_SIZE   48
void tr_login_files_mark(const char *folder, char out[TR_LOGIN_MARK_SIZE]);
/* True if this store holds the login of the files with that mark. */
bool tr_login_has_mark(tr_login_store_t *s, const char *mark);
/* The salt that `login.dat` holds on disk now. */
bool tr_login_saved_salt(const char *folder, uint8_t out[LOGIN_SALT_LEN]);

bool tr_login_is_on(tr_login_store_t *s);
bool tr_login_alive(tr_login_store_t *s, uint64_t sign_in);

tr_login_check_t tr_login_check(tr_login_store_t *s, login_from_t from, const char *method,
                                const char *path, const char *cookie);
/* The host's own address as Tailscale reports it. Passkeys belong to it. */
void tr_login_set_site(tr_login_store_t *s, const char *origin);

tr_login_reply_t tr_login_sign_in(tr_login_store_t *s, const char *typed, login_from_t from,
                                  const char *address, const char *name);
bool tr_login_end(tr_login_store_t *s, uint64_t sign_in);
void tr_login_end_direct(tr_login_store_t *s);
/* False if the sign-in ended while the offer was handled. */
bool tr_login_desktop_opened(tr_login_store_t *s, uint64_t sign_in);
void tr_login_desktop_closed(tr_login_store_t *s, uint64_t sign_in);

/* Writes the options for the browser's prompt as one object. False if passkeys cannot be used now. */
bool tr_login_passkey_options(tr_login_store_t *s, login_purpose_t purpose, const char *address,
                              const char *name, tr_jb_t *jb);
tr_login_reply_t tr_login_use_passkey(tr_login_store_t *s, const tr_login_passkey_reply_t *reply,
                                      const uint8_t *user, size_t user_n,
                                      const uint8_t *signature, size_t signature_n,
                                      const char *address, const char *name);
/* These three write the reason to `error` if the change could not be saved. LOGIN_UNAVAILABLE
 * with an empty `error`: the sign-in ended while the request was read, or the ID is unknown. */
#define TR_LOGIN_ERROR_SIZE 160
login_result_t tr_login_save_passkey(tr_login_store_t *s, const tr_login_passkey_reply_t *reply,
                                     const uint8_t *key, size_t key_n, int32_t algorithm,
                                     const char *name, uint64_t sign_in,
                                     char error[TR_LOGIN_ERROR_SIZE]);
login_result_t tr_login_remove_passkey(tr_login_store_t *s, uint64_t id, char error[TR_LOGIN_ERROR_SIZE]);

/* Adds `signIns` and `passkeys` to the open object. */
void tr_login_write_lists(tr_login_store_t *s, uint64_t current, tr_jb_t *jb);
/* One action of `/api/login` or of the command line. The caller has proved to be the owner.
 * Returns 200 and adds to the open object, or an HTTP status and `error`. `code` gets a new
 * sign-in code, else "". */
int tr_login_perform(tr_login_store_t *s, const tr_jv_t *body, tr_jb_t *jb,
                     char code[LOGIN_CODE_SIZE], char error[TR_LOGIN_ERROR_SIZE]);

/* Every place that sets or checks a password must hash it here, so that the same typed text
 * always gives the same bytes. */
bool tr_login_hash(const char *password, size_t n, const uint8_t salt[LOGIN_SALT_LEN],
                   uint32_t rounds, uint8_t out[LOGIN_HASH_LEN]);
bool tr_login_random(uint8_t *out, size_t n);

/* `out` needs (n + 2) / 3 * 4 + 1 bytes. */
void tr_base64url_encode(const uint8_t *data, size_t n, char *out);
/* `out` needs strlen(text) / 4 * 3 + 3 bytes. */
bool tr_base64url_decode(const char *text, uint8_t *out, size_t *out_n);
/* A text value without a NUL inside, else NULL. */
const char *tr_login_text(const tr_jv_t *obj, const char *key);
