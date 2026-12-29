#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Every login rule that the three hosts share: the route table, sign-ins, one-time
 * codes, attempt limits, passkey checks and the two file formats.
 *
 * Rules for the caller:
 * - Hold one lock around every call that takes a login_core_t.
 * - `now` is the system clock in Unix seconds. A clock that jumps back signs nobody out.
 * - Random arguments must be fresh bytes from the system's secure generator.
 * - Text is NUL-terminated UTF-8. NULL means "not sent". Names and addresses that are
 *   too long are cut, and control characters in them become spaces.
 * - The core allocates nothing, starts no thread and touches no file or socket.
 * - After a call marked [login.dat] or [sign-ins.dat], write that file. The state holds no
 *   pointers, so a host may copy login_core_size() bytes first and copy them back if the
 *   write fails.
 * - After any call that can end a sign-in, close every remote desktop whose sign-in fails
 *   login_sign_in_alive(). */

#define LOGIN_PASSWORD_MIN 15   /* characters; the window and command line check this */
#define LOGIN_ROUNDS 600000     /* PBKDF2 rounds for a new password */
#define LOGIN_RECENT_SECONDS 300
#define LOGIN_CODE_SECONDS 600
#define LOGIN_CHALLENGE_SECONDS 300

#define LOGIN_SALT_LEN 16
#define LOGIN_HASH_LEN 32
#define LOGIN_USER_ID_LEN 16
#define LOGIN_CHALLENGE_LEN 32
#define LOGIN_CODE_LEN 6
#define LOGIN_SIGN_IN_RANDOM 40 /* random bytes for a new sign-in */
#define LOGIN_PASSKEY_RANDOM 8  /* random bytes for a new passkey */

/* Buffer sizes. Text sizes include the NUL. */
#define LOGIN_TOKEN_SIZE 44     /* cookie value or challenge, base64url */
#define LOGIN_CODE_SIZE 7
#define LOGIN_ID_SIZE 17
#define LOGIN_COOKIE_SIZE 160
#define LOGIN_ADDRESS_SIZE 46
#define LOGIN_NAME_SIZE 65
#define LOGIN_ORIGIN_SIZE 270
#define LOGIN_CREDENTIAL_MAX 255
#define LOGIN_KEY_MAX 294       /* an RS256 key; an ES256 key has 91 bytes */
#define LOGIN_AUTH_DATA_MAX 1024
#define LOGIN_FILE_MAX 16384    /* enough for either file */

/* The kinds of passkey keys (COSE numbers), in the order in which a host offers them. Some
 * PCs with Windows Hello can make only the second kind. */
#define LOGIN_ES256 (-7)
#define LOGIN_RS256 (-257)

#define LOGIN_MAX_SIGN_INS 32
#define LOGIN_MAX_PASSKEYS 16

typedef struct login_core login_core_t;

typedef enum { LOGIN_FROM_COMPUTER, LOGIN_FROM_TAILSCALE, LOGIN_FROM_DIRECT } login_from_t;

typedef enum { LOGIN_FILE_NOT_FOUND, LOGIN_FILE_UNREADABLE, LOGIN_FILE_BYTES } login_file_t;

typedef enum {
    LOGIN_ALLOW,          /* go on to the route */
    LOGIN_NEED_SIGN_IN,   /* 401, with code login-ended if a cookie was sent */
    LOGIN_NEED_RECENT,    /* 403 login-recent */
    LOGIN_HOST_ONLY,      /* 403, not for a browser */
    LOGIN_TAILSCALE_ONLY, /* 403 tailscale-only, not offered on Direct Network */
    LOGIN_DAMAGED         /* 503 login-damaged */
} login_decision_t;

typedef enum {
    LOGIN_OK,
    LOGIN_WRONG,            /* login-wrong */
    LOGIN_CODE_EXPIRED,     /* login-code-expired: used, too old, or too many wrong tries */
    LOGIN_PASSKEY_UNKNOWN,  /* passkey-unknown */
    LOGIN_PASSKEY_OLD_NAME, /* passkey-old-name */
    LOGIN_PASSKEY_FAILED,   /* passkey-failed */
    LOGIN_PASSKEY_EXISTS,   /* passkey-exists */
    LOGIN_PASSKEY_FULL,     /* LOGIN_MAX_PASSKEYS are saved; reply as passkey-failed */
    LOGIN_UNAVAILABLE       /* login is off or damaged, or it cannot be done in this state */
} login_result_t;

typedef enum { LOGIN_BY_PASSWORD = 1, LOGIN_BY_CODE, LOGIN_BY_PASSKEY } login_method_t;

typedef enum { LOGIN_TO_USE_PASSKEY = 1, LOGIN_TO_SAVE_PASSKEY } login_purpose_t;

/* ---- State and files ---- */

/* Bytes to allocate for a login_core_t, aligned for uint64_t. Call login_load before
 * anything else. */
size_t login_core_size(void);

/* Clears everything in memory and starts from login.dat. Pass LOGIN_FILE_NOT_FOUND only
 * when the system said "file not found"; `bytes` counts only with LOGIN_FILE_BYTES.
 * `marker_exists` is true unless the system said "file not found" for login.required.
 * Afterwards login_state() tells whether login.required must exist: exactly when `on`. */
void login_load(login_core_t *c, login_file_t found, const void *bytes, size_t n,
                bool marker_exists);

/* Adds the sign-ins from sign-ins.dat; call once, after login_load. Returns false and
 * keeps none if the file is damaged or older than the last change that ended every
 * sign-in. Sign-ins whose passkey is gone are left out. */
bool login_load_sign_ins(login_core_t *c, const void *bytes, size_t n);

/* Writes the bytes of login.dat to `out`. Returns the length, or 0 if `cap` is too small
 * or there is nothing valid to save. LOGIN_FILE_MAX always fits. */
size_t login_save(const login_core_t *c, uint8_t *out, size_t cap);

/* The same for sign-ins.dat. Also clears login_sign_ins_unsaved(). */
size_t login_save_sign_ins(login_core_t *c, uint64_t now, uint8_t *out, size_t cap);

/* True if sign-ins.dat should be written now: at once after a sign-in or sign-out, and at
 * most once an hour when only a "last used" time changed. Ask after each request. */
bool login_sign_ins_unsaved(const login_core_t *c, uint64_t now);

typedef struct {
    bool on;               /* a sign-in is required; also true while damaged */
    bool damaged;          /* remote access is refused until login_set_password with `reset` */
    bool password_set;     /* login_set_on(true) is possible */
    bool passkey_here;     /* a passkey is saved for the current computer name */
    bool passkey_old_name; /* passkeys exist, but none for the current name */
    bool cookie_sent;      /* the request carried a sign-in cookie, valid or not */
    bool signed_in;        /* that cookie is a valid sign-in for this listener */
    bool recent;           /* that sign-in is younger than LOGIN_RECENT_SECONDS */
} login_state_t;

/* `cookie` is the whole Cookie header, or NULL. Does not count as use. */
void login_state(const login_core_t *c, login_from_t from, const char *cookie, uint64_t now,
                 login_state_t *out);

/* ---- The gate ---- */

/* Decides about one request. Call it once, after the host's own network, Funnel and Origin
 * checks and before any route. `path` is the decoded path the routes compare, without the
 * query; refuse a path that holds a NUL byte before calling. `cookie` is the whole Cookie
 * header, or NULL.
 *
 * `*sign_in_id` becomes the valid sign-in of the caller, else 0. That also happens on open
 * pages, so put the status inside a page only when it is not 0 (while login is on).
 * A wrong cookie is not a failed attempt. While login is off everything passes as before,
 * except the routes that manage the login itself. */
login_decision_t login_check(login_core_t *c, login_from_t from, const char *method,
                             const char *path, const char *cookie, uint64_t now,
                             uint64_t *sign_in_id);

/* ---- On the computer only ---- */

/* Stores the salt and PBKDF2 hash of a new password, turns login on and ends every sign-in,
 * code and challenge. `reset` also removes every passkey, and is the only way out of the
 * damaged state (LOGIN_UNAVAILABLE without it). `rounds` must be LOGIN_ROUNDS to 10 times
 * that. `new_user_id` is used only if none is stored yet. [login.dat] [sign-ins.dat] */
login_result_t login_set_password(login_core_t *c, const uint8_t salt[LOGIN_SALT_LEN],
                                  uint32_t rounds, const uint8_t hash[LOGIN_HASH_LEN], bool reset,
                                  const uint8_t new_user_id[LOGIN_USER_ID_LEN], uint64_t now);

/* Turns login on or off. A real change ends every sign-in, code and challenge. Turning on
 * needs a password. The password and passkeys stay stored. [login.dat] [sign-ins.dat] */
login_result_t login_set_on(login_core_t *c, bool on, uint64_t now);

/* Ends every sign-in, code and challenge. [login.dat] [sign-ins.dat] */
login_result_t login_sign_out_all(login_core_t *c, uint64_t now);

/* Makes the one-time code and replaces an older one. It works once, on either listener, for
 * LOGIN_CODE_SECONDS, and dies after 50 wrong tries. It lives in memory only. */
login_result_t login_make_code(login_core_t *c, const uint8_t random[LOGIN_CODE_LEN], uint64_t now,
                               char out[LOGIN_CODE_SIZE]);

/* ---- Signing in with a password or code ----
 *
 * 1. login_begin_attempt: counts the try before any work.
 * 2. login_is_code tells what was typed.
 *    Code: login_use_code.
 *    Password: login_password_params, then login_pbkdf2 without the lock, then
 *    login_use_password.
 * On success the attempt is given back and `token` holds the cookie value. The host never
 * records a failure afterwards. `from` is the listener, never LOGIN_FROM_COMPUTER.
 * `address` is the real caller: the last X-Forwarded-For entry on Tailscale, the socket
 * address on Direct Network. `name` is shown in the device list. When LOGIN_MAX_SIGN_INS
 * exist, the one unused for longest ends. An older sign-in of the same browser stays in the
 * list until it ends; a host may end it with login_end_sign_in. [sign-ins.dat] */

/* Returns 0 if the try may go on, else the seconds to wait (login-wait). 5 tries a minute
 * for each address, counted separately for each listener. */
uint32_t login_begin_attempt(login_core_t *c, login_from_t from, const char *address, uint64_t now);

/* Takes the last try back. Only needed when the host itself could not finish it, for
 * example with login-busy. */
void login_give_back_attempt(login_core_t *c, login_from_t from, const char *address);

/* True if the typed text has the length of a one-time code. Anything else is a password. */
bool login_is_code(const char *text);

login_result_t login_use_code(login_core_t *c, login_from_t from, const char *address,
                              const char *name, const char *text,
                              const uint8_t random[LOGIN_SIGN_IN_RANDOM], uint64_t now,
                              char token[LOGIN_TOKEN_SIZE], uint64_t *sign_in_id);

/* False if login is off or damaged. */
bool login_password_params(const login_core_t *c, uint8_t salt[LOGIN_SALT_LEN], uint32_t *rounds);

login_result_t login_use_password(login_core_t *c, login_from_t from, const char *address,
                                  const char *name, const uint8_t hash[LOGIN_HASH_LEN],
                                  const uint8_t random[LOGIN_SIGN_IN_RANDOM], uint64_t now,
                                  char token[LOGIN_TOKEN_SIZE], uint64_t *sign_in_id);

/* Writes the value of the Set-Cookie header. A NULL `token` clears the cookie. */
void login_set_cookie(login_from_t from, const char *token, char out[LOGIN_COOKIE_SIZE]);

/* ---- Sign-ins ---- */

typedef struct {
    uint64_t id; /* public; show it with login_id_text */
    uint64_t created_at;
    uint64_t last_used_at;
    login_from_t from;
    login_method_t method;
    char address[LOGIN_ADDRESS_SIZE];
    char name[LOGIN_NAME_SIZE];
} login_sign_in_t;

/* Reads sign-in number `i`. Count up from 0 until it returns false. */
bool login_sign_in_at(login_core_t *c, size_t i, uint64_t now, login_sign_in_t *out);

/* Ends one sign-in. False if there is none with this ID. [sign-ins.dat] */
bool login_end_sign_in(login_core_t *c, uint64_t id);

/* Ends every sign-in of one listener, for example when Direct Network is turned off.
 * [sign-ins.dat] */
void login_end_listener(login_core_t *c, login_from_t from);

/* True while the sign-in exists. ID 0 means "opened without a sign-in", which is alive only
 * while login is off. Do not ask for a desktop that the computer itself opened. */
bool login_sign_in_alive(const login_core_t *c, uint64_t id);

/* Call just before a remote desktop goes live. False means the sign-in ended while the
 * offer was being handled: do not start it. After true, call login_desktop_closed exactly
 * once. An open desktop counts as use and is not cut by the 30 and 90 day limits. */
bool login_desktop_opened(login_core_t *c, uint64_t id);
void login_desktop_closed(login_core_t *c, uint64_t id, uint64_t now);

/* IDs as 16 hex digits. login_id_parse returns 0 for anything else. */
void login_id_text(uint64_t id, char out[LOGIN_ID_SIZE]);
uint64_t login_id_parse(const char *text);

/* ---- Passkeys ---- */

/* Sets the host's own Tailscale address, for example "https://studio.tail1234.ts.net:7443".
 * Take it from Tailscale, never from a request. Set it again whenever it changes. NULL
 * clears it. False if it is not such an address; it is then cleared too. */
bool login_set_site(login_core_t *c, const char *origin);

/* The passkey domain (rpId) from login_set_site, or "". */
const char *login_site_name(const login_core_t *c);

/* The fixed random user ID for new passkeys. False if no password was ever set. */
bool login_user_id(const login_core_t *c, uint8_t out[LOGIN_USER_ID_LEN]);

/* Issues a challenge as base64url text, valid once for LOGIN_CHALLENGE_SECONDS. At most 64
 * are open, 4 for each address; the oldest makes room. False if login is off or damaged, or
 * no site is set. */
bool login_make_challenge(login_core_t *c, login_purpose_t purpose, const char *address,
                          const uint8_t random[LOGIN_CHALLENGE_LEN], uint64_t now,
                          char out[LOGIN_TOKEN_SIZE]);

/* What the browser signed about the page. Fill it with login_read_client_data. */
typedef struct {
    uint8_t hash[LOGIN_HASH_LEN];
    char challenge[LOGIN_TOKEN_SIZE];
    char origin[LOGIN_ORIGIN_SIZE];
    uint8_t purpose; /* 0 if the type is neither webauthn.get nor webauthn.create */
    bool framed;
} login_client_data_t;

/* `bytes` is clientDataJSON exactly as received. The rest are fields that the host read from
 * it with its JSON reader: `cross_origin` is true if crossOrigin is present and anything but
 * false, `top_origin` is true if topOrigin is present at all. A missing crossOrigin is
 * false. Never fails here; bad values fail in the calls below. */
void login_read_client_data(login_client_data_t *out, const uint8_t *bytes, size_t n,
                            const char *type, const char *challenge, const char *origin,
                            bool cross_origin, bool top_origin);

/* Signs in on the Tailscale listener. `user` is userHandle, with length 0 if the browser
 * sent none. All data is decoded from base64url. The saved key alone decides how the
 * signature is checked. The challenge is used up whatever the result. Results are as for
 * the password. Not counted as an attempt. [sign-ins.dat] */
login_result_t login_use_passkey(login_core_t *c, const char *address, const char *name,
                                 const login_client_data_t *client,
                                 const uint8_t *credential, size_t credential_n,
                                 const uint8_t *user, size_t user_n,
                                 const uint8_t *auth_data, size_t auth_data_n,
                                 const uint8_t *signature, size_t signature_n,
                                 const uint8_t random[LOGIN_SIGN_IN_RANDOM], uint64_t now,
                                 char token[LOGIN_TOKEN_SIZE], uint64_t *sign_in_id);

/* Saves a new passkey for the current site. The route needs a recent sign-in, which
 * login_check has already made sure of. `key` is DER SubjectPublicKeyInfo in the form that
 * login_crypto.h describes; `algorithm` must be LOGIN_ES256 or LOGIN_RS256 and fit the key.
 * [login.dat] */
login_result_t login_save_passkey(login_core_t *c, const char *name,
                                  const login_client_data_t *client,
                                  const uint8_t *credential, size_t credential_n,
                                  const uint8_t *key, size_t key_n, int32_t algorithm,
                                  const uint8_t *auth_data, size_t auth_data_n,
                                  const uint8_t random[LOGIN_PASSKEY_RANDOM], uint64_t now);

typedef struct {
    uint64_t id; /* public; show it with login_id_text */
    uint64_t created_at;
    bool current_name; /* made for the current computer name */
    uint8_t credential_n;
    uint8_t credential[LOGIN_CREDENTIAL_MAX];
    char name[LOGIN_NAME_SIZE];
} login_passkey_t;

/* Reads passkey number `i`. Count up from 0 until it returns false. */
bool login_passkey_at(const login_core_t *c, size_t i, login_passkey_t *out);

/* Removes a passkey and ends every sign-in made with it. False if there is none with this
 * ID. [login.dat] [sign-ins.dat] */
bool login_remove_passkey(login_core_t *c, uint64_t id);

#ifdef __cplusplus
}
#endif
