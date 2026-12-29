#include "tr_login_store.h"
#include "login_crypto.h"
#include "tr_settings.h"
#include "util/tr_nfc.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MAX_WAITING      4 /* passwords that wait for each listener */
#define RETRY_SECONDS    30
#define MAX_DESKTOPS     64

typedef struct {
    bool direct;
    char address[LOGIN_ADDRESS_SIZE];
    uint64_t ticket;
} waiting_t;

/* A file as this process last read or wrote it. */
typedef struct {
    struct stat st;
    uint8_t hash[LOGIN_HASH_LEN];
} seen_t;
enum { LOGIN_DAT, SIGN_INS_DAT };
static const char *const FILES[] = { "login.dat", "sign-ins.dat" };

struct tr_login_store {
    pthread_mutex_t mu;
    login_core_t *core;
    login_core_t *spare; /* the core as it was before a change, or as the files hold it */
    char folder[PATH_MAX];
    seen_t seen[2];
    bool alone;    /* no other process can change the files */
    int lock_fd;   /* while `alone` */
    bool followed; /* another process changed the files since the last `changed` */
    char site[LOGIN_ORIGIN_SIZE];
    uint64_t desktops[MAX_DESKTOPS]; /* the sign-in of each open one */
    int desktops_n;
    tr_login_hooks_t hooks;
    tr_login_changed_t changed;
    void *changed_data;
    /* When the last write of `sign-ins.dat` failed. One retry goes at once, the others wait. */
    bool save_failed, retry_at_once;
    uint64_t save_failed_at;

    /* Password hashes run one at a time. */
    pthread_mutex_t line_mu;
    pthread_cond_t line_cv;
    bool hashing;
    waiting_t waiting[2 * MAX_WAITING];
    int waiting_n;
    uint64_t next_ticket;
};

/* ---- Files ---- */

static void file_path(const char *folder, const char *name, char out[PATH_MAX]) {
    int n = snprintf(out, PATH_MAX, "%s/%s", folder, name);
    if (n <= 0 || n >= PATH_MAX) out[0] = '\0';
}

/* Only "file not found" counts as not found, so an error is never taken for a computer
 * without a login. */
static login_file_t read_file(const char *path, uint8_t out[LOGIN_FILE_MAX], size_t *out_n) {
    *out_n = 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? LOGIN_FILE_NOT_FOUND : LOGIN_FILE_UNREADABLE;
    struct stat st;
    size_t got = 0;
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
              (st.st_mode & 022) == 0 && st.st_size <= LOGIN_FILE_MAX;
    if (ok && (st.st_mode & 077) != 0) (void)fchmod(fd, 0600);
    while (ok && got < (size_t)st.st_size) {
        ssize_t r = read(fd, out + got, (size_t)st.st_size - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) ok = false;
        else got += (size_t)r;
    }
    close(fd);
    if (!ok) return LOGIN_FILE_UNREADABLE;
    *out_n = got;
    return LOGIN_FILE_BYTES;
}

/* All zero if there is no such file. */
static void stat_file(const tr_login_store_t *s, int which, struct stat *st) {
    char path[PATH_MAX];
    file_path(s->folder, FILES[which], path);
    if (lstat(path, st) != 0) memset(st, 0, sizeof(*st));
}

/* Also remembers the file. The stat comes first, so a file that changes meanwhile is read again. */
static login_file_t read_known(tr_login_store_t *s, int which, uint8_t out[LOGIN_FILE_MAX], size_t *out_n) {
    char path[PATH_MAX];
    file_path(s->folder, FILES[which], path);
    stat_file(s, which, &s->seen[which].st);
    const login_file_t found = read_file(path, out, out_n);
    (void)login_sha256(out, *out_n, s->seen[which].hash);
    return found;
}

static bool write_known(tr_login_store_t *s, int which, const uint8_t *bytes, size_t n) {
    char path[PATH_MAX];
    file_path(s->folder, FILES[which], path);
    if (!tr_settings_write_atomic_0600(path, (const char *)bytes, n)) return false;
    stat_file(s, which, &s->seen[which].st);
    (void)login_sha256(bytes, n, s->seen[which].hash);
    return true;
}

static void read_state(const tr_login_store_t *s, login_from_t from, const char *cookie, login_state_t *out) {
    login_state(s->core, from, cookie, s->hooks.now(), out);
}

static void save_marker(tr_login_store_t *s, bool on) {
    char path[PATH_MAX];
    file_path(s->folder, "login.required", path);
    if (!on) {
        (void)unlink(path);
    } else if (access(path, F_OK) != 0 && !tr_settings_write_atomic_0600(path, "", 0)) {
        fprintf(stderr, "TailRemote login: could not write the marker file.\n");
    }
}

static void read_files(tr_login_store_t *s) {
    uint8_t bytes[LOGIN_FILE_MAX];
    size_t n = 0;
    char path[PATH_MAX];
    struct stat st;
    file_path(s->folder, "login.required", path);
    const bool marker = lstat(path, &st) == 0 || errno != ENOENT;
    const login_file_t found = read_known(s, LOGIN_DAT, bytes, &n);
    login_load(s->core, found, bytes, n, marker);
    if (read_known(s, SIGN_INS_DAT, bytes, &n) == LOGIN_FILE_BYTES) (void)login_load_sign_ins(s->core, bytes, n);

    login_state_t state;
    read_state(s, LOGIN_FROM_COMPUTER, NULL, &state);
    if (state.damaged) {
        fprintf(stderr, "TailRemote login: the login file is missing or damaged. Remote access is refused.\n");
    } else if (found == LOGIN_FILE_BYTES) {
        save_marker(s, state.on);
    }
}

bool tr_login_folder(char *out, size_t cap) {
    if (tr_settings_local_key_path(out, cap)) {
        char *slash = strrchr(out, '/');
        if (slash) *slash = '\0';
        else snprintf(out, cap, ".");
    } else {
        /* A service or a cron job may have no HOME. The login of this account counts there too. */
        const char *home = getenv("HOME");
        const struct passwd *user = home && home[0] ? NULL : getpwuid(geteuid());
        if (!user || !user->pw_dir || !user->pw_dir[0]) return false;
        snprintf(out, cap, "%s/.config/tailremote", user->pw_dir);
    }
    /* A name that does not fit must not look like a missing file. */
    return strlen(out) + 32 < PATH_MAX;
}

int tr_login_lock_files(const char *folder) {
    char path[PATH_MAX];
    file_path(folder, "local.key", path);
    return tr_settings_lock_acquire(path);
}

bool tr_login_files_on(void) {
    char folder[PATH_MAX];
    /* A command must not show the access code because of an error here. */
    if (!tr_login_folder(folder, sizeof(folder))) return true;
    tr_login_store_t *s = tr_login_open_alone(folder);
    if (!s) s = tr_login_open(folder, NULL);
    const bool on = !s || tr_login_is_on(s);
    tr_login_close(s);
    return on;
}

bool tr_login_files_end_direct(void) {
    char folder[PATH_MAX];
    tr_login_store_t *s = tr_login_folder(folder, sizeof(folder)) ? tr_login_open_alone(folder) : NULL;
    if (!s) return false;
    tr_login_end_direct(s);
    tr_login_close(s);
    return true;
}

static void make_mark(const char *folder, const uint8_t login[LOGIN_HASH_LEN], char out[TR_LOGIN_MARK_SIZE]) {
    uint64_t id[2] = {0};
    uint8_t all[sizeof(id) + LOGIN_HASH_LEN], hash[LOGIN_HASH_LEN];
    struct stat st;
    if (stat(folder, &st) == 0) {
        id[0] = (uint64_t)st.st_dev;
        id[1] = (uint64_t)st.st_ino;
    }
    memcpy(all, id, sizeof(id));
    memcpy(all + sizeof(id), login, LOGIN_HASH_LEN);
    out[0] = '\0';
    if (login_sha256(all, sizeof(all), hash)) tr_base64url_encode(hash, sizeof(hash), out);
}

void tr_login_files_mark(const char *folder, char out[TR_LOGIN_MARK_SIZE]) {
    uint8_t bytes[LOGIN_FILE_MAX], hash[LOGIN_HASH_LEN];
    size_t n = 0;
    char path[PATH_MAX];
    file_path(folder, FILES[LOGIN_DAT], path);
    (void)read_file(path, bytes, &n);
    out[0] = '\0';
    if (login_sha256(bytes, n, hash)) make_mark(folder, hash, out);
}

bool tr_login_has_mark(tr_login_store_t *s, const char *mark) {
    char own[TR_LOGIN_MARK_SIZE] = "";
    pthread_mutex_lock(&s->mu);
    if (s->folder[0]) make_mark(s->folder, s->seen[LOGIN_DAT].hash, own);
    pthread_mutex_unlock(&s->mu);
    return own[0] && strcmp(own, mark) == 0;
}

bool tr_login_saved_salt(const char *folder, uint8_t out[LOGIN_SALT_LEN]) {
    tr_login_store_t *s = tr_login_open(NULL, NULL);
    if (!s) return false;
    uint8_t bytes[LOGIN_FILE_MAX];
    size_t n = 0;
    uint32_t rounds = 0;
    char path[PATH_MAX];
    file_path(folder, "login.dat", path);
    const login_file_t file = read_file(path, bytes, &n);
    login_load(s->core, file, bytes, n, true);
    const bool ok = login_password_params(s->core, out, &rounds);
    tr_login_close(s);
    return ok;
}

/* ---- Lock, changes and saving ---- */

static bool same_file(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

static int lock_files(const tr_login_store_t *s) {
    return s->alone || !s->folder[0] ? -1 : tr_login_lock_files(s->folder);
}

/* Takes over what another process wrote. True if there was something. */
static bool follow_files(tr_login_store_t *s, bool files_locked) {
    bool same = true;
    if (s->alone || !s->folder[0]) return false;
    for (int i = 0; i < 2; ++i) {
        struct stat st;
        stat_file(s, i, &st);
        same = same && same_file(&st, &s->seen[i].st);
    }
    if (same) return false;

    const int lock_fd = files_locked ? -1 : lock_files(s);
    uint8_t bytes[LOGIN_FILE_MAX], before[LOGIN_HASH_LEN];
    size_t n = 0;
    bool login = false, sign_ins = false;
    memcpy(s->spare, s->core, login_core_size());
    memcpy(before, s->seen[LOGIN_DAT].hash, sizeof(before));
    if (read_known(s, LOGIN_DAT, bytes, &n) == LOGIN_FILE_BYTES &&
        memcmp(before, s->seen[LOGIN_DAT].hash, sizeof(before)) != 0) {
        login_state_t state;
        login_load(s->spare, LOGIN_FILE_BYTES, bytes, n, true);
        login_state(s->spare, LOGIN_FROM_COMPUTER, NULL, 0, &state);
        login = !state.damaged;
        if (login) (void)login_set_site(s->spare, s->site);
        else memcpy(s->spare, s->core, login_core_size());
    }
    memcpy(before, s->seen[SIGN_INS_DAT].hash, sizeof(before));
    if (read_known(s, SIGN_INS_DAT, bytes, &n) == LOGIN_FILE_BYTES &&
        (login || memcmp(before, s->seen[SIGN_INS_DAT].hash, sizeof(before)) != 0)) {
        sign_ins = login_load_sign_ins(s->spare, bytes, n);
    }
    tr_settings_lock_release(lock_fd);
    if (!login && !sign_ins) return false;
    for (int i = 0; i < s->desktops_n; ++i) (void)login_desktop_opened(s->spare, s->desktops[i]);
    memcpy(s->core, s->spare, login_core_size());
    s->followed = true;
    return true;
}

/* True if the sign-ins changed. A retry alone is no change. */
static bool save_sign_ins(tr_login_store_t *s, bool files_locked) {
    const uint64_t now = s->hooks.now();
    const bool changed = login_sign_ins_unsaved(s->core, now);
    /* A clock that jumped back must not hold the retry up. */
    const bool retry = s->save_failed && (s->retry_at_once || now < s->save_failed_at ||
                                          now - s->save_failed_at >= RETRY_SECONDS);
    if (!changed && !retry) return false;
    const int lock_fd = files_locked ? -1 : lock_files(s);
    /* Only a time or an expired sign-in is lost if another process wrote just now. */
    if (!files_locked && follow_files(s, true)) {
        tr_settings_lock_release(lock_fd);
        return true;
    }
    uint8_t out[LOGIN_FILE_MAX];
    const size_t n = login_save_sign_ins(s->core, now, out, sizeof(out));
    const bool nothing = !s->folder[0] || n == 0, ok = nothing || write_known(s, SIGN_INS_DAT, out, n);
    if (!ok) {
        /* The old file could bring back a sign-in that has ended. */
        char path[PATH_MAX];
        file_path(s->folder, FILES[SIGN_INS_DAT], path);
        (void)unlink(path);
    }
    tr_settings_lock_release(lock_fd);
    if (ok) {
        if (!nothing) s->save_failed = false;
        return changed;
    }
    if (!s->save_failed) fprintf(stderr, "TailRemote login: could not save the sign-ins.\n");
    s->retry_at_once = !s->save_failed;
    s->save_failed = true;
    s->save_failed_at = now;
    return changed;
}

static void lock(tr_login_store_t *s) {
    pthread_mutex_lock(&s->mu);
    (void)follow_files(s, false);
}

static void unlock_store(tr_login_store_t *s, bool files_locked, int lock_fd) {
    const bool changed = save_sign_ins(s, files_locked) || s->followed;
    s->followed = false;
    tr_settings_lock_release(lock_fd);
    pthread_mutex_unlock(&s->mu);
    if (changed && s->changed) s->changed(s->changed_data);
}

static void unlock(tr_login_store_t *s) { unlock_store(s, false, -1); }

/* A change that must not get lost goes between these two. No other process can write meanwhile. */
static int lock_to_change(tr_login_store_t *s) {
    pthread_mutex_lock(&s->mu);
    const int lock_fd = lock_files(s);
    (void)follow_files(s, true);
    return lock_fd;
}

static void unlock_change(tr_login_store_t *s, int lock_fd) { unlock_store(s, true, lock_fd); }

/* A change that `login.dat` must hold goes between these two. If it cannot be written, it is undone. */
static int begin_change(tr_login_store_t *s) {
    const int lock_fd = lock_to_change(s);
    memcpy(s->spare, s->core, login_core_size());
    return lock_fd;
}

static login_result_t end_change(tr_login_store_t *s, int lock_fd, login_result_t result,
                                 char error[TR_LOGIN_ERROR_SIZE]) {
    error[0] = '\0';
    if (result == LOGIN_OK && s->folder[0]) {
        uint8_t out[LOGIN_FILE_MAX];
        const size_t n = login_save(s->core, out, sizeof(out));
        /* No bytes: login was never set up, so there is nothing to keep. */
        if (n > 0 && !write_known(s, LOGIN_DAT, out, n)) {
            memcpy(s->core, s->spare, login_core_size());
            snprintf(error, TR_LOGIN_ERROR_SIZE, "Could not save the login: the file could not be written.");
            result = LOGIN_UNAVAILABLE;
        } else if (n > 0) {
            login_state_t state;
            read_state(s, LOGIN_FROM_COMPUTER, NULL, &state);
            save_marker(s, state.on);
        }
    }
    unlock_change(s, lock_fd);
    return result;
}

/* ---- Open and close ---- */

static uint64_t real_now(void) {
    const time_t now = time(NULL);
    return now > 0 ? (uint64_t)now : 0;
}

bool tr_login_random(uint8_t *out, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = getrandom(out + got, n - got, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return false;
        got += (size_t)r;
    }
    return true;
}

bool tr_login_hash(const char *password, size_t n, const uint8_t salt[LOGIN_SALT_LEN],
                   uint32_t rounds, uint8_t out[LOGIN_HASH_LEN]) {
    size_t text_n = 0;
    char *text = tr_nfc_utf8(password, n, &text_n);
    if (!text) return false;
    const bool ok = login_pbkdf2(text, text_n, salt, rounds, out);
    explicit_bzero(text, text_n);
    free(text);
    return ok;
}

tr_login_store_t *tr_login_open(const char *folder, const tr_login_hooks_t *hooks) {
    tr_login_store_t *s = (tr_login_store_t *)calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->core = (login_core_t *)calloc(1, login_core_size());
    s->spare = (login_core_t *)calloc(1, login_core_size());
    if (!s->core || !s->spare) {
        free(s->core);
        free(s->spare);
        free(s);
        return NULL;
    }
    if (hooks) s->hooks = *hooks;
    if (!s->hooks.now) s->hooks.now = real_now;
    if (!s->hooks.random) s->hooks.random = tr_login_random;
    if (!s->hooks.hash) s->hooks.hash = tr_login_hash;
    pthread_mutex_init(&s->mu, NULL);
    pthread_mutex_init(&s->line_mu, NULL);
    pthread_cond_init(&s->line_cv, NULL);
    if (folder && folder[0]) {
        snprintf(s->folder, sizeof(s->folder), "%s", folder);
        read_files(s);
    } else {
        login_load(s->core, LOGIN_FILE_NOT_FOUND, NULL, 0, false);
    }
    return s;
}

tr_login_store_t *tr_login_open_alone(const char *folder) {
    const int lock_fd = tr_login_lock_files(folder);
    tr_login_store_t *s = lock_fd < 0 ? NULL : tr_login_open(folder, NULL);
    if (s) {
        s->alone = true;
        s->lock_fd = lock_fd;
    } else {
        tr_settings_lock_release(lock_fd);
    }
    return s;
}

void tr_login_close(tr_login_store_t *s) {
    if (!s) return;
    if (s->alone) tr_settings_lock_release(s->lock_fd);
    pthread_cond_destroy(&s->line_cv);
    pthread_mutex_destroy(&s->line_mu);
    pthread_mutex_destroy(&s->mu);
    explicit_bzero(s->core, login_core_size());
    explicit_bzero(s->spare, login_core_size());
    free(s->core);
    free(s->spare);
    free(s);
}

tr_login_changed_t tr_login_on_changed(tr_login_store_t *s, tr_login_changed_t changed, void *userdata) {
    const tr_login_changed_t before = s->changed;
    s->changed = changed;
    s->changed_data = userdata;
    return before;
}

void tr_login_follow_files(tr_login_store_t *s) {
    lock(s);
    unlock(s);
}

/* ---- State and gate ---- */

bool tr_login_is_on(tr_login_store_t *s) {
    login_state_t state;
    pthread_mutex_lock(&s->mu);
    read_state(s, LOGIN_FROM_COMPUTER, NULL, &state);
    pthread_mutex_unlock(&s->mu);
    return state.on;
}

bool tr_login_alive(tr_login_store_t *s, uint64_t sign_in) {
    pthread_mutex_lock(&s->mu);
    const bool alive = login_sign_in_alive(s->core, sign_in);
    pthread_mutex_unlock(&s->mu);
    return alive;
}

tr_login_check_t tr_login_check(tr_login_store_t *s, login_from_t from, const char *method,
                                const char *path, const char *cookie) {
    tr_login_check_t check;
    memset(&check, 0, sizeof(check));
    lock(s);
    read_state(s, from, cookie, &check.state);
    check.decision = login_check(s->core, from, method, path, cookie, s->hooks.now(), &check.sign_in);
    unlock(s);
    return check;
}

void tr_login_set_site(tr_login_store_t *s, const char *origin) {
    pthread_mutex_lock(&s->mu);
    snprintf(s->site, sizeof(s->site), "%s", origin ? origin : "");
    (void)login_set_site(s->core, origin);
    pthread_mutex_unlock(&s->mu);
}

/* ---- Signing in and out ---- */

static bool enter_line(tr_login_store_t *s, bool direct, const char *address) {
    pthread_mutex_lock(&s->line_mu);
    bool ok = true;
    if (s->hashing || s->waiting_n > 0) {
        int others = 0;
        for (int i = 0; i < s->waiting_n; ++i) {
            if (s->waiting[i].direct != direct) continue;
            others++;
            if (strncmp(s->waiting[i].address, address, LOGIN_ADDRESS_SIZE - 1) == 0) ok = false;
        }
        if (others >= MAX_WAITING) ok = false;
        if (ok) {
            waiting_t *w = &s->waiting[s->waiting_n++];
            const uint64_t ticket = ++s->next_ticket;
            w->direct = direct;
            w->ticket = ticket;
            snprintf(w->address, sizeof(w->address), "%s", address);
            while (s->hashing || s->waiting[0].ticket != ticket) pthread_cond_wait(&s->line_cv, &s->line_mu);
            s->waiting_n--;
            memmove(&s->waiting[0], &s->waiting[1], (size_t)s->waiting_n * sizeof(s->waiting[0]));
        }
    }
    if (ok) s->hashing = true;
    pthread_mutex_unlock(&s->line_mu);
    return ok;
}

static void leave_line(tr_login_store_t *s) {
    pthread_mutex_lock(&s->line_mu);
    s->hashing = false;
    pthread_cond_broadcast(&s->line_cv);
    pthread_mutex_unlock(&s->line_mu);
}

tr_login_reply_t tr_login_sign_in(tr_login_store_t *s, const char *typed, login_from_t from,
                                  const char *address, const char *name) {
    tr_login_reply_t reply;
    memset(&reply, 0, sizeof(reply));
    reply.result = LOGIN_UNAVAILABLE;
    lock(s);
    reply.wait = login_begin_attempt(s->core, from, address, s->hooks.now());
    unlock(s);
    if (reply.wait > 0) return reply;

    const bool code = login_is_code(typed);
    uint8_t hash[LOGIN_HASH_LEN] = {0};
    if (!code) {
        if (!enter_line(s, from == LOGIN_FROM_DIRECT, address)) {
            lock(s);
            login_give_back_attempt(s->core, from, address);
            unlock(s);
            reply.busy = true;
            return reply;
        }
        uint8_t salt[LOGIN_SALT_LEN];
        uint32_t rounds = 0;
        lock(s);
        bool ok = login_password_params(s->core, salt, &rounds);
        unlock(s);
        ok = ok && s->hooks.hash(typed, strlen(typed), salt, rounds, hash);
        leave_line(s);
        if (!ok) return reply;
    }

    uint8_t random[LOGIN_SIGN_IN_RANDOM];
    if (!s->hooks.random(random, sizeof(random))) return reply;
    char token[LOGIN_TOKEN_SIZE] = "";
    const int lock_fd = lock_to_change(s);
    reply.result = code
        ? login_use_code(s->core, from, address, name, typed, random, s->hooks.now(), token, &reply.id)
        : login_use_password(s->core, from, address, name, hash, random, s->hooks.now(), token, &reply.id);
    unlock_change(s, lock_fd);
    if (reply.result == LOGIN_OK) login_set_cookie(from, token, reply.cookie);
    return reply;
}

bool tr_login_end(tr_login_store_t *s, uint64_t sign_in) {
    const int lock_fd = lock_to_change(s);
    const bool ended = login_end_sign_in(s->core, sign_in);
    unlock_change(s, lock_fd);
    return ended;
}

void tr_login_end_direct(tr_login_store_t *s) {
    const int lock_fd = lock_to_change(s);
    login_end_listener(s->core, LOGIN_FROM_DIRECT);
    unlock_change(s, lock_fd);
}

bool tr_login_desktop_opened(tr_login_store_t *s, uint64_t sign_in) {
    lock(s);
    const bool opened = login_desktop_opened(s->core, sign_in);
    if (opened && sign_in != 0 && s->desktops_n < MAX_DESKTOPS) s->desktops[s->desktops_n++] = sign_in;
    unlock(s);
    return opened;
}

void tr_login_desktop_closed(tr_login_store_t *s, uint64_t sign_in) {
    lock(s);
    login_desktop_closed(s->core, sign_in, s->hooks.now());
    for (int i = 0; i < s->desktops_n; ++i) {
        if (s->desktops[i] != sign_in) continue;
        s->desktops[i] = s->desktops[--s->desktops_n];
        break;
    }
    unlock(s);
}

/* ---- Passkeys ---- */

bool tr_login_passkey_options(tr_login_store_t *s, login_purpose_t purpose, const char *address,
                              const char *name, tr_jb_t *jb) {
    uint8_t random[LOGIN_CHALLENGE_LEN], user[LOGIN_USER_ID_LEN];
    char challenge[LOGIN_TOKEN_SIZE], user_text[LOGIN_USER_ID_LEN * 2];
    if (!s->hooks.random(random, sizeof(random))) return false;
    lock(s);
    const bool save = purpose == LOGIN_TO_SAVE_PASSKEY;
    const bool ok = login_make_challenge(s->core, purpose, address, random, s->hooks.now(), challenge) &&
                    (!save || login_user_id(s->core, user));
    if (ok) {
        const char *site = login_site_name(s->core);
        tr_jb_obj_begin(jb);
        tr_jb_kv_str(jb, "challenge", challenge);
        tr_jb_kv_int(jb, "timeout", LOGIN_CHALLENGE_SECONDS * 1000);
        if (!save) {
            tr_jb_kv_str(jb, "rpId", site);
            tr_jb_kv_str(jb, "userVerification", "required");
        } else {
            tr_base64url_encode(user, sizeof(user), user_text);
            tr_jb_kv_obj_begin(jb, "rp");
            tr_jb_kv_str(jb, "id", site);
            tr_jb_kv_str(jb, "name", name);
            tr_jb_obj_end(jb);
            tr_jb_kv_obj_begin(jb, "user");
            tr_jb_kv_str(jb, "id", user_text);
            tr_jb_kv_str(jb, "name", name);
            tr_jb_kv_str(jb, "displayName", name);
            tr_jb_obj_end(jb);
            tr_jb_kv_arr_begin(jb, "pubKeyCredParams");
            static const int kinds[] = { LOGIN_ES256, LOGIN_RS256 };
            for (size_t i = 0; i < sizeof(kinds) / sizeof(kinds[0]); ++i) {
                tr_jb_obj_begin(jb);
                tr_jb_kv_str(jb, "type", "public-key");
                tr_jb_kv_int(jb, "alg", kinds[i]);
                tr_jb_obj_end(jb);
            }
            tr_jb_arr_end(jb);
            tr_jb_kv_arr_begin(jb, "excludeCredentials");
            login_passkey_t passkey;
            for (size_t i = 0; login_passkey_at(s->core, i, &passkey); ++i) {
                char id[(LOGIN_CREDENTIAL_MAX + 2) / 3 * 4 + 1];
                tr_base64url_encode(passkey.credential, passkey.credential_n, id);
                tr_jb_obj_begin(jb);
                tr_jb_kv_str(jb, "type", "public-key");
                tr_jb_kv_str(jb, "id", id);
                tr_jb_obj_end(jb);
            }
            tr_jb_arr_end(jb);
            tr_jb_kv_obj_begin(jb, "authenticatorSelection");
            tr_jb_kv_str(jb, "residentKey", "required");
            tr_jb_kv_bool(jb, "requireResidentKey", true);
            tr_jb_kv_str(jb, "userVerification", "required");
            tr_jb_obj_end(jb);
            tr_jb_kv_str(jb, "attestation", "none");
        }
        tr_jb_obj_end(jb);
    }
    unlock(s);
    return ok;
}

tr_login_reply_t tr_login_use_passkey(tr_login_store_t *s, const tr_login_passkey_reply_t *r,
                                      const uint8_t *user, size_t user_n,
                                      const uint8_t *signature, size_t signature_n,
                                      const char *address, const char *name) {
    tr_login_reply_t reply;
    uint8_t random[LOGIN_SIGN_IN_RANDOM];
    char token[LOGIN_TOKEN_SIZE] = "";
    memset(&reply, 0, sizeof(reply));
    reply.result = LOGIN_UNAVAILABLE;
    if (!s->hooks.random(random, sizeof(random))) return reply;
    const int lock_fd = lock_to_change(s);
    reply.result = login_use_passkey(s->core, address, name, &r->client, r->credential, r->credential_n,
                                     user, user_n, r->auth_data, r->auth_data_n, signature, signature_n,
                                     random, s->hooks.now(), token, &reply.id);
    unlock_change(s, lock_fd);
    if (reply.result == LOGIN_OK) login_set_cookie(LOGIN_FROM_TAILSCALE, token, reply.cookie);
    return reply;
}

static bool random_or_error(const tr_login_store_t *s, uint8_t *out, size_t n, char error[TR_LOGIN_ERROR_SIZE]) {
    if (s->hooks.random(out, n)) return true;
    snprintf(error, TR_LOGIN_ERROR_SIZE, "The system gave no random bytes.");
    return false;
}

login_result_t tr_login_save_passkey(tr_login_store_t *s, const tr_login_passkey_reply_t *r,
                                     const uint8_t *key, size_t key_n, int32_t algorithm,
                                     const char *name, uint64_t sign_in,
                                     char error[TR_LOGIN_ERROR_SIZE]) {
    uint8_t random[LOGIN_PASSKEY_RANDOM];
    if (!random_or_error(s, random, sizeof(random), error)) return LOGIN_UNAVAILABLE;
    const int lock_fd = begin_change(s);
    const login_result_t result = !login_sign_in_alive(s->core, sign_in)
        ? LOGIN_UNAVAILABLE
        : login_save_passkey(s->core, name, &r->client, r->credential, r->credential_n, key, key_n, algorithm,
                             r->auth_data, r->auth_data_n, random, s->hooks.now());
    return end_change(s, lock_fd, result, error);
}

login_result_t tr_login_remove_passkey(tr_login_store_t *s, uint64_t id, char error[TR_LOGIN_ERROR_SIZE]) {
    const int lock_fd = begin_change(s);
    return end_change(s, lock_fd, login_remove_passkey(s->core, id) ? LOGIN_OK : LOGIN_UNAVAILABLE, error);
}

/* ---- Lists and actions ---- */

void tr_login_write_lists(tr_login_store_t *s, uint64_t current, tr_jb_t *jb) {
    char id[LOGIN_ID_SIZE];
    login_sign_in_t row;
    login_passkey_t passkey;
    lock(s);
    tr_jb_kv_arr_begin(jb, "signIns");
    for (size_t i = 0; login_sign_in_at(s->core, i, s->hooks.now(), &row); ++i) {
        login_id_text(row.id, id);
        tr_jb_obj_begin(jb);
        tr_jb_kv_str(jb, "id", id);
        tr_jb_kv_str(jb, "name", row.name);
        tr_jb_kv_str(jb, "listener", row.from == LOGIN_FROM_DIRECT ? "direct" : "tailscale");
        tr_jb_kv_str(jb, "method", row.method == LOGIN_BY_PASSKEY ? "passkey"
                                   : row.method == LOGIN_BY_CODE ? "code" : "password");
        tr_jb_kv_str(jb, "address", row.address);
        tr_jb_kv_uint(jb, "createdAt", row.created_at);
        tr_jb_kv_uint(jb, "lastUsedAt", row.last_used_at);
        tr_jb_kv_bool(jb, "current", row.id == current);
        tr_jb_obj_end(jb);
    }
    tr_jb_arr_end(jb);
    tr_jb_kv_arr_begin(jb, "passkeys");
    for (size_t i = 0; login_passkey_at(s->core, i, &passkey); ++i) {
        login_id_text(passkey.id, id);
        tr_jb_obj_begin(jb);
        tr_jb_kv_str(jb, "id", id);
        tr_jb_kv_str(jb, "name", passkey.name);
        tr_jb_kv_uint(jb, "createdAt", passkey.created_at);
        /* A command that works on the files does not know the name of this computer. */
        if (!s->alone) tr_jb_kv_bool(jb, "currentName", passkey.current_name);
        tr_jb_obj_end(jb);
    }
    tr_jb_arr_end(jb);
    unlock(s);
}

/* Why the core refused an action of the owner. */
static int refused(const login_state_t *state, char error[TR_LOGIN_ERROR_SIZE]) {
    snprintf(error, TR_LOGIN_ERROR_SIZE, "%s",
             state->damaged ? "The login file is missing or damaged. Run `tailremote login reset`."
             : state->password_set ? "Login is off. Run `tailremote login on`."
             : "No password is set. Run `tailremote login set-password`.");
    return 409;
}

static bool read_fixed(const tr_jv_t *body, const char *key, uint8_t *out, size_t want) {
    uint8_t bytes[LOGIN_HASH_LEN * 2];
    size_t n = 0;
    const char *text = tr_login_text(body, key);
    if (!text || strlen(text) > want / 3 * 4 + 4 || !tr_base64url_decode(text, bytes, &n) || n != want) return false;
    memcpy(out, bytes, want);
    return true;
}

int tr_login_perform(tr_login_store_t *s, const tr_jv_t *body, tr_jb_t *jb,
                     char code[LOGIN_CODE_SIZE], char error[TR_LOGIN_ERROR_SIZE]) {
    const char *action = tr_login_text(body, "action");
    login_result_t result = LOGIN_OK;
    login_state_t state;
    if (!action) action = "";
    code[0] = error[0] = '\0';

    if (strcmp(action, "set-password") == 0 || strcmp(action, "reset") == 0) {
        uint8_t salt[LOGIN_SALT_LEN], hash[LOGIN_HASH_LEN], user[LOGIN_USER_ID_LEN];
        const tr_jv_t *rounds_v = tr_jv_get(body, "rounds");
        const int64_t rounds = tr_jv_is_int(rounds_v) ? tr_jv_i64(rounds_v, 0) : 0;
        if (!read_fixed(body, "salt", salt, sizeof(salt)) || !read_fixed(body, "hash", hash, sizeof(hash)) ||
            rounds < LOGIN_ROUNDS || rounds > LOGIN_ROUNDS * 10LL) {
            snprintf(error, TR_LOGIN_ERROR_SIZE, "Supply salt, rounds and hash.");
            return 400;
        }
        if (!random_or_error(s, user, sizeof(user), error)) return 500;
        const int lock_fd = begin_change(s);
        result = login_set_password(s->core, salt, (uint32_t)rounds, hash, action[0] == 'r', user, s->hooks.now());
        result = end_change(s, lock_fd, result, error);
    } else if (strcmp(action, "on") == 0 || strcmp(action, "off") == 0) {
        const int lock_fd = begin_change(s);
        result = end_change(s, lock_fd, login_set_on(s->core, action[1] == 'n', s->hooks.now()), error);
    } else if (strcmp(action, "sign-out-all") == 0) {
        const int lock_fd = begin_change(s);
        result = end_change(s, lock_fd, login_sign_out_all(s->core, s->hooks.now()), error);
    } else if (strcmp(action, "remove") == 0) {
        const uint64_t id = login_id_parse(tr_login_text(body, "id"));
        if (!tr_login_end(s, id) && tr_login_remove_passkey(s, id, error) != LOGIN_OK && !error[0]) {
            snprintf(error, TR_LOGIN_ERROR_SIZE, "No sign-in or passkey has this ID.");
            return 404;
        }
    } else if (strcmp(action, "code") == 0) {
        uint8_t random[LOGIN_CODE_LEN];
        if (!random_or_error(s, random, sizeof(random), error)) return 500;
        lock(s);
        result = login_make_code(s->core, random, s->hooks.now(), code);
        unlock(s);
    } else if (strcmp(action, "status") != 0 && strcmp(action, "devices") != 0) {
        snprintf(error, TR_LOGIN_ERROR_SIZE, "Unknown login action.");
        return 400;
    }
    if (error[0]) return 500;

    lock(s);
    read_state(s, LOGIN_FROM_COMPUTER, NULL, &state);
    unlock(s);
    if (result != LOGIN_OK) {
        code[0] = '\0';
        return refused(&state, error);
    }
    if (code[0]) {
        tr_jb_kv_str(jb, "code", code);
        tr_jb_kv_int(jb, "expiresIn", LOGIN_CODE_SECONDS);
    }
    tr_jb_kv_str(jb, "login", state.damaged ? "damaged" : state.on ? "on" : "off");
    tr_jb_kv_bool(jb, "passwordSet", state.password_set);
    tr_login_write_lists(s, 0, jb);
    return 200;
}

/* ---- Text ---- */

static const char BASE64URL[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

void tr_base64url_encode(const uint8_t *data, size_t n, char *out) {
    uint32_t bits = 0;
    int have = 0;
    for (size_t i = 0; i < n; ++i) {
        bits = bits << 8 | data[i];
        for (have += 8; have >= 6;) {
            have -= 6;
            *out++ = BASE64URL[bits >> have & 63];
        }
    }
    if (have > 0) *out++ = BASE64URL[bits << (6 - have) & 63];
    *out = '\0';
}

bool tr_base64url_decode(const char *text, uint8_t *out, size_t *out_n) {
    size_t len = strlen(text), n = 0;
    uint32_t bits = 0;
    int have = 0;
    if (len % 4 == 0) {
        for (int i = 0; i < 2 && len > 0 && text[len - 1] == '='; ++i) len--;
    }
    if (len % 4 == 1) return false;
    for (size_t i = 0; i < len; ++i) {
        const char ch = text[i] == '+' ? '-' : text[i] == '/' ? '_' : text[i];
        const char *at = memchr(BASE64URL, ch, 64);
        if (!at) return false;
        bits = bits << 6 | (uint32_t)(at - BASE64URL);
        have += 6;
        if (have >= 8) {
            have -= 8;
            out[n++] = (uint8_t)(bits >> have);
        }
    }
    *out_n = n;
    return true;
}

const char *tr_login_text(const tr_jv_t *obj, const char *key) {
    const tr_jv_t *v = tr_jv_get(obj, key);
    return tr_jv_is_str(v) && v->u.str.len == strlen(v->u.str.s) ? v->u.str.s : NULL;
}
