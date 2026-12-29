#include "tr_login_cli.h"

#include "host/tr_host_internal.h"
#include "login_crypto.h"
#include "tr_settings.h"
#include "util/tr_nfc.h"

#undef NDEBUG
#include <assert.h>
#include <dirent.h>
#include <fcntl.h>
#include <pty.h>
#include <pwd.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#define PASSWORD  "correct horse battery"
#define TAILSCALE LOGIN_FROM_TAILSCALE
#define DIRECT    LOGIN_FROM_DIRECT
#define DAY       86400u

static char g_folder[64];
static uint64_t g_now = 1900000000;

int tr_host_generate_direct_token(char *out, size_t cap) {
    static int turn;
    snprintf(out, cap, "NEW%03d", ++turn);
    return 0;
}

/* Runs once, when the clock is read for the `g_reads`th time from now. */
static void (*g_meanwhile)(void);
static int g_reads;
static uint64_t now(void) {
    if (g_meanwhile && --g_reads == 0) {
        void (*const act)(void) = g_meanwhile;
        g_meanwhile = NULL;
        act();
    }
    return g_now;
}

/* Quick stand-in for the real password hash. */
static bool quick_hash(const char *password, size_t n, const uint8_t *salt, uint32_t rounds, uint8_t *out) {
    uint8_t all[1400];
    (void)rounds;
    assert(n + LOGIN_SALT_LEN <= sizeof(all));
    memcpy(all, salt, LOGIN_SALT_LEN);
    memcpy(all + LOGIN_SALT_LEN, password, n);
    return login_sha256(all, n + LOGIN_SALT_LEN, out);
}

static const char *path_of(const char *name) {
    static char path[4][256];
    static int turn;
    turn = (turn + 1) % 4;
    snprintf(path[turn], sizeof(path[turn]), "%s/%s", g_folder, name);
    return path[turn];
}

static bool exists(const char *name) {
    struct stat st;
    return lstat(path_of(name), &st) == 0;
}

static void begin(void) {
    snprintf(g_folder, sizeof(g_folder), "/tmp/tr-login-XXXXXX");
    assert(mkdtemp(g_folder));
    assert(setenv("TAILREMOTE_SETTINGS_PATH", path_of("settings.json"), 1) == 0);
}

static void end(void) {
    DIR *dir = opendir(g_folder);
    struct dirent *entry;
    assert(dir && strncmp(g_folder, "/tmp/tr-login-", 14) == 0);
    while ((entry = readdir(dir))) {
        if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0) (void)remove(path_of(entry->d_name));
    }
    closedir(dir);
    assert(rmdir(g_folder) == 0);
}

static tr_login_store_t *open_store(void) {
    const tr_login_hooks_t hooks = { now, NULL, quick_hash };
    tr_login_store_t *s = tr_login_open(g_folder, &hooks);
    assert(s);
    return s;
}

/* Runs one action. Returns the status; `reply` may be NULL, else the caller frees it. */
static int act(tr_login_store_t *s, const char *json, tr_jv_t **reply) {
    char code[LOGIN_CODE_SIZE], error[TR_LOGIN_ERROR_SIZE] = "";
    size_t n = 0;
    tr_jb_t jb;
    tr_jv_t *body = tr_json_parse(json, strlen(json));
    tr_jb_init(&jb, 256);
    tr_jb_obj_begin(&jb);
    const int status = tr_login_perform(s, body, &jb, code, error);
    tr_jb_obj_end(&jb);
    char *text = tr_jb_take(&jb, &n);
    assert(text && (status == 200) == !error[0]);
    if (reply) *reply = tr_json_parse(text, n);
    free(text);
    tr_json_free(body);
    return status;
}

static int act_once(const char *json) {
    tr_login_store_t *s = open_store();
    const int status = act(s, json, NULL);
    tr_login_close(s);
    return status;
}

static const char *password_body(const char *action, const char *password) {
    static char body[256];
    uint8_t salt[LOGIN_SALT_LEN], hash[LOGIN_HASH_LEN];
    char salt_text[32], hash_text[48];
    assert(tr_login_random(salt, sizeof(salt)) && quick_hash(password, strlen(password), salt, 0, hash));
    tr_base64url_encode(salt, sizeof(salt), salt_text);
    tr_base64url_encode(hash, sizeof(hash), hash_text);
    snprintf(body, sizeof(body), "{\"action\":\"%s\",\"salt\":\"%s\",\"rounds\":%d,\"hash\":\"%s\"}", action, salt_text, LOGIN_ROUNDS, hash_text);
    return body;
}

typedef struct {
    char cookie[LOGIN_COOKIE_SIZE];
    uint64_t id;
} signed_in_t;

static signed_in_t sign_in(tr_login_store_t *s, login_from_t from) {
    const tr_login_reply_t r = tr_login_sign_in(s, PASSWORD, from, "100.64.0.9", "Test");
    signed_in_t out = { .id = r.id };
    assert(r.result == LOGIN_OK && r.id);
    snprintf(out.cookie, sizeof(out.cookie), "%.*s", (int)strcspn(r.cookie, ";"), r.cookie);
    return out;
}

static signed_in_t sign_in_once(void) {
    tr_login_store_t *s = open_store();
    const signed_in_t out = sign_in(s, TAILSCALE);
    tr_login_close(s);
    return out;
}

static login_decision_t decide(tr_login_store_t *s, login_from_t from, const char *cookie) {
    return tr_login_check(s, from, "GET", "/api/status", cookie).decision;
}

/* What a host that starts now answers. */
static login_decision_t decide_new(login_from_t from, const char *cookie) {
    tr_login_store_t *s = open_store();
    const login_decision_t d = decide(s, from, cookie);
    tr_login_close(s);
    return d;
}

static size_t count(tr_login_store_t *s) {
    tr_jv_t *reply = NULL;
    assert(act(s, "{\"action\":\"devices\"}", &reply) == 200);
    const size_t n = tr_jv_len(tr_jv_get(reply, "signIns"));
    tr_json_free(reply);
    return n;
}

static void write_file(const char *name, const void *data, size_t n) {
    int fd = open(path_of(name), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0 && write(fd, data, n) == (ssize_t)n && fchmod(fd, 0600) == 0 && close(fd) == 0);
}

static size_t read_file(const char *name, char *out, size_t cap) {
    int fd = open(path_of(name), O_RDONLY);
    assert(fd >= 0);
    ssize_t n = read(fd, out, cap);
    assert(n >= 0 && (size_t)n < cap);
    close(fd);
    return (size_t)n;
}

/* A folder in the way makes the write fail, for every user. */
static void block(const char *name) { assert(remove(path_of(name)) == 0 && mkdir(path_of(name), 0700) == 0); }

/* ---- Files ---- */

static void test_login_is_off_until_a_password_is_set(void) {
    static const char *const names[] = { "login.dat", "login.required", "sign-ins.dat" };
    struct stat st;
    tr_jv_t *reply = NULL;
    begin();
    tr_login_store_t *s = open_store();
    assert(!tr_login_is_on(s) && !tr_login_files_on() && decide(s, TAILSCALE, NULL) == LOGIN_ALLOW);
    assert(act(s, "{\"action\":\"on\"}", NULL) != 200);
    for (int i = 0; i < 3; ++i) assert(!exists(names[i]));

    assert(act(s, password_body("set-password", PASSWORD), &reply) == 200);
    assert(strcmp(tr_jv_str(tr_jv_get(reply, "login"), ""), "on") == 0 && tr_jv_bool(tr_jv_get(reply, "passwordSet"), false));
    tr_json_free(reply);
    assert(decide(s, TAILSCALE, NULL) == LOGIN_NEED_SIGN_IN && tr_login_files_on());
    for (int i = 0; i < 3; ++i) assert(stat(path_of(names[i]), &st) == 0 && (st.st_mode & 07777) == 0600);

    assert(act(s, "{\"action\":\"off\"}", NULL) == 200);
    tr_login_close(s);
    assert(!exists("login.required") && !tr_login_files_on() && decide_new(TAILSCALE, NULL) == LOGIN_ALLOW);
    assert(act_once("{\"action\":\"on\"}") == 200);
    assert(exists("login.required") && decide_new(TAILSCALE, NULL) == LOGIN_NEED_SIGN_IN);
    end();
}

static void check_refused(const char *what) {
    tr_login_store_t *s = open_store();
    tr_jv_t *reply = NULL;
    if (!tr_login_is_on(s) || decide(s, TAILSCALE, NULL) != LOGIN_DAMAGED || decide(s, DIRECT, NULL) != LOGIN_DAMAGED) {
        fprintf(stderr, "not refused: %s\n", what);
        abort();
    }
    assert(decide(s, LOGIN_FROM_COMPUTER, NULL) == LOGIN_ALLOW && tr_login_files_on());
    assert(!tr_login_alive(s, 0));
    assert(act(s, "{\"action\":\"off\"}", NULL) != 200);
    assert(act(s, password_body("set-password", PASSWORD), NULL) != 200);
    assert(act(s, "{\"action\":\"status\"}", &reply) == 200);
    assert(strcmp(tr_jv_str(tr_jv_get(reply, "login"), ""), "damaged") == 0);
    tr_json_free(reply);
    tr_login_close(s);
    assert(exists("login.required"));
}

static void test_an_unusable_login_file_refuses_remote_access(void) {
    static char good[LOGIN_FILE_MAX], bad[20000];
    begin();
    assert(act_once(password_body("set-password", PASSWORD)) == 200);
    const size_t n = read_file("login.dat", good, sizeof(good) - 1);
    assert(remove(path_of("login.dat")) == 0);
    check_refused("removed while the marker exists");
    write_file("login.dat", "", 0);
    check_refused("empty");
    write_file("login.dat", good, n - 1);
    check_refused("one byte short");
    write_file("login.dat", good, n + 1);
    check_refused("one byte more");
    memset(bad, 7, n);
    write_file("login.dat", bad, n);
    check_refused("junk");
    memset(bad, 0, sizeof(bad));
    write_file("login.dat", bad, sizeof(bad));
    check_refused("too large");
    write_file("login.dat", good, n);
    if (geteuid() != 0) {
        assert(chmod(path_of("login.dat"), 0) == 0);
        check_refused("no read permission");
    }
    assert(chmod(path_of("login.dat"), 0666) == 0);
    check_refused("others may write it");
    assert(rename(path_of("login.dat"), path_of("elsewhere")) == 0 && chmod(path_of("elsewhere"), 0600) == 0);
    assert(symlink("elsewhere", path_of("login.dat")) == 0);
    check_refused("a link");
    assert(remove(path_of("login.dat")) == 0 && mkdir(path_of("login.dat"), 0700) == 0);
    check_refused("a folder");
    assert(rmdir(path_of("login.dat")) == 0);

    assert(act_once(password_body("reset", PASSWORD)) == 200);
    assert(decide_new(TAILSCALE, NULL) == LOGIN_NEED_SIGN_IN);
    end();

    begin();
    write_file("login.dat", "junk", 4);
    assert(decide_new(TAILSCALE, NULL) == LOGIN_DAMAGED && tr_login_files_on());
    end();
}

static void test_marker_is_repaired_and_settings_do_not_matter(void) {
    tr_direct_settings_t cfg;
    begin();
    assert(act_once(password_body("set-password", PASSWORD)) == 200);
    assert(remove(path_of("login.required")) == 0);
    assert(decide_new(TAILSCALE, NULL) == LOGIN_NEED_SIGN_IN && exists("login.required"));
    tr_settings_load_direct(&cfg);
    assert(tr_settings_save_direct(&cfg));
    write_file("settings.json", "not json", 8);
    tr_settings_load_direct(&cfg);
    (void)tr_settings_save_direct(&cfg);
    assert(decide_new(TAILSCALE, NULL) == LOGIN_NEED_SIGN_IN);
    end();
}

static void test_a_change_that_cannot_be_saved_is_undone(void) {
    begin();
    tr_login_store_t *s = open_store();
    assert(act(s, password_body("set-password", PASSWORD), NULL) == 200);
    const signed_in_t user = sign_in(s, TAILSCALE);
    block("login.dat");
    assert(act(s, "{\"action\":\"off\"}", NULL) == 500);
    assert(act(s, password_body("set-password", "another long password"), NULL) == 500);
    assert(act(s, password_body("reset", "another long password"), NULL) == 500);
    assert(decide(s, TAILSCALE, NULL) == LOGIN_NEED_SIGN_IN && decide(s, TAILSCALE, user.cookie) == LOGIN_ALLOW);
    (void)sign_in(s, DIRECT);
    tr_login_close(s);
    end();
}

/* ---- Sign-ins ---- */

static void test_a_sign_in_survives_a_restart_and_ends_in_time(void) {
    begin();
    assert(act_once(password_body("set-password", PASSWORD)) == 200);
    const signed_in_t unused = sign_in_once();
    assert(decide_new(TAILSCALE, unused.cookie) == LOGIN_ALLOW);
    g_now += 30 * DAY;
    assert(decide_new(TAILSCALE, unused.cookie) == LOGIN_NEED_SIGN_IN);
    const signed_in_t used = sign_in_once();
    for (int i = 0; i < 8; ++i) {
        g_now += 11 * DAY;
        assert(decide_new(TAILSCALE, used.cookie) == LOGIN_ALLOW);
    }
    g_now += 2 * DAY;
    assert(decide_new(TAILSCALE, used.cookie) == LOGIN_NEED_SIGN_IN);
    end();
}

static void test_a_damaged_or_old_sign_ins_file(void) {
    static char old[LOGIN_FILE_MAX];
    begin();
    tr_login_store_t *s = open_store();
    assert(act(s, password_body("set-password", PASSWORD), NULL) == 200);
    const signed_in_t first = sign_in(s, TAILSCALE);
    const size_t n = read_file("sign-ins.dat", old, sizeof(old));
    tr_login_close(s);
    write_file("sign-ins.dat", "junk", 4);
    s = open_store();
    assert(decide(s, TAILSCALE, first.cookie) == LOGIN_NEED_SIGN_IN);
    const signed_in_t second = sign_in(s, TAILSCALE);
    assert(decide_new(TAILSCALE, second.cookie) == LOGIN_ALLOW);
    assert(act(s, "{\"action\":\"sign-out-all\"}", NULL) == 200);
    assert(decide(s, TAILSCALE, second.cookie) == LOGIN_NEED_SIGN_IN);
    tr_login_close(s);
    write_file("sign-ins.dat", old, n);
    assert(decide_new(TAILSCALE, first.cookie) == LOGIN_NEED_SIGN_IN);
    end();
}

static int g_told;
static void tell(void *userdata) { (void)userdata; g_told++; }

static void test_a_sign_out_that_cannot_be_saved_does_not_come_back(void) {
    begin();
    tr_login_store_t *s = open_store();
    assert(act(s, password_body("set-password", PASSWORD), NULL) == 200);
    const signed_in_t user = sign_in(s, DIRECT);
    block("sign-ins.dat");
    assert(tr_login_end(s, user.id));
    assert(decide_new(DIRECT, user.cookie) == LOGIN_NEED_SIGN_IN);
    assert(rmdir(path_of("sign-ins.dat")) == 0);
    assert(decide(s, DIRECT, user.cookie) == LOGIN_NEED_SIGN_IN);
    assert(exists("sign-ins.dat")); /* written again as soon as that works */
    tr_login_close(s);
    end();
}

static void test_a_failed_save_is_tried_again_but_not_on_every_call(void) {
    begin();
    tr_login_store_t *s = open_store();
    assert(act(s, password_body("set-password", PASSWORD), NULL) == 200);
    const signed_in_t user = sign_in(s, TAILSCALE);
    g_told = 0;
    assert(!tr_login_on_changed(s, tell, NULL));
    g_now += 3600;
    block("sign-ins.dat");
    for (int i = 0; i < 100; ++i) assert(decide(s, TAILSCALE, user.cookie) == LOGIN_ALLOW);
    assert(g_told == 1); /* only the change counts, not a retry */

    /* The retry at once has gone, so the next one waits. */
    assert(rmdir(path_of("sign-ins.dat")) == 0);
    g_now += 29;
    assert(decide(s, TAILSCALE, user.cookie) == LOGIN_ALLOW && !exists("sign-ins.dat"));
    g_now += 1;
    assert(decide(s, TAILSCALE, user.cookie) == LOGIN_ALLOW && exists("sign-ins.dat"));
    assert(g_told == 1);
    assert(decide_new(TAILSCALE, user.cookie) == LOGIN_ALLOW);
    tr_login_close(s);
    end();
}

static void test_lists_and_remove(void) {
    tr_jv_t *reply = NULL;
    char json[96];
    begin();
    tr_login_store_t *s = open_store();
    assert(act(s, password_body("set-password", PASSWORD), NULL) == 200);
    sign_in(s, TAILSCALE);
    sign_in(s, DIRECT);
    assert(act(s, "{\"action\":\"devices\"}", &reply) == 200);
    const tr_jv_t *rows = tr_jv_get(reply, "signIns"), *row = tr_jv_at(rows, 0);
    assert(tr_jv_len(rows) == 2);
    assert(strcmp(tr_jv_str(tr_jv_get(row, "listener"), ""), "tailscale") == 0);
    assert(strcmp(tr_jv_str(tr_jv_get(tr_jv_at(rows, 1), "listener"), ""), "direct") == 0);
    assert(strcmp(tr_jv_str(tr_jv_get(row, "method"), ""), "password") == 0);
    assert(strcmp(tr_jv_str(tr_jv_get(row, "address"), ""), "100.64.0.9") == 0);
    assert(strcmp(tr_jv_str(tr_jv_get(row, "name"), ""), "Test") == 0);
    assert((uint64_t)tr_jv_i64(tr_jv_get(row, "createdAt"), 0) == g_now);
    snprintf(json, sizeof(json), "{\"action\":\"remove\",\"id\":\"%s\"}", tr_jv_str(tr_jv_get(row, "id"), ""));
    tr_json_free(reply);
    assert(act(s, json, NULL) == 200 && count(s) == 1);
    assert(act(s, json, NULL) == 404);
    tr_login_end_direct(s);
    assert(count(s) == 0);
    tr_login_close(s);
    end();
}

/* ---- Text ---- */

static void check_nfc(const char *typed, const char *expect) {
    size_t n = 0;
    char *out = tr_nfc_utf8(typed, strlen(typed), &n);
    assert(out && n == strlen(expect) && memcmp(out, expect, n + 1) == 0);
    free(out);
}

static void test_password_text_in_both_unicode_forms_is_the_same(void) {
    static const char composed[] = "caf\xc3\xa9 caf\xc3\xa9", parts[] = "cafe\xcc\x81 cafe\xcc\x81";
    uint8_t salt[LOGIN_SALT_LEN] = {1}, a[LOGIN_HASH_LEN], b[LOGIN_HASH_LEN];
    assert(tr_login_hash(composed, strlen(composed), salt, 1000, a) && tr_login_hash(parts, strlen(parts), salt, 1000, b));
    assert(memcmp(a, b, sizeof(a)) == 0);
    assert(tr_login_hash("cafe cafe", 9, salt, 1000, b) && memcmp(a, b, sizeof(a)) != 0);

    check_nfc("", "");
    check_nfc("plain", "plain");
    check_nfc("o\xcc\x82\xcc\xa3", "\xe1\xbb\x99");                     /* marks in the wrong order */
    check_nfc("\xe2\x84\xab", "\xc3\x85");                              /* the Angstrom sign */
    check_nfc("\xcc\x81", "\xcc\x81");                                  /* a mark alone */
    check_nfc("\xf0\x9f\x90\x8e e\xcc\x81", "\xf0\x9f\x90\x8e \xc3\xa9");
    check_nfc("e\xcc\x81\xff", "e\xcc\x81\xff");                        /* not UTF-8 */
}

/* ---- Two processes with the same files ---- */

static char g_removal[96];
static void remove_meanwhile(void) { assert(act_once(g_removal) == 200); }

/* Another process removes a sign-in while the host is busy with a request whose time it will save. */
static void test_a_save_does_not_bring_a_removed_sign_in_back(void) {
    char id[LOGIN_ID_SIZE];
    for (int reads = 1; reads <= 3; ++reads) {
        begin();
        tr_login_store_t *host = open_store();
        assert(act(host, password_body("set-password", PASSWORD), NULL) == 200);
        const signed_in_t gone = sign_in(host, TAILSCALE), kept = sign_in(host, DIRECT);
        login_id_text(gone.id, id);
        snprintf(g_removal, sizeof(g_removal), "{\"action\":\"remove\",\"id\":\"%s\"}", id);
        g_now += 3600;
        g_reads = reads;
        g_meanwhile = remove_meanwhile;
        (void)decide(host, DIRECT, kept.cookie);
        assert(!g_meanwhile);
        assert(decide_new(TAILSCALE, gone.cookie) == LOGIN_NEED_SIGN_IN);
        assert(decide(host, TAILSCALE, gone.cookie) == LOGIN_NEED_SIGN_IN && decide(host, DIRECT, kept.cookie) == LOGIN_ALLOW);
        tr_login_close(host);
        end();
    }
}

static void test_a_running_host_follows_changed_files(void) {
    char json[96], id[LOGIN_ID_SIZE];
    uint8_t salt[LOGIN_SALT_LEN], saved[LOGIN_SALT_LEN];
    begin();
    tr_login_store_t *host = open_store();
    assert(act(host, password_body("set-password", PASSWORD), NULL) == 200);
    const signed_in_t gone = sign_in(host, TAILSCALE), kept = sign_in(host, DIRECT);
    assert(!tr_login_on_changed(host, tell, NULL));
    g_told = 0;

    login_id_text(gone.id, id);
    snprintf(json, sizeof(json), "{\"action\":\"remove\",\"id\":\"%s\"}", id);
    assert(act_once(json) == 200);
    assert(decide(host, TAILSCALE, gone.cookie) == LOGIN_NEED_SIGN_IN && g_told == 1);
    assert(decide(host, DIRECT, kept.cookie) == LOGIN_ALLOW && g_told == 1);
    /* A later save of the host does not bring it back. */
    g_now += 3600;
    assert(decide(host, DIRECT, kept.cookie) == LOGIN_ALLOW);
    assert(decide_new(TAILSCALE, gone.cookie) == LOGIN_NEED_SIGN_IN && decide_new(DIRECT, kept.cookie) == LOGIN_ALLOW);

    /* A sign-in from elsewhere is known here, and an open desktop stays counted as use. */
    assert(tr_login_desktop_opened(host, kept.id));
    const signed_in_t other = sign_in_once();
    assert(decide(host, TAILSCALE, other.cookie) == LOGIN_ALLOW && count(host) == 2);
    g_now += 100 * DAY;
    assert(decide(host, TAILSCALE, other.cookie) == LOGIN_NEED_SIGN_IN && tr_login_alive(host, kept.id));
    tr_login_desktop_closed(host, kept.id);
    assert(decide(host, DIRECT, kept.cookie) == LOGIN_NEED_SIGN_IN);

    /* A new password stays when the host changes something else. */
    assert(act_once(password_body("set-password", PASSWORD "!")) == 200);
    assert(tr_login_saved_salt(g_folder, salt));
    assert(act(host, "{\"action\":\"off\"}", NULL) == 200 && !tr_login_files_on());
    assert(act_once("{\"action\":\"on\"}") == 200);
    assert(tr_login_saved_salt(g_folder, saved) && memcmp(salt, saved, sizeof(salt)) == 0);
    tr_login_follow_files(host);
    assert(tr_login_is_on(host));

    /* Damaged files change nothing here. */
    write_file("login.dat", "x", 1);
    write_file("sign-ins.dat", "x", 1);
    assert(decide(host, TAILSCALE, NULL) == LOGIN_NEED_SIGN_IN && count(host) == 0);
    tr_login_close(host);
    end();
}

static atomic_bool g_stop;
static void *work(void *arg) {
    tr_login_store_t *s = (tr_login_store_t *)arg;
    while (!atomic_load(&g_stop)) {
        const signed_in_t user = sign_in(s, TAILSCALE);
        if (tr_login_desktop_opened(s, user.id)) tr_login_desktop_closed(s, user.id);
        assert(decide(s, TAILSCALE, user.cookie) == LOGIN_ALLOW);
        assert(tr_login_end(s, user.id));
        usleep(5000); /* a lock goes to whoever asks first */
    }
    return NULL;
}

static void test_two_processes_change_the_files_at_once(void) {
    pthread_t threads[2];
    begin();
    tr_login_store_t *a = open_store();
    assert(act(a, password_body("set-password", PASSWORD), NULL) == 200);
    const signed_in_t user = sign_in(a, DIRECT);
    tr_login_store_t *b = open_store();
    alarm(60); /* they would wait for each other for ever if the locks were taken in different orders */
    assert(pthread_create(&threads[0], NULL, work, a) == 0 && pthread_create(&threads[1], NULL, work, b) == 0);
    for (int i = 0; i < 20; ++i) {
        tr_login_follow_files(i % 2 ? a : b);
        assert(tr_login_files_on());
        usleep(50000);
    }
    atomic_store(&g_stop, true);
    for (int i = 0; i < 2; ++i) pthread_join(threads[i], NULL);
    alarm(0);
    assert(decide(a, DIRECT, user.cookie) == LOGIN_ALLOW && decide(b, DIRECT, user.cookie) == LOGIN_ALLOW);
    assert(count(a) == 1 && count(b) == 1);
    tr_login_close(a);
    tr_login_close(b);
    end();
}

static void test_the_login_of_an_account_counts_without_home(void) {
    char folder[4096], expect[4200], home[4096] = "";
    const struct passwd *user = getpwuid(geteuid());
    if (getenv("HOME")) snprintf(home, sizeof(home), "%s", getenv("HOME"));
    unsetenv("TAILREMOTE_SETTINGS_PATH");
    unsetenv("XDG_CONFIG_HOME");
    unsetenv("HOME");
    const bool found = tr_login_folder(folder, sizeof(folder));
    if (home[0]) assert(setenv("HOME", home, 1) == 0);
    assert(found == (user && user->pw_dir[0]));
    if (!found) return;
    snprintf(expect, sizeof(expect), "%s/.config/tailremote", user->pw_dir);
    assert(strcmp(folder, expect) == 0);
}

/* ---- Commands ---- */

static const char *g_typed[4];
static int g_next_typed;
static char g_sent[8][256];
static int g_calls;
static tr_login_store_t *g_host;

static bool type_next(char *out, size_t cap) {
    if (g_next_typed >= 4 || !g_typed[g_next_typed]) return false;
    snprintf(out, cap, "%s", g_typed[g_next_typed++]);
    return true;
}
static bool ask(const char *prompt, char *out, size_t cap) { (void)prompt; return type_next(out, cap); }

static void note(const char *json) { if (g_calls < 8) snprintf(g_sent[g_calls], sizeof(g_sent[0]), "%s", json); g_calls++; }

static tr_login_sent_t to_nobody(const tr_login_cli_t *cli, const char *json, tr_jv_t **reply, char *error) {
    (void)cli; (void)reply; (void)error;
    note(json);
    return TR_LOGIN_NOT_RUNNING;
}

static tr_login_sent_t to_host(const tr_login_cli_t *cli, const char *json, tr_jv_t **reply, char *error) {
    (void)cli;
    note(json);
    snprintf(error, TR_LOGIN_ERROR_SIZE, "No.");
    if (act(g_host, json, reply) == 200) return TR_LOGIN_HOST;
    tr_json_free(*reply);
    *reply = NULL;
    return TR_LOGIN_FAILED;
}

/* These hosts begin to listen after the first call. */
static tr_login_sent_t to_a_late_host_without_answer(const tr_login_cli_t *cli, const char *json, tr_jv_t **reply, char *error) {
    if (g_calls == 0) return to_nobody(cli, json, reply, error);
    note(json);
    snprintf(error, TR_LOGIN_ERROR_SIZE, "No answer.");
    return TR_LOGIN_FAILED;
}

static tr_login_sent_t to_a_late_host_with_new_files(const tr_login_cli_t *cli, const char *json, tr_jv_t **reply, char *error) {
    if (g_calls == 0) return to_nobody(cli, json, reply, error);
    g_host = open_store();
    const tr_login_sent_t sent = to_host(cli, json, reply, error);
    tr_login_close(g_host);
    return sent;
}

static char g_listed[LOGIN_ID_SIZE];
static tr_login_sent_t to_a_late_host_that_keeps_it(const tr_login_cli_t *cli, const char *json, tr_jv_t **reply, char *error) {
    char text[96];
    if (g_calls == 0 || !strstr(json, "devices")) return to_a_late_host_without_answer(cli, json, reply, error);
    note(json);
    snprintf(text, sizeof(text), "{\"signIns\":[{\"id\":\"%s\"}]}", g_listed);
    *reply = tr_json_parse(text, strlen(text));
    return TR_LOGIN_HOST;
}

static tr_login_sent_t to_a_host_with_a_passkey(const tr_login_cli_t *cli, const char *json, tr_jv_t **reply, char *error) {
    static const char text[] = "{\"login\":\"on\",\"passkeys\":[{\"id\":\"00000000000000a1\",\"name\":\"iPhone\",\"createdAt\":1900000000,\"currentName\":true}]}";
    g_host = open_store();
    const tr_login_sent_t sent = to_host(cli, json, reply, error);
    tr_login_close(g_host);
    tr_json_free(*reply);
    *reply = tr_json_parse(text, sizeof(text) - 1);
    return sent;
}

typedef tr_login_sent_t (*send_t)(const tr_login_cli_t *, const char *, tr_jv_t **, char *);
static char g_out[8192];

/* Runs a command and keeps what it prints. */
static int run(send_t to, const char *a, const char *b) {
    char *args[] = { (char *)a, (char *)b };
    const tr_login_cli_t cli = { 1, to, ask, type_next, quick_hash };
    FILE *file = tmpfile();
    const int out = dup(1), err = dup(2);
    assert(file && out >= 0 && err >= 0);
    fflush(stdout);
    fflush(stderr);
    dup2(fileno(file), 1);
    dup2(fileno(file), 2);
    g_calls = g_next_typed = 0;
    const int code = tr_login_cli_run(&cli, b ? 2 : 1, args);
    fflush(stdout);
    fflush(stderr);
    dup2(out, 1);
    dup2(err, 2);
    close(out);
    close(err);
    rewind(file);
    g_out[fread(g_out, 1, sizeof(g_out) - 1, file)] = '\0';
    fclose(file);
    return code;
}

static void type(const char *a, const char *b) { g_typed[0] = a; g_typed[1] = b; g_typed[2] = NULL; }
static bool is_on(void) { return decide_new(TAILSCALE, NULL) == LOGIN_NEED_SIGN_IN; }

static const char *first_id(void) {
    tr_jv_t *reply = NULL;
    tr_login_store_t *s = open_store();
    assert(act(s, "{\"action\":\"devices\"}", &reply) == 200);
    snprintf(g_listed, sizeof(g_listed), "%s", tr_jv_str(tr_jv_get(tr_jv_at(tr_jv_get(reply, "signIns"), 0), "id"), ""));
    tr_json_free(reply);
    tr_login_close(s);
    assert(strlen(g_listed) == 16);
    return g_listed;
}

static void test_commands_without_a_host_change_the_files(void) {
    tr_direct_settings_t cfg;
    char during[65];
    begin();
    tr_settings_load_direct(&cfg);
    cfg.enabled = cfg.has_enabled = true;
    snprintf(cfg.token, sizeof(cfg.token), "A3K9M7");
    assert(tr_settings_save_direct(&cfg));
    type(PASSWORD, PASSWORD);
    assert(run(to_nobody, "set-password", NULL) == 0);
    tr_settings_load_direct(&cfg);
    assert(strcmp(cfg.token, "A3K9M7") != 0 && cfg.token[0] && cfg.enabled);
    snprintf(during, sizeof(during), "%s", cfg.token);
    g_now = (uint64_t)time(NULL); /* the command uses the real clock */
    sign_in_once();

    assert(run(to_nobody, "devices", NULL) == 0 && strstr(g_out, "Test (tailscale, password, 100.64.0.9)"));
    assert(run(to_nobody, "code", NULL) == 1 && strstr(g_out, "not running"));
    assert(run(to_nobody, "remove", "00000000000000a1") == 1);
    assert(run(to_nobody, "remove", "\"}") == 1 && strcmp(g_sent[0], "{\"action\":\"remove\",\"id\":\"\"}") == 0);
    assert(run(to_nobody, "sign-out-all", NULL) == 0);
    tr_login_store_t *s = open_store();
    assert(count(s) == 0);
    tr_login_close(s);
    assert(run(to_nobody, "off", NULL) == 0 && !tr_login_files_on());
    tr_settings_load_direct(&cfg);
    assert(strcmp(cfg.token, during) != 0);
    assert(run(to_nobody, "on", NULL) == 0 && is_on());

    assert(remove(path_of("login.dat")) == 0);
    assert(run(to_nobody, "off", NULL) == 1);
    assert(run(to_nobody, "status", NULL) == 0 && strstr(g_out, "Login:    damaged\n"));
    type(PASSWORD, NULL);
    assert(run(to_nobody, "reset", "--stdin") == 0 && is_on());
    sign_in_once();
    end();
}

static void test_the_request_that_sets_a_password_does_not_hold_it(void) {
    begin();
    tr_login_store_t *s = g_host = open_store();
    type(PASSWORD, PASSWORD);
    assert(run(to_host, "set-password", NULL) == 0 && tr_login_is_on(s) && g_calls == 1);
    tr_jv_t *body = tr_json_parse(g_sent[0], strlen(g_sent[0]));
    assert(body && body->u.obj.count == 4 && tr_jv_get(body, "action") && tr_jv_get(body, "salt") &&
           tr_jv_get(body, "rounds") && tr_jv_get(body, "hash"));
    tr_json_free(body);
    assert(!strstr(g_sent[0], PASSWORD) && !strstr(g_out, PASSWORD));
    tr_login_close(s);

    /* Something answers, but it is not the host of this folder. */
    assert(remove(path_of("login.dat")) == 0 && remove(path_of("login.required")) == 0);
    const tr_login_hooks_t hooks = { now, NULL, quick_hash };
    g_host = tr_login_open(NULL, &hooks);
    assert(g_host);
    type(PASSWORD, NULL);
    assert(run(to_host, "set-password", "--stdin") == 1 && strstr(g_out, "was not saved"));
    assert(run(to_host, "reset", "--stdin") == 1 && !exists("login.dat"));
    tr_login_close(g_host);
    end();
}

static atomic_int g_done;
static void *set_password_thread(void *arg) {
    (void)arg;
    type(PASSWORD, NULL);
    const int code = run(to_nobody, "set-password", "--stdin");
    atomic_store(&g_done, 1 + code);
    return NULL;
}

static void test_a_command_without_a_host_waits_for_the_file_lock(void) {
    pthread_t thread;
    begin();
    const int lock_fd = tr_login_lock_files(g_folder);
    assert(lock_fd >= 0 && pthread_create(&thread, NULL, set_password_thread, NULL) == 0);
    usleep(300000);
    assert(atomic_load(&g_done) == 0 && !exists("login.dat"));
    tr_settings_lock_release(lock_fd);
    pthread_join(thread, NULL);
    assert(atomic_load(&g_done) == 1 && is_on());
    end();
}

static void test_a_host_that_does_not_take_a_change_over_is_reported(void) {
    begin();
    assert(act_once(password_body("set-password", PASSWORD)) == 200);
    assert(run(to_a_late_host_without_answer, "sign-out-all", NULL) == 1 && strstr(g_out, "Quit and start it. No answer."));
    /* This host has read the files after the change, so the sign-in is gone there too. */
    sign_in_once();
    assert(run(to_a_late_host_with_new_files, "remove", first_id()) == 0 && g_calls == 3);
    sign_in_once();
    assert(run(to_a_late_host_that_keeps_it, "remove", first_id()) == 1 && g_calls == 3);
    end();
}

static void test_password_rules_of_the_command(void) {
    char longest[1100];
    begin();
    memset(longest, 'a', 1001);
    longest[1001] = '\0';
    const char *typed[][2] = {
        { "only 14 chars.", "only 14 chars." }, { PASSWORD, PASSWORD "x" }, { longest, longest }, { NULL, NULL },
        { "caf\xc3\xa9 12345678", "caf\xc3\xa9 12345678" }, /* 13 characters, 14 bytes */
    };
    g_calls = 0;
    for (size_t i = 0; i < sizeof(typed) / sizeof(typed[0]); ++i) {
        type(typed[i][0], typed[i][1]);
        assert(run(to_nobody, "set-password", NULL) == 1 && g_calls == 0);
    }
    type(PASSWORD, PASSWORD);
    assert(run(to_nobody, "set-password", PASSWORD) == 1 && strstr(g_out, "Do not put the password on the command line"));
    assert(run(to_nobody, "nonsense", NULL) == 2 && run(to_nobody, "off", "now") == 2);
    assert(g_calls == 0 && !exists("login.dat"));
    end();
}

static void test_remaining_passkeys_are_listed_after_a_new_password(void) {
    begin();
    type(PASSWORD, NULL);
    assert(run(to_a_host_with_a_passkey, "set-password", "--stdin") == 0);
    assert(strstr(g_out, "00000000000000a1  iPhone, saved 2030-03-1") && strstr(g_out, "tailremote login reset"));
    end();
}

/* ---- Typing the password ---- */

static char g_screen[4096];

/* Until `text` was printed `times` times, or the command has ended. */
static bool wait_for(int fd, const char *text, int times) {
    size_t n = strlen(g_screen);
    for (;;) {
        int found = 0;
        for (const char *at = g_screen; (at = strstr(at, text)); ++at) found++;
        if (found >= times) return true;
        const ssize_t got = read(fd, g_screen + n, sizeof(g_screen) - 1 - n);
        if (got <= 0) return false;
        g_screen[n += (size_t)got] = '\0';
    }
}

static bool echo_is_on(int fd) {
    struct termios t;
    assert(tcgetattr(fd, &t) == 0);
    return (t.c_lflag & ECHO) != 0;
}

static pid_t start_typing(int *fd) {
    g_screen[0] = '\0';
    fflush(stdout);
    const pid_t child = forkpty(fd, NULL, NULL, NULL);
    assert(child >= 0);
    if (child == 0) {
        /* Nothing listens on that port. */
        char action[] = "set-password", option[] = "--port", port[] = "1", *args[] = { action, option, port };
        exit(tr_login_cli_main(3, args));
    }
    assert(wait_for(*fd, "New password", 1) && !echo_is_on(*fd));
    return child;
}

static void send_keys(int fd, const char *keys) { assert(write(fd, keys, strlen(keys)) == (ssize_t)strlen(keys)); }

static void test_typing_a_password(void) {
    static const struct { const char *keys; int signal; } stops[] = {
        { "abc\x03", SIGINT }, { "abc\x1c", SIGQUIT }, { NULL, SIGTERM }, { NULL, SIGHUP },
    };
    int fd = -1, status = 0;
    begin();
    for (size_t i = 0; i < sizeof(stops) / sizeof(stops[0]); ++i) {
        const pid_t child = start_typing(&fd);
        const int other = open(ptsname(fd), O_RDWR | O_NOCTTY); /* keeps the terminal after the command ended */
        assert(other >= 0);
        if (stops[i].keys) send_keys(fd, stops[i].keys);
        else assert(kill(child, stops[i].signal) == 0);
        assert(waitpid(child, &status, 0) == child);
        assert(WIFSIGNALED(status) && WTERMSIG(status) == stops[i].signal);
        assert(echo_is_on(other) && !exists("login.dat"));
        close(other);
        close(fd);
    }
    /* Ctrl+Z drops what was typed. Without a shell nothing can stop the command, so it asks again. */
    const pid_t child = start_typing(&fd);
    send_keys(fd, "abc\x1a");
    assert(wait_for(fd, "New password", 2) && !echo_is_on(fd));
    send_keys(fd, PASSWORD "\n");
    assert(wait_for(fd, "Repeat", 1));
    send_keys(fd, PASSWORD "\n");
    assert(wait_for(fd, "tailremote login code", 1) && !strstr(g_screen, PASSWORD));
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    close(fd);
    assert(tr_login_files_on());
    end();
}

int main(void) {
    test_login_is_off_until_a_password_is_set();
    test_an_unusable_login_file_refuses_remote_access();
    test_marker_is_repaired_and_settings_do_not_matter();
    test_a_change_that_cannot_be_saved_is_undone();
    test_a_sign_in_survives_a_restart_and_ends_in_time();
    test_a_damaged_or_old_sign_ins_file();
    test_a_sign_out_that_cannot_be_saved_does_not_come_back();
    test_a_failed_save_is_tried_again_but_not_on_every_call();
    test_lists_and_remove();
    test_password_text_in_both_unicode_forms_is_the_same();
    test_a_save_does_not_bring_a_removed_sign_in_back();
    test_a_running_host_follows_changed_files();
    test_two_processes_change_the_files_at_once();
    test_the_login_of_an_account_counts_without_home();
    test_commands_without_a_host_change_the_files();
    test_the_request_that_sets_a_password_does_not_hold_it();
    test_a_command_without_a_host_waits_for_the_file_lock();
    test_a_host_that_does_not_take_a_change_over_is_reported();
    test_password_rules_of_the_command();
    test_remaining_passkeys_are_listed_after_a_new_password();
    test_typing_a_password();
    printf("test_login_store: PASS\n");
    return 0;
}
