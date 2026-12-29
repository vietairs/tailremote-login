#include "tr_login_cli.h"
#include "host/tr_host_internal.h"
#include "tr_settings.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define PASSWORD_MAX   1000 /* a sign-in request holds 4096 bytes */
#define MAX_REPLY      (256 * 1024)

/* A change goes to the running host, or into the files if none answers. `up --direct` accepts no
 * command. It takes the files over by itself, and says so when asked. Anything else that answers
 * on the port is not protected by this login, and that is an error. The password itself never
 * leaves this process. */

static int fail(const char *message) {
    fprintf(stderr, "%s\n", message);
    return 1;
}

/* ---- Host ---- */

static int connect_host(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct timeval limit = { .tv_sec = 10, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) return fd;
    const int reason = errno;
    close(fd);
    errno = reason;
    return -1;
}

static bool send_text(int fd, const char *text) {
    size_t left = strlen(text);
    while (left > 0) {
        ssize_t n = send(fd, text, left, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        text += n;
        left -= (size_t)n;
    }
    return true;
}

/* The HTTP status, 0 without a proper answer, or -1 if nothing listens. The caller frees `reply`,
 * which is an object or NULL. */
static int request(uint16_t port, const char *head, const char *json, tr_jv_t **reply) {
    *reply = NULL;
    int fd = connect_host(port);
    if (fd < 0) return errno == ECONNREFUSED ? -1 : 0;
    char *buf = (char *)malloc(MAX_REPLY + 1);
    size_t total = 0;
    if (buf && send_text(fd, head) && send_text(fd, json)) {
        while (total < MAX_REPLY) {
            ssize_t n = recv(fd, buf + total, MAX_REPLY - total, 0);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            total += (size_t)n;
        }
    }
    close(fd);
    if (buf) buf[total] = '\0';
    const char *status = buf ? strchr(buf, ' ') : NULL, *body = buf ? strstr(buf, "\r\n\r\n") : NULL;
    const int code = status && body ? atoi(status) : 0;
    if (code > 0) *reply = tr_json_parse(body + 4, strlen(body + 4));
    if (*reply && !tr_jv_is_obj(*reply)) {
        tr_json_free(*reply);
        *reply = NULL;
    }
    free(buf);
    return code > 0 ? code : 0;
}

/* NOT_RUNNING also stands for an `up --direct` host that proved that it follows these files. */
static tr_login_sent_t send_to_host(const tr_login_cli_t *cli, const char *json, tr_jv_t **reply,
                                    char error[TR_LOGIN_ERROR_SIZE]) {
    static const char no_answer[] = "The running TailRemote did not answer.";
    char head[320], key[TR_LOCAL_KEY_HEX_LEN + 1], folder[PATH_MAX], mark[TR_LOGIN_MARK_SIZE];
    /* A host that starts has no key for a moment, and another command may change the files just now. */
    for (int tries = 0; tries < 3; ++tries) {
        tr_jv_t *root = NULL;
        if (tries > 0) usleep(200000);
        error[0] = '\0';
        if (tr_settings_read_local_key(key, sizeof(key))) {
            snprintf(head, sizeof(head),
                     "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n%s: %s\r\n"
                     "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                     (unsigned)cli->port, TR_LOCAL_KEY_HEADER, key, strlen(json));
            const int status = request(cli->port, head, json, &root);
            if (status < 0) return TR_LOGIN_NOT_RUNNING;
            if (status == 200 && root) {
                *reply = root;
                return TR_LOGIN_HOST;
            }
            snprintf(error, TR_LOGIN_ERROR_SIZE, "%s",
                     status == 0 ? no_answer
                                 : tr_jv_str(tr_jv_get(root, "error"), "The running TailRemote did not accept this."));
            tr_json_free(root);
            if (status != 401 && status != 403) return TR_LOGIN_FAILED;
        }
        /* No key, or a key that an earlier host left behind. */
        if (!tr_login_folder(folder, sizeof(folder))) break;
        tr_login_files_mark(folder, mark);
        snprintf(head, sizeof(head),
                 "GET /api/auth/state HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n%s: %s\r\nConnection: close\r\n\r\n",
                 (unsigned)cli->port, TR_LOGIN_MARK_HEADER, mark);
        const int status = request(cli->port, head, "", &root);
        const bool same = status == 200 && tr_jv_bool(tr_jv_get(root, "sameFiles"), false);
        tr_json_free(root);
        if (status < 0 || same) return TR_LOGIN_NOT_RUNNING;
        if (status == 0) {
            snprintf(error, TR_LOGIN_ERROR_SIZE, "%s", no_answer);
            return TR_LOGIN_FAILED;
        }
    }
    const size_t n = strlen(error);
    snprintf(error + n, TR_LOGIN_ERROR_SIZE - n,
             "%sWhat runs on port %u does not use this login. Run this as the account that started it, or restart it.",
             n > 0 ? " " : "", (unsigned)cli->port);
    return TR_LOGIN_FAILED;
}

/* The access code that was used before login came on must not work again. */
static void replace_access_code(void) {
    tr_direct_settings_t saved;
    tr_settings_load_direct(&saved);
    if (!saved.token[0]) return;
    if (tr_host_generate_direct_token(saved.token, sizeof(saved.token)) != 0 || !tr_settings_save_direct(&saved)) {
        fprintf(stderr, "Could not replace the access code.\n");
    }
}

static tr_jv_t *change_files(const char *folder, const tr_jv_t *body, char error[TR_LOGIN_ERROR_SIZE]) {
    snprintf(error, TR_LOGIN_ERROR_SIZE, "Could not open the login files.");
    tr_jv_t *reply = NULL;
    tr_login_store_t *store = tr_login_open_alone(folder);
    if (store) {
        const bool was_on = tr_login_is_on(store);
        char code[LOGIN_CODE_SIZE];
        tr_jb_t jb;
        tr_jb_init(&jb, 1024);
        tr_jb_obj_begin(&jb);
        const int status = tr_login_perform(store, body, &jb, code, error);
        tr_jb_obj_end(&jb);
        size_t len = 0;
        char *json = tr_jb_take(&jb, &len);
        if (status == 200 && json) reply = tr_json_parse(json, len);
        if (tr_login_is_on(store) != was_on) replace_access_code();
        free(json);
        tr_login_close(store);
    }
    return reply;
}

static bool lists_id(const tr_jv_t *reply, const char *id) {
    static const char *const lists[] = { "signIns", "passkeys" };
    for (size_t l = 0; l < 2; ++l) {
        const tr_jv_t *rows = tr_jv_get(reply, lists[l]);
        for (size_t i = 0; i < tr_jv_len(rows); ++i) {
            if (strcmp(tr_jv_str(tr_jv_get(tr_jv_at(rows, i), "id"), ""), id) == 0) return true;
        }
    }
    return false;
}

/* The reply, or NULL after printing why there is none. */
static tr_jv_t *apply(const tr_login_cli_t *cli, const char *folder, const char *json) {
    char error[TR_LOGIN_ERROR_SIZE] = "";
    tr_jv_t *reply = NULL, *later = NULL, *body = tr_json_parse(json, strlen(json));
    const char *action = tr_jv_str(tr_jv_get(body, "action"), "");
    const tr_login_sent_t sent = cli->send(cli, json, &reply, error);
    if (sent == TR_LOGIN_FAILED) {
        fail(error);
    } else if (sent == TR_LOGIN_NOT_RUNNING && strcmp(action, "code") == 0) {
        fail("TailRemote is not running. Start it with `tailremote up` first.");
    } else if (sent == TR_LOGIN_NOT_RUNNING) {
        reply = change_files(folder, body, error);
        if (!reply) {
            fail(error);
        } else {
            /* A host that began to listen in the meantime may have read the files before the change. */
            tr_login_sent_t again = cli->send(cli, json, &later, error);
            if (again == TR_LOGIN_FAILED && strcmp(action, "remove") == 0) {
                /* It may have read them after the change, and then has nothing left to remove. */
                char ignored[TR_LOGIN_ERROR_SIZE];
                if (cli->send(cli, "{\"action\":\"devices\"}", &later, ignored) == TR_LOGIN_HOST) {
                    if (!lists_id(later, tr_jv_str(tr_jv_get(body, "id"), ""))) again = TR_LOGIN_HOST;
                    else tr_json_free(later);
                }
            }
            if (again == TR_LOGIN_FAILED) {
                fprintf(stderr, "The change was saved, but the running TailRemote did not take it over. "
                                "Quit and start it. %s\n", error);
                tr_json_free(reply);
                reply = NULL;
            } else if (again == TR_LOGIN_HOST) {
                tr_json_free(reply);
                reply = later;
            }
        }
    }
    tr_json_free(body);
    return reply;
}

/* ---- Output ---- */

static void format_date(const tr_jv_t *v, char out[24]) {
    const time_t at = (time_t)tr_jv_i64(v, 0);
    struct tm parts;
    out[0] = '\0';
    if (localtime_r(&at, &parts)) strftime(out, 24, "%Y-%m-%d %H:%M", &parts);
}

static const char *field(const tr_jv_t *row, const char *key) { return tr_jv_str(tr_jv_get(row, key), ""); }

static void show_status(const tr_jv_t *reply) {
    const char *login = field(reply, "login");
    printf("Login:    %s\n", login);
    printf("Password: %s\n", tr_jv_bool(tr_jv_get(reply, "passwordSet"), false) ? "set" : "not set");
    printf("Sign-ins: %zu\n", tr_jv_len(tr_jv_get(reply, "signIns")));
    printf("Passkeys: %zu\n", tr_jv_len(tr_jv_get(reply, "passkeys")));
    if (strcmp(login, "damaged") == 0) {
        printf("The login file is missing or damaged, so remote access is refused. Run `tailremote login reset`.\n");
    }
}

static void show_passkeys(const tr_jv_t *rows) {
    char date[24];
    for (size_t i = 0; i < tr_jv_len(rows); ++i) {
        const tr_jv_t *row = tr_jv_at(rows, i);
        format_date(tr_jv_get(row, "createdAt"), date);
        printf("  - %s  %s, saved %s%s\n", field(row, "id"), field(row, "name"), date,
               tr_jv_bool(tr_jv_get(row, "currentName"), true) ? "" : ", made for another computer name");
    }
}

static void show_devices(const tr_jv_t *reply) {
    const tr_jv_t *sign_ins = tr_jv_get(reply, "signIns"), *passkeys = tr_jv_get(reply, "passkeys");
    char date[24];
    printf(tr_jv_len(sign_ins) ? "Sign-ins:\n" : "Sign-ins: none\n");
    for (size_t i = 0; i < tr_jv_len(sign_ins); ++i) {
        const tr_jv_t *row = tr_jv_at(sign_ins, i);
        format_date(tr_jv_get(row, "lastUsedAt"), date);
        printf("  - %s  %s (%s, %s, %s), last used %s\n", field(row, "id"), field(row, "name"),
               field(row, "listener"), field(row, "method"), field(row, "address"), date);
    }
    printf(tr_jv_len(passkeys) ? "Passkeys:\n" : "Passkeys: none\n");
    show_passkeys(passkeys);
}

/* ---- Password ---- */

static volatile sig_atomic_t g_signal;
static void on_prompt_signal(int number) { g_signal = number; }

static bool ask_terminal(const char *prompt, char *out, size_t cap) {
    static const int stops[] = { SIGINT, SIGQUIT, SIGTERM, SIGHUP, SIGTSTP };
    enum { STOPS = sizeof(stops) / sizeof(stops[0]) };
    struct sigaction ours, saved[STOPS];
    struct termios before, hidden;
    bool ok = false;
    int fd = open("/dev/tty", O_RDWR | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) return false;
    memset(&ours, 0, sizeof(ours));
    ours.sa_handler = on_prompt_signal; /* without SA_RESTART, so that it ends the read */
    do {
        size_t n = 0;
        char ch = 0;
        if (tcgetattr(fd, &before) != 0) break;
        hidden = before;
        hidden.c_lflag &= ~(tcflag_t)(ECHO | ECHONL);
        g_signal = 0;
        for (int i = 0; i < STOPS; ++i) sigaction(stops[i], &ours, &saved[i]);
        ok = tcsetattr(fd, TCSAFLUSH, &hidden) == 0 && write(fd, prompt, strlen(prompt)) >= 0;
        while (ok && !g_signal) {
            const ssize_t r = read(fd, &ch, 1);
            if (r < 0 && errno == EINTR) continue;
            ok = r > 0;
            if (!ok || ch == '\n') break;
            if (n + 1 < cap) out[n++] = ch;
        }
        ok = ok && !g_signal;
        if (ok) out[n] = '\0';
        else explicit_bzero(out, cap);
        (void)tcsetattr(fd, TCSAFLUSH, &before);
        const ssize_t ignored = write(fd, "\n", 1);
        (void)ignored;
        for (int i = 0; i < STOPS; ++i) sigaction(stops[i], &saved[i], NULL);
        /* Now it does what it always does: it ends the command, or stops it until `fg`. */
        if (g_signal) (void)raise(g_signal);
    } while (g_signal == SIGTSTP);
    close(fd);
    return ok;
}

static bool read_stdin(char *out, size_t cap) {
    if (!fgets(out, (int)cap, stdin)) return false;
    size_t n = strlen(out);
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r')) out[--n] = '\0';
    return true;
}

static size_t count_chars(const char *text) {
    size_t n = 0;
    for (; *text; ++text) n += ((unsigned char)*text & 0xC0) != 0x80;
    return n;
}

/* False after printing why. */
static bool new_password(const tr_login_cli_t *cli, bool from_stdin, char *out, size_t cap) {
    char prompt[64];
    snprintf(prompt, sizeof(prompt), "New password (at least %d characters): ", LOGIN_PASSWORD_MIN);
    out[0] = '\0';
    if (from_stdin) {
        if (!cli->read_line(out, cap)) out[0] = '\0';
    } else if (!cli->ask(prompt, out, cap)) {
        fail("There is no terminal to type the password. Use --stdin.");
        return false;
    }
    if (count_chars(out) < LOGIN_PASSWORD_MIN) {
        fprintf(stderr, "The password needs at least %d characters.\n", LOGIN_PASSWORD_MIN);
        return false;
    }
    if (strlen(out) > PASSWORD_MAX) {
        fail("The password is too long.");
        return false;
    }
    if (!from_stdin) {
        char again[PASSWORD_MAX + 100] = "";
        const bool same = cli->ask("Repeat the password: ", again, sizeof(again)) && strcmp(again, out) == 0;
        explicit_bzero(again, sizeof(again));
        if (!same) {
            fail("The two passwords are not the same.");
            return false;
        }
    }
    return true;
}

static int set_password(const tr_login_cli_t *cli, const char *folder, const char *action, bool from_stdin) {
    char password[PASSWORD_MAX + 100];
    uint8_t salt[LOGIN_SALT_LEN], hash[LOGIN_HASH_LEN], saved[LOGIN_SALT_LEN];
    bool ok = new_password(cli, from_stdin, password, sizeof(password));
    if (ok && !tr_login_random(salt, sizeof(salt))) {
        ok = false;
        fail("The system gave no random bytes.");
    } else if (ok && !cli->hash(password, strlen(password), salt, LOGIN_ROUNDS, hash)) {
        ok = false;
        fail("Could not hash the password.");
    }
    explicit_bzero(password, sizeof(password));
    if (!ok) return 1;

    char salt_text[32], hash_text[48], json[256];
    tr_base64url_encode(salt, sizeof(salt), salt_text);
    tr_base64url_encode(hash, sizeof(hash), hash_text);
    snprintf(json, sizeof(json), "{\"action\":\"%s\",\"salt\":\"%s\",\"rounds\":%d,\"hash\":\"%s\"}",
             action, salt_text, LOGIN_ROUNDS, hash_text);
    tr_jv_t *reply = apply(cli, folder, json);
    if (!reply) return 1;
    /* Only the file on disk proves that the password was saved. */
    if (!tr_login_saved_salt(folder, saved) || memcmp(saved, salt, sizeof(salt)) != 0) {
        fprintf(stderr, "The password was not saved. %s/login.dat did not change.\n", folder);
        tr_json_free(reply);
        return 1;
    }
    printf(action[0] == 'r' ? "Login is reset and on. Every device and passkey was removed.\n"
                            : "The password is set and login is on. Every device was signed out.\n");
    const tr_jv_t *passkeys = tr_jv_get(reply, "passkeys");
    if (tr_jv_len(passkeys) > 0) {
        printf("These passkeys still work:\n");
        show_passkeys(passkeys);
        printf("If you do not know one of them, run `tailremote login reset`.\n");
    }
    printf("Run `tailremote login code` to sign in a phone or another computer.\n");
    tr_json_free(reply);
    return 0;
}

/* ---- Commands ---- */

static int usage(int code) {
    printf("Usage: tailremote login status | set-password [--stdin] | reset [--stdin] | on | off | code\n"
           "                        sign-out-all | devices | remove <id>\n"
           "       --port <N>       Local port of the running host (found by itself)\n");
    return code;
}

int tr_login_cli_run(const tr_login_cli_t *cli, int argc, char **argv) {
    const char *action = argc > 0 ? argv[0] : "";
    char folder[PATH_MAX], json[256];
    if (!action[0] || strcmp(action, "help") == 0 || strcmp(action, "--help") == 0 || strcmp(action, "-h") == 0) {
        return usage(0);
    }
    if (!tr_login_folder(folder, sizeof(folder))) return fail("There is no settings folder. Set HOME.");
    if (strcmp(action, "set-password") == 0 || strcmp(action, "reset") == 0) {
        const bool from_stdin = argc == 2 && strcmp(argv[1], "--stdin") == 0;
        if (argc != 1 && !from_stdin) {
            return fail("Do not put the password on the command line, because other accounts can see it there. "
                        "Type it when asked, or use --stdin.");
        }
        return set_password(cli, folder, action, from_stdin);
    }
    const bool removes = strcmp(action, "remove") == 0;
    static const char *const known[] = { "remove", "status", "devices", "on", "off", "sign-out-all", "code" };
    bool found = false;
    for (size_t i = 0; i < sizeof(known) / sizeof(known[0]); ++i) found = found || strcmp(action, known[i]) == 0;
    if (!found || argc != (removes ? 2 : 1)) return usage(2);

    if (removes) {
        /* An ID that cannot exist needs no escaping. */
        const bool valid = login_id_parse(argv[1]) != 0;
        snprintf(json, sizeof(json), "{\"action\":\"remove\",\"id\":\"%s\"}", valid ? argv[1] : "");
    } else {
        snprintf(json, sizeof(json), "{\"action\":\"%s\"}", action);
    }
    tr_jv_t *reply = apply(cli, folder, json);
    if (!reply) return 1;
    if (removes) {
        printf("Removed %s.\n", argv[1]);
    } else if (strcmp(action, "devices") == 0) {
        show_devices(reply);
    } else if (strcmp(action, "sign-out-all") == 0) {
        printf("Every device is signed out.\n");
    } else if (strcmp(action, "code") == 0) {
        printf("Sign-in code: %s\n", field(reply, "code"));
        printf("It works once, for %d minutes.\n", (int)(tr_jv_i64(tr_jv_get(reply, "expiresIn"), 0) / 60));
        const tr_jv_t *links = tr_jv_get(reply, "links");
        for (size_t i = 0; i < tr_jv_len(links); ++i) printf("  - %s\n", tr_jv_str(tr_jv_at(links, i), ""));
    } else {
        show_status(reply);
    }
    tr_json_free(reply);
    return 0;
}

int tr_login_cli_main(int argc, char **argv) {
    tr_login_cli_t cli = { tr_settings_read_local_port(), send_to_host, ask_terminal, read_stdin, tr_login_hash };
    if (cli.port == 0) cli.port = 7442;
    char *args[8];
    int count = 0;
    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            const int port = atoi(argv[++i]);
            if (port <= 0 || port > 65535) return fail("Invalid --port value");
            cli.port = (uint16_t)port;
        } else if (count < 8) {
            args[count++] = argv[i];
        }
    }
    return tr_login_cli_run(&cli, count, args);
}
