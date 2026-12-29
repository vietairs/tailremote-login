#include "transfer/tr_transfer_internal.h"

#undef NDEBUG
#include <assert.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static void handle(tailhttp_conn_t *conn, const tailhttp_req_t *req, void *ctx) {
    tr_transfer_download(ctx, conn, req);
}
static void request(uint16_t port, const char *token, int status, const char *body) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct sockaddr_in addr = {.sin_family=AF_INET, .sin_port=htons(port),
        .sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    assert(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    char buf[16384];
    int n = snprintf(buf, sizeof(buf), "GET /api/files/download?token=%s HTTP/1.1\r\n"
                     "Host: 127.0.0.1\r\nConnection: close\r\n\r\n", token);
    assert(write(fd, buf, (size_t)n) == n);
    size_t got = 0;
    ssize_t r;
    while ((r = read(fd, buf + got, sizeof(buf) - got - 1)) > 0) got += (size_t)r;
    close(fd);
    buf[got] = 0;
    char expected[40];
    snprintf(expected, sizeof(expected), "HTTP/1.1 %d", status);
    assert(strstr(buf, expected) == buf);
    if (body) {
        assert(!strcmp(strstr(buf, "\r\n\r\n") + 4, body));
        assert(strstr(buf, "Content-Length: 11\r\n"));
        assert(strstr(buf, "Content-Disposition: attachment; filename=\"file.txt\"; filename*=UTF-8''file.txt\r\n"));
    }
}
static uint8_t *encode_frame(tr_transfer_t *t, const char *mime, const char *data, size_t *len) {
    return tr_transfer_encode_clipboard(t, mime, (const uint8_t *)data, strlen(data), len);
}

/* A made-up clipboard: `wl-paste` reads the files "types" and "data" of this folder.
 * Without a type it gives whatever there is, as the real one does. It names the protocol for watching
 * the clipboard, because the host looks for that name in the program. */
static char clip_dir[256];

static void write_file(const char *name, const char *data, mode_t mode) {
    char path[300], temp[300];
    snprintf(path, sizeof(path), "%s/%s", clip_dir, name);
    snprintf(temp, sizeof(temp), "%s/new", clip_dir);
    int fd = open(temp, O_WRONLY | O_CREAT | O_TRUNC, mode);
    assert(fd >= 0 && write(fd, data, strlen(data)) == (ssize_t)strlen(data));
    close(fd);
    assert(rename(temp, path) == 0);
}

static void copy(const char *types, const char *data) {
    write_file("data", data, 0600);
    write_file("types", types, 0600);
}

static void make_clipboard(const char *dir) {
    snprintf(clip_dir, sizeof(clip_dir), "%s/clip", dir);
    assert(mkdir(clip_dir, 0700) == 0);
    char script[1024];
    snprintf(script, sizeof(script),
             "#!/bin/sh\n# zwlr_data_control_manager_v1\ncd '%s'\n"
             "if [ ! -s types ]; then echo 'Nothing is copied' >&2; exit 1; fi\n"
             "if [ \"$1\" = --list-types ]; then grep -qx stuck types && exit 1; cat types; exit; fi\n"
             "while [ $# -gt 0 ]; do\n"
             "  if [ \"$1\" = --type ]; then shift; grep -qxF -- \"$1\" types || exit 1; fi\n"
             "  shift\ndone\ncat data\n", clip_dir);
    write_file("wl-paste", script, 0700);
    copy("", "");
    char path[4096];
    snprintf(path, sizeof(path), "%s:%s", clip_dir, getenv("PATH"));
    assert(setenv("PATH", path, 1) == 0);
}

static void remove_clipboard(void) {
    const char *names[] = {"types", "data", "wl-paste"};
    char path[300];
    for (size_t i = 0; i < 3; i++) {
        snprintf(path, sizeof(path), "%s/%s", clip_dir, names[i]);
        unlink(path);
    }
    rmdir(clip_dir);
}

static void check_text(tr_transfer_t *t, const char *types, const char *data, const char *expected) {
    copy(types, data);
    char *text = tr_transfer_clipboard_get_text(t);
    if (!text || strcmp(text, expected)) fprintf(stderr, "clipboard with %s gave: %s\n", types, text ? text : "(null)");
    assert(text && !strcmp(text, expected));
    free(text);
}

static void test_clipboard_text(tr_transfer_t *t) {
    check_text(t, "text/plain;charset=utf-8\n", "hello", "hello");
    check_text(t, "image/png\ntext/plain\n", "Tea\t2", "Tea\t2");
    check_text(t, "image/png\ntext/plain;charset=UTF-8\n", "hello", "hello");
    check_text(t, "STRING\nTEXT\n", "hello", "hello");
    check_text(t, "image/png\n", "\x89PNG", "");
    check_text(t, "image/jpeg\nimage/bmp\n", "\xff\xd8", "");
    check_text(t, "text/html\n", "<img>", "");
    check_text(t, "text/uri-list\n", "file:///etc/hosts\r\n", "");
    check_text(t, "text/plain\nx-kde-passwordManagerHint\n", "secret", "");
    check_text(t, "", "", "");
    /* If the types cannot be listed, nobody knows if the text is a secret. */
    check_text(t, "text/plain;charset=utf-8\nx-kde-passwordManagerHint\nstuck\n", "secret", "");
}

#ifdef TR_TEST_CLIPBOARD_POLL
void test_clipboard_poll(const char *dir);
void with_test_desktop(const char *dir, const char *manager, void (*work)(void *), void *arg);

/* What the host heard: the last revision, and the first byte and the text of its message. */
static struct {
    pthread_mutex_t mu;
    uint64_t revision;
    int op;
    char text[32];
} heard = {.mu = PTHREAD_MUTEX_INITIALIZER};

static bool hear(void *ctx, const uint8_t *frame, size_t len, uint64_t revision) {
    (void)ctx;
    if (!revision) return true;
    pthread_mutex_lock(&heard.mu);
    heard.revision = revision;
    heard.op = frame ? frame[0] : 0;
    snprintf(heard.text, sizeof(heard.text), "%.*s", len > 6 ? (int)(len - 6) : 0, frame && len > 6 ? (const char *)frame + 6 : "");
    pthread_mutex_unlock(&heard.mu);
    return true;
}

static uint64_t wait_for(int op, const char *text) {
    for (int i = 0; i < 1000; i++) {
        pthread_mutex_lock(&heard.mu);
        const bool found = heard.revision && heard.op == op && !strcmp(heard.text, text);
        const uint64_t revision = heard.revision;
        pthread_mutex_unlock(&heard.mu);
        if (found) return revision;
        usleep(10000);
    }
    fprintf(stderr, "never heard %#x \"%s\"\n", op, text);
    abort();
}

static void test_monitor(void *arg) {
    tr_transfer_t *t = arg;
    /* The viewers hear that a secret was copied, and nothing about it. */
    copy("text/plain\nx-kde-passwordManagerHint\n", "secret");
    tr_transfer_monitor_clipboard(t, hear, NULL);
    const uint64_t first = wait_for(0x15, "");
    copy("text/plain\nimage/png\n", "one");
    const uint64_t second = wait_for(0x12, "one");
    assert(second > first);
    copy("image/jpeg\n", "\xff\xd8");
    const uint64_t third = wait_for(0x15, "");
    assert(third > second);
    copy("text/plain\n", "two");
    const uint64_t fourth = wait_for(0x12, "two");
    assert(fourth > third);
    copy("text/plain\nx-kde-passwordManagerHint\n", "secret");
    assert(wait_for(0x15, "") > fourth);
}
#endif

int main(void) {
    char dir[] = "/tmp/tr-export-XXXXXX";
    assert(mkdtemp(dir));
    assert(setenv("HOME", dir, 1) == 0);
    make_clipboard(dir);
    tr_transfer_t *t = tr_transfer_create();
    assert(t);
    test_clipboard_text(t);
#ifdef TR_TEST_CLIPBOARD_POLL
    with_test_desktop(dir, "zwlr_data_control_manager_v1", test_monitor, t);
#endif
    size_t len;
    uint8_t *frame = encode_frame(t, "text/plain;charset=utf-8", "hello", &len);
    const uint8_t text[] = {0x12, 0, 5, 0, 0, 0, 'h','e','l','l','o'};
    assert(len == sizeof(text) && !memcmp(frame, text, len)); free(frame);
    frame = encode_frame(t, "text/plain", "", &len);
    assert(len == 1 && frame[0] == 0x15); free(frame);
    char path[1024], uri[1200];
    snprintf(path, sizeof(path), "%s/file.txt", dir);
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(fd >= 0 && write(fd, "export-file", 11) == 11); close(fd);
    snprintf(uri, sizeof(uri), "file://%s\r\n", path);
    frame = encode_frame(t, "text/uri-list", uri, &len);
    assert(len == 3+8+2+64+2+8 && frame[0] == 0x13 && frame[1] == 1 && frame[2] == 0);
    assert(frame[3] == 11 && frame[11] == 64 && frame[12] == 0 && frame[77] == 8);
    char token[65]; memcpy(token, frame+13, 64); token[64]=0; free(frame);
    tailhttp_config_t cfg = {.bind_addr="127.0.0.1", .on_request=handle, .userdata=t};
    tailhttp_server_t *srv = tailhttp_create(&cfg);
    assert(srv && tailhttp_start(srv) == 0);
    uint16_t port = tailhttp_port(srv);
    request(port, token, 200, "export-file");
    request(port, token, 200, "export-file");
    char many[20000] = {0};
    for (int i = 0; i < 20; i++) strcat(many, uri);
    frame = encode_frame(t, "text/uri-list", many, &len);
    assert(frame && frame[0] == 0x13 && frame[1] == 16 && frame[2] == 0); free(frame);
    request(port, "", 404, NULL);
    request(port, "../file.txt", 404, NULL);
    request(port, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", 404, NULL);
    for (int i = 0; i < 64; i++) {
        frame = encode_frame(t, "text/uri-list", uri, &len); assert(frame[0] == 0x13); free(frame);
    }
    request(port, token, 404, NULL);
    frame = encode_frame(t, "text/uri-list", uri, &len);
    memcpy(token, frame+13, 64); token[64]=0; free(frame);
    assert(unlink(path) == 0);
    assert(symlink("/etc/passwd", path) == 0);
    request(port, token, 404, NULL);
    frame = encode_frame(t, "text/uri-list", uri, &len);
    assert(len == 1 && frame[0] == 0x15); free(frame);
    char unsafe[1500]; snprintf(unsafe, sizeof(unsafe), "file://%s/../file.txt", dir);
    frame = encode_frame(t, "text/uri-list", unsafe, &len);
    assert(len == 1 && frame[0] == 0x15); free(frame);
    tailhttp_stop(srv); tailhttp_destroy(srv);
    assert(unlink(path) == 0);
    assert(mkfifo(path, 0600) == 0);
    frame = encode_frame(t, "text/uri-list", uri, &len);
    assert(len == 1 && frame[0] == 0x15); free(frame);
    tr_transfer_destroy(t);
    remove_clipboard();
    unlink(path);
#ifdef TR_TEST_CLIPBOARD_POLL
    test_clipboard_poll(dir);
#endif
    char cleanup[1200];
    snprintf(cleanup, sizeof(cleanup), "%s/.cache/tailremote/drops", dir); rmdir(cleanup);
    snprintf(cleanup, sizeof(cleanup), "%s/.cache/tailremote", dir); rmdir(cleanup);
    snprintf(cleanup, sizeof(cleanup), "%s/.cache", dir); rmdir(cleanup); rmdir(dir);
    puts("test_transfer_export: OK");
    return 0;
}
