#include "transfer/tr_transfer.h"

#undef NDEBUG
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <wayland-server.h>

static void *serve(void *arg) {
    wl_display_run(arg);
    return NULL;
}

/* A made-up desktop that offers the protocol `manager`, or none. */
struct desktop {
    struct wl_display *display;
    struct wl_interface interface;
    pthread_t thread;
};

static void start_desktop(struct desktop *d, const char *dir, const char *manager) {
    assert(setenv("XDG_RUNTIME_DIR", dir, 1) == 0);
    assert(setenv("WAYLAND_DISPLAY", "test-clipboard", 1) == 0);
    assert(unsetenv("WAYLAND_SOCKET") == 0);
    d->display = wl_display_create();
    assert(d->display && wl_display_add_socket(d->display, "test-clipboard") == 0);
    d->interface = (struct wl_interface){.name = manager, .version = 1};
    if (manager) assert(wl_global_create(d->display, &d->interface, 1, NULL, NULL));
    assert(pthread_create(&d->thread, NULL, serve, d->display) == 0);
}

static void stop_desktop(struct desktop *d) {
    wl_display_terminate(d->display);
    assert(pthread_join(d->thread, NULL) == 0);
    wl_display_destroy_clients(d->display);
    wl_display_destroy(d->display);
}

void with_test_desktop(const char *dir, const char *manager, void (*work)(void *), void *arg) {
    struct desktop desktop;
    start_desktop(&desktop, dir, manager);
    work(arg);
    stop_desktop(&desktop);
}

/* How often the host looked at the clipboard, and how often it found each of the two texts. */
struct heard {
    atomic_int looks, ok, sent;
};

static bool receive(void *ctx, const uint8_t *frame, size_t len, uint64_t revision) {
    struct heard *heard = ctx;
    if (revision) atomic_fetch_add(&heard->looks, 1);
    if (frame) {
        /* 1 is the revision before the first content. Nothing here is news after the first look. */
        const uint8_t head[] = {0x12, 0, 2, 0, 0, 0};
        assert(revision == 2 && len == 8 && !memcmp(frame, head, sizeof(head)));
        const bool sent = !memcmp(frame + 6, "me", 2);
        assert(sent || !memcmp(frame + 6, "ok", 2));
        atomic_fetch_add(sent ? &heard->sent : &heard->ok, 1);
    }
    return true;
}

static void write_helper(const char *dir, const char *protocol, const char *text) {
    char path[512], temp[512];
    snprintf(path, sizeof(path), "%s/wl-paste", dir);
    snprintf(temp, sizeof(temp), "%s/new", dir);
    FILE *script = fopen(temp, "w");
    assert(script);
    fprintf(script, "#!/bin/sh\n# %s\necho x >> \"$HOME/calls\"\n"
                    "if [ \"$1\" = --list-types ]; then echo text/plain; else printf %s; fi\n", protocol, text);
    assert(fclose(script) == 0 && chmod(temp, 0700) == 0 && rename(temp, path) == 0);
}

static void check_poll(const char *dir, const char *manager, const char *helper, bool enabled) {
    char path[512], log[512];
    snprintf(path, sizeof(path), "%s/wl-paste", dir);
    snprintf(log, sizeof(log), "%s/calls", dir);
    write_helper(dir, helper, "ok");
    struct desktop desktop;
    start_desktop(&desktop, dir, manager);

    struct heard heard = {0};
    tr_transfer_t *transfer = tr_transfer_create();
    assert(transfer);
    tr_transfer_monitor_clipboard(transfer, receive, &heard);
    for (int i = 0; i < (enabled ? 250 : 35) && atomic_load(&heard.ok) < 2; i++)
        usleep(20000);
    if (enabled) {
        assert(atomic_load(&heard.ok) >= 2);
        /* A viewer sends a text just as another session opens. That is not news for the others. */
        tr_transfer_monitor_clipboard(transfer, receive, &heard);
        tr_transfer_clipboard_begin(transfer);
        write_helper(dir, helper, "me");
        tr_transfer_clipboard_suppress(transfer);
        for (int i = 0; i < 250 && atomic_load(&heard.sent) < 2; i++) usleep(20000);
        assert(atomic_load(&heard.sent) >= 2);
    } else {
        /* Each look could take the focus from a window, so the host does not even look once. */
        assert(atomic_load(&heard.looks) == 0 && access(log, F_OK) == -1);
        tr_transfer_clipboard_begin(transfer);
        tr_transfer_clipboard_suppress(transfer);
        assert(access(log, F_OK) == -1);
        char *text = tr_transfer_clipboard_get_text(transfer);
        assert(text && !strcmp(text, "ok"));
        free(text);
        if (manager) {
            write_helper(dir, manager, "ok");
            tr_transfer_monitor_clipboard(transfer, receive, &heard);
            for (int i = 0; i < 250 && atomic_load(&heard.ok) < 2; i++) usleep(20000);
            assert(atomic_load(&heard.ok) >= 2);
        }
    }
    tr_transfer_destroy(transfer);
    stop_desktop(&desktop);
    struct stat st;
    assert(stat(log, &st) == 0 && (manager ? st.st_size >= 8 : st.st_size == 4));
    assert(unlink(log) == 0 && unlink(path) == 0);
}

void test_clipboard_poll(const char *dir) {
    assert(setenv("PATH", dir, 1) == 0);
    const char *wlr = "zwlr_data_control_manager_v1";
    const char *ext = "ext_data_control_manager_v1";
    check_poll(dir, NULL, wlr, false);
    check_poll(dir, ext, wlr, false);
    check_poll(dir, wlr, wlr, true);
    check_poll(dir, ext, ext, true);
}
