#include "login_host.h"
#include "capture/drm/tr_capture_hdr_display.h"
#include "capture/tr_portal_session.h"
#include "login_crypto.h"
#include "panel/tr_panel_view.h"
#include "tr_wayland_dnd.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>

tr_host_t *t_host;
char t_folder[64];
char t_site[128] = "linux.ts.net:7443";
atomic_uint_fast64_t t_now = 1800000000;
bool (*t_random)(uint8_t *out, size_t n);
_Thread_local char t_address[64] = "100.64.0.9";
_Thread_local const char *t_origin, *t_extra, *t_key;
atomic_int t_hashes, t_most_hashes_at_once, t_hash_ms, t_media_closed;
void (*t_during_offer)(void);
int t_installs, t_copies;
bool t_serve;
int t_serve_stops, t_serve_stop_result;
bool t_update;
bool t_update_command = true;
void (*t_during_update_check)(void);
void (*t_before_body)(void);
void (*t_during_serve_check)(void);

/* ---- Made-up system ---- */

struct tailrtc_s { int unused; };
tailrtc_t *tailrtc_create(const tailrtc_config_t *config) {
    (void)config;
    return (tailrtc_t *)calloc(1, sizeof(struct tailrtc_s));
}
void tailrtc_destroy(tailrtc_t *rtc) { atomic_fetch_add(&t_media_closed, 1); free(rtc); }
void tailrtc_set_preferred_codec(tailrtc_t *rtc, const char *codec) { (void)rtc; (void)codec; }
void tailrtc_set_prefer_h265_main10(tailrtc_t *rtc, int on) { (void)rtc; (void)on; }
void tailrtc_set_media_clock(tailrtc_t *rtc, uint64_t ns) { (void)rtc; (void)ns; }
void tailrtc_set_bitrate_limits(tailrtc_t *rtc, uint32_t a, uint32_t b) { (void)rtc; (void)a; (void)b; }
int tailrtc_handle_offer(tailrtc_t *rtc, const char *offer, const char *const *ips, size_t n, char *out, size_t cap) {
    (void)rtc; (void)offer; (void)ips; (void)n;
    snprintf(out, cap, "answer");
    if (t_during_offer) t_during_offer();
    return 0;
}
int tailrtc_renegotiate_offer(tailrtc_t *rtc, const char *offer, const char *const *ips, size_t n, char *out, size_t cap) {
    (void)rtc; (void)offer; (void)ips; (void)n; (void)out; (void)cap;
    return -1;
}
int tailrtc_send_datachannel(tailrtc_t *rtc, const char *t, size_t n) { (void)rtc; (void)t; (void)n; return 0; }
int tailrtc_send_datachannel_binary(tailrtc_t *rtc, const uint8_t *d, size_t n) { (void)rtc; (void)d; (void)n; return 0; }
int tailrtc_send_audio_packet(tailrtc_t *rtc, const uint8_t *d, size_t n, uint32_t ts) { (void)rtc; (void)d; (void)n; (void)ts; return 0; }
int tailrtc_send_video_frame_ex(tailrtc_t *rtc, const tailrtc_video_frame_t *f) { (void)rtc; (void)f; return 0; }
void tailrtc_get_stats(tailrtc_t *rtc, tailrtc_stats_t *out) { (void)rtc; memset(out, 0, sizeof(*out)); }

static char g_capture;
bool tr_capture_supports_virtual_display(void) { return true; }
int tr_capture_list_displays(tr_display_t *out, int max) {
    if (max < 1) return 0;
    memset(out, 0, sizeof(*out));
    snprintf(out->id, sizeof(out->id), "1");
    return 1;
}
int tr_capture_list_displays_cached(tr_display_t *out, int max) { return tr_capture_list_displays(out, max); }
bool tr_capture_display_hdr(const tr_display_t *d) { (void)d; return false; }
int tr_capture_ensure_headless(int w, int h, int fps, float s, char *out, size_t cap, bool *made) {
    (void)w; (void)h; (void)fps; (void)s; (void)out; (void)cap; (void)made;
    return -1;
}
int tr_capture_remove_headless(const char *name) { (void)name; return -1; }
tr_capture_t *tr_capture_create(const char *id, int fps, tr_frame_cb cb, void *data) {
    (void)id; (void)fps; (void)cb; (void)data;
    return (tr_capture_t *)&g_capture;
}
int tr_capture_start(tr_capture_t *cap) { (void)cap; return 0; }
int tr_capture_start_cancellable(tr_capture_t *cap, const atomic_bool *cancel) { (void)cap; (void)cancel; return 0; }
const char *tr_capture_startup_error(const tr_capture_t *cap) { (void)cap; return ""; }
bool tr_capture_is_active(const tr_capture_t *cap) { return cap != NULL; }
void tr_capture_set_hdr(tr_capture_t *cap, bool hdr) { (void)cap; (void)hdr; }
const char *tr_capture_get_display_id(const tr_capture_t *cap) { (void)cap; return "1"; }
uint32_t tr_capture_get_portal_node(tr_capture_t *cap) { (void)cap; return 0; }
void tr_capture_stop(tr_capture_t *cap) { (void)cap; }
void tr_capture_set_show_cursor(tr_capture_t *cap, bool show) { (void)cap; (void)show; }
void tr_capture_set_fps(tr_capture_t *cap, int fps) { (void)cap; (void)fps; }
void tr_capture_disable_dmabuf(tr_capture_t *cap) { (void)cap; }
void tr_capture_request_settle(tr_capture_t *cap) { (void)cap; }
int tr_capture_get_drm_render_idx(const tr_capture_t *cap) { (void)cap; return 0; }
struct tr_portal_session *tr_capture_get_portal_session(tr_capture_t *cap) { (void)cap; return NULL; }
void tr_capture_destroy(tr_capture_t *cap) { (void)cap; }
tr_capture_backend_t tr_capture_detect_backend(void) { return TR_CAPTURE_BACKEND_PORTAL; }
tr_portal_vdisp_caps_t tr_portal_detect_vdisp_caps(void) { tr_portal_vdisp_caps_t caps = {0}; return caps; }

tr_encoder_t *tr_encoder_create(const tr_encoder_cfg_t *cfg, tr_packet_cb cb, void *data) { (void)cfg; (void)cb; (void)data; return NULL; }
void tr_encoder_destroy(tr_encoder_t *enc) { (void)enc; }
int tr_encoder_encode(tr_encoder_t *enc, const tr_frame_t *f, bool idr) { (void)enc; (void)f; (void)idr; return 0; }
int tr_encoder_set_bitrate(tr_encoder_t *enc, uint32_t bps) { (void)enc; (void)bps; return 0; }
const char *tr_encoder_backend_name(const tr_encoder_t *enc) { (void)enc; return "none"; }
tr_codec_t tr_encoder_codec(const tr_encoder_t *enc) { (void)enc; return TR_CODEC_H264; }
bool tr_encoder_supports_hevc(void) { return false; }
bool tr_encoder_supports_hdr10(void) { return false; }

tr_audio_t *tr_audio_create(tr_audio_pkt_cb cb, void *data) { (void)cb; (void)data; return NULL; }
int tr_audio_start(tr_audio_t *a) { (void)a; return 0; }
void tr_audio_stop(tr_audio_t *a) { (void)a; }
void tr_audio_destroy(tr_audio_t *a) { (void)a; }

tr_input_t *tr_input_create(void) { return NULL; }
tr_input_t *tr_input_create_for_display(const char *id) { (void)id; return NULL; }
void tr_input_set_output(tr_input_t *in, const char *id) { (void)in; (void)id; }
void tr_input_set_portal_session(tr_input_t *in, struct tr_portal_session *p) { (void)in; (void)p; }
void tr_input_set_portal_stream(tr_input_t *in, struct tr_portal_session *p, uint32_t node) { (void)in; (void)p; (void)node; }
void tr_input_destroy(tr_input_t *in) { (void)in; }
void tr_input_mouse_move(tr_input_t *in, double x, double y) { (void)in; (void)x; (void)y; }
void tr_input_mouse_button(tr_input_t *in, uint32_t b, bool d) { (void)in; (void)b; (void)d; }
void tr_input_mouse_wheel(tr_input_t *in, double x, double y) { (void)in; (void)x; (void)y; }
void tr_input_magnify(tr_input_t *in, tr_magnify_phase_t p, bool h, double x, double y, double a) { (void)in; (void)p; (void)h; (void)x; (void)y; (void)a; }
void tr_input_key(tr_input_t *in, const char *c, bool d, uint8_t m) { (void)in; (void)c; (void)d; (void)m; }
void tr_input_text(tr_input_t *in, const char *t) { (void)in; (void)t; }
void tr_input_release_all(tr_input_t *in) { (void)in; }
void tr_input_set_idle_inhibit(tr_input_t *in, bool on) { (void)in; (void)on; }
bool tr_stylus_uinput_available(void) { return false; }
void tr_stylus_uinput_init(tr_stylus_uinput_t *st) { (void)st; }
void tr_stylus_uinput_set_display(tr_stylus_uinput_t *st, const char *id) { (void)st; (void)id; }
void tr_stylus_uinput_open(tr_stylus_uinput_t *st) { (void)st; }
void tr_stylus_uinput_handle(tr_stylus_uinput_t *st, const uint8_t *d, size_t n, tr_input_t *in, bool *up) { (void)st; (void)d; (void)n; (void)in; (void)up; }
bool tr_stylus_uinput_leave_proximity(tr_stylus_uinput_t *st, tr_input_t *in, bool keep) { (void)st; (void)in; (void)keep; return true; }
void tr_stylus_uinput_release(tr_stylus_uinput_t *st, tr_input_t *in) { (void)st; (void)in; }
void tr_stylus_uinput_close(tr_stylus_uinput_t *st, tr_input_t *in) { (void)st; (void)in; }
void tr_stylus_uinput_destroy(tr_stylus_uinput_t *st, tr_input_t *in) { (void)st; (void)in; }
int tr_clipboard_write(const char *mime, const uint8_t *d, size_t n) { (void)mime; (void)d; (void)n; return -1; }
int tr_drop_target_probe(double x, double y, const char *id, tr_drop_target_t *out) { (void)x; (void)y; (void)id; memset(out, 0, sizeof(*out)); return -1; }
int tr_drop_target_resolve_tracked_window(const char *id, int rx, int ry, int w, int h, double *x, double *y, char *out, size_t cap) {
    (void)id; (void)rx; (void)ry; (void)w; (void)h; (void)x; (void)y; (void)out; (void)cap;
    return -1;
}
tr_wl_dnd_result_t tr_wayland_dnd_drop(double x, double y, const char *id, const char *uris, size_t n) {
    (void)x; (void)y; (void)id; (void)uris; (void)n;
    return (tr_wl_dnd_result_t){0};
}

tr_transfer_t *tr_transfer_create(void) { return NULL; }
void tr_transfer_destroy(tr_transfer_t *t) { (void)t; }
bool tr_transfer_register_probed_folder(tr_transfer_t *t, const char *p) { (void)t; (void)p; return false; }
int tr_transfer_begin_upload(tr_transfer_t *t, const char *f, const char *d, const char *r, const char *id, const char *p,
                             bool dir, tr_upload_handle_t *out, int *status, char *err, size_t cap) {
    (void)t; (void)f; (void)d; (void)r; (void)id; (void)p; (void)dir; (void)out;
    *status = 500;
    snprintf(err, cap, "No upload here.");
    return -1;
}
void tr_transfer_abort_upload(tr_transfer_t *t, tr_upload_handle_t *h) { (void)t; (void)h; }
int tr_transfer_finish_upload(tr_transfer_t *t, tr_upload_handle_t *h) { (void)t; (void)h; return -1; }
char *tr_transfer_clipboard_get_text(tr_transfer_t *t) { (void)t; return NULL; }
int tr_transfer_clipboard_set_text(tr_transfer_t *t, const char *s, size_t n) { (void)t; (void)s; (void)n; return -1; }
int tr_transfer_clipboard_set_html(tr_transfer_t *t, const char *h, size_t hn, const char *s, size_t n) { (void)t; (void)h; (void)hn; (void)s; (void)n; return -1; }
int tr_transfer_clipboard_set_files(tr_transfer_t *t, const char *const *p, size_t n, char *err, size_t cap) { (void)t; (void)p; (void)n; snprintf(err, cap, "No"); return -1; }
int tr_transfer_build_uri_list(tr_transfer_t *t, const char *const *p, size_t n, char **u, size_t *len, char *err, size_t cap) {
    (void)t; (void)p; (void)n; (void)u; (void)len;
    snprintf(err, cap, "No");
    return -1;
}
void tr_transfer_monitor_clipboard(tr_transfer_t *t, tr_clipboard_event_cb cb, void *ctx) { (void)t; (void)cb; (void)ctx; }
void tr_transfer_clipboard_begin(tr_transfer_t *t) { (void)t; }
void tr_transfer_clipboard_suppress(tr_transfer_t *t) { (void)t; }
void tr_transfer_download(tr_transfer_t *t, tailhttp_conn_t *conn, const tailhttp_req_t *req) {
    (void)t; (void)req;
    tailhttp_send_error(conn, 404, "File is no longer available.", NULL, false);
}
int tr_transfer_move_staged_to_downloads(tr_transfer_t *t, const char *const *p, size_t n) { (void)t; (void)p; (void)n; return -1; }

tr_mdns_t *tr_mdns_start(const tr_mdns_config_t *cfg) { (void)cfg; return NULL; }
void tr_mdns_stop(tr_mdns_t *m) { (void)m; }
bool tr_mdns_matches(const tr_mdns_t *m, const tr_mdns_config_t *cfg) { (void)m; (void)cfg; return true; }

int tr_omarchy_notify(const char *title, const char *body) { (void)title; (void)body; return 0; }
bool tr_omarchy_read_theme(tr_omarchy_theme_t *out) { memset(out, 0, sizeof(*out)); return false; }
bool tr_omarchy_copy_text(const char *text) { (void)text; t_copies++; return true; }
void tr_sleep_inhibit_init(tr_sleep_inhibit_t *i) { memset(i, 0, sizeof(*i)); }
void tr_sleep_inhibit_set(tr_sleep_inhibit_t *i, bool on) { (void)i; (void)on; }
bool tr_update_refresh_if_stale(const char *v, const atomic_bool *stop, tr_update_info_t *out, uint64_t *checked, uint64_t now_ms, uint64_t min) {
    void (*const act)(void) = t_during_update_check;
    (void)v; (void)stop; (void)min;
    t_during_update_check = NULL;
    if (act) act();
    out->available = t_update;
    snprintf(out->latest, sizeof(out->latest), "99.0.0");
    *checked = now_ms;
    return true;
}
const char *tr_update_platform_key(void) { return "linux-test"; }
bool tr_update_semver_is_newer(const char *a, const char *b) { return strcmp(a, b) > 0; }
void tr_panel_measure_text(const tr_gfx_t *g, cairo_t *cr, const char *t, const tr_text_style_t *f, double max, double *w, double *h) {
    (void)g; (void)cr; (void)t; (void)f; (void)max;
    *w = *h = 0;
}
bool tr_update_launch_terminal(const char *v, const char *u, const char *s) { (void)v; (void)u; (void)s; t_installs++; return false; }
bool tr_update_format_command(const char *v, const char *u, const char *s, char *out, size_t cap) {
    (void)v; (void)u; (void)s;
    snprintf(out, cap, "%s", t_update_command ? "install" : "");
    return t_update_command;
}

bool tr_tailscale_is_installed(void) { return true; }
void tr_ts_status_free(tr_ts_status_t *st) { free(st->peers); memset(st, 0, sizeof(*st)); }
bool tr_ts_status_copy(tr_ts_status_t *out, const tr_ts_status_t *src) {
    assert(src->peer_count == 0); /* the tailnet of the tests has no other computers */
    tr_ts_status_free(out);
    *out = *src;
    return true;
}
int tr_tailscale_query(tr_ts_status_t *out, uint16_t port) {
    (void)port;
    tr_ts_status_free(out);
    out->available = out->running = true;
    snprintf(out->hostname, sizeof(out->hostname), "Linux box");
    snprintf(out->ipv4, sizeof(out->ipv4), "100.64.0.1");
    snprintf(out->url, sizeof(out->url), "https://%s", t_site);
    return 0;
}
int tr_tailscale_serve_start(uint16_t a, uint16_t b, char *err, size_t cap) { (void)a; (void)b; (void)err; (void)cap; return 0; }
int tr_tailscale_serve_stop(uint16_t port) { (void)port; t_serve_stops++; return t_serve_stop_result; }
bool tr_tailscale_serve_is_active(uint16_t port) {
    void (*const act)(void) = t_during_serve_check;
    (void)port;
    t_during_serve_check = NULL;
    if (act) act();
    return true;
}
bool tr_tailscale_peer_network_path(const tr_ts_status_t *st, const char *ip, char *out, size_t cap) { (void)st; (void)ip; (void)out; (void)cap; return false; }
bool tr_tailscale_format_peer_path(const tr_ts_peer_t *p, char *out, size_t cap) { (void)p; (void)out; (void)cap; return false; }
size_t tr_tailscale_local_ipv4s(char out[][64], size_t max) {
    if (max < 1) return 0;
    snprintf(out[0], 64, "192.168.1.20");
    return 1;
}
size_t tr_tailscale_resolve_peer_name(const char *a, const char *b, const char *c, char *out, size_t cap) { (void)a; (void)b; (void)c; return (size_t)snprintf(out, cap, "peer"); }
bool tr_tailscale_is_trusted_loopback_proxy(const char *ip, uint16_t a, uint16_t b) { (void)ip; (void)a; (void)b; return true; }

/* ---- Clock, random bytes and a fast password hash ---- */

static uint64_t now(void) { return atomic_load(&t_now); }

static bool random_bytes(uint8_t *out, size_t n) { return t_random ? t_random(out, n) : tr_login_random(out, n); }

bool t_hash(const char *password, size_t n, const uint8_t *salt, uint32_t rounds, uint8_t *out) {
    static atomic_int running;
    uint8_t all[1200];
    (void)rounds;
    const int here = atomic_fetch_add(&running, 1) + 1;
    atomic_fetch_add(&t_hashes, 1);
    if (here > atomic_load(&t_most_hashes_at_once)) atomic_store(&t_most_hashes_at_once, here);
    if (atomic_load(&t_hash_ms) > 0) usleep((useconds_t)atomic_load(&t_hash_ms) * 1000);
    assert(n + LOGIN_SALT_LEN <= sizeof(all));
    memcpy(all, salt, LOGIN_SALT_LEN);
    memcpy(all + LOGIN_SALT_LEN, password, n);
    const bool ok = login_sha256(all, n + LOGIN_SALT_LEN, out);
    atomic_fetch_sub(&running, 1);
    return ok;
}

/* ---- Folder and host ---- */

const char *t_path(const char *name) {
    static _Thread_local char path[2][256];
    static _Thread_local int turn;
    turn ^= 1;
    snprintf(path[turn], sizeof(path[turn]), "%s/%s", t_folder, name);
    return path[turn];
}

void t_new_folder(void) {
    snprintf(t_folder, sizeof(t_folder), "/tmp/tr-login-XXXXXX");
    assert(mkdtemp(t_folder));
    assert(setenv("TAILREMOTE_SETTINGS_PATH", t_path("settings.json"), 1) == 0);
    assert(mkdir(t_path("web"), 0700) == 0);
    FILE *f = fopen(t_path("web/index.html"), "w");
    assert(f && fputs("<!doctype html><script src=\"app.js\"></script>", f) >= 0 && fclose(f) == 0);
}

static void remove_all(const char *folder) {
    DIR *dir = opendir(folder);
    struct dirent *entry;
    while (dir && (entry = readdir(dir))) {
        char path[512];
        struct stat st;
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) continue;
        snprintf(path, sizeof(path), "%s/%s", folder, entry->d_name);
        if (lstat(path, &st) == 0 && S_ISDIR(st.st_mode)) remove_all(path);
        else (void)unlink(path);
    }
    if (dir) closedir(dir);
    (void)rmdir(folder);
}

void t_remove_folder(void) {
    assert(strncmp(t_folder, "/tmp/tr-login-", 14) == 0);
    remove_all(t_folder);
}

void t_start(bool direct_mode) {
    const tr_login_hooks_t hooks = { now, random_bytes, t_hash };
    static char web[128];
    tr_host_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(web, sizeof(web), "%s", t_path("web"));
    cfg.web_dir = web;
    cfg.no_serve = !t_serve;
    cfg.direct_mode = direct_mode;
    if (direct_mode) cfg.direct_token = "A3K9M7";
    t_host = tr_host_create(&cfg);
    assert(t_host);
    t_host->cfg.port = 0;
    t_host->direct_want_enabled = false;
    t_host->login = tr_login_open(t_folder, &hooks);
    assert(t_host->login);
    assert(tr_host_start(t_host) == 0);
    if (!direct_mode) {
        t_host->direct_http = tr_host_start_direct_listener(t_host, 0);
        assert(t_host->direct_http);
        t_host->direct_port = tailhttp_port(t_host->direct_http);
    }
}

void t_stop(void) {
    tr_host_destroy(t_host);
    t_host = NULL;
}

/* ---- Requests ---- */

reply_t t_call(login_from_t from, const char *method, const char *path, const char *cookie, const char *body) {
    reply_t r;
    memset(&r, 0, sizeof(r));
    const uint16_t port = tailhttp_port(from == DIRECT && t_host->direct_http ? t_host->direct_http : t_host->http);
    char head[4096], authority[160], origin[200];
    if (from == TAILSCALE) snprintf(authority, sizeof(authority), "%s", t_site);
    else snprintf(authority, sizeof(authority), "127.0.0.1:%u", (unsigned)port);
    snprintf(origin, sizeof(origin), "%s%s", from == TAILSCALE ? "https://" : "http://", authority);
    if (t_origin) snprintf(origin, sizeof(origin), "%s", t_origin);
    int n = snprintf(head, sizeof(head),
                     "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nContent-Length: %zu\r\n"
                     "User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Version/18.0 Safari/604.1\r\n",
                     method, path, authority, body ? strlen(body) : 0);
    if (origin[0]) n += snprintf(head + n, sizeof(head) - (size_t)n, "Origin: %s\r\n", origin);
    if (from != COMPUTER) n += snprintf(head + n, sizeof(head) - (size_t)n, "X-Forwarded-For: 100.64.9.9, %s\r\n", t_address);
    if (from == COMPUTER) n += snprintf(head + n, sizeof(head) - (size_t)n, "%s: %s\r\n", TR_LOCAL_KEY_HEADER, t_key ? t_key : t_host->local_key);
    if (cookie) n += snprintf(head + n, sizeof(head) - (size_t)n, "Cookie: %s\r\n", cookie);
    n += snprintf(head + n, sizeof(head) - (size_t)n, "%s\r\n", t_extra ? t_extra : "");
    assert(n > 0 && (size_t)n < sizeof(head));

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr;
    assert(fd >= 0);
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    if (from == DIRECT && strncmp(t_address, "127.", 4) == 0) {
        /* Another computer on the local network. */
        assert(inet_pton(AF_INET, t_address, &addr.sin_addr) == 1);
        assert(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    }
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(send(fd, head, (size_t)n, MSG_NOSIGNAL) == n);
    if (body && t_before_body) {
        void (*const act)(void) = t_before_body;
        t_before_body = NULL;
        usleep(100000);
        act();
    }
    for (size_t off = 0, len = body ? strlen(body) : 0; off < len;) {
        ssize_t w = send(fd, body + off, len - off, MSG_NOSIGNAL);
        if (w <= 0) break;
        off += (size_t)w;
    }
    char *all = (char *)calloc(1, 65536);
    size_t total = 0;
    ssize_t got;
    assert(all);
    while (total < 65535 && (got = recv(fd, all + total, 65535 - total, 0)) > 0) total += (size_t)got;
    close(fd);
    char *end = strstr(all, "\r\n\r\n"), *sp = strchr(all, ' ');
    assert(end && sp);
    r.status = atoi(sp + 1);
    assert((size_t)(end - all) < sizeof(r.head) && strlen(end + 4) < sizeof(r.body));
    snprintf(r.head, sizeof(r.head), "%.*s", (int)(end + 2 - all), all);
    snprintf(r.body, sizeof(r.body), "%s", end + 4);
    free(all);
    const char *set = strstr(r.head, "Set-Cookie: ");
    if (set) {
        assert(!strstr(set + 1, "Set-Cookie: ")); /* never two in one reply */
        set += 12;
        snprintf(r.cookie, sizeof(r.cookie), "%.*s", (int)strcspn(set, ";"), set);
    }
    return r;
}

bool t_has(const reply_t *r, const char *text) { return strstr(r->body, text) != NULL; }

const char *t_field(const char *text, const char *key) {
    static _Thread_local char out[4][256];
    static _Thread_local int turn;
    char want[64];
    turn = (turn + 1) % 4;
    snprintf(want, sizeof(want), "\"%s\":\"", key);
    const char *at = strstr(text, want);
    if (!at) return "";
    at += strlen(want);
    snprintf(out[turn], sizeof(out[turn]), "%.*s", (int)strcspn(at, "\""), at);
    return out[turn];
}

void t_set_password(const char *action, const char *password) {
    uint8_t salt[LOGIN_SALT_LEN], hash[LOGIN_HASH_LEN];
    char salt_text[32], hash_text[48], body[256];
    assert(tr_login_random(salt, sizeof(salt)) && t_hash(password, strlen(password), salt, LOGIN_ROUNDS, hash));
    tr_base64url_encode(salt, sizeof(salt), salt_text);
    tr_base64url_encode(hash, sizeof(hash), hash_text);
    snprintf(body, sizeof(body), "{\"action\":\"%s\",\"salt\":\"%s\",\"rounds\":%d,\"hash\":\"%s\"}",
             action, salt_text, LOGIN_ROUNDS, hash_text);
    if (t_host->cfg.direct_mode) {
        char code[LOGIN_CODE_SIZE], error[TR_LOGIN_ERROR_SIZE];
        tr_jb_t jb;
        tr_jb_init(&jb, 64);
        tr_jv_t *json = tr_json_parse(body, strlen(body));
        tr_jb_obj_begin(&jb);
        assert(tr_login_perform(t_host->login, json, &jb, code, error) == 200);
        tr_jb_free(&jb);
        tr_json_free(json);
        return;
    }
    const reply_t r = t_call(COMPUTER, "POST", "/api/login", NULL, body);
    assert(r.status == 200 && t_has(&r, "\"login\":\"on\"") && t_has(&r, "\"passwordSet\":true"));
}

reply_t t_post_password(login_from_t from, const char *typed) {
    char body[1400];
    snprintf(body, sizeof(body), "{\"token\":\"%s\"}", typed);
    return t_call(from, "POST", "/api/auth", NULL, body);
}

const char *t_sign_in(login_from_t from, char out[128]) {
    const reply_t r = t_post_password(from, PASSWORD);
    assert(r.status == 200 && strcmp(r.body, "{\"ok\":true}") == 0 && r.cookie[0]);
    snprintf(out, 128, "%s", r.cookie);
    return out;
}

static FILE *g_heard;
static int g_out, g_err;

void t_listen(void) {
    fflush(stdout);
    fflush(stderr);
    g_heard = tmpfile();
    g_out = dup(1);
    g_err = dup(2);
    assert(g_heard && g_out >= 0 && g_err >= 0);
    assert(dup2(fileno(g_heard), 1) == 1 && dup2(fileno(g_heard), 2) == 2);
}

bool t_wait_to_hear(const char *text) {
    char out[8192];
    for (int i = 0; i < 200; ++i) {
        fflush(stdout);
        fflush(stderr);
        const ssize_t n = pread(fileno(g_heard), out, sizeof(out) - 1, 0);
        assert(n >= 0);
        out[n] = '\0';
        const char *at = strstr(out, text);
        if (at && strchr(at, '\n')) return true;
        usleep(50000);
    }
    return false;
}

const char *t_heard(void) {
    static char out[8192];
    fflush(stdout);
    fflush(stderr);
    assert(dup2(g_out, 1) == 1 && dup2(g_err, 2) == 2);
    close(g_out);
    close(g_err);
    rewind(g_heard);
    out[fread(out, 1, sizeof(out) - 1, g_heard)] = '\0';
    fclose(g_heard);
    return out;
}

char *t_read_file(const char *path, size_t *n) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    size_t cap = 1 << 20;
    char *out = (char *)malloc(cap);
    assert(out);
    *n = fread(out, 1, cap - 1, f);
    out[*n] = '\0';
    fclose(f);
    return out;
}
