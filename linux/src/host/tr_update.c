#include "tr_update.h"
#include "tr_json.h"
#include "tr_proc.h"
#include "update_core.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum { UPDATE_SCOPE_ARGS = 6 };

bool tr_update_semver_is_newer(const char *remote, const char *local) {
    return update_version_newer(remote, local);
}

bool tr_update_is_safe_url(const char *url) {
    if (!url) return false;
    size_t prefix = 0;
    if (strncmp(url, "https://", 8) == 0) {
        prefix = 8;
    } else if (strncmp(url, "http://", 7) == 0) {
        prefix = 7;
    } else {
        return false;
    }
    size_t len = strlen(url);
    if (len <= prefix || len >= 312) return false;
    for (size_t i = prefix; i < len; ++i) {
        unsigned char c = (unsigned char)url[i];
        if (c <= 0x20 || c >= 0x7F) return false;
        switch (c) {
        case '\'': case '"': case '`': case '$': case ';': case '|':
        case '&':  case '<': case '>': case '(': case ')': case '\\':
        case '{':  case '}': case '*': case '[': case ']':
            return false;
        default:
            break;
        }
    }
    return true;
}

static bool normalize_sha256_hex(const char *raw, char out[65]) {
    if (!raw || !out) return false;
    size_t len = strlen(raw);
    if (len != 64) return false;
    for (size_t i = 0; i < 64; ++i) {
        unsigned char c = (unsigned char)raw[i];
        if (!isxdigit(c)) return false;
        out[i] = (char)tolower(c);
    }
    out[64] = '\0';
    return true;
}

static bool is_trusted_pkg_url(const char *url) {
    /* The address becomes a part of a shell command, so it has to pass both checks. */
    return tr_update_is_safe_url(url) && update_file_url_ok(url, update_files_url());
}

static bool is_deb_platform(const char *platform_key) {
    return platform_key &&
           (strcmp(platform_key, "linux-deb-amd64") == 0 ||
            strcmp(platform_key, "linux-deb-arm64") == 0);
}

static bool is_arch_platform(const char *platform_key) {
    return platform_key && strcmp(platform_key, "linux-arch-x86_64") == 0;
}

static bool is_supported_platform(const char *platform_key) {
    return is_deb_platform(platform_key) || is_arch_platform(platform_key);
}

const char *tr_update_platform_key_at(const char *root_dir) {
    const char *prefix = (root_dir && root_dir[0]) ? root_dir : "";
    char dpkg_path[512];
    char pacman_path[512];
    int dn = snprintf(dpkg_path, sizeof(dpkg_path), "%s/var/lib/dpkg/status", prefix);
    int pn = snprintf(pacman_path, sizeof(pacman_path), "%s/var/lib/pacman/local", prefix);
    if (dn <= 0 || (size_t)dn >= sizeof(dpkg_path) ||
        pn <= 0 || (size_t)pn >= sizeof(pacman_path)) {
        return NULL;
    }

    bool has_dpkg = (access(dpkg_path, R_OK) == 0);
    bool has_pacman = (access(pacman_path, F_OK) == 0);
    if (has_dpkg && !has_pacman) {
#if defined(__aarch64__) || defined(__arm64__)
        return "linux-deb-arm64";
#elif defined(__x86_64__) || defined(__amd64__)
        return "linux-deb-amd64";
#else
        return NULL;
#endif
    }
    if (has_pacman) {
#if defined(__x86_64__) || defined(__amd64__)
        return "linux-arch-x86_64";
#else
        return NULL;
#endif
    }
    return NULL;
}

const char *tr_update_platform_key(void) {
    return tr_update_platform_key_at(NULL);
}

static bool has_lang(const char *norm, const char *code) {
    size_t n = strlen(code);
    return strncmp(norm, code, n) == 0 && (norm[n] == '\0' || norm[n] == '-');
}

static bool has_subtag(const char *norm, const char *tag) {
    size_t n = strlen(tag);
    const char *p = norm;
    while ((p = strchr(p, '-')) != NULL) {
        p++;
        if (strncmp(p, tag, n) == 0 && (p[n] == '\0' || p[n] == '-')) return true;
    }
    return false;
}

static const char *detect_notes_locale(void) {
    static const char *const k_vars[] = { "LC_ALL", "LC_MESSAGES", "LANG" };
    for (size_t i = 0; i < sizeof(k_vars) / sizeof(k_vars[0]); ++i) {
        const char *raw = getenv(k_vars[i]);
        if (!raw || !raw[0]) continue;

        char norm[32];
        size_t len = 0;
        for (const char *p = raw; *p && *p != '.' && *p != '@' && len + 1 < sizeof(norm); ++p) {
            unsigned char c = (unsigned char)*p;
            norm[len++] = (c == '_') ? '-' : (char)tolower(c);
        }
        norm[len] = '\0';
        if (len == 0 || strcmp(norm, "c") == 0 || strcmp(norm, "posix") == 0) continue;

        if (has_lang(norm, "zh")) {
            if (has_subtag(norm, "tw") || has_subtag(norm, "hk") ||
                has_subtag(norm, "mo") || has_subtag(norm, "hant")) {
                return "zh-Hant";
            }
            return "zh-Hans";
        }
        if (has_lang(norm, "ja")) return "ja";
        if (has_lang(norm, "ko")) return "ko";
        if (has_lang(norm, "de")) return "de";
        if (has_lang(norm, "fr")) return "fr";
        if (has_lang(norm, "es")) return "es";
        if (has_lang(norm, "pt")) return "pt";
        return "en";
    }
    return "en";
}

/* A text of the list, or NULL. A text with a zero byte inside counts as missing: a C text ends
 * there, so the checks would not see what follows it. */
static const char *whole_text(const tr_jv_t *v) {
    const char *text = tr_jv_str(v, NULL);
    return text && strlen(text) == tr_jv_len(v) ? text : NULL;
}

/* Whether every address of the entry is a file of our releases. A file is part of a shell command later,
 * and an offer that cannot be installed would only confuse. */
static bool all_files_are_ours(const tr_jv_t *platform) {
    const tr_jv_t *url = tr_jv_get(platform, "url"), *urls = tr_jv_get(platform, "urls");
    if (url && !is_trusted_pkg_url(whole_text(url))) return false;
    const size_t count = tr_jv_is_arr(urls) ? tr_jv_len(urls) : 0;
    for (size_t i = 0; i < count; ++i) {
        if (!is_trusted_pkg_url(whole_text(tr_jv_at(urls, i)))) return false;
    }
    return true;
}

static const char *select_localized_notes(const tr_jv_t *root) {
    const tr_jv_t *i18n = tr_jv_get(root, "notesI18n");
    if (tr_jv_is_obj(i18n)) {
        const char *locale = detect_notes_locale();
        const char *localized = tr_jv_str(tr_jv_get(i18n, locale), NULL);
        if (localized && localized[0]) return localized;
        if (strcmp(locale, "en") != 0) {
            const char *en = tr_jv_str(tr_jv_get(i18n, "en"), NULL);
            if (en && en[0]) return en;
        }
    }
    const char *notes = tr_jv_str(tr_jv_get(root, "notes"), NULL);
    return (notes && notes[0]) ? notes : NULL;
}

bool tr_update_parse_manifest_for_platform(const char *json, size_t json_len,
                                           const char *current_version,
                                           const char *platform_key,
                                           tr_update_info_t *out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (current_version && current_version[0]) {
        snprintf(out->current, sizeof(out->current), "%s", current_version);
    }
    if (!json || json_len == 0) return false;

    tr_jv_t *root = tr_json_parse(json, json_len);
    if (!root || !tr_jv_is_obj(root)) {
        tr_json_free(root);
        return false;
    }

    const tr_jv_t *platforms = tr_jv_get(root, "platforms");
    const tr_jv_t *linux_plat = (tr_jv_is_obj(platforms) && is_supported_platform(platform_key))
                                    ? tr_jv_get(platforms, platform_key)
                                    : NULL;

    const char *raw_ver = NULL;
    if (tr_jv_is_obj(linux_plat)) {
        const char *pv = whole_text(tr_jv_get(linux_plat, "version"));
        if (pv && pv[0]) raw_ver = pv;
    }
    if (!raw_ver) {
        const char *tv = whole_text(tr_jv_get(root, "version"));
        if (tv && tv[0]) raw_ver = tv;
    }

    char norm_ver[UPDATE_VERSION_SIZE];
    if (!update_version_read(raw_ver, norm_ver)) {
        tr_json_free(root);
        return false;
    }

    snprintf(out->latest, sizeof(out->latest), "%s", norm_ver);
    out->available = current_version && tr_update_semver_is_newer(norm_ver, current_version);
    if (out->available && tr_jv_is_obj(linux_plat) && !all_files_are_ours(linux_plat)) {
        memset(out, 0, sizeof(*out));
        tr_json_free(root);
        return false;
    }

    const char *notes = select_localized_notes(root);
    if (notes) {
        snprintf(out->notes, sizeof(out->notes), "%s", notes);
    }

    const char *rel_url = whole_text(tr_jv_get(root, "releaseUrl"));
    if (rel_url && tr_update_is_safe_url(rel_url)) {
        snprintf(out->release_url, sizeof(out->release_url), "%s", rel_url);
    } else {
        snprintf(out->release_url, sizeof(out->release_url), "%s/tag/v%s", update_release_url(), norm_ver);
    }

    if (tr_jv_is_obj(linux_plat)) {
        const char *pkg = NULL;
        const tr_jv_t *urls = tr_jv_get(linux_plat, "urls");
        if (tr_jv_is_arr(urls) && tr_jv_len(urls) > 0) {
            pkg = whole_text(tr_jv_at(urls, 0));
        }
        if (!pkg || !pkg[0]) {
            pkg = whole_text(tr_jv_get(linux_plat, "url"));
        }
        if (pkg && tr_update_is_safe_url(pkg)) {
            snprintf(out->pkg_url, sizeof(out->pkg_url), "%s", pkg);
        }
        const char *sha = whole_text(tr_jv_get(linux_plat, "sha256"));
        if (sha) {
            (void)normalize_sha256_hex(sha, out->sha256);
        }
    }

    tr_json_free(root);
    return true;
}

bool tr_update_parse_manifest(const char *json, size_t json_len,
                              const char *current_version,
                              tr_update_info_t *out) {
    return tr_update_parse_manifest_for_platform(json, json_len, current_version,
                                                 tr_update_platform_key(), out);
}

bool tr_update_format_command_for_platform(const char *latest_version, const char *pkg_url,
                                           const char *sha256, const char *platform_key,
                                           char *out, size_t cap) {
    if (!out || cap == 0) return false;
    out[0] = '\0';

    if (!is_supported_platform(platform_key)) {
        return false;
    }

    char norm_ver[UPDATE_VERSION_SIZE];
    char sha_norm[65];
    if (!update_version_read(latest_version, norm_ver) || !is_trusted_pkg_url(pkg_url) ||
        !normalize_sha256_hex(sha256, sha_norm)) {
        return false;
    }

    /* Only a test build has a plain address, and then curl may use nothing else. */
    const char *proto = strncmp(update_files_url(), "http://", 7) == 0 ? "=http" : "=https";
    /* A lost connection often sends no error at all. So a minute of silence ends the download. */
    char fetch[768];
    int fn = snprintf(fetch, sizeof(fetch),
                      "curl --proto '%s' --proto-redir '%s' -fsSL --max-filesize 536870912 --max-time 1800 "
                      "--connect-timeout 30 --speed-limit 1 --speed-time 60 "
                      "-o \"$f\" '%s' && printf '%%s  %%s\\n' '%s' \"$f\" | sha256sum -c - && ",
                      proto, proto, pkg_url, sha_norm);
    if (fn <= 0 || (size_t)fn >= sizeof(fetch)) return false;

    /* The old host runs from memory until the restart. So the new program has to start once before
     * anything touches the service. If it cannot, the command ends and the old host stays. The package
     * manager has just reported a success, and the program may end without a word. So say it here. */
    static const char k_restart[] =
        "{ /usr/bin/tailremote --version >/dev/null || "
        "{ echo 'The new version does not start. The old one runs until the next restart. "
        "Install a working version before that.' >&2; exit 1; }; } && "
        "systemctl --user daemon-reload && "
        "(! systemctl --user is-enabled --quiet tailremote-host.service || "
        "systemctl --user reenable tailremote-host.service) && "
        "systemctl --user restart tailremote-host.service)";

    /* Until sudo has its password, every program of this account can change the file. So root makes its
     * own copy, checks that one and installs it. TMPDIR may be a folder of this account.
     * Ctrl-C and a closed window send a signal, and dash then skips the cleanup of EXIT. So the signals
     * clean up too. A closed window sends more than one, so the cleanup ignores the next ones. */
    const bool deb = is_deb_platform(platform_key);
    char file[UPDATE_VERSION_SIZE + 40];
    snprintf(file, sizeof(file), deb ? "tailremote-%s-%s.deb" : "tailremote-%s-1-%s.pkg.tar.zst", norm_ver,
             !deb ? "x86_64" : strcmp(platform_key, "linux-deb-arm64") == 0 ? "arm64" : "amd64");
#define CLEANUP "c() { trap \"\" HUP INT TERM; rm -rf \"$d\"; };"
    int n = snprintf(out, cap,
                     "d=$(mktemp -d) && (" CLEANUP " trap c EXIT; trap 'c; exit 1' HUP INT TERM; f=\"$d/%s\"; %s"
                     "sudo sh -c '" CLEANUP " d=$(TMPDIR=/tmp mktemp -d) && trap c EXIT && "
                     "trap \"c; exit 1\" HUP INT TERM && cp \"$1\" \"$d\" && f=\"$d/%s\" && echo \"%s  $f\" | sha256sum -c - && %s \"$f\"' sh \"$f\" && %s",
                     file, fetch, file, sha_norm, deb ? "apt-get install -y" : "pacman -U", k_restart);
#undef CLEANUP
    if (n > 0 && (size_t)n < cap) return true;
    out[0] = '\0'; /* nobody may run the first half of a command */
    return false;
}

bool tr_update_format_command(const char *latest_version, const char *pkg_url,
                              const char *sha256, char *out, size_t cap) {
    return tr_update_format_command_for_platform(latest_version, pkg_url, sha256,
                                                 tr_update_platform_key(), out, cap);
}

bool tr_update_build_terminal_argv(const char *term, const char *cmd, const char *script,
                                   const char *argv_out[8]) {
    if (!term || !term[0] || !cmd || !cmd[0] || !script || !script[0] || !argv_out) {
        return false;
    }
    int argc = 0;
    if (strcmp(term, "omarchy-launch-floating-terminal-with-presentation") == 0) {
        argv_out[argc++] = term;
        argv_out[argc++] = cmd;
        argv_out[argc] = NULL;
        return true;
    }
    if (strcmp(term, "xdg-terminal-exec") == 0 || strcmp(term, "foot") == 0) {
        argv_out[argc++] = term;
    } else if (strcmp(term, "ghostty") == 0 || strcmp(term, "alacritty") == 0 ||
               strcmp(term, "konsole") == 0 || strcmp(term, "xterm") == 0) {
        argv_out[argc++] = term;
        argv_out[argc++] = "-e";
    } else if (strcmp(term, "kitty") == 0 || strcmp(term, "gnome-terminal") == 0) {
        argv_out[argc++] = term;
        argv_out[argc++] = "--";
    } else if (strcmp(term, "wezterm") == 0) {
        argv_out[argc++] = term;
        argv_out[argc++] = "start";
        argv_out[argc++] = "--";
    } else if (strcmp(term, "xfce4-terminal") == 0) {
        argv_out[argc++] = term;
        argv_out[argc++] = "-x";
    } else {
        return false;
    }
    argv_out[argc++] = "bash";
    argv_out[argc++] = "-c";
    argv_out[argc++] = script;
    argv_out[argc] = NULL;
    return true;
}

/* systemd ends every process of the host service when the service stops, restarts or crashes. A
 * terminal that the host opens belongs to the service, and the package manager in it would end half
 * way. So the terminal gets a scope of its own. Writes the start of that command to `argv` and returns
 * its length, or 0 if this computer cannot make a scope. */
static size_t own_scope_argv(const char *argv[UPDATE_SCOPE_ARGS + 2]) {
    if (!tr_proc_find_in_path("systemd-run")) return 0;
    /* The script has variables for the shell only. Before version 254, systemd-run never replaced
     * them, and does not know the option that forbids it. */
    static const char *const k_options[] = { "--expand-environment=no", NULL };
    for (size_t i = 0; i < sizeof(k_options) / sizeof(k_options[0]); ++i) {
        size_t n = 0;
        argv[n++] = "systemd-run";
        argv[n++] = "--user";
        argv[n++] = "--scope";
        argv[n++] = "--quiet";
        if (k_options[i]) argv[n++] = k_options[i];
        argv[n++] = "--";
        argv[n] = "true";
        argv[n + 1] = NULL;
        int rc = -1;
        if (tr_proc_capture(argv, 3000, 4096, true, NULL, NULL, &rc) != 0) return 0;
        if (rc == 0) return n;
    }
    return 0;
}

bool tr_update_launch_terminal_for_platform(const char *latest_version, const char *pkg_url,
                                            const char *sha256, const char *platform_key) {
    char cmd[TR_UPDATE_COMMAND_SIZE];
    if (!tr_update_format_command_for_platform(latest_version, pkg_url, sha256, platform_key,
                                               cmd, sizeof(cmd))) {
        return false;
    }
    char script[TR_UPDATE_COMMAND_SIZE + 128];
    int sn = snprintf(script, sizeof(script),
                      "%s || { echo ''; read -rp 'Press Enter to close...'; }",
                      cmd);
    if (sn <= 0 || (size_t)sn >= sizeof(script)) return false;

    static const char *const k_terms[] = {
        "omarchy-launch-floating-terminal-with-presentation",
        "xdg-terminal-exec",
        "ghostty",
        "alacritty",
        "kitty",
        "foot",
        "wezterm",
        "gnome-terminal",
        "konsole",
        "xfce4-terminal",
        "xterm",
        NULL
    };
    const char *argv[UPDATE_SCOPE_ARGS + 8];
    const size_t scope = own_scope_argv(argv);
    for (size_t i = 0; k_terms[i]; ++i) {
        if (!tr_proc_find_in_path(k_terms[i])) continue;
        if (!tr_update_build_terminal_argv(k_terms[i], cmd, script, argv + scope)) continue;
        /* Making the scope takes a part of the time in which a terminal can fail. */
        if (tr_proc_spawn_detached_check(argv, NULL, scope ? 500 : 250) == 0) {
            return true;
        }
    }
    return false;
}

bool tr_update_launch_terminal(const char *latest_version, const char *pkg_url,
                               const char *sha256) {
    return tr_update_launch_terminal_for_platform(latest_version, pkg_url, sha256,
                                                  tr_update_platform_key());
}

bool tr_update_fetch(const char *current_version, const atomic_bool *stop_flag,
                     tr_update_info_t *out) {
    /* Without a readable version of its own, a host would call every list "up to date". */
    char own[UPDATE_VERSION_SIZE];
    if (!out || !update_version_read(current_version, own)) return false;
    if (stop_flag && atomic_load(stop_flag)) return false;

    const char *url = getenv("TAILREMOTE_UPDATE_URL");
    if (!url || !url[0]) {
        url = update_list_url();
    }
    if (!tr_update_is_safe_url(url)) return false;

    char ua[96];
    snprintf(ua, sizeof(ua), "TailRemote-Updater/%s", current_version);

    const char *argv[] = {
        "curl",
        "-fsSL",
        "--max-time", "8",
        "--connect-timeout", "5",
        "-H", "Accept: application/json",
        "-H", "Cache-Control: no-cache",
        "-A", ua,
        "--", url,
        NULL
    };

    char *body = NULL;
    size_t body_len = 0;
    int exit_code = -1;
    if (tr_proc_capture_cancellable(argv, 10000, 256 * 1024, false, stop_flag,
                                    &body, &body_len, &exit_code) != 0) {
        free(body);
        return false;
    }
    if (exit_code != 0 || !body || body_len == 0) {
        free(body);
        return false;
    }

    /* Nobody reads a list that we did not sign, wherever it came from. */
    size_t list_len = 0;
    const char *list = update_list_open(body, body_len, update_keys(), &list_len);
    bool ok = list && tr_update_parse_manifest(list, list_len, current_version, out);
    free(body);
    return ok;
}

bool tr_update_refresh_if_stale(const char *current_version, const atomic_bool *stop_flag,
                                 tr_update_info_t *cached, uint64_t *last_checked_ms,
                                 uint64_t now_ms, uint64_t min_interval_ms) {
    if (*last_checked_ms && now_ms - *last_checked_ms < min_interval_ms) return true;
    *last_checked_ms = now_ms;
    tr_update_info_t latest;
    if (!tr_update_fetch(current_version, stop_flag, &latest)) return false;
    *cached = latest;
    return true;
}
