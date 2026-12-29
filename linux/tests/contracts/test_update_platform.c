#include "host/tr_update.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int g_plat_checks = 0;
static const char k_good_sha[] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static char g_arch_url[320]; /* a file below the release address of this build */

#define PCHECK(cond)                                                                     \
    do {                                                                                 \
        ++g_plat_checks;                                                                 \
        if (!(cond)) {                                                                   \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);              \
            exit(1);                                                                     \
        }                                                                                \
    } while (0)

static void mkdir_p_two(const char *root, const char *sub) {
    char p[512];
    snprintf(p, sizeof(p), "%s/var", root);
    (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/var/lib", root);
    (void)mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/var/lib/%s", root, sub);
    (void)mkdir(p, 0755);
}

static void write_file_mode(const char *path, const char *content, mode_t mode) {
    FILE *f = fopen(path, "w");
    PCHECK(f != NULL);
    PCHECK(fputs(content, f) >= 0);
    PCHECK(fclose(f) == 0);
    PCHECK(chmod(path, mode) == 0);
}

static void test_platform_key_roots(void) {
    char root[] = "/tmp/tr-plat-root-XXXXXX";
    PCHECK(mkdtemp(root) != NULL);

    /* Empty root (Fedora / Alpine / openSUSE): unsupported -> NULL */
    PCHECK(tr_update_platform_key_at(root) == NULL);

    /* Debian/Ubuntu dpkg status only */
    mkdir_p_two(root, "dpkg");
    char dpkg_status[512];
    snprintf(dpkg_status, sizeof(dpkg_status), "%s/var/lib/dpkg/status", root);
    write_file_mode(dpkg_status, "Package: base-files\n", 0644);
    const char *deb_key = tr_update_platform_key_at(root);
#if defined(__aarch64__) || defined(__arm64__)
    PCHECK(deb_key && strcmp(deb_key, "linux-deb-arm64") == 0);
#elif defined(__x86_64__) || defined(__amd64__)
    PCHECK(deb_key && strcmp(deb_key, "linux-deb-amd64") == 0);
#else
    PCHECK(deb_key == NULL);
#endif

    /* Both dpkg and pacman present: Arch takes precedence on x86_64, else NULL */
    mkdir_p_two(root, "pacman");
    char pacman_local[512];
    snprintf(pacman_local, sizeof(pacman_local), "%s/var/lib/pacman/local", root);
    PCHECK(mkdir(pacman_local, 0755) == 0);
    const char *both_key = tr_update_platform_key_at(root);
#if defined(__x86_64__) || defined(__amd64__)
    PCHECK(both_key && strcmp(both_key, "linux-arch-x86_64") == 0);
#else
    PCHECK(both_key == NULL);
#endif

    /* Pacman only */
    PCHECK(unlink(dpkg_status) == 0);
    const char *arch_key = tr_update_platform_key_at(root);
#if defined(__x86_64__) || defined(__amd64__)
    PCHECK(arch_key && strcmp(arch_key, "linux-arch-x86_64") == 0);
#else
    PCHECK(arch_key == NULL);
#endif

    /* Cleanup */
    char p[512];
    (void)rmdir(pacman_local);
    snprintf(p, sizeof(p), "%s/var/lib/pacman", root);
    (void)rmdir(p);
    snprintf(p, sizeof(p), "%s/var/lib/dpkg", root);
    (void)rmdir(p);
    snprintf(p, sizeof(p), "%s/var/lib", root);
    (void)rmdir(p);
    snprintf(p, sizeof(p), "%s/var", root);
    (void)rmdir(p);
    (void)rmdir(root);
}

static void test_unsupported_manifest_and_commands(void) {
    static const char *const k_unsupported[] = {
        NULL, "", "linux-rpm-x86_64", "linux-apk-x86_64", "linux-arch-aarch64", "linux-unknown"
    };
    const char *manifest =
        "{"
        "  \"version\": \"2.5.0\","
        "  \"notes\": \"Release notes preserved\","
        "  \"releaseUrl\": \"https://github.com/vietairs/tailremote-login/releases/tag/v2.5.0\","
        "  \"platforms\": {"
        "    \"linux-arch-x86_64\": {\"version\": \"2.5.0\", \"urls\": [\"https://github.com/vietairs/tailremote-login/releases/download/v2.5.0/tailremote-2.5.0-1-x86_64.pkg.tar.zst\"], \"sha256\": \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"},"
        "    \"linux-rpm-x86_64\": {\"version\": \"2.5.9\", \"urls\": [\"https://github.com/vietairs/tailremote-login/releases/download/v2.5.9/tailremote.rpm\"], \"sha256\": \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}"
        "  }"
        "}";

    for (size_t i = 0; i < sizeof(k_unsupported) / sizeof(k_unsupported[0]); ++i) {
        tr_update_info_t info;
        PCHECK(tr_update_parse_manifest_for_platform(manifest, strlen(manifest), "2.4.0",
                                                     k_unsupported[i], &info));
        PCHECK(info.available == true);
        PCHECK(strcmp(info.latest, "2.5.0") == 0);
        PCHECK(strcmp(info.notes, "Release notes preserved") == 0);
        PCHECK(strcmp(info.release_url,
                      "https://github.com/vietairs/tailremote-login/releases/tag/v2.5.0") == 0);
        PCHECK(info.pkg_url[0] == '\0');
        PCHECK(info.sha256[0] == '\0');

        char cmd[TR_UPDATE_COMMAND_SIZE];
        memset(cmd, 'X', sizeof(cmd));
        PCHECK(!tr_update_format_command_for_platform("2.5.0", NULL, NULL,
                                                      k_unsupported[i], cmd, sizeof(cmd)));
        PCHECK(cmd[0] == '\0');
        PCHECK(!tr_update_format_command_for_platform("2.5.0", g_arch_url, k_good_sha,
                                                      k_unsupported[i], cmd, sizeof(cmd)));
        PCHECK(cmd[0] == '\0');
    }
}

static void test_unsupported_terminal_launch_refused(void) {
    char tmpdir[] = "/tmp/tr-plat-term-XXXXXX";
    PCHECK(mkdtemp(tmpdir) != NULL);

    char foot_path[320], marker_path[320], script[512];
    snprintf(foot_path, sizeof(foot_path), "%s/foot", tmpdir);
    snprintf(marker_path, sizeof(marker_path), "%s/spawned", tmpdir);
    snprintf(script, sizeof(script), "#!/bin/sh\nprintf '%%s\\n' \"$*\" > '%s'\nexit 0\n", marker_path);
    write_file_mode(foot_path, script, 0755);

    const char *orig_path = getenv("PATH");
    char *saved_path = orig_path ? strdup(orig_path) : NULL;
    PCHECK(setenv("PATH", tmpdir, 1) == 0);

    PCHECK(!tr_update_launch_terminal_for_platform("2.5.0", g_arch_url, k_good_sha, NULL));
    PCHECK(!tr_update_launch_terminal_for_platform("2.5.0", g_arch_url, k_good_sha, ""));
    PCHECK(!tr_update_launch_terminal_for_platform("2.5.0", g_arch_url, k_good_sha, "linux-rpm-x86_64"));
    PCHECK(!tr_update_launch_terminal_for_platform("2.5.0", g_arch_url, k_good_sha, "linux-apk-x86_64"));
    /* A supported computer, but no accepted address or no SHA-256 */
    PCHECK(!tr_update_launch_terminal_for_platform("2.5.0", NULL, k_good_sha, "linux-arch-x86_64"));
    PCHECK(!tr_update_launch_terminal_for_platform(
        "2.5.0", "https://github.com/LewisOrton/tailremote/releases/download/v2.5.0/a.zst", k_good_sha, "linux-arch-x86_64"));
    PCHECK(!tr_update_launch_terminal_for_platform("2.5.0", g_arch_url, NULL, "linux-arch-x86_64"));
    PCHECK(access(marker_path, F_OK) != 0);

    if (saved_path) {
        PCHECK(setenv("PATH", saved_path, 1) == 0);
        free(saved_path);
    } else {
        unsetenv("PATH");
    }
    (void)unlink(marker_path);
    (void)unlink(foot_path);
    (void)rmdir(tmpdir);
}

static void test_terminal_launch_fallthrough(const char *files) {
    char tmpdir[] = "/tmp/tr-update-term-XXXXXX";
    PCHECK(mkdtemp(tmpdir) != NULL);

    char xdg_path[256], ghostty_path[256], foot_path[256], marker_path[256];
    snprintf(xdg_path, sizeof(xdg_path), "%s/xdg-terminal-exec", tmpdir);
    snprintf(ghostty_path, sizeof(ghostty_path), "%s/ghostty", tmpdir);
    snprintf(foot_path, sizeof(foot_path), "%s/foot", tmpdir);
    snprintf(marker_path, sizeof(marker_path), "%s/launched", tmpdir);

    write_file_mode(xdg_path, "#!/bin/sh\nexit 1\n", 0755);
    write_file_mode(ghostty_path, "#!/bin/sh\nexit 1\n", 0755);

    const char *orig_path = getenv("PATH");
    char *saved_path = orig_path ? strdup(orig_path) : NULL;
    PCHECK(setenv("PATH", tmpdir, 1) == 0);

    PCHECK(!tr_update_launch_terminal_for_platform("2.5.0", g_arch_url, k_good_sha, "linux-arch-x86_64"));

    char foot_script[384];
    snprintf(foot_script, sizeof(foot_script), "#!/bin/sh\n: > '%s'\nexit 0\n", marker_path);
    write_file_mode(foot_path, foot_script, 0755);
    PCHECK(tr_update_launch_terminal_for_platform("2.5.0", g_arch_url, k_good_sha, "linux-arch-x86_64"));
    bool launched = false;
    struct timespec nap = { 0, 10 * 1000 * 1000L };
    for (int i = 0; i < 100; ++i) {
        if (access(marker_path, F_OK) == 0) {
            launched = true;
            break;
        }
        nanosleep(&nap, NULL);
    }
    PCHECK(launched);

    /* The longest address and the longest version still fit into the command and its script. */
    char longest_url[312], longest_version[64], cmd[TR_UPDATE_COMMAND_SIZE];
    memset(longest_url, 'a', sizeof(longest_url));
    memcpy(longest_url, files, strlen(files));
    longest_url[sizeof(longest_url) - 1] = '\0';
    memset(longest_version, 'a', sizeof(longest_version));
    memcpy(longest_version, "2.5.1-", 6);
    longest_version[sizeof(longest_version) - 1] = '\0';
    static const char *const k_platforms[] = { "linux-arch-x86_64", "linux-deb-amd64", "linux-deb-arm64" };
    for (size_t i = 0; i < sizeof(k_platforms) / sizeof(k_platforms[0]); ++i) {
        PCHECK(tr_update_format_command_for_platform(longest_version, longest_url, k_good_sha, k_platforms[i],
                                                     cmd, sizeof(cmd)));
        PCHECK(strstr(cmd, longest_url) && strstr(cmd, longest_version));
        PCHECK(strcmp(cmd + strlen(cmd) - 9, ".service)") == 0);
        PCHECK(tr_update_launch_terminal_for_platform(longest_version, longest_url, k_good_sha, k_platforms[i]));
    }

    if (saved_path) {
        PCHECK(setenv("PATH", saved_path, 1) == 0);
        free(saved_path);
    } else {
        unsetenv("PATH");
    }
    (void)unlink(marker_path);
    (void)unlink(foot_path);
    (void)unlink(ghostty_path);
    (void)unlink(xdg_path);
    (void)rmdir(tmpdir);
}

static void read_text(const char *path, char *out, size_t cap) {
    FILE *f = fopen(path, "r");
    size_t got = f ? fread(out, 1, cap - 1, f) : 0;
    out[got] = '\0';
    if (f) (void)fclose(f);
}

/* Opens the terminal, a stand-in that writes down how it was started. `launched` gets its text, and
 * `calls` the calls of systemd-run. */
static void launch_and_read(const char *dir, char *launched, size_t launched_cap, char *calls, size_t calls_cap) {
    char path[320];
    PCHECK(tr_update_launch_terminal_for_platform("2.5.0", g_arch_url, k_good_sha, "linux-arch-x86_64"));
    snprintf(path, sizeof(path), "%s/launched", dir);
    struct timespec nap = { 0, 10 * 1000 * 1000L };
    launched[0] = '\0';
    for (int i = 0; i < 300 && !strchr(launched, '\n'); ++i) {
        read_text(path, launched, launched_cap);
        nanosleep(&nap, NULL);
    }
    PCHECK(strchr(launched, '\n') != NULL);
    PCHECK(unlink(path) == 0);
    snprintf(path, sizeof(path), "%s/calls", dir);
    read_text(path, calls, calls_cap);
    (void)unlink(path);
}

/* systemd ends every process of the host service when the service stops, restarts or crashes. The
 * terminal must be outside of it, or the package manager in it ends half way. */
static void test_terminal_leaves_the_host_service(void) {
    char tmpdir[] = "/tmp/tr-update-scope-XXXXXX";
    PCHECK(mkdtemp(tmpdir) != NULL);

    char run_path[320], ghostty_path[320], foot_path[320], old_path[320], refuse_path[320], script[1536];
    snprintf(run_path, sizeof(run_path), "%s/systemd-run", tmpdir);
    snprintf(ghostty_path, sizeof(ghostty_path), "%s/ghostty", tmpdir);
    snprintf(foot_path, sizeof(foot_path), "%s/foot", tmpdir);
    snprintf(old_path, sizeof(old_path), "%s/old-systemd", tmpdir);
    snprintf(refuse_path, sizeof(refuse_path), "%s/no-user-manager", tmpdir);
    snprintf(script, sizeof(script),
             "#!/bin/sh\n"
             "printf '%%s\\n' \"$*\" >> '%s/calls'\n"
             "[ ! -e '%s' ] || exit 1\n"
             "case \"$*\" in *--expand-environment*) [ ! -e '%s' ] || exit 1;; esac\n"
             "while [ \"$1\" != -- ]; do shift; done\n"
             "shift\n"
             "[ \"$1\" != true ] || exit 0\n"
             "OWN_SCOPE=yes; export OWN_SCOPE\n"
             "exec \"$@\"\n", tmpdir, refuse_path, old_path);
    write_file_mode(run_path, script, 0755);
    write_file_mode(ghostty_path, "#!/bin/sh\nexit 1\n", 0755);
    snprintf(script, sizeof(script),
             "#!/bin/sh\nprintf 'own scope: %%s, %%s %%s %%s\\n' \"${OWN_SCOPE:-no}\" \"$1\" \"$2\" \"$3\" > '%s/launched'\n",
             tmpdir);
    write_file_mode(foot_path, script, 0755);

    const char *orig_path = getenv("PATH");
    char *saved_path = orig_path ? strdup(orig_path) : NULL;
    PCHECK(setenv("PATH", tmpdir, 1) == 0);

    char cmd[TR_UPDATE_COMMAND_SIZE], launched[2048], calls[8192], want[2048];
    PCHECK(tr_update_format_command_for_platform("2.5.0", g_arch_url, k_good_sha, "linux-arch-x86_64", cmd, sizeof(cmd)));

    /* A terminal that cannot start is followed by the next one, and the script arrives unchanged. */
    launch_and_read(tmpdir, launched, sizeof(launched), calls, sizeof(calls));
    snprintf(want, sizeof(want), "own scope: yes, bash -c %s ||", cmd);
    PCHECK(strncmp(launched, want, strlen(want)) == 0);
    PCHECK(strstr(calls, "--user --scope") && strstr(calls, "-- ghostty ") && strstr(calls, "-- foot "));
    /* systemd-run may otherwise replace the variables of the script. */
    PCHECK(strstr(calls, "--expand-environment=no -- foot "));

    /* An older systemd does not know that option. */
    write_file_mode(old_path, "", 0644);
    launch_and_read(tmpdir, launched, sizeof(launched), calls, sizeof(calls));
    PCHECK(strncmp(launched, want, strlen(want)) == 0);
    PCHECK(strstr(calls, " -- foot ") && !strstr(calls, "--expand-environment=no -- foot "));

    /* Without a user manager the host is no service of it: the terminal still opens. */
    write_file_mode(refuse_path, "", 0644);
    launch_and_read(tmpdir, launched, sizeof(launched), calls, sizeof(calls));
    PCHECK(strncmp(launched, "own scope: no, bash -c ", 23) == 0);
    PCHECK(!strstr(calls, " -- foot "));

    if (saved_path) {
        PCHECK(setenv("PATH", saved_path, 1) == 0);
        free(saved_path);
    } else {
        unsetenv("PATH");
    }
    (void)unlink(run_path);
    (void)unlink(ghostty_path);
    (void)unlink(foot_path);
    (void)unlink(old_path);
    (void)unlink(refuse_path);
    PCHECK(rmdir(tmpdir) == 0);
}

int test_update_platform_contracts(const char *files) {
    snprintf(g_arch_url, sizeof(g_arch_url), "%sv2.5.0/tailremote-2.5.0-1-x86_64.pkg.tar.zst", files);
    test_platform_key_roots();
    test_unsupported_manifest_and_commands();
    test_unsupported_terminal_launch_refused();
    test_terminal_launch_fallthrough(files);
    test_terminal_leaves_the_host_service();
    return g_plat_checks;
}
