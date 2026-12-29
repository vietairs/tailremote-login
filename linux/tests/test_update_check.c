#include "host/tr_update.h"
#include "tr_json.h"
#include "update_vectors.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* These tests run in two builds. One trusts a throwaway key and a web server on this computer,
 * and the other one is like the program in a package, which trusts none of the test lists. */
#ifdef TAILREMOTE_UPDATE_TEST_KEY
#define TRUSTS_TEST_KEY true
#define FILES "http://127.0.0.1:8917/"
#define RELEASES "http://127.0.0.1:8917"
#define LIST_URL "http://127.0.0.1:8917/update-list.txt"
#define CURL "curl --proto '=http' --proto-redir '=http' "
#else
#define TRUSTS_TEST_KEY false
#define FILES "https://github.com/vietairs/tailremote-login/releases/download/"
#define RELEASES "https://github.com/vietairs/tailremote-login/releases"
#define LIST_URL "https://github.com/vietairs/tailremote-login/releases/latest/download/update-list.txt"
#define CURL "curl --proto '=https' --proto-redir '=https' "
#endif
#define UPSTREAM "https://github.com/LewisOrton/tailremote/releases/download/"
#define GOOD_SHA "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

static int g_checks = 0;

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        ++g_checks;                                                                      \
        if (!(cond)) {                                                                   \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);              \
            exit(1);                                                                     \
        }                                                                                \
    } while (0)

static int64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
}

static void nap_ms(int ms) {
    struct timespec nap = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&nap, NULL);
}

static void test_semver_comparisons(void) {
    /* Strict upgrades */
    CHECK(tr_update_semver_is_newer("2.2.0", "2.1.0"));
    CHECK(tr_update_semver_is_newer("v2.2.0", "2.1.0"));
    CHECK(tr_update_semver_is_newer("V2.2.1", "v2.2.0"));
    CHECK(tr_update_semver_is_newer("3.0.0", "2.99.99"));
    CHECK(tr_update_semver_is_newer("2.10.0", "2.2.9"));
    CHECK(tr_update_semver_is_newer("2.1.1", "2.1"));
    CHECK(tr_update_semver_is_newer(" 2.2.0 \n", "2.1.0"));
    CHECK(tr_update_semver_is_newer("2.2.0", "2.2.0-rc1"));

    /* SemVer 2.0 prerelease precedence */
    CHECK(tr_update_semver_is_newer("2.2.0-rc.2", "2.2.0-rc.1"));
    CHECK(tr_update_semver_is_newer("2.2.0-rc.10", "2.2.0-rc.2"));
    CHECK(tr_update_semver_is_newer("2.2.0-rc2", "2.2.0-rc1"));
    CHECK(tr_update_semver_is_newer("2.2.0-alpha.beta", "2.2.0-alpha.1"));
    CHECK(tr_update_semver_is_newer("2.2.0-alpha.1", "2.2.0-alpha"));
    CHECK(tr_update_semver_is_newer("2.2.0-beta", "2.2.0-alpha.9"));
    CHECK(!tr_update_semver_is_newer("2.2.0-rc.1", "2.2.0-rc.2"));
    CHECK(!tr_update_semver_is_newer("2.2.0-rc.2", "2.2.0-rc.10"));
    CHECK(!tr_update_semver_is_newer("2.2.0-alpha.1", "2.2.0-alpha.beta"));
    CHECK(!tr_update_semver_is_newer("2.2.0-alpha", "2.2.0-alpha.1"));
    CHECK(!tr_update_semver_is_newer("2.2.0-rc.1", "2.2.0-rc.1"));

    /* Equal & downgrade rejections */
    CHECK(!tr_update_semver_is_newer("2.1.0", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("v2.1.0", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.1", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.0.9", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("1.9.9", "2.0.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0-rc1", "2.2.0"));

    /* Malformed inputs */
    CHECK(!tr_update_semver_is_newer("", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0", ""));
    CHECK(!tr_update_semver_is_newer(NULL, "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0", NULL));
    CHECK(!tr_update_semver_is_newer("v", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2", "1.0.0"));
    CHECK(!tr_update_semver_is_newer("2..0", "2.0.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0.", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0abc", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("-2.2.0", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0-", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0+", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0-rc..1", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0-.rc1", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0-rc1.", "2.1.0"));
    CHECK(!tr_update_semver_is_newer("2.2.0;rm -rf /", "2.1.0"));
}

static void test_manifest_parsing(void) {
    tr_update_info_t info;

    const char *full_json =
        "{"
        "  \"version\": \"2.2.0\","
        "  \"notes\": \"Linux update notifications and bug fixes.\","
        "  \"platforms\": {"
        "    \"linux-arch-x86_64\": {"
        "      \"version\": \"2.2.0\","
        "      \"urls\": [\"" FILES "v2.2.0/tailremote-2.2.0-1-x86_64.pkg.tar.zst\"],"
        "      \"sha256\": \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF\""
        "    },"
        "    \"linux-deb-amd64\": {"
        "      \"version\": \"2.2.0\","
        "      \"urls\": [\"" FILES "v2.2.0/tailremote_2.2.0_amd64.deb\"],"
        "      \"sha256\": \"fedcba9876543210\""
        "    },"
        "    \"linux-deb-arm64\": {"
        "      \"version\": \"2.2.1\","
        "      \"urls\": [\"" FILES "v2.2.1/tailremote_2.2.1_arm64.deb\"],"
        "      \"sha256\": \"1122334455667788\""
        "    }"
        "  }"
        "}";
    CHECK(tr_update_parse_manifest(full_json, strlen(full_json), "2.1.0", &info));
    CHECK(info.available == true);
    CHECK((tr_update_platform_key() != NULL) ? (info.pkg_url[0] != '\0') : (info.pkg_url[0] == '\0'));

    CHECK(tr_update_parse_manifest_for_platform(full_json, strlen(full_json), "2.1.0", "linux-arch-x86_64", &info));
    CHECK(info.available == true);
    CHECK(strcmp(info.current, "2.1.0") == 0);
    CHECK(strcmp(info.latest, "2.2.0") == 0);
    CHECK(strcmp(info.notes, "Linux update notifications and bug fixes.") == 0);
    CHECK(strcmp(info.release_url, RELEASES "/tag/v2.2.0") == 0);
    CHECK(strcmp(info.pkg_url, FILES "v2.2.0/tailremote-2.2.0-1-x86_64.pkg.tar.zst") == 0);
    CHECK(strcmp(info.sha256, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") == 0);

    CHECK(tr_update_parse_manifest_for_platform(full_json, strlen(full_json), "2.1.0", "linux-deb-amd64", &info));
    CHECK(info.available == true);
    CHECK(strcmp(info.latest, "2.2.0") == 0);
    CHECK(strcmp(info.pkg_url, FILES "v2.2.0/tailremote_2.2.0_amd64.deb") == 0);
    CHECK(info.sha256[0] == '\0');

    CHECK(tr_update_parse_manifest_for_platform(full_json, strlen(full_json), "2.2.0", "linux-deb-arm64", &info));
    CHECK(info.available == true);
    CHECK(strcmp(info.latest, "2.2.1") == 0);
    CHECK(strcmp(info.pkg_url, FILES "v2.2.1/tailremote_2.2.1_arm64.deb") == 0);

    /* Up-to-date and downgrade cases */
    CHECK(tr_update_parse_manifest_for_platform(full_json, strlen(full_json), "2.2.0", "linux-arch-x86_64", &info));
    CHECK(info.available == false);
    CHECK(strcmp(info.latest, "2.2.0") == 0);

    CHECK(tr_update_parse_manifest_for_platform(full_json, strlen(full_json), "2.3.0", "linux-arch-x86_64", &info));
    CHECK(info.available == false);

    /* Minimal manifest with custom releaseUrl */
    const char *min_json =
        "{\"version\":\"v2.2.1\",\"releaseUrl\":\"https://tailremote.com/releases/v2.2.1\"}";
    CHECK(tr_update_parse_manifest(min_json, strlen(min_json), "2.1.0", &info));
    CHECK(info.available == true);
    CHECK(strcmp(info.latest, "2.2.1") == 0);
    CHECK(strcmp(info.release_url, "https://tailremote.com/releases/v2.2.1") == 0);

    /* Platform-specific version overrides top-level version */
    const char *plat_override =
        "{\"version\":\"2.1.0\",\"platforms\":{\"linux-arch-x86_64\":{\"version\":\"2.2.3\"}}}";
    CHECK(tr_update_parse_manifest_for_platform(plat_override, strlen(plat_override), "2.1.0", "linux-arch-x86_64", &info));
    CHECK(info.available == true);
    CHECK(strcmp(info.latest, "2.2.3") == 0);

    /* Unsafe releaseUrl is ignored and falls back to the page of our release */
    const char *unsafe_url_json =
        "{\"version\":\"2.2.0\",\"releaseUrl\":\"javascript:alert(1)\"}";
    CHECK(tr_update_parse_manifest(unsafe_url_json, strlen(unsafe_url_json), "2.1.0", &info));
    CHECK(info.available == true);
    CHECK(strcmp(info.release_url, RELEASES "/tag/v2.2.0") == 0);

    /* A text with a zero byte inside counts as missing, because a C text ends there. */
    const char *zero_json =
        "{\"version\":\"2.2.0\",\"releaseUrl\":\"https://example.com/a\\u0000b\",\"platforms\":{"
        "\"linux-arch-x86_64\":{\"urls\":[\"" FILES "a.zst\\u0000b\"],\"sha256\":\"" GOOD_SHA "\\u0000b\"},"
        "\"linux-deb-amd64\":{\"url\":\"" FILES "a.deb\\u0000b\",\"sha256\":\"" GOOD_SHA "\"},"
        "\"linux-deb-arm64\":{\"url\":\"" FILES "a.deb\",\"sha256\":\"" GOOD_SHA "\\u0000b\"}}}";
    CHECK(!tr_update_parse_manifest_for_platform(zero_json, strlen(zero_json), "2.1.0", "linux-arch-x86_64", &info));
    CHECK(!tr_update_parse_manifest_for_platform(zero_json, strlen(zero_json), "2.1.0", "linux-deb-amd64", &info));
    CHECK(tr_update_parse_manifest_for_platform(zero_json, strlen(zero_json), "2.1.0", "linux-deb-arm64", &info));
    CHECK(strcmp(info.pkg_url, FILES "a.deb") == 0 && !info.sha256[0]);
    CHECK(strcmp(info.release_url, RELEASES "/tag/v2.2.0") == 0);
    const char *zero_version = "{\"version\":\"2.2.0\\u0000-login.1\"}";
    CHECK(!tr_update_parse_manifest(zero_version, strlen(zero_version), "2.1.0", &info));

    /* Malformed JSON & invalid manifests */
    CHECK(!tr_update_parse_manifest("", 0, "2.1.0", &info));
    CHECK(!tr_update_parse_manifest("{bad json", 9, "2.1.0", &info));
    CHECK(!tr_update_parse_manifest("[]", 2, "2.1.0", &info));
    CHECK(!tr_update_parse_manifest("{}", 2, "2.1.0", &info));
    CHECK(!tr_update_parse_manifest("{\"version\":123}", 15, "2.1.0", &info));
    CHECK(!tr_update_parse_manifest("{\"version\":\"not-a-ver\"}", 23, "2.1.0", &info));
}

/* A newer version with a file outside our releases is no offer at all, as on the Mac and on Windows. */
static void test_foreign_files_are_refused(void) {
    tr_update_info_t info;
    char json[2048], text[1024];
    size_t ours = 0, foreign = 0;
    for (size_t i = 0; i < sizeof(UPDATE_ADDRESSES) / sizeof(UPDATE_ADDRESSES[0]); ++i) {
        if (strcmp(UPDATE_ADDRESSES[i].base, FILES) != 0) continue;
        const bool ok = UPDATE_ADDRESSES[i].ok;
        size_t n = 0;
        for (const char *c = UPDATE_ADDRESSES[i].url; *c; ++c) {
            const bool plain = isprint((unsigned char)*c) && *c != '"' && *c != '\\';
            /* The address with a letter outside ASCII is UTF-8, which JSON may have as it is. */
            n += (size_t)snprintf(text + n, sizeof(text) - n, plain || (*c & 0x80) ? "%c" : "\\u%04x", *c);
            CHECK(n < sizeof(text));
        }
        static const char *const k_forms[] = {
            "\"urls\":[\"%s\"]", "\"url\":\"%s\"", "\"urls\":[\"" FILES "a.deb\",\"%s\"]",
            "\"urls\":[\"" FILES "a.deb\"],\"url\":\"%s\"",
        };
        for (size_t f = 0; f < sizeof(k_forms) / sizeof(k_forms[0]); ++f) {
            char entry[1200];
            snprintf(entry, sizeof(entry), k_forms[f], text);
            snprintf(json, sizeof(json), "{\"version\":\"2.2.0\",\"platforms\":{\"linux-deb-amd64\":{%s,\"sha256\":\"" GOOD_SHA "\"}}}", entry);
            CHECK(tr_update_parse_manifest_for_platform(json, strlen(json), "2.1.0", "linux-deb-amd64", &info) == ok);
            CHECK(info.available == ok && (info.pkg_url[0] != '\0') == ok);
        }
        /* Who has the newest version already is not told about a fault. */
        CHECK(tr_update_parse_manifest_for_platform(json, strlen(json), "2.2.0", "linux-deb-amd64", &info));
        CHECK(!info.available);
        ++*(ok ? &ours : &foreign);
    }
    CHECK(ours >= 1 && foreign >= 2); /* the test data has two foreign addresses for the test build */
}

/* A connection can go silent without an end. Then curl must give up after a minute, not after half an hour. */
#define FETCH_OPTIONS "-fsSL --max-filesize 536870912 --max-time 1800 --connect-timeout 30 " \
                      "--speed-limit 1 --speed-time 60 "
#define NO_START "The new version does not start. The old one runs until the next restart. " \
                 "Install a working version before that."
#define START_TEST "{ /usr/bin/tailremote --version >/dev/null || { echo '" NO_START "' >&2; exit 1; }; } && "

/* A refused offer gives no command at all, so that nobody can run or copy a part of it. */
static void check_refused(const char *version, const char *url, const char *sha256, const char *platform) {
    char cmd[TR_UPDATE_COMMAND_SIZE];
    memset(cmd, 'X', sizeof(cmd));
    CHECK(!tr_update_format_command_for_platform(version, url, sha256, platform, cmd, sizeof(cmd)));
    CHECK(cmd[0] == '\0');
}

static void test_command_formatting(void) {
    static const char *const k_platforms[] = { "linux-arch-x86_64", "linux-deb-amd64", "linux-deb-arm64" };
    char cmd[TR_UPDATE_COMMAND_SIZE];

    /* Arch: downloads into private mktemp -d, verifies the SHA-256, installs local file with pacman -U */
    CHECK(tr_update_format_command_for_platform(
        "2.2.0", FILES "v2.2.0/tailremote-2.2.0-1-x86_64.pkg.tar.zst",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF",
        "linux-arch-x86_64", cmd, sizeof(cmd)));
    CHECK(strstr(cmd, "d=$(mktemp -d)") != NULL);
    CHECK(strstr(cmd, "rm -rf \"$d\"") != NULL);
    CHECK(strstr(cmd, "/tmp/tailremote") == NULL);
    CHECK(strstr(cmd, "f=\"$d/tailremote-2.2.0-1-x86_64.pkg.tar.zst\"; " CURL
                      FETCH_OPTIONS "-o \"$f\" "
                      "'" FILES "v2.2.0/tailremote-2.2.0-1-x86_64.pkg.tar.zst' && ") != NULL);
    CHECK(strstr(cmd, "'" GOOD_SHA "' \"$f\" | sha256sum -c - && sudo sh -c '") != NULL);
    CHECK(strstr(cmd, "cp \"$1\" \"$d\" && f=\"$d/tailremote-2.2.0-1-x86_64.pkg.tar.zst\" && "
                      "echo \"" GOOD_SHA "  $f\" | sha256sum -c - && pacman -U \"$f\"' sh \"$f\" && "
                      START_TEST "systemctl --user daemon-reload && ") != NULL);
    CHECK(strstr(cmd, "systemctl --user reenable tailremote-host.service") != NULL);
    CHECK(strstr(cmd, "systemctl --user restart tailremote-host.service") != NULL);

    /* Debian/Ubuntu amd64 */
    CHECK(tr_update_format_command_for_platform(
        "2.4.0", FILES "v2.4.0/tailremote_2.4.0_amd64.deb", GOOD_SHA, "linux-deb-amd64", cmd, sizeof(cmd)));
    CHECK(strstr(cmd, "d=$(mktemp -d)") != NULL);
    CHECK(strstr(cmd, "rm -rf \"$d\"") != NULL);
    CHECK(strstr(cmd, "/tmp/tailremote") == NULL);
    CHECK(strstr(cmd, "f=\"$d/tailremote-2.4.0-amd64.deb\"; " CURL
                      FETCH_OPTIONS "-o \"$f\" "
                      "'" FILES "v2.4.0/tailremote_2.4.0_amd64.deb' && ") != NULL);
    CHECK(strstr(cmd, "'" GOOD_SHA "' \"$f\" | sha256sum -c - && sudo sh -c '") != NULL);
    CHECK(strstr(cmd, "cp \"$1\" \"$d\" && f=\"$d/tailremote-2.4.0-amd64.deb\" && "
                      "echo \"" GOOD_SHA "  $f\" | sha256sum -c - && apt-get install -y \"$f\"' sh \"$f\" && "
                      START_TEST "systemctl --user daemon-reload && ") != NULL);
    CHECK(strstr(cmd, "systemctl --user reenable tailremote-host.service") != NULL);
    CHECK(strstr(cmd, "systemctl --user restart tailremote-host.service") != NULL);

    CHECK(tr_update_format_command_for_platform(
        "2.4.0", FILES "v2.4.0/tailremote_2.4.0_arm64.deb", GOOD_SHA, "linux-deb-arm64", cmd, sizeof(cmd)));
    CHECK(strstr(cmd, "f=\"$d/tailremote-2.4.0-arm64.deb\"") != NULL);

    for (size_t p = 0; p < sizeof(k_platforms) / sizeof(k_platforms[0]); ++p) {
        const char *const plat = k_platforms[p];

        /* Only a file below our release address, and never an address made by the host itself */
        check_refused("2.4.0", UPSTREAM "v2.4.0/tailremote_2.4.0_amd64.deb", GOOD_SHA, plat);
        check_refused("2.4.0", "https://dl.tailremote.com/releases/v2.4.0/tailremote_2.4.0_amd64.deb", GOOD_SHA, plat);
        check_refused("2.4.0", "http://127.0.0.1:8917.example/a.deb", GOOD_SHA, plat);
        check_refused("2.4.0", FILES "a.deb;rm -rf /", GOOD_SHA, plat);
        check_refused("2.4.0", FILES "a'b.deb", GOOD_SHA, plat);
        check_refused("2.4.0", FILES, GOOD_SHA, plat);
        check_refused("2.4.0", "", GOOD_SHA, plat);
        check_refused("2.4.0", NULL, GOOD_SHA, plat);
        size_t with_our_base = 0;
        for (size_t i = 0; i < sizeof(UPDATE_ADDRESSES) / sizeof(UPDATE_ADDRESSES[0]); ++i) {
            if (strcmp(UPDATE_ADDRESSES[i].base, FILES) != 0) continue;
            ++with_our_base;
            if (UPDATE_ADDRESSES[i].ok) {
                CHECK(tr_update_format_command_for_platform("2.4.0", UPDATE_ADDRESSES[i].url, GOOD_SHA, plat,
                                                            cmd, sizeof(cmd)));
                CHECK(strstr(cmd, UPDATE_ADDRESSES[i].url) != NULL);
            } else {
                check_refused("2.4.0", UPDATE_ADDRESSES[i].url, GOOD_SHA, plat);
            }
        }
        CHECK(with_our_base >= 3);

        /* The SHA-256 is required */
        check_refused("2.4.0", FILES "a.deb", NULL, plat);
        check_refused("2.4.0", FILES "a.deb", "", plat);
        check_refused("2.4.0", FILES "a.deb", "0123456789abcdef", plat);
        check_refused("2.4.0", FILES "a.deb", GOOD_SHA "0", plat);
        check_refused("2.4.0", FILES "a.deb", "bad;rm -rf /", plat);

        check_refused("2.2.0;id", FILES "a.deb", GOOD_SHA, plat);
        check_refused("", FILES "a.deb", GOOD_SHA, plat);
        check_refused(NULL, FILES "a.deb", GOOD_SHA, plat);
    }
    CHECK(!tr_update_is_safe_url(FILES "a'b.deb"));

    /* Default platform key is either a supported key or NULL on unsupported distros */
    const char *plat = tr_update_platform_key();
    if (plat) {
        CHECK(strcmp(plat, "linux-arch-x86_64") == 0 ||
              strcmp(plat, "linux-deb-amd64") == 0 ||
              strcmp(plat, "linux-deb-arm64") == 0);
        CHECK(tr_update_format_command("2.4.0", FILES "a.deb", GOOD_SHA, cmd, sizeof(cmd)));
        CHECK(strstr(cmd, "systemctl --user restart tailremote-host.service") != NULL);
    } else {
        CHECK(!tr_update_format_command("2.4.0", FILES "a.deb", GOOD_SHA, cmd, sizeof(cmd)));
    }
}

static void write_exec_script(const char *path, const char *body) {
    FILE *f = fopen(path, "w");
    CHECK(f != NULL);
    CHECK(fputs(body, f) >= 0);
    CHECK(fclose(f) == 0);
    CHECK(chmod(path, 0755) == 0);
}

/* Runs an update command in which harmless stand-ins take the place of the new program and of every
 * tool that changes the computer. Returns the exit code, or -1 after a signal; `log` gets the calls
 * and the error texts in their order. */
static int run_command(const char *dir, const char *cmd, char *log, size_t cap) {
    static const char k_program[] = "/usr/bin/tailremote ";
    char path[128], script[TR_UPDATE_COMMAND_SIZE + 128];
    const char *const at = strstr(cmd, k_program);
    CHECK(at && !strstr(at + 1, k_program));
    snprintf(path, sizeof(path), "%s/bin/tailremote", dir);
    int n = snprintf(script, sizeof(script), "%.*s%s %s", (int)(at - cmd), cmd, path, at + strlen(k_program));
    CHECK(n > 0 && (size_t)n < sizeof(script));
    static const char *const k_tools[] = { "curl", "sudo", "systemctl", "tailremote", "pacman", "apt-get" };
    for (size_t i = 0; i < sizeof(k_tools) / sizeof(k_tools[0]); ++i) {
        snprintf(path, sizeof(path), "%s/bin/%s", dir, k_tools[i]);
        CHECK(access(path, X_OK) == 0);
    }

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        (void)setpgid(0, 0); /* a stand-in can send a signal to the whole command, as a terminal does */
        snprintf(path, sizeof(path), "%s/bin:/usr/bin:/bin", dir);
        char errors[128];
        snprintf(errors, sizeof(errors), "%s/log", dir);
        int devnull = open("/dev/null", O_RDWR);
        int log_fd = open(errors, O_WRONLY | O_CREAT | O_APPEND, 0600);
        if (devnull < 0 || log_fd < 0 || dup2(devnull, STDOUT_FILENO) < 0 || dup2(log_fd, STDERR_FILENO) < 0 ||
            setenv("PATH", path, 1) != 0 || setenv("STAND_INS", dir, 1) != 0) _exit(126);
        execl("/bin/sh", "sh", "-c", script, (char *)NULL);
        _exit(127);
    }
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    /* After a signal, the outer shell can end before the part that cleans up. */
    for (int i = 0; i < 500 && kill(-pid, 0) == 0; ++i) usleep(10000);

    snprintf(path, sizeof(path), "%s/log", dir);
    FILE *f = fopen(path, "r");
    size_t got = f ? fread(log, 1, cap - 1, f) : 0;
    log[got] = '\0';
    if (f) fclose(f);
    (void)unlink(path);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* Reads the name of a package that a stand-in wrote into `dir`. The package and its folder must be gone. */
static void check_copy_is_gone(const char *dir, const char *name, char *copy, size_t cap) {
    char path[128];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    FILE *f = fopen(path, "r");
    CHECK(f && fgets(copy, (int)cap, f) && fclose(f) == 0 && unlink(path) == 0);
    copy[strcspn(copy, "\n")] = '\0';
    char *const slash = strrchr(copy, '/');
    CHECK(slash && access(copy, F_OK) != 0);
    *slash = '\0';
    CHECK(strlen(copy) > 5 && access(copy, F_OK) != 0);
}

/* The old host keeps running from memory until its service restarts. So nothing may touch the
 * service before the right file is installed and the new program has started once. */
static void test_command_stops_at_each_fault(void) {
    static const char k_package_sha[] = /* of the text "package" */
        "bc4a71180870f7945155fbb02f4b0a2e3faa2a62d6d31b7039013055ed19869a";
    static const struct { const char *platform, *install; } k_cases[] = {
        { "linux-arch-x86_64", "\npacman -U " }, { "linux-deb-amd64", "\napt-get install -y " }
    };
    char dir[] = "/tmp/tr-update-run-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char path[128], no_download[128], broken[128], replaced[128], twice[128], cmd[TR_UPDATE_COMMAND_SIZE], log[4096];
    snprintf(no_download, sizeof(no_download), "%s/no-download", dir);
    snprintf(broken, sizeof(broken), "%s/broken", dir);
    snprintf(replaced, sizeof(replaced), "%s/replaced", dir);
    snprintf(twice, sizeof(twice), "%s/twice", dir);
    snprintf(path, sizeof(path), "%s/bin", dir);
    CHECK(mkdir(path, 0755) == 0);
    snprintf(path, sizeof(path), "%s/bin/curl", dir);
    write_exec_script(path, "#!/bin/sh\necho \"curl $*\" >> \"$STAND_INS/log\"\n[ ! -e \"$STAND_INS/no-download\" ] || exit 22\n"
                            "while [ $# -gt 1 ]; do [ \"$1\" != -o ] || printf package > \"$2\"; shift; done\n");
    snprintf(path, sizeof(path), "%s/bin/sudo", dir);
    /* While sudo waits for the password, another program can put its own file in the place of ours. */
    write_exec_script(path, "#!/bin/sh\necho \"sudo $*\" >> \"$STAND_INS/log\"\nfor last; do :; done\n"
                            "echo \"$last\" > \"$STAND_INS/downloaded\"\n"
                            "[ ! -e \"$STAND_INS/stop-sudo\" ] || kill -\"$(cat \"$STAND_INS/stop-sudo\")\" 0\n"
                            "[ ! -e \"$STAND_INS/replaced\" ] || printf other > \"$last\"\nexec \"$@\"\n");
    static const char *const k_managers[] = { "pacman", "apt-get" };
    for (size_t i = 0; i < sizeof(k_managers) / sizeof(k_managers[0]); ++i) {
        snprintf(path, sizeof(path), "%s/bin/%s", dir, k_managers[i]);
        write_exec_script(path, "#!/bin/sh\necho \"${0##*/} $*\" >> \"$STAND_INS/log\"\nfor last; do :; done\n"
                                "echo \"$last\" > \"$STAND_INS/installed\"\n"
                                "[ ! -e \"$STAND_INS/stop-install\" ] || kill -\"$(cat \"$STAND_INS/stop-install\")\" 0\n"
                                "[ \"$(cat \"$last\")\" = package ]\n");
    }
    snprintf(path, sizeof(path), "%s/bin/rm", dir);
    write_exec_script(path, "#!/bin/sh\n[ ! -e \"$STAND_INS/twice\" ] || kill -HUP 0\nPATH=/usr/bin:/bin exec rm \"$@\"\n");
    snprintf(path, sizeof(path), "%s/bin/systemctl", dir);
    write_exec_script(path, "#!/bin/sh\necho \"systemctl $*\" >> \"$STAND_INS/log\"\n");
    snprintf(path, sizeof(path), "%s/bin/tailremote", dir);
    write_exec_script(path, "#!/bin/sh\necho \"tailremote $*\" >> \"$STAND_INS/log\"\n[ ! -e \"$STAND_INS/broken\" ]\n");

    for (size_t i = 0; i < sizeof(k_cases) / sizeof(k_cases[0]); ++i) {
        CHECK(tr_update_format_command_for_platform("2.4.0", FILES "a.pkg", k_package_sha, k_cases[i].platform,
                                                    cmd, sizeof(cmd)));
        CHECK(run_command(dir, cmd, log, sizeof(log)) == 0);
        const char *const installed = strstr(log, k_cases[i].install);
        const char *const started = strstr(log, "\ntailremote --version\n");
        const char *const reloaded = strstr(log, "\nsystemctl --user daemon-reload\n");
        const char *const restarted = strstr(log, "\nsystemctl --user restart tailremote-host.service\n");
        CHECK(installed && started && reloaded && restarted);
        CHECK(installed < started && started < reloaded && reloaded < restarted);
        CHECK(strstr(log, "systemctl") > started);
        CHECK(!strstr(log, NO_START));
        /* The installed file was the copy that root made. Both copies are gone. */
        char copy[256], mine[256];
        check_copy_is_gone(dir, "installed", copy, sizeof(copy));
        check_copy_is_gone(dir, "downloaded", mine, sizeof(mine));
        CHECK(!strncmp(copy, "/tmp/", 5) && strcmp(copy, mine) != 0);

        /* Ctrl-C or a closed window, at the question of sudo or while root installs. Then both copies
         * must go too, and not every shell cleans up by itself after a signal. A closed window sends its
         * signal more than once, and the next one can arrive during the cleanup. */
        static const char *const k_signals[] = { "INT", "HUP", "TERM" };
        for (size_t s = 0; s < 4 * sizeof(k_signals) / sizeof(k_signals[0]); ++s) {
            const bool installing = s % 2, again = s / 2 % 2;
            snprintf(path, sizeof(path), "%s/%s", dir, installing ? "stop-install" : "stop-sudo");
            write_exec_script(path, k_signals[s / 4]);
            if (again) write_exec_script(twice, "");
            CHECK(run_command(dir, cmd, log, sizeof(log)) != 0);
            CHECK(unlink(path) == 0 && (!again || unlink(twice) == 0));
            CHECK((strstr(log, k_cases[i].install) != NULL) == installing && !strstr(log, "systemctl"));
            check_copy_is_gone(dir, "downloaded", mine, sizeof(mine));
            if (installing) check_copy_is_gone(dir, "installed", copy, sizeof(copy));
        }

        write_exec_script(replaced, "");
        CHECK(run_command(dir, cmd, log, sizeof(log)) != 0);
        CHECK(strstr(log, "\nsudo ") && !strstr(log, k_cases[i].install) && !strstr(log, "systemctl"));
        CHECK(unlink(replaced) == 0);

        /* The new program cannot start. The package manager reported a success, so a text must say it. */
        write_exec_script(broken, "");
        CHECK(run_command(dir, cmd, log, sizeof(log)) != 0);
        CHECK(strstr(log, k_cases[i].install) && strstr(log, "tailremote --version") && !strstr(log, "systemctl"));
        CHECK(strstr(log, NO_START "\n"));
        CHECK(unlink(broken) == 0);
        check_copy_is_gone(dir, "installed", copy, sizeof(copy));

        /* No file, then a file with another SHA-256 */
        write_exec_script(no_download, "");
        CHECK(run_command(dir, cmd, log, sizeof(log)) != 0);
        CHECK(!strncmp(log, "curl ", 5) && !strstr(log, "sudo") && !strstr(log, "systemctl"));
        CHECK(unlink(no_download) == 0);
        CHECK(tr_update_format_command_for_platform("2.4.0", FILES "a.pkg", GOOD_SHA, k_cases[i].platform,
                                                    cmd, sizeof(cmd)));
        CHECK(run_command(dir, cmd, log, sizeof(log)) != 0);
        CHECK(!strncmp(log, "curl ", 5) && !strstr(log, "sudo") && !strstr(log, "systemctl"));
    }

    static const char *const k_files[] = { "downloaded", "bin/curl", "bin/sudo", "bin/systemctl", "bin/tailremote",
                                           "bin/pacman", "bin/apt-get", "bin/rm", "bin", "" };
    for (size_t i = 0; i < sizeof(k_files) / sizeof(k_files[0]); ++i) {
        snprintf(path, sizeof(path), "%s/%s", dir, k_files[i]);
        CHECK(remove(path) == 0);
    }
}

typedef struct {
    atomic_bool *stop_flag;
    bool result;
} cancel_ctx_t;

static void *fetch_worker(void *arg) {
    cancel_ctx_t *ctx = (cancel_ctx_t *)arg;
    tr_update_info_t info;
    ctx->result = tr_update_fetch("2.1.0", ctx->stop_flag, &info);
    return NULL;
}

static void test_fetch_cancellation(void) {
    /* Pre-cancelled stop flag returns immediately */
    atomic_bool pre_stop = true;
    tr_update_info_t info;
    CHECK(!tr_update_fetch("2.1.0", &pre_stop, &info));

    /* Mid-flight cancellation against a stalled local TCP listener */
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(srv >= 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(srv, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    CHECK(listen(srv, 4) == 0);
    socklen_t alen = sizeof(addr);
    CHECK(getsockname(srv, (struct sockaddr *)&addr, &alen) == 0);

    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/latest.json", (unsigned)ntohs(addr.sin_port));
    CHECK(setenv("TAILREMOTE_UPDATE_URL", url, 1) == 0);

    atomic_bool stop = false;
    cancel_ctx_t ctx = { .stop_flag = &stop, .result = true };
    int64_t t0 = now_ms();
    pthread_t th;
    CHECK(pthread_create(&th, NULL, fetch_worker, &ctx) == 0);

    struct timespec sleep_ts = { 0, 120 * 1000 * 1000 };
    nanosleep(&sleep_ts, NULL);
    atomic_store(&stop, true);
    CHECK(pthread_join(th, NULL) == 0);
    int64_t elapsed = now_ms() - t0;

    unsetenv("TAILREMOTE_UPDATE_URL");
    close(srv);

    CHECK(ctx.result == false);
    CHECK(elapsed < 2000);
}

/* One of the signed lists that the shared test data has for the hosts. */
static const char *host_list(const char *name) {
    for (size_t i = 0; i < sizeof(UPDATE_HOST_LISTS) / sizeof(UPDATE_HOST_LISTS[0]); ++i) {
        if (strcmp(UPDATE_HOST_LISTS[i].name, name) == 0) return UPDATE_HOST_LISTS[i].file;
    }
    fprintf(stderr, "No update list '%s'\n", name);
    exit(1);
}

typedef struct {
    int srv_fd;
    atomic_bool allow_manifest;
    _Atomic(const char *) list;
    atomic_bool stop;
} manifest_srv_ctx_t;

static void *manifest_server_thread(void *arg) {
    manifest_srv_ctx_t *ctx = (manifest_srv_ctx_t *)arg;
    while (!atomic_load(&ctx->stop)) {
        struct pollfd pfd = { .fd = ctx->srv_fd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, 50) <= 0) continue;
        int cfd = accept(ctx->srv_fd, NULL, NULL);
        if (cfd < 0) continue;
        char req_buf[1024];
        (void)recv(cfd, req_buf, sizeof(req_buf), 0);
        while (!atomic_load(&ctx->allow_manifest) && !atomic_load(&ctx->stop)) nap_ms(20);
        if (!atomic_load(&ctx->stop)) {
            const char *body = atomic_load(&ctx->list);
            char resp[2048];
            int rn = snprintf(resp, sizeof(resp),
                              "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                              "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                              strlen(body), body);
            CHECK(rn > 0 && (size_t)rn < sizeof(resp));
            (void)send(cfd, resp, (size_t)rn, 0);
        }
        close(cfd);
    }
    return NULL;
}

static uint16_t bind_ephemeral_port(int *out_fd) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    CHECK(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    CHECK(listen(fd, 8) == 0);
    socklen_t alen = sizeof(addr);
    CHECK(getsockname(fd, (struct sockaddr *)&addr, &alen) == 0);
    uint16_t port = ntohs(addr.sin_port);
    if (out_fd) *out_fd = fd;
    else close(fd);
    return port;
}

/* Each file comes from a real web server and through the real curl. */
static void test_only_our_lists_are_accepted(void) {
    static const struct { const char *name; bool ok; } k_lists[] = {
        { "9.9.9, no signature", false }, { "9.9.9, one byte changed", false }, { "9.9.9, third key", false },
        /* A test build trusts only the first key. */
        { "9.9.9, key 2", false }, { "9.9.9, key 1", TRUSTS_TEST_KEY },
    };
    manifest_srv_ctx_t ctx = {0};
    uint16_t port = bind_ephemeral_port(&ctx.srv_fd);
    atomic_store(&ctx.allow_manifest, true);
    atomic_store(&ctx.list, "");
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, manifest_server_thread, &ctx) == 0);
    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/update-list.txt", port);
    CHECK(setenv("TAILREMOTE_UPDATE_URL", url, 1) == 0);
    for (size_t i = 0; i < sizeof(k_lists) / sizeof(k_lists[0]); ++i) {
        atomic_store(&ctx.list, host_list(k_lists[i].name));
        tr_update_info_t info = {0};
        CHECK(tr_update_fetch("2.3.0", NULL, &info) == k_lists[i].ok);
        CHECK(info.available == k_lists[i].ok);
        if (!info.available) continue;
        CHECK(strcmp(info.latest, "9.9.9") == 0 && strcmp(info.notes, "Web update test") == 0);
        CHECK(strcmp(info.release_url, RELEASES "/tag/v9.9.9") == 0);
        if (tr_update_platform_key()) CHECK(strncmp(info.pkg_url, FILES "v9.9.9/", strlen(FILES "v9.9.9/")) == 0);
    }
    /* A program that cannot read its own version cannot know that it is up to date. */
    tr_update_info_t info = {0};
    CHECK(!tr_update_fetch("unknown", NULL, &info) && !tr_update_fetch("2", NULL, &info));
    unsetenv("TAILREMOTE_UPDATE_URL");
    atomic_store(&ctx.stop, true);
    CHECK(pthread_join(thread, NULL) == 0);
    close(ctx.srv_fd);
}

/* Without a setting the host asks our address. A stand-in for curl only writes down the question. */
static void test_default_list_address(void) {
    char dir[] = "/tmp/tr-update-url-XXXXXX", curl[64], asked[64], script[256], got[512] = {0};
    CHECK(mkdtemp(dir) != NULL);
    snprintf(curl, sizeof(curl), "%s/curl", dir);
    snprintf(asked, sizeof(asked), "%s/asked", dir);
    snprintf(script, sizeof(script), "#!/bin/sh\necho \"$*\" > '%s'\n", asked);
    write_exec_script(curl, script);
    const char *const path = getenv("PATH");
    char *const saved = path ? strdup(path) : NULL;
    CHECK(setenv("PATH", dir, 1) == 0);
    unsetenv("TAILREMOTE_UPDATE_URL");
    tr_update_info_t info;
    CHECK(!tr_update_fetch("2.3.0", NULL, &info));
    if (saved) CHECK(setenv("PATH", saved, 1) == 0);
    else unsetenv("PATH");
    free(saved);
    FILE *f = fopen(asked, "r");
    CHECK(f != NULL && fgets(got, sizeof(got), f) != NULL && fclose(f) == 0);
    CHECK(strstr(got, " -- " LIST_URL "\n") != NULL);
    CHECK(unlink(asked) == 0 && unlink(curl) == 0 && rmdir(dir) == 0);
}

static void test_advancing_manifest_refresh(void) {
    manifest_srv_ctx_t ctx = {0};
    uint16_t port = bind_ephemeral_port(&ctx.srv_fd);
    atomic_store(&ctx.allow_manifest, true);
    atomic_store(&ctx.list, host_list("2.3.1, key 1"));
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, manifest_server_thread, &ctx) == 0);
    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/latest.json", port);
    CHECK(setenv("TAILREMOTE_UPDATE_URL", url, 1) == 0);
    tr_update_info_t cached = {0};
    uint64_t checked = 0;
    CHECK(tr_update_refresh_if_stale("2.3.0", NULL, &cached, &checked, 1000, 300000));
    CHECK(cached.available && strcmp(cached.latest, "2.3.1") == 0);
    atomic_store(&ctx.list, host_list("2.4.0, key 1"));
    CHECK(tr_update_refresh_if_stale("2.3.0", NULL, &cached, &checked, 2000, 300000));
    CHECK(strcmp(cached.latest, "2.3.1") == 0);
    CHECK(tr_update_refresh_if_stale("2.3.0", NULL, &cached, &checked, 301000, 300000));
    CHECK(strcmp(cached.latest, "2.4.0") == 0);
    atomic_store(&ctx.list, host_list("2.3.1, key 1"));
    CHECK(tr_update_refresh_if_stale("2.3.0", NULL, &cached, &checked, 302000, 0));
    CHECK(strcmp(cached.latest, "2.3.1") == 0);
    atomic_store(&ctx.list, host_list("2.4.0, key 1"));
    CHECK(tr_update_refresh_if_stale("2.3.0", NULL, &cached, &checked, 363000, 60000));
    CHECK(strcmp(cached.latest, "2.4.0") == 0);
    char command[TR_UPDATE_COMMAND_SIZE];
    if (tr_update_platform_key()) {
        CHECK(tr_update_format_command(cached.latest, cached.pkg_url, cached.sha256, command, sizeof(command)));
        CHECK(strstr(command, "'" FILES "v2.4.0/") && !strstr(command, "2.3.1"));
    } else {
        CHECK(!tr_update_format_command(cached.latest, cached.pkg_url, cached.sha256, command, sizeof(command)));
    }
    atomic_store(&ctx.stop, true);
    CHECK(pthread_join(thread, NULL) == 0);
    close(ctx.srv_fd);
    CHECK(!tr_update_refresh_if_stale("2.3.0", NULL, &cached, &checked, 424000, 60000));
    CHECK(cached.available && strcmp(cached.latest, "2.4.0") == 0);
    unsetenv("TAILREMOTE_UPDATE_URL");
}

static int http_req(uint16_t port, const char *method, const char *path,
                    const char *origin, const char *cookie, const char *body,
                    char *resp_buf, size_t resp_cap, const char **json_out) {
    if (json_out) *json_out = NULL;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in addr = {
        .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(port)
    };
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) { close(fd); return -1; }
    char req[1024];
    int n = snprintf(req, sizeof(req),
                     "%s %s HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n%s%s%s%s%s%s%s%zu\r\n"
                     "Connection: close\r\n\r\n%s",
                     method, path, (unsigned)port,
                     origin ? "Origin: " : "", origin ? origin : "", origin ? "\r\n" : "",
                     cookie ? "Cookie: tr_auth=" : "", cookie ? cookie : "", cookie ? "\r\n" : "",
                     body ? "Content-Type: application/json\r\nContent-Length: " : "Content-Length: ",
                     body ? strlen(body) : (size_t)0, body ? body : "");
    CHECK(n > 0 && (size_t)n < sizeof(req));
    CHECK(send(fd, req, (size_t)n, 0) == (ssize_t)n);
    size_t total = 0;
    while (total + 1 < resp_cap) {
        ssize_t r = recv(fd, resp_buf + total, resp_cap - 1 - total, 0);
        if (r <= 0) break;
        total += (size_t)r;
    }
    close(fd);
    resp_buf[total] = '\0';
    int status = -1;
    (void)sscanf(resp_buf, "HTTP/%*d.%*d %d", &status);
    char *sep = strstr(resp_buf, "\r\n\r\n");
    if (sep && json_out) *json_out = sep + 4;
    return status;
}

static struct {
    pid_t host_pid;
    manifest_srv_ctx_t mctx;
    pthread_t mth;
    bool mth_started;
    char tmpdir[256];
} g_http_cleanup = { .host_pid = 0, .mctx = { .srv_fd = -1 } };

static void cleanup_http_contract(void) {
    if (g_http_cleanup.host_pid > 0) {
        kill(g_http_cleanup.host_pid, SIGTERM);
        (void)waitpid(g_http_cleanup.host_pid, NULL, 0);
        g_http_cleanup.host_pid = 0;
    }
    if (g_http_cleanup.mth_started) {
        atomic_store(&g_http_cleanup.mctx.stop, true);
        (void)pthread_join(g_http_cleanup.mth, NULL);
        g_http_cleanup.mth_started = false;
    }
    if (g_http_cleanup.mctx.srv_fd >= 0) {
        close(g_http_cleanup.mctx.srv_fd);
        g_http_cleanup.mctx.srv_fd = -1;
    }
    if (g_http_cleanup.tmpdir[0]) {
        static const char *const kFiles[] = {
            "launched", "fail_term", "settings.json",
            "bin/omarchy-launch-floating-terminal-with-presentation", "bin/curl",
            "web/index.html"
        };
        char p[384];
        for (size_t i = 0; i < sizeof(kFiles) / sizeof(kFiles[0]); ++i) {
            snprintf(p, sizeof(p), "%s/%s", g_http_cleanup.tmpdir, kFiles[i]);
            (void)unlink(p);
        }
        snprintf(p, sizeof(p), "%s/bin", g_http_cleanup.tmpdir);
        (void)rmdir(p);
        snprintf(p, sizeof(p), "%s/web", g_http_cleanup.tmpdir);
        (void)rmdir(p);
        (void)rmdir(g_http_cleanup.tmpdir);
        g_http_cleanup.tmpdir[0] = '\0';
    }
}

static void test_http_update_contract(const char *host_bin) {
    char tmpdir[] = "/tmp/tr-update-http-XXXXXX";
    CHECK(mkdtemp(tmpdir) != NULL);
    snprintf(g_http_cleanup.tmpdir, sizeof(g_http_cleanup.tmpdir), "%s", tmpdir);
    atexit(cleanup_http_contract);

    char bin_dir[256], web_dir[256], idx_path[300], settings_path[300];
    char curl_link[300], term_path[320], fail_path[300], marker_path[300];
    snprintf(bin_dir, sizeof(bin_dir), "%s/bin", tmpdir);
    snprintf(web_dir, sizeof(web_dir), "%s/web", tmpdir);
    snprintf(idx_path, sizeof(idx_path), "%s/index.html", web_dir);
    snprintf(settings_path, sizeof(settings_path), "%s/settings.json", tmpdir);
    snprintf(curl_link, sizeof(curl_link), "%s/curl", bin_dir);
    snprintf(term_path, sizeof(term_path), "%s/omarchy-launch-floating-terminal-with-presentation", bin_dir);
    snprintf(fail_path, sizeof(fail_path), "%s/fail_term", tmpdir);
    snprintf(marker_path, sizeof(marker_path), "%s/launched", tmpdir);

    CHECK(mkdir(bin_dir, 0755) == 0);
    CHECK(mkdir(web_dir, 0755) == 0);
    write_exec_script(idx_path, "<!doctype html><script></script>");
    const char *curl_real = access("/usr/bin/curl", X_OK) == 0 ? "/usr/bin/curl" : "/bin/curl";
    CHECK(symlink(curl_real, curl_link) == 0);

    char term_script[768];
    snprintf(term_script, sizeof(term_script),
             "#!/bin/sh\nif [ -f '%s' ]; then exit 1; fi\necho x >> '%s'\nexit 0\n",
             fail_path, marker_path);
    write_exec_script(term_path, term_script);
    write_exec_script(fail_path, "1");

    uint16_t manifest_port = bind_ephemeral_port(&g_http_cleanup.mctx.srv_fd);
    uint16_t host_port = bind_ephemeral_port(NULL);

    atomic_store(&g_http_cleanup.mctx.allow_manifest, false);
    atomic_store(&g_http_cleanup.mctx.list, host_list("9.9.9, key 1"));
    atomic_store(&g_http_cleanup.mctx.stop, false);
    CHECK(pthread_create(&g_http_cleanup.mth, NULL, manifest_server_thread, &g_http_cleanup.mctx) == 0);
    g_http_cleanup.mth_started = true;

    char port_str[16], upd_url[128], origin[64];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)host_port);
    snprintf(upd_url, sizeof(upd_url), "http://127.0.0.1:%u/latest.json", (unsigned)manifest_port);
    snprintf(origin, sizeof(origin), "http://127.0.0.1:%u", (unsigned)host_port);

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        setenv("TAILREMOTE_UPDATE_URL", upd_url, 1);
        setenv("TAILREMOTE_SETTINGS_PATH", settings_path, 1);
        setenv("PATH", bin_dir, 1);
        setenv("XDG_RUNTIME_DIR", tmpdir, 1);
        unsetenv("WAYLAND_DISPLAY");
        unsetenv("HYPRLAND_INSTANCE_SIGNATURE");
        char *const argv[] = {
            (char *)host_bin, "up", "--direct",
            "--port", port_str, "--token", "TEST12",
            "--no-serve", "--web-dir", web_dir, NULL
        };
        execv(host_bin, argv);
        _exit(127);
    }
    g_http_cleanup.host_pid = pid;

    char resp[8192];
    const char *body = NULL;
    int st = -1;
    for (int i = 0; i < 100; ++i) {
        st = http_req(host_port, "GET", "/api/status", NULL, NULL, NULL, resp, sizeof(resp), &body);
        if (st == 401) break;
        nap_ms(50);
    }
    CHECK(st == 401);

    /* Auth and Origin guards on POST /api/update/install */
    CHECK(http_req(host_port, "POST", "/api/update/install", "http://evil.example", NULL, NULL,
                   resp, sizeof(resp), &body) == 403);
    CHECK(http_req(host_port, "POST", "/api/update/install", origin, NULL, NULL,
                   resp, sizeof(resp), &body) == 401);
    CHECK(http_req(host_port, "POST", "/api/auth", origin, NULL, "{\"token\":\"TEST12\"}",
                   resp, sizeof(resp), &body) == 200);

    /* Idle /api/status omits "available" and /api/update/install returns 409 */
    CHECK(http_req(host_port, "GET", "/api/status", NULL, "TEST12", NULL,
                   resp, sizeof(resp), &body) == 200);
    tr_jv_t *root = tr_json_parse(body, strlen(body));
    CHECK(root != NULL);
    const tr_jv_t *upd = tr_jv_get(root, "update");
    CHECK(upd != NULL);
    CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "state"), ""), "idle") == 0);
    CHECK(tr_jv_get(upd, "available") == NULL);
    tr_json_free(root);

    CHECK(http_req(host_port, "POST", "/api/update/install", origin, "TEST12", NULL,
                   resp, sizeof(resp), &body) == 409);

    /* Release manifest and wait for update availability */
    atomic_store(&g_http_cleanup.mctx.allow_manifest, true);
    bool got_avail = false;
    for (int i = 0; i < 80; ++i) {
        st = http_req(host_port, "GET", "/api/status", NULL, "TEST12", NULL,
                      resp, sizeof(resp), &body);
        if (st == 200 && body) {
            root = tr_json_parse(body, strlen(body));
            upd = tr_jv_get(root, "update");
            if (upd && strcmp(tr_jv_str(tr_jv_get(upd, "state"), ""), "available") == 0) {
                CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "available"), ""), "9.9.9") == 0);
                CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "latest"), ""), "9.9.9") == 0);
                CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "notes"), ""), "Web update test") == 0);
                got_avail = true;
                tr_json_free(root);
                break;
            }
            tr_json_free(root);
        }
        nap_ms(50);
    }
    CHECK(got_avail);

    /* Wrong Origin is rejected even when authenticated */
    CHECK(http_req(host_port, "POST", "/api/update/install", "http://evil.example", "TEST12", NULL,
                   resp, sizeof(resp), &body) == 403);

    /* Unsupported distro rejects /api/update/install with 409 without spawning a terminal */
    if (!tr_update_platform_key()) {
        CHECK(http_req(host_port, "POST", "/api/update/install", origin, "TEST12", NULL,
                       resp, sizeof(resp), &body) == 409);
        CHECK(access(marker_path, F_OK) != 0);
        cleanup_http_contract();
        return;
    }

    /* Terminal work is queued without blocking the HTTP handler. */
    CHECK(http_req(host_port, "POST", "/api/update/install", origin, "TEST12", NULL,
                   resp, sizeof(resp), &body) == 200);
    root = tr_json_parse(body, strlen(body));
    CHECK(root != NULL);
    upd = tr_jv_get(root, "update");
    CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "state"), ""), "available") == 0);
    CHECK(tr_jv_bool(tr_jv_get(upd, "launching"), false));
    tr_json_free(root);
    bool failed_launch = false;
    for (int i = 0; i < 100; ++i) {
        CHECK(http_req(host_port, "GET", "/api/status", NULL, "TEST12", NULL,
                       resp, sizeof(resp), &body) == 200);
        root = tr_json_parse(body, strlen(body));
        upd = tr_jv_get(root, "update");
        failed_launch = strcmp(tr_jv_str(tr_jv_get(upd, "state"), ""), "error") == 0;
        if (failed_launch) CHECK(tr_jv_str(tr_jv_get(upd, "error"), "")[0]);
        tr_json_free(root);
        if (failed_launch) break;
        nap_ms(20);
    }
    CHECK(failed_launch);

    /* Terminal launch success returns 200 with state "available" */
    CHECK(unlink(fail_path) == 0);
    CHECK(http_req(host_port, "POST", "/api/update/install", origin, "TEST12", NULL,
                   resp, sizeof(resp), &body) == 200);
    root = tr_json_parse(body, strlen(body));
    CHECK(root != NULL);
    CHECK(tr_jv_bool(tr_jv_get(root, "ok"), false) == true);
    CHECK(tr_jv_bool(tr_jv_get(root, "queued"), false) == true);
    upd = tr_jv_get(root, "update");
    CHECK(upd != NULL);
    CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "available"), ""), "9.9.9") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "latest"), ""), "9.9.9") == 0);
    CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "state"), ""), "available") == 0);
    CHECK(tr_jv_bool(tr_jv_get(upd, "launching"), false));
    tr_json_free(root);

    struct stat mst;
    bool launched = false;
    for (int i = 0; i < 100; ++i) {
        if (stat(marker_path, &mst) == 0 && mst.st_size >= 2) {
            launched = true;
            break;
        }
        nap_ms(10);
    }
    CHECK(launched);
    off_t first_size = mst.st_size;
    bool ready = false;
    for (int i = 0; i < 100; ++i) {
        CHECK(http_req(host_port, "GET", "/api/status", NULL, "TEST12", NULL,
                       resp, sizeof(resp), &body) == 200);
        root = tr_json_parse(body, strlen(body));
        upd = tr_jv_get(root, "update");
        CHECK(strcmp(tr_jv_str(tr_jv_get(upd, "state"), ""), "available") == 0);
        ready = !tr_jv_bool(tr_jv_get(upd, "launching"), true);
        tr_json_free(root);
        if (ready) break;
        nap_ms(10);
    }
    CHECK(ready);

    /* Repeated POST within cooldown returns 200 with launched:false and does not re-spawn */
    CHECK(http_req(host_port, "POST", "/api/update/install", origin, "TEST12", NULL,
                   resp, sizeof(resp), &body) == 200);
    root = tr_json_parse(body, strlen(body));
    CHECK(root != NULL);
    CHECK(tr_jv_bool(tr_jv_get(root, "ok"), false) == true);
    CHECK(tr_jv_bool(tr_jv_get(root, "launched"), true) == false);
    tr_json_free(root);
    CHECK(stat(marker_path, &mst) == 0 && mst.st_size == first_size);

    kill(pid, SIGTERM);
    int wstatus = 0;
    CHECK(waitpid(pid, &wstatus, 0) == pid);
    g_http_cleanup.host_pid = 0;
    CHECK(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);

    cleanup_http_contract();
}

static void test_notes_i18n(void) {
    static const char *const k_vars[3] = { "LC_ALL", "LC_MESSAGES", "LANG" };
    char *saved[3] = {0};
    for (int i = 0; i < 3; ++i) {
        const char *v = getenv(k_vars[i]);
        saved[i] = v ? strdup(v) : NULL;
    }
    const char *i18n_json =
        "{\"version\":\"2.5.0\",\"notes\":\"Top notes\",\"notesI18n\":{"
        "\"en\":\"En notes\",\"zh-Hans\":\"Hans notes\","
        "\"zh-Hant\":\"Hant notes\",\"ja\":\"Ja notes\"}}";
    const char *empty_i18n = "{\"version\":\"2.5.0\",\"notes\":\"Top notes\",\"notesI18n\":{}}";
    const char *partial_i18n =
        "{\"version\":\"2.5.0\",\"notes\":\"Top notes\",\"notesI18n\":{\"en\":\"En fb\",\"ja\":\"\"}}";
    static const struct { const char *all, *msg, *lang, *want; } k_cases[] = {
        { NULL, NULL, "zh_CN.UTF-8", "Hans notes" },
        { NULL, NULL, "zh_TW.UTF-8", "Hant notes" },
        { NULL, "ja_JP.UTF-8", "zh_CN.UTF-8", "Ja notes" },
        { "C", "POSIX", "sv_SE.UTF-8", "En notes" },
        { "C", NULL, NULL, "En notes" },
    };
    tr_update_info_t info;
    for (size_t i = 0; i < sizeof(k_cases) / sizeof(k_cases[0]); ++i) {
        const char *vals[3] = { k_cases[i].all, k_cases[i].msg, k_cases[i].lang };
        for (int j = 0; j < 3; ++j)
            (void)(vals[j] ? setenv(k_vars[j], vals[j], 1) : unsetenv(k_vars[j]));
        CHECK(tr_update_parse_manifest(i18n_json, strlen(i18n_json), "2.1.0", &info));
        CHECK(strcmp(info.notes, k_cases[i].want) == 0);
    }
    setenv("LC_ALL", "ja_JP.UTF-8", 1);
    CHECK(tr_update_parse_manifest(partial_i18n, strlen(partial_i18n), "2.1.0", &info));
    CHECK(strcmp(info.notes, "En fb") == 0);
    CHECK(tr_update_parse_manifest(empty_i18n, strlen(empty_i18n), "2.1.0", &info));
    CHECK(strcmp(info.notes, "Top notes") == 0);
    for (int i = 0; i < 3; ++i) {
        if (saved[i]) { setenv(k_vars[i], saved[i], 1); free(saved[i]); }
        else unsetenv(k_vars[i]);
    }
}

extern int test_update_platform_contracts(const char *files);

int main(int argc, char **argv) {
    test_semver_comparisons();
    test_manifest_parsing();
    test_foreign_files_are_refused();
    test_notes_i18n();
    test_command_formatting();
    test_command_stops_at_each_fault();
    g_checks += test_update_platform_contracts(FILES);
    test_fetch_cancellation();
    test_only_our_lists_are_accepted();
    test_default_list_address();
    if (TRUSTS_TEST_KEY) test_advancing_manifest_refresh();
    if (argc > 1 && argv[1][0]) {
        test_http_update_contract(argv[1]);
    }
    printf("[test_update_check] PASS (%d checks)\n", g_checks);
    return 0;
}
