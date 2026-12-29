/* Runs the shared update test data against shared/update_core.c.
 * The same data runs through Swift on the Mac (UpdateCoreTests.swift).
 * Build this without TAILREMOTE_UPDATE_TEST_KEY: it checks the addresses of a normal build. */
#include "update_core.h"
#include "login_crypto.h"
#include "update_vectors.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static int g_failed, g_checks;

static void check(bool ok, const char *what, const char *name) {
    g_checks++;
    if (ok) return;
    g_failed++;
    fprintf(stderr, "FAILED: %s: %s\n", what, name);
}

static void checkText(const char *got, const char *want, const char *what) {
    check(!strcmp(got, want), what, got);
}

/* An allocation of exactly `n` bytes without a zero at the end, so that a memory checker sees
 * any read past the end. */
static char *copyOf(const char *text, size_t text_n, size_t n) {
    char *p = malloc(n ? n : 1);
    if (!p) abort();
    memset(p, ' ', n);
    memcpy(p, text, text_n < n ? text_n : n);
    return p;
}

static void testVersions(void) {
    for (size_t i = 0; i < COUNT(UPDATE_VERSIONS); i++) {
        char name[160];
        snprintf(name, sizeof(name), "\"%s\" over \"%s\"", UPDATE_VERSIONS[i].offered, UPDATE_VERSIONS[i].installed);
        check(update_version_newer(UPDATE_VERSIONS[i].offered, UPDATE_VERSIONS[i].installed) == UPDATE_VERSIONS[i].newer,
              "version order", name);
    }
    check(!update_version_newer(NULL, "2.5.1"), "version order", "no offered version");
    check(!update_version_newer("2.5.1", NULL), "version order", "no installed version");

    for (size_t i = 0; i < COUNT(UPDATE_VERSION_TEXTS); i++) {
        char out[64];
        memset(out, 'x', sizeof(out));
        const bool ok = update_version_read(UPDATE_VERSION_TEXTS[i].raw, out);
        check(ok == UPDATE_VERSION_TEXTS[i].ok, "version text", UPDATE_VERSION_TEXTS[i].raw);
        check(!strncmp(out, UPDATE_VERSION_TEXTS[i].clean, sizeof(out)), "clean version text", UPDATE_VERSION_TEXTS[i].raw);
    }
    char out[64] = "x";
    check(!update_version_read(NULL, out) && !out[0], "version text", "none");
}

/* Opens a list and checks that the answer is the part after line 1. */
static bool opens(const char *text, size_t fill_to, const char *const *keys, const char *name) {
    const size_t text_n = strlen(text), n = fill_to ? fill_to : text_n;
    char *file = copyOf(text, text_n, n);
    size_t list_n = 12345;
    const char *list = update_list_open(file, n, keys, &list_n);
    if (list) {
        const char *line = memchr(file, '\n', n);
        check(line && list == line + 1 && list_n == (size_t)(file + n - list), "place of the list", name);
    } else {
        check(!list_n, "length of a refused list", name);
    }
    free(file);
    return list != NULL;
}

static void testLists(void) {
    for (size_t i = 0; i < COUNT(UPDATE_LISTS); i++) {
        check(opens(UPDATE_LISTS[i].file, UPDATE_LISTS[i].fillTo, UPDATE_KEYS, UPDATE_LISTS[i].name) == UPDATE_LISTS[i].ok,
              "list", UPDATE_LISTS[i].name);
    }
    for (size_t i = 0; i < COUNT(UPDATE_HOST_LISTS); i++) {
        check(opens(UPDATE_HOST_LISTS[i].file, 0, UPDATE_KEYS, UPDATE_HOST_LISTS[i].name) == UPDATE_HOST_LISTS[i].ok,
              "list for the hosts", UPDATE_HOST_LISTS[i].name);
    }

    /* The first two rows are signed by key 1 and by key 2. */
    const char *const by_first = UPDATE_LISTS[0].file, *const by_second = UPDATE_LISTS[1].file;
    char cut[200], odd[200], letter[200];
    snprintf(cut, sizeof(cut), "%.*s", 180, UPDATE_KEYS[0]);
    snprintf(odd, sizeof(odd), "%s00", UPDATE_KEYS[0]);
    snprintf(letter, sizeof(letter), "%.*sx", 181, UPDATE_KEYS[0]);
    const char *const none[] = { NULL }, *const first[] = { UPDATE_KEYS[0], NULL };
    const char *const bad[] = { "", cut, odd, letter, NULL };
    const char *const last[] = { "", cut, odd, letter, UPDATE_KEYS[0], NULL };
    check(!opens(by_first, 0, none, "keys"), "keys", "none");
    check(!opens(by_first, 0, NULL, "keys"), "keys", "no table");
    check(!opens(by_first, 0, update_keys(), "keys"), "keys", "a throwaway key is not one of ours");
    check(opens(by_first, 0, first, "keys") && !opens(by_second, 0, first, "keys"), "keys", "only the first");
    check(opens(by_second, 0, UPDATE_KEYS + 1, "keys") && !opens(by_first, 0, UPDATE_KEYS + 1, "keys"), "keys", "only the second");
    check(!opens(by_first, 0, bad, "keys"), "keys", "only bad ones");
    check(opens(by_first, 0, last, "keys"), "keys", "a good one after bad ones");

    /* The signature also covers what comes after a zero byte. */
    size_t n = strlen(by_first);
    char *longer = copyOf(by_first, n, n + 2);
    longer[n] = '\0';
    check(!update_list_open(longer, n + 2, UPDATE_KEYS, &n) && !n, "list", "more after a zero byte");
    free(longer);

    n = 1;
    check(!update_list_open(NULL, 0, UPDATE_KEYS, &n) && !n, "list", "no file");
    for (size_t i = 0; i < strlen(by_first); i++) {
        char *file = copyOf(by_first, strlen(by_first), i);
        check(!update_list_open(file, i, UPDATE_KEYS, &n) && !n, "list", "cut off");
        free(file);
    }
}

static void testAddresses(void) {
    for (size_t i = 0; i < COUNT(UPDATE_ADDRESSES); i++) {
        check(update_file_url_ok(UPDATE_ADDRESSES[i].url, UPDATE_ADDRESSES[i].base) == UPDATE_ADDRESSES[i].ok,
              "address", UPDATE_ADDRESSES[i].name);
    }
    check(!update_file_url_ok(NULL, update_files_url()), "address", "none");
    check(!update_file_url_ok("https://github.com/a", NULL), "address", "no start");

    checkText(update_list_url(), "https://github.com/vietairs/tailremote-login/releases/latest/download/update-list.txt", "list address");
    checkText(update_release_url(), "https://github.com/vietairs/tailremote-login/releases", "release address");
    checkText(update_files_url(), "https://github.com/vietairs/tailremote-login/releases/download/", "file address");
    checkText(update_guide_url(), "https://github.com/vietairs/tailremote-login/blob/main/SKILL.md", "guide address");
}

/* True if the hosts can use the key. update_list_open skips any other key without a word, and
 * a host would then never offer an update. */
static bool keyLoads(const char *text) {
    uint8_t key[91];
    if (strlen(text) != 2 * sizeof(key) || strspn(text, "0123456789abcdef") != 2 * sizeof(key)) return false;
    for (size_t i = 0; i < sizeof(key); i++) {
        const char byte[3] = { text[2 * i], text[2 * i + 1], '\0' };
        key[i] = (uint8_t)strtoul(byte, NULL, 16);
    }
    return login_es256_key_ok(key, sizeof(key));
}

static void testKeys(void) {
    const char *const *const keys = update_keys();
    size_t n = 0;
    for (; keys[n]; n++) {
        check(keyLoads(keys[n]), "built-in key", keys[n]);
        check(strcmp(keys[n], UPDATE_KEYS[0]) && strcmp(keys[n], UPDATE_KEYS[1]), "a throwaway key is built in", keys[n]);
    }
    check(n <= 2, "built-in key", "number");
    check(n < 2 || strcmp(keys[0], keys[1]), "built-in key", "the spare key is the same key");
    check(keyLoads(UPDATE_KEYS[0]) && keyLoads(UPDATE_KEYS[1]), "keys", "the check itself");
}

int main(void) {
    testVersions();
    testLists();
    testAddresses();
    testKeys();
    printf("test_update: %d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}
