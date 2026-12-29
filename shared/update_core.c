#include "update_core.h"
#include "login_crypto.h"

#include <stdint.h>
#include <string.h>

#define KEY_BYTES 91
#define KEY_DIGITS (2 * KEY_BYTES)
#define LIST_MAX (256u * 1024u)
#define URL_LIMIT 312

/* ---- Built-in keys and addresses ---- */

#ifdef TAILREMOTE_UPDATE_TEST_KEY

/* A test build trusts one test key and a web server on the same computer, and nothing else.
 * The setting has no quotation marks, so that every build tool can pass it on. */
#define UPDATE_TEXT_(x) #x
#define UPDATE_TEXT(x) UPDATE_TEXT_(x)
_Static_assert(sizeof(UPDATE_TEXT(TAILREMOTE_UPDATE_TEST_KEY)) == KEY_DIGITS + 1, "the test key needs 182 hex digits");

const char *const *update_keys(void) {
    static const char *const keys[] = { UPDATE_TEXT(TAILREMOTE_UPDATE_TEST_KEY), NULL };
    return keys;
}

const char *update_list_url(void) { return "http://127.0.0.1:8917/update-list.txt"; }
const char *update_release_url(void) { return "http://127.0.0.1:8917"; }
const char *update_files_url(void) { return "http://127.0.0.1:8917/"; }

#else

#include "update_keys.h"

#define KEY_LENGTH_OK(key) (sizeof(key) == 1 || sizeof(key) == KEY_DIGITS + 1)
_Static_assert(KEY_LENGTH_OK(UPDATE_KEY_1) && KEY_LENGTH_OK(UPDATE_KEY_2), "a public key needs 182 hex digits");

const char *const *update_keys(void) {
    static const char *const keys[] = { UPDATE_KEY_1, UPDATE_KEY_2, NULL };
    static const char *const only_first[] = { UPDATE_KEY_1, NULL };
    if (!keys[1][0]) return keys[0][0] ? only_first : keys + 2;
    return keys[0][0] ? keys : keys + 1;
}

const char *update_list_url(void) {
    return "https://github.com/vietairs/tailremote-login/releases/latest/download/update-list.txt";
}
const char *update_release_url(void) { return "https://github.com/vietairs/tailremote-login/releases"; }
const char *update_files_url(void) { return "https://github.com/vietairs/tailremote-login/releases/download/"; }

#endif

const char *update_guide_url(void) { return "https://github.com/vietairs/tailremote-login/blob/main/SKILL.md"; }

/* ---- Versions ---- */

typedef struct {
    int parts[4];
    char prerelease[UPDATE_VERSION_SIZE];
} version_t;

static bool isDigit(char c) { return c >= '0' && c <= '9'; }

/* Not isalnum: its answer depends on the language settings of the host. */
static bool isLetterOrDigit(char c) {
    return isDigit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static bool isBlank(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

/* Words of letters, digits and dashes with single dots between them. */
static bool dotWordsOk(const char *s, size_t n) {
    size_t word = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '.') {
            if (!word) return false;
            word = 0;
        } else if (isLetterOrDigit(s[i]) || s[i] == '-') {
            word++;
        } else {
            return false;
        }
    }
    return word > 0;
}

static bool numbersOk(const char *s, size_t n, int parts[4]) {
    size_t at = 0;
    int count = 0;
    while (at < n) {
        const size_t start = at;
        int value = 0;
        if (count == 4) return false;
        for (; at < n && s[at] != '.'; at++) {
            if (!isDigit(s[at]) || value > 999999) return false;
            value = value * 10 + (s[at] - '0');
        }
        if (at == start) return false;
        parts[count++] = value;
        if (at < n && ++at == n) return false;
    }
    return count >= 2;
}

static bool parseVersion(const char *raw, version_t *out, char text[UPDATE_VERSION_SIZE]) {
    memset(out, 0, sizeof(*out));
    text[0] = '\0';
    if (!raw) return false;
    while (isBlank(*raw)) raw++;
    if (*raw == 'v' || *raw == 'V') raw++;
    size_t n = strlen(raw);
    while (n && isBlank(raw[n - 1])) n--;
    if (!n || n >= UPDATE_VERSION_SIZE) return false;

    size_t core_n = n;
    const char *plus = memchr(raw, '+', core_n);
    if (plus) {
        core_n = (size_t)(plus - raw);
        if (!dotWordsOk(plus + 1, n - core_n - 1)) return false;
    }
    const char *dash = memchr(raw, '-', core_n);
    if (dash) {
        const size_t pre_n = core_n - (size_t)(dash - raw) - 1;
        if (!dotWordsOk(dash + 1, pre_n)) return false;
        memcpy(out->prerelease, dash + 1, pre_n); /* shorter than n, and ends with a zero from above */
        core_n = (size_t)(dash - raw);
    }
    if (!numbersOk(raw, core_n, out->parts)) return false;
    memcpy(text, raw, n);
    text[n] = '\0';
    return true;
}

static int compareText(const char *a, size_t a_n, const char *b, size_t b_n) {
    const int order = memcmp(a, b, a_n < b_n ? a_n : b_n);
    if (order) return order > 0 ? 1 : -1;
    return a_n == b_n ? 0 : a_n > b_n ? 1 : -1;
}

static int compareNumber(const char *a, size_t a_n, const char *b, size_t b_n) {
    while (a_n > 1 && *a == '0') { a++; a_n--; }
    while (b_n > 1 && *b == '0') { b++; b_n--; }
    if (a_n != b_n) return a_n > b_n ? 1 : -1;
    return compareText(a, a_n, b, b_n);
}

/* Word by word. Two numbers compare as numbers, a number comes before a word, and the
 * shorter one of two equal starts comes first. */
static int comparePrerelease(const char *a, const char *b) {
    while (*a && *b) {
        const size_t a_n = strcspn(a, "."), b_n = strcspn(b, ".");
        const bool a_number = strspn(a, "0123456789") == a_n, b_number = strspn(b, "0123456789") == b_n;
        const int order = a_number != b_number ? (a_number ? -1 : 1)
            : a_number ? compareNumber(a, a_n, b, b_n) : compareText(a, a_n, b, b_n);
        if (order) return order;
        a += a_n + (a[a_n] == '.');
        b += b_n + (b[b_n] == '.');
    }
    return *a ? 1 : *b ? -1 : 0;
}

bool update_version_read(const char *raw, char out[UPDATE_VERSION_SIZE]) {
    version_t unused;
    return parseVersion(raw, &unused, out);
}

bool update_version_newer(const char *offered, const char *installed) {
    version_t a, b;
    char unused[UPDATE_VERSION_SIZE];
    if (!parseVersion(offered, &a, unused) || !parseVersion(installed, &b, unused)) return false;
    for (int i = 0; i < 4; i++) {
        if (a.parts[i] != b.parts[i]) return a.parts[i] > b.parts[i];
    }
    /* A finished version comes after all its earlier ones: 2.5.1 after 2.5.1-login.1. */
    if (!a.prerelease[0] || !b.prerelease[0]) return !a.prerelease[0] && b.prerelease[0];
    return comparePrerelease(a.prerelease, b.prerelease) > 0;
}

/* ---- Signed list ---- */

static int hexDigit(char c) {
    return isDigit(c) ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

static bool hexBytes(const char *text, size_t digits, uint8_t *out) {
    for (size_t i = 0; i < digits; i += 2) {
        const int high = hexDigit(text[i]), low = hexDigit(text[i + 1]);
        if (high < 0 || low < 0) return false;
        out[i / 2] = (uint8_t)(high << 4 | low);
    }
    return true;
}

const char *update_list_open(const char *file, size_t n, const char *const *keys, size_t *list_n) {
    static const char tag[] = "tailremote-update-1 ";
    const size_t tag_n = sizeof(tag) - 1;
    uint8_t sig[72], key[KEY_BYTES]; /* 72 is the longest DER signature of a P-256 key */
    *list_n = 0;
    if (!file || !keys || n <= tag_n || n > LIST_MAX || memcmp(file, tag, tag_n)) return NULL;

    const char *hex = file + tag_n;
    const size_t left = n - tag_n;
    const char *line_end = memchr(hex, '\n', left < 2 * sizeof(sig) + 1 ? left : 2 * sizeof(sig) + 1);
    if (!line_end) return NULL;
    const size_t digits = (size_t)(line_end - hex);
    const char *list = line_end + 1;
    const size_t size = left - digits - 1;
    if (!digits || digits % 2 || !size || !hexBytes(hex, digits, sig)) return NULL;

    for (; *keys; keys++) {
        if (strlen(*keys) == KEY_DIGITS && hexBytes(*keys, KEY_DIGITS, key)
            && login_es256_verify(key, sizeof(key), (const uint8_t *)list, size, sig, digits / 2)) {
            *list_n = size;
            return list;
        }
    }
    return NULL;
}

/* ---- File addresses ---- */

bool update_file_url_ok(const char *url, const char *base) {
    if (!url || !base) return false;
    const size_t base_n = strlen(base);
    if (!base_n || base[base_n - 1] != '/' || strncmp(url, base, base_n)) return false;
    const char *file = url + base_n;
    if (!*file || strlen(url) >= URL_LIMIT) return false;
    /* Starts at the last slash of `base`, so that a second slash after it is seen too. */
    for (const char *c = file; *c; c++) {
        if (!isLetterOrDigit(*c) && !strchr("._-+/", *c)) return false;
        if ((*c == '/' || *c == '.') && c[-1] == *c) return false;
    }
    return true;
}
