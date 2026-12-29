#include "tr_nfc.h"
#include "tr_nfc_table.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define MAX_PARTS 4 /* the most parts of one letter */

static int mark_class(uint32_t ch) {
    for (size_t i = 0; i < COUNT(NFC_MARKS); ++i) {
        if (ch >= NFC_MARKS[i][0] && ch - NFC_MARKS[i][0] < NFC_MARKS[i][1]) return NFC_MARKS[i][2];
    }
    return 0;
}

static const uint16_t *find_parts(const uint16_t (*table)[3], size_t count, uint32_t ch) {
    for (size_t i = 0; i < count; ++i) {
        if (table[i][0] == ch) return table[i];
    }
    return NULL;
}

static size_t take_apart(uint32_t ch, uint32_t *out) {
    const uint16_t *parts = ch < 0x80 ? NULL : find_parts(NFC_PAIRS, COUNT(NFC_PAIRS), ch);
    if (!parts && ch >= 0x80) parts = find_parts(NFC_ONLY_APART, COUNT(NFC_ONLY_APART), ch);
    if (!parts) {
        out[0] = ch;
        return 1;
    }
    size_t n = take_apart(parts[1], out);
    if (parts[2]) out[n++] = parts[2];
    return n;
}

static uint32_t put_together(uint32_t first, uint32_t second) {
    for (size_t i = 0; i < COUNT(NFC_PAIRS); ++i) {
        if (NFC_PAIRS[i][1] == first && NFC_PAIRS[i][2] == second) return NFC_PAIRS[i][0];
    }
    return 0;
}

/* Returns the length of the character at `p`, or 0 if it is not UTF-8. */
static size_t read_char(const unsigned char *p, size_t left, uint32_t *out) {
    if (p[0] < 0x80) {
        *out = p[0];
        return 1;
    }
    size_t len = p[0] >= 0xC2 && p[0] < 0xE0 ? 2 : (p[0] & 0xF0) == 0xE0 ? 3 : p[0] >= 0xF0 && p[0] < 0xF5 ? 4 : 0;
    if (len == 0 || len > left) return 0;
    uint32_t ch = p[0] & (0x7Fu >> len);
    for (size_t i = 1; i < len; ++i) {
        if ((p[i] & 0xC0) != 0x80) return 0;
        ch = ch << 6 | (p[i] & 0x3F);
    }
    *out = ch;
    return len;
}

static size_t write_char(uint32_t ch, char *out) {
    if (ch < 0x80) {
        out[0] = (char)ch;
        return 1;
    }
    size_t len = ch < 0x800 ? 2 : ch < 0x10000 ? 3 : 4;
    for (size_t i = len - 1; i > 0; --i, ch >>= 6) out[i] = (char)(0x80 | (ch & 0x3F));
    out[0] = (char)((0xF00u >> len) | ch);
    return len;
}

char *tr_nfc_utf8(const char *text, size_t n, size_t *out_n) {
    /* No part is longer in UTF-8 than 4 bytes, and the result has no more characters than parts. */
    uint32_t *chars = (uint32_t *)malloc((n * MAX_PARTS + 1) * sizeof(*chars));
    char *out = (char *)malloc(n * MAX_PARTS * 4 + 1);
    size_t count = 0, len = 0;
    bool valid = chars && out;
    for (size_t i = 0; valid && i < n;) {
        uint32_t ch = 0;
        size_t used = read_char((const unsigned char *)text + i, n - i, &ch);
        valid = used > 0;
        i += used;
        if (valid) count += take_apart(ch, chars + count);
    }
    if (!chars || !out) {
        free(chars);
        free(out);
        return NULL;
    }
    if (!valid) {
        free(chars);
        if (n > 0) memcpy(out, text, n);
        out[n] = '\0';
        *out_n = n;
        return out;
    }

    /* The class of a mark goes into the top byte. Marks on one letter are ordered by it. */
    for (size_t i = 0; i < count; ++i) chars[i] |= (uint32_t)mark_class(chars[i]) << 24;
    for (size_t i = 1; i < count; ++i) {
        const uint32_t ch = chars[i];
        size_t j = i;
        for (; ch >> 24 && j > 0 && chars[j - 1] >> 24 > ch >> 24; --j) chars[j] = chars[j - 1];
        chars[j] = ch;
    }

    size_t letter = 0, kept = 0;
    uint32_t last = 0;
    bool have_letter = false;
    for (size_t i = 0; i < count; ++i) {
        const uint32_t ch = chars[i] & 0xFFFFFF, own = chars[i] >> 24;
        const bool near = have_letter && (kept == letter + 1 || (last && last < own));
        const uint32_t whole = near ? put_together(chars[letter], ch) : 0;
        if (whole) {
            chars[letter] = whole;
            continue;
        }
        if (!own) {
            letter = kept;
            have_letter = true;
        }
        last = own;
        chars[kept++] = ch;
    }
    for (size_t i = 0; i < kept; ++i) len += write_char(chars[i], out + len);
    out[len] = '\0';
    *out_n = len;
    free(chars);
    return out;
}
