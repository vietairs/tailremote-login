#ifndef TAILREMOTE_WIDE_TEXT_H
#define TAILREMOTE_WIDE_TEXT_H

/* Small text helpers for the setup program, which has no C runtime. */
#include <stddef.h>

static size_t wlen(const wchar_t *s) {
    size_t n = 0;
    while (s[n]) ++n;
    return n;
}

/* Returns 0 if there is not enough room. */
static int wcat_checked(wchar_t *dst, size_t cap, const wchar_t *src) {
    size_t d = wlen(dst);
    size_t i = 0;
    while (src[i]) {
        if (d + 1 >= cap) return 0;
        dst[d++] = src[i++];
    }
    dst[d] = 0;
    return 1;
}

#endif /* TAILREMOTE_WIDE_TEXT_H */
