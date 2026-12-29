#pragma once

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The composed form (NFC) of UTF-8 text, so that an accented letter gives the same bytes on
 * every keyboard. Korean letters typed as single parts and rare characters above U+FFFF stay
 * as they are, and so does text that is not UTF-8. NUL-terminated; the caller frees it. */
char *tr_nfc_utf8(const char *text, size_t n, size_t *out_n);

#ifdef __cplusplus
}
#endif
