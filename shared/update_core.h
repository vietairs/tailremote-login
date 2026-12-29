#pragma once

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The rules for updates that are the same on every host: which version is newer, which update
 * list comes from us, and which file addresses belong to our releases. Every function is safe
 * to call from any thread. Each text and list may be hostile or NULL; the places for the
 * results must exist. */

#define UPDATE_VERSION_SIZE 64 /* with the zero at the end */

/* Cleans a version text: takes away blanks at both ends and a leading "v". The rest must be 2 to 4
 * numbers with dots, then optionally "-" and "+" parts of letters, digits, dashes and dots.
 * Returns false for anything else, and `out` is then empty. The result is safe in a file name. */
bool update_version_read(const char *raw, char out[UPDATE_VERSION_SIZE]);

/* True only if both texts are versions and `offered` is newer. The order is that of Semantic
 * Versioning 2.0: login.10 comes after login.9, and 2.5.1 after 2.5.1-login.1. */
bool update_version_newer(const char *offered, const char *installed);

/* Opens an update list. Line 1 of `file` is "tailremote-update-1 ", an ES256 signature in DER form
 * as lower-case hex, and one line feed. The signature covers all bytes after line 1. Returns the
 * start of these bytes inside `file` and their number if one of `keys` made the signature, else
 * NULL and 0. They end with `file` and not with a zero, so use the number.
 * `keys` ends with NULL. A key is 182 lower-case hex digits; others are skipped. */
const char *update_list_open(const char *file, size_t n, const char *const *keys, size_t *list_n);

/* True if `url` names a file below `base`, which must end with a slash. Hosts pass
 * update_files_url(); their tests pass the address of a local server.
 * Only the bytes before the first zero byte are checked. A JSON text can have a zero inside, and a
 * Swift or C++ string keeps what follows it. So the host must refuse such an address by itself. */
bool update_file_url_ok(const char *url, const char *base);

/* The built-in public keys and addresses. */
const char *const *update_keys(void);
const char *update_list_url(void);
const char *update_release_url(void);
const char *update_files_url(void);
const char *update_guide_url(void);

#ifdef __cplusplus
}
#endif
