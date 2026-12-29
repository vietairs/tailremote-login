#pragma once

#include <stddef.h>

/* Opens a terminal with the installer of our release, or copies its command. Writes what happened
 * to `toast`. */
void tr_panel_start_update_install(const char *latest, const char *pkg_url, const char *sha256,
                                   char *toast, size_t cap);
