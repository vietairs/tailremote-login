#include "tr_panel_update_install.h"
#include "host/tr_update.h"
#include "tr_omarchy.h"

#include <stdio.h>

void tr_panel_start_update_install(const char *latest, const char *pkg_url, const char *sha256,
                                   char *toast, size_t cap) {
    char cmd[TR_UPDATE_COMMAND_SIZE];
    if (tr_update_launch_terminal(latest, pkg_url, sha256)) {
        snprintf(toast, cap, "Opening terminal to update...");
    } else if (!tr_update_format_command(latest, pkg_url, sha256, cmd, sizeof(cmd))) {
        snprintf(toast, cap, "No update command available");
    } else if (tr_omarchy_copy_text(cmd)) {
        snprintf(toast, cap, "Copied update command");
    } else {
        snprintf(toast, cap, "Install wl-clipboard to copy");
    }
}
