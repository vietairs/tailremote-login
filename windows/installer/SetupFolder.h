#ifndef TAILREMOTE_SETUP_FOLDER_H
#define TAILREMOTE_SETUP_FOLDER_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TR_SETUP_FOLDER_CHARS 512 /* room for the path of the folder */

/*
 * Makes the folder that the setup unpacks into, and writes its path into `path`. Only SYSTEM and
 * administrators may use it and, if the setup runs without administrator rights, the person who
 * started it. With administrator rights it is in the Temp folder of Windows, else in the one of the
 * person. These are the rules of createProtectedStagingDir in ProtectedFs.h.
 *
 * While the result is open, nobody can delete the folder or put another one in its place. After an
 * error it is INVALID_HANDLE_VALUE, and GetLastError says why.
 */
HANDLE TrCreateSetupFolder(wchar_t *path);

/* One try, in `parent` and with this number in the name. Never uses a folder, file or link that is there. */
HANDLE TrMakeSetupFolder(const wchar_t *parent, uint64_t number, int elevated, wchar_t *path);

#ifdef __cplusplus
}
#endif

#endif /* TAILREMOTE_SETUP_FOLDER_H */
