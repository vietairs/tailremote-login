#include "SetupFolder.h"
#include "WideText.h"
#include <sddl.h>

/* Everything here calls Windows directly. GetSecurityInfo, for example, would load a library, and the
 * setup often runs in a download folder, where somebody can put a false one beside it. */

static HANDLE fail(DWORD error) {
    SetLastError(error);
    return INVALID_HANDLE_VALUE;
}

static HANDLE own_token(void) {
    HANDLE token = NULL;
    return OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) ? token : NULL;
}

static int is_elevated(void) {
    HANDLE token = own_token();
    TOKEN_ELEVATION state;
    DWORD size = 0;
    int elevated;
    if (!token) return 0;
    elevated = GetTokenInformation(token, TokenElevation, &state, sizeof(state), &size) && state.TokenIsElevated;
    CloseHandle(token);
    return elevated;
}

/* Adds the person who runs the setup to the list of rights. */
static int add_person(wchar_t *list, size_t cap) {
    union {
        TOKEN_USER user;
        BYTE room[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    } info;
    DWORD size = 0;
    LPWSTR sid = NULL;
    HANDLE token = own_token();
    int ok;
    if (!token) return 0;
    ok = GetTokenInformation(token, TokenUser, &info, sizeof(info), &size) && ConvertSidToStringSidW(info.user.User.Sid, &sid);
    CloseHandle(token);
    if (!ok) return 0;
    ok = wcat_checked(list, cap, L"(A;OICI;FA;;;") && wcat_checked(list, cap, sid) && wcat_checked(list, cap, L")");
    LocalFree(sid);
    return ok;
}

/* Whether the open folder is a real one of ours. Between making and opening it, another account could
 * have put its own one there, if the folder above lets others do that. */
static int is_ours(HANDLE folder) {
    union {
        TOKEN_OWNER owner;
        BYTE room[sizeof(TOKEN_OWNER) + SECURITY_MAX_SID_SIZE];
    } wanted;
    union {
        SECURITY_DESCRIPTOR_RELATIVE sd;
        BYTE room[512];
    } found;
    BY_HANDLE_FILE_INFORMATION info;
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    PSID owner = NULL;
    BOOL defaulted = FALSE;
    DWORD flags = 0, size = 0;
    HANDLE token;
    int ok;
    if (!GetFileInformationByHandle(folder, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != FILE_ATTRIBUTE_DIRECTORY)
        return 0;
    /* A disk that keeps no rights, for example a USB stick, has no owners either. */
    if (GetVolumeInformationByHandleW(folder, NULL, 0, NULL, NULL, &flags, NULL, 0) && !(flags & FILE_PERSISTENT_ACLS))
        return 1;
    token = own_token();
    if (!token) return 0;
    ok = GetTokenInformation(token, TokenOwner, &wanted, sizeof(wanted), &size);
    CloseHandle(token);
    return ok &&
           GetKernelObjectSecurity(folder, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &found, sizeof(found), &size) &&
           GetSecurityDescriptorOwner(&found, &owner, &defaulted) && owner && EqualSid(owner, wanted.owner.Owner) &&
           GetSecurityDescriptorControl(&found, &control, &size) && (control & SE_DACL_PROTECTED);
}

/* Takes the path of the folder itself, so that a link on the way to it no longer counts. */
static void use_final_path(HANDLE folder, wchar_t *path) {
    wchar_t real[TR_SETUP_FOLDER_CHARS];
    const DWORD n = GetFinalPathNameByHandleW(folder, real, TR_SETUP_FOLDER_CHARS, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    /* \\?\C:\... With another form, for example of a network folder, the path stays as it is. */
    if (n < 7 || n >= TR_SETUP_FOLDER_CHARS || real[0] != L'\\' || real[1] != L'\\' || real[2] != L'?' || real[5] != L':') return;
    path[0] = 0;
    wcat_checked(path, TR_SETUP_FOLDER_CHARS, real + 4);
}

static int add_number(wchar_t *text, size_t cap, uint64_t number) {
    wchar_t digits[24];
    int at = 23;
    digits[at] = 0;
    do {
        digits[--at] = (wchar_t)(L'0' + number % 10);
        number /= 10;
    } while (number);
    return wcat_checked(text, cap, digits + at);
}

HANDLE TrMakeSetupFolder(const wchar_t *parent, uint64_t number, int elevated, wchar_t *path) {
    wchar_t list[300];
    SECURITY_ATTRIBUTES rights;
    HANDLE folder;
    BOOL made;
    DWORD error;
    const size_t length = wlen(parent);
    path[0] = 0;
    list[0] = 0;
    if (!length || !wcat_checked(path, TR_SETUP_FOLDER_CHARS, parent) ||
        (parent[length - 1] != L'\\' && !wcat_checked(path, TR_SETUP_FOLDER_CHARS, L"\\")) ||
        !wcat_checked(path, TR_SETUP_FOLDER_CHARS, L"TailRemote-setup-") || !add_number(path, TR_SETUP_FOLDER_CHARS, number))
        return fail(ERROR_BUFFER_OVERFLOW);
    if (!wcat_checked(list, 300, L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)") || (!elevated && !add_person(list, 300)))
        return fail(ERROR_ACCESS_DENIED);

    rights.nLength = sizeof(rights);
    rights.lpSecurityDescriptor = NULL;
    rights.bInheritHandle = FALSE;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(list, SDDL_REVISION_1, &rights.lpSecurityDescriptor, NULL))
        return INVALID_HANDLE_VALUE;
    made = CreateDirectoryW(path, &rights); /* fails if there is anything with this name */
    error = GetLastError();
    LocalFree(rights.lpSecurityDescriptor);
    if (!made) return fail(error);

    /* Without the right to list the files, Windows would not count this as a use of the folder. */
    folder = CreateFileW(path, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                         OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (folder == INVALID_HANDLE_VALUE) return folder;
    if (!is_ours(folder)) {
        CloseHandle(folder);
        return fail(ERROR_ACCESS_DENIED);
    }
    use_final_path(folder, path);
    return folder;
}

HANDLE TrCreateSetupFolder(wchar_t *path) {
    wchar_t parent[MAX_PATH];
    LARGE_INTEGER counter;
    uint64_t number;
    HANDLE folder = INVALID_HANDLE_VALUE;
    int i;
    const int elevated = is_elevated();
    /* With administrator rights, the Temp folder of the person is not good enough: programs without these rights can change it. */
    const DWORD n = elevated ? GetWindowsDirectoryW(parent, MAX_PATH) : GetTempPathW(MAX_PATH, parent);
    if (n == 0 || n >= MAX_PATH) return fail(ERROR_PATH_NOT_FOUND);
    if (elevated) {
        DWORD attributes;
        if (!wcat_checked(parent, MAX_PATH, L"\\Temp")) return fail(ERROR_PATH_NOT_FOUND);
        attributes = GetFileAttributesW(parent);
        if (attributes == INVALID_FILE_ATTRIBUTES || !(attributes & FILE_ATTRIBUTE_DIRECTORY) || (attributes & FILE_ATTRIBUTE_REPARSE_POINT))
            return fail(ERROR_PATH_NOT_FOUND);
    }
    /* The number is no secret. It only avoids names that are taken, because those are never used. */
    QueryPerformanceCounter(&counter);
    number = ((uint64_t)GetCurrentProcessId() << 32) ^ (uint64_t)counter.QuadPart ^ (uint64_t)GetTickCount64();
    for (i = 0; i < 32; ++i) {
        folder = TrMakeSetupFolder(parent, number, elevated, path);
        if (folder != INVALID_HANDLE_VALUE || GetLastError() != ERROR_ALREADY_EXISTS) break;
        number += 0x9E3779B97F4A7C15ULL;
    }
    return folder;
}
