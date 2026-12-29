#include "ScreenUser.h"
#include <windows.h>
#include <sddl.h>
#include <shellapi.h>
#include <userenv.h>
#include <wtsapi32.h>

namespace tv {
namespace {

struct UserToken {
    HANDLE handle = nullptr;
    UserToken() {
        const DWORD session = WTSGetActiveConsoleSessionId();
        if (session == 0xFFFFFFFF || !WTSQueryUserToken(session, &handle)) handle = nullptr;
    }
    ~UserToken() { if (handle) CloseHandle(handle); }
    UserToken(const UserToken&) = delete;
    UserToken& operator=(const UserToken&) = delete;
};

} // namespace

bool hasScreenUser() { return UserToken().handle != nullptr; }

std::wstring screenUserSid() {
    const UserToken token;
    alignas(TOKEN_USER) BYTE user[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD size = sizeof(user);
    LPWSTR text = nullptr;
    if (!token.handle || !GetTokenInformation(token.handle, TokenUser, user, size, &size) ||
        !ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(user)->User.Sid, &text)) return {};
    const std::wstring sid = text;
    LocalFree(text);
    return sid;
}

bool startForScreenUser(const std::wstring& app, const std::wstring& arguments, const std::wstring& folder,
                        HANDLE* process) {
    if (process) *process = nullptr;
    const UserToken token;
    if (!token.handle) return false;

    LPVOID environment = nullptr;
    const BOOL hasEnvironment = CreateEnvironmentBlock(&environment, token.handle, FALSE);

    std::wstring command = L"\"" + app + L"\"";
    if (!arguments.empty()) command += L" " + arguments;
    wchar_t desktop[] = L"winsta0\\default";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.lpDesktop = desktop;
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_SHOWNORMAL;
    PROCESS_INFORMATION pi{};
    const BOOL ok = CreateProcessAsUserW(token.handle, app.c_str(), command.data(), nullptr, nullptr, FALSE,
                                         hasEnvironment ? CREATE_UNICODE_ENVIRONMENT : 0,
                                         hasEnvironment ? environment : nullptr, folder.c_str(), &si, &pi);
    if (ok) {
        CloseHandle(pi.hThread);
        if (process) *process = pi.hProcess;
        else CloseHandle(pi.hProcess);
    }
    if (hasEnvironment && environment) DestroyEnvironmentBlock(environment);
    return ok != FALSE;
}

bool startForThisUser(const std::wstring& app, const std::wstring& arguments, const std::wstring& folder,
                      HANDLE* process) {
    if (process) *process = nullptr;
    SHELLEXECUTEINFOW info{sizeof(info)};
    info.fMask = SEE_MASK_NOASYNC | (process ? SEE_MASK_NOCLOSEPROCESS : 0);
    info.lpVerb = L"open";
    info.lpFile = app.c_str();
    info.lpParameters = arguments.empty() ? nullptr : arguments.c_str();
    info.lpDirectory = folder.c_str();
    info.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&info)) return false;
    if (process) *process = info.hProcess;
    return true;
}

} // namespace tv
