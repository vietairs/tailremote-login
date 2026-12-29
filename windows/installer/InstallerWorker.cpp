#include "InstallerInternal.h"
#include "I18n.h"
#include "ScreenUser.h"
#include "SetupError.h"
#include "WinFs.h"
#include "updater/UpdateProof.h"
#include <windows.h>
#include <sddl.h>
#include <shellapi.h>
#include <cwchar>
#include <string_view>

namespace installer {
namespace {

std::wstring quoteWin32Arg(const std::wstring &arg) {
    std::wstring out = L"\"";
    for (size_t i = 0; i < arg.size(); ++i) {
        size_t bs = 0;
        while (i < arg.size() && arg[i] == L'\\') {
            ++bs;
            ++i;
        }
        if (i == arg.size()) {
            out.append(bs * 2, L'\\');
            break;
        } else if (arg[i] == L'"') {
            out.append(bs * 2 + 1, L'\\');
            out.push_back(L'"');
        } else {
            out.append(bs, L'\\');
            out.push_back(arg[i]);
        }
    }
    out.push_back(L'"');
    return out;
}

bool isRunningAsSystem() {
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID sysSid = nullptr;
    if (!AllocateAndInitializeSid(&ntAuth, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &sysSid))
        return false;
    BOOL isMember = FALSE;
    CheckTokenMembership(nullptr, sysSid, &isMember);
    FreeSid(sysSid);
    if (isMember != FALSE) return true;
    DWORD sessionId = 0;
    return ProcessIdToSessionId(GetCurrentProcessId(), &sessionId) && sessionId == 0;
}

// `process` gets the program, which the caller closes, or null if nobody knows it.
bool startInstalled(const std::wstring &installDir, bool openPanel, HANDLE *process = nullptr) {
    auto app = tv::fs::join(installDir, L"TailRemote.exe");
    if (!tv::fs::exists(app)) return false;
    const std::wstring how = openPanel ? L"" : L"--tray";
    return isRunningAsSystem() ? tv::startForScreenUser(app, how, installDir, process)
                               : tv::startForThisUser(app, how, installDir, process);
}

// The setup that asked for administrator rights waits for this event and starts TailRemote itself. So it
// runs for the person at the computer, also if another account gave its password for the rights. That
// account has its own Tailscale and would take over the settings folder.
std::wstring startEventName(DWORD setupPid) {
    return L"Local\\TailRemote.Setup.Start." + std::to_wstring(setupPid);
}

HANDLE createStartEvent() {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &sd,
                                                              nullptr))
        return nullptr;
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
    HANDLE event = CreateEventW(&sa, FALSE, FALSE, startEventName(GetCurrentProcessId()).c_str());
    LocalFree(sd);
    return event;
}

bool startThroughSetup(const std::wstring &installDir, HANDLE *process) {
    if (gSetupUiPid == 0) return false;
    HANDLE event = OpenEventW(EVENT_MODIFY_STATE, FALSE, startEventName(gSetupUiPid).c_str());
    if (!event) return false;
    const bool ok = SetEvent(event) != FALSE;
    CloseHandle(event);
    // Without an answer in this time, the check goes on without it.
    if (ok && process) *process = tv::updater::programStartedBy(gSetupUiPid, tv::fs::join(installDir, L"TailRemote.exe"), 10000);
    return ok;
}

} // namespace

bool canStartProgram() {
    return gSetupUiPid != 0 || !isRunningAsSystem() || tv::hasScreenUser();
}

std::wstring programStarter() {
    if (gSetupUiPid != 0) return tv::updater::accountOf(gSetupUiPid);
    return isRunningAsSystem() ? tv::screenUserSid() : std::wstring();
}

InstallerLaunchArgs parseInstallerCommandLine(const std::wstring &defaultDir, std::string &langOut) {
    InstallerLaunchArgs out;
    out.workerDir = defaultDir;
    int argc = 0;
    bool fromBootstrap = false;
    bool gotSetupExe = false;
    bool gotPayloadDir = false;
    if (LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc)) {
        auto ieq = [](const wchar_t *a, const wchar_t *b) { return _wcsicmp(a, b) == 0; };
        for (int i = 1; i < argc; ++i) {
            std::wstring_view arg(argv[i]);
            if (arg == L"--setup") continue;
            else if (arg == L"--from-bootstrap" && i <= 2) fromBootstrap = true;
            else if (arg == L"--setup-exe" && i + 1 < argc) {
                ++i;
                if (!gotSetupExe) { gSetupExe = argv[i]; gotSetupExe = true; }
            } else if (arg == L"--payload-dir" && i + 1 < argc) {
                ++i;
                if (!gotPayloadDir) { gPayloadDir = argv[i]; gotPayloadDir = true; }
            } else if (arg == L"--parent-pid" && i + 1 < argc) {
                ++i;
                if (!fromBootstrap) gSetupUiPid = wcstoul(argv[i], nullptr, 10);
            } else if (arg == L"--uninstall") out.uninstall = true;
            else if (ieq(argv[i], L"/VERYSILENT") || ieq(argv[i], L"/SILENT") ||
                     ieq(argv[i], L"/S") || ieq(argv[i], L"/quiet") || ieq(argv[i], L"/q") ||
                     ieq(argv[i], L"--silent")) out.silent = true;
            else if (arg == L"--open-panel") out.openPanelAfterSilent = true;
            else if (arg == L"--remote-unlock") out.silentRemoteUnlock = true;
            else if (arg == L"--no-remote-unlock") out.silentRemoteUnlock = false;
            else if (arg == L"--lang" && i + 1 < argc) langOut = tv::i18n::resolveLanguage(tv::i18n::toUtf8(argv[++i]));
            else if (arg == L"--run-uninstall" && !fromBootstrap) out.runUninstallWorker = true;
            else if (arg == L"--run-install" && !fromBootstrap) {
                out.runInstallWorker = true;
                if (i + 1 < argc) out.workerDir = argv[++i];
                if (i + 1 < argc) out.workerSvc = (std::wstring_view(argv[++i]) == L"1");
                if (i + 1 < argc) out.workerDesk = (std::wstring_view(argv[++i]) == L"1");
            }
        }
        LocalFree(argv);
    }
    return out;
}

std::optional<int> runInstallerWorkerOrSilent(const InstallerLaunchArgs &args, const std::wstring &installDir) {
    if (args.runInstallWorker) {
        std::wstring err;
        uint32_t code = 0;
        bool ok = performInstall(args.workerDir, args.workerSvc, args.workerDesk, err, &code);
        return ok ? 0 : static_cast<int>(code ? code : 1u);
    }
    if (args.runUninstallWorker) {
        std::wstring err;
        uint32_t code = 0;
        bool ok = performUninstall(err, &code);
        return ok ? 0 : static_cast<int>(code ? code : 1u);
    }
    if (args.silent) {
        if (!isElevated()) {
            SHELLEXECUTEINFOW sei{sizeof sei};
            sei.fMask = SEE_MASK_NOCLOSEPROCESS;
            sei.lpVerb = L"runas";
            auto exe = selfPath();
            sei.lpFile = exe.c_str();
            std::wstring elevParams = L"--setup --parent-pid " + std::to_wstring(GetCurrentProcessId());
            if (!gSetupExe.empty()) elevParams += L" --setup-exe " + quoteWin32Arg(gSetupExe);
            if (!gPayloadDir.empty()) elevParams += L" --payload-dir " + quoteWin32Arg(gPayloadDir);
            elevParams += args.uninstall ? L" --uninstall /VERYSILENT" : L" /VERYSILENT";
            if (!args.uninstall) {
                if (args.openPanelAfterSilent) elevParams += L" --open-panel";
                if (args.silentRemoteUnlock.has_value())
                    elevParams += *args.silentRemoteUnlock ? L" --remote-unlock" : L" --no-remote-unlock";
            }
            sei.lpParameters = elevParams.c_str();
            sei.nShow = SW_HIDE;
            HANDLE startEvent = args.uninstall ? nullptr : createStartEvent();
            if (!ShellExecuteExW(&sei)) {
                if (startEvent) CloseHandle(startEvent);
                return 1;
            }
            DWORD code = 1;
            if (sei.hProcess) {
                // The event comes first, so a last start is not lost when the installer ends right after it.
                const HANDLE waits[] = {startEvent ? startEvent : sei.hProcess, sei.hProcess};
                const DWORD count = startEvent ? 2 : 1;
                const uint64_t start = tv::updater::awakeMs();
                DWORD wait = WAIT_TIMEOUT;
                for (uint64_t past = 0; past < tv::updater::kInstallerWaitMs; past = tv::updater::awakeMs() - start) {
                    wait = WaitForMultipleObjects(count, waits, FALSE,
                                                  tv::updater::kInstallerWaitMs - static_cast<DWORD>(past));
                    if (!startEvent || wait != WAIT_OBJECT_0) break;
                    startInstalled(installDir, args.openPanelAfterSilent);
                    wait = WAIT_TIMEOUT;
                }
                if (wait == WAIT_OBJECT_0 + count - 1) {
                    GetExitCodeProcess(sei.hProcess, &code);
                } else if (wait == WAIT_TIMEOUT) {
                    code = tv::packSetupError(args.uninstall ? tv::SetupStage::Uninstall : tv::SetupStage::ServiceStart,
                                              ERROR_TIMEOUT);
                }
                CloseHandle(sei.hProcess);
            }
            if (startEvent) CloseHandle(startEvent);
            return static_cast<int>(code);
        }
        std::wstring err;
        uint32_t code = 0;
        bool installSvc = args.silentRemoteUnlock.value_or(isServiceInstalled());
        bool ok = args.uninstall ? performUninstall(err, &code)
                                 : performInstall(installDir, installSvc, false, err, &code, [&](HANDLE *process) {
                                       return startThroughSetup(installDir, process) ||
                                              startInstalled(installDir, args.openPanelAfterSilent, process);
                                   });
        return ok ? 0 : static_cast<int>(code ? code : 1u);
    }
    return std::nullopt;
}

bool runElevatedSetupWorker(HWND owner, bool uninstall, const std::wstring &dir, bool svc, bool desk,
                            std::wstring &errOut, uint32_t *codeOut) {
    std::wstring params = L"--setup --parent-pid " + std::to_wstring(GetCurrentProcessId());
    if (!gSetupExe.empty()) params += L" --setup-exe " + quoteWin32Arg(gSetupExe);
    if (!gPayloadDir.empty()) params += L" --payload-dir " + quoteWin32Arg(gPayloadDir);
    params += uninstall
        ? L" --run-uninstall"
        : (L" --run-install " + quoteWin32Arg(dir) + L" " + (svc ? L"1 " : L"0 ") + (desk ? L"1" : L"0"));
    SHELLEXECUTEINFOW sei{sizeof sei};
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.hwnd = owner;
    sei.lpVerb = L"runas";
    auto exe = selfPath();
    sei.lpFile = exe.c_str();
    sei.lpParameters = params.c_str();
    sei.nShow = SW_HIDE;
    if (!ShellExecuteExW(&sei)) {
        DWORD code = GetLastError();
        errOut = (code == ERROR_CANCELLED) ? L"CANCELLED" : L"Administrator approval required.";
        return false;
    }
    if (!sei.hProcess) {
        errOut = uninstall ? L"Uninstall could not be completed." : L"Installation could not be completed.";
        return false;
    }
    DWORD wait = WaitForSingleObject(sei.hProcess, tv::updater::kInstallerWaitMs);
    DWORD code = 1;
    if (wait == WAIT_OBJECT_0) {
        GetExitCodeProcess(sei.hProcess, &code);
    }
    CloseHandle(sei.hProcess);
    if (wait == WAIT_TIMEOUT) {
        errOut = uninstall ? L"Uninstall timed out." : L"Installation timed out.";
        return false;
    }
    if (wait != WAIT_OBJECT_0) {
        errOut = uninstall ? L"Uninstall could not be completed." : L"Installation could not be completed.";
        return false;
    }
    if (code != 0) {
        if (codeOut) *codeOut = code;
        errOut = tv::formatSetupError(code, uninstall);
        return false;
    }
    return true;
}

} // namespace installer
