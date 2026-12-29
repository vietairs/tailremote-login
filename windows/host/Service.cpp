#include "Service.h"
#include "LoginStore.h"
#include "ServiceLogin.h"
#include "media/DesktopSync.h"
#include "Firewall.h"
#include "SettingsStore.h"
#include "Tailnet.h"
#include "ProtectedFs.h"
#include "WinFs.h"
#include "updater/UpdateProof.h"
#include <objbase.h>
#include <sddl.h>
#include <shellapi.h>
#include <wtsapi32.h>
#include <cstdio>
#include <string>
#include <thread>
#include <chrono>
#include <vector>

namespace tv {
namespace {
constexpr wchar_t kServiceName[] = L"TailRemote";
constexpr wchar_t kServiceDisplay[] = L"TailRemote Remote Unlock Service";
constexpr wchar_t kServiceDesc[] = L"Allows TailRemote to stream and unlock the Windows lock screen and UAC prompts.";
constexpr wchar_t kServiceDeps[] = L"Tcpip\0";
static_assert(sizeof(kServiceDeps) == 7 * sizeof(wchar_t));
constexpr wchar_t kStopEventName[] = L"Global\\TailRemote.ServiceStop";
constexpr wchar_t kSasEventName[] = L"Global\\TailRemote.SendSAS";
constexpr wchar_t kPersonEventName[] = L"Global\\TailRemote.StoppedByPerson";
constexpr wchar_t kServiceDiagKey[] = L"SOFTWARE\\TailRemote\\ServiceDiag";
constexpr wchar_t kHostFaultValue[] = L"HostFaultInServiceFrom";

struct ScHandle {
    SC_HANDLE h = nullptr;
    ~ScHandle() { if (h) CloseServiceHandle(h); }
    operator SC_HANDLE() const { return h; }
};

struct WinHandle {
    HANDLE h = nullptr;
    ~WinHandle() { if (h) CloseHandle(h); }
    operator HANDLE() const { return h; }
};

SERVICE_STATUS_HANDLE gStatusHandle = nullptr;
SERVICE_STATUS gStatus{};
HANDLE gServiceStop = nullptr;
HANDLE gSessionEvent = nullptr;
bool gQuitByPerson = false;

void reportStatus(DWORD state, DWORD exitCode = NO_ERROR, DWORD waitHint = 0) {
    gStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    gStatus.dwCurrentState = state;
    gStatus.dwWin32ExitCode = exitCode;
    gStatus.dwWaitHint = waitHint;
    gStatus.dwControlsAccepted = state == SERVICE_RUNNING
        ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE)
        : 0;
    if (gStatusHandle) SetServiceStatus(gStatusHandle, &gStatus);
}

DWORD WINAPI serviceControlHandler(DWORD control, DWORD eventType, LPVOID, LPVOID) {
    switch (control) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        reportStatus(SERVICE_STOP_PENDING, NO_ERROR, 10000);
        if (gServiceStop) SetEvent(gServiceStop);
        return NO_ERROR;
    case SERVICE_CONTROL_SESSIONCHANGE:
        if (eventType == WTS_CONSOLE_CONNECT || eventType == WTS_CONSOLE_DISCONNECT ||
            eventType == WTS_SESSION_LOGON || eventType == WTS_SESSION_LOGOFF ||
            eventType == WTS_SESSION_UNLOCK) {
            if (gSessionEvent) SetEvent(gSessionEvent);
        }
        return NO_ERROR;
    case SERVICE_CONTROL_INTERROGATE:
        return NO_ERROR;
    default:
        return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

void enablePrivilege(HANDLE token, const wchar_t* name) {
    LUID luid{};
    if (!LookupPrivilegeValueW(nullptr, name, &luid)) return;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
}

HANDLE launchHostInSession(DWORD sessionId) {
    WinHandle processToken;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES, &processToken.h))
        return nullptr;
    enablePrivilege(processToken, SE_TCB_NAME);
    enablePrivilege(processToken, SE_ASSIGNPRIMARYTOKEN_NAME);
    enablePrivilege(processToken, SE_INCREASE_QUOTA_NAME);

    WinHandle dupToken;
    if (!DuplicateTokenEx(processToken, MAXIMUM_ALLOWED, nullptr, SecurityIdentification, TokenPrimary, &dupToken.h))
        return nullptr;
    if (!SetTokenInformation(dupToken, TokenSessionId, &sessionId, sizeof(sessionId)))
        return nullptr;

    std::wstring dir = executableDirectory();
    std::wstring cmd = L"\"" + fs::join(dir, L"TailRemote.exe") + L"\" --host";
    wchar_t desktop[] = L"winsta0\\default";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.lpDesktop = desktop;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessAsUserW(dupToken, nullptr, cmd.data(), nullptr, nullptr, FALSE,
                              CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT, nullptr, dir.c_str(), &si, &pi)) {
        return nullptr;
    }
    CloseHandle(pi.hThread);
    return pi.hProcess;
}

void logChildExit(DWORD pid, DWORD sessionId, bool hasExitCode, DWORD exitCode, DWORD queryErr) {
    wchar_t buf[256]{};
    if (hasExitCode) {
        swprintf_s(buf, L"TailRemote host child (pid=%lu, session=%lu) exited unexpectedly with code 0x%08lX (%lu)",
                   pid, sessionId, exitCode, exitCode);
    } else {
        swprintf_s(buf, L"TailRemote host child (pid=%lu, session=%lu) exited unexpectedly (GetExitCodeProcess failed: %lu)",
                   pid, sessionId, queryErr);
    }
    std::wstring dbg = std::wstring(buf) + L"\n";
    OutputDebugStringW(dbg.c_str());
    if (HANDLE eventLog = RegisterEventSourceW(nullptr, kServiceName)) {
        const WORD eventType = (hasExitCode && exitCode == 0) ? EVENTLOG_WARNING_TYPE : EVENTLOG_ERROR_TYPE;
        LPCWSTR strings[1] = { buf };
        ReportEventW(eventLog, eventType, 0, 1001, nullptr, 1, 0, strings, nullptr);
        DeregisterEventSource(eventLog);
    }
    SYSTEMTIME st{};
    GetSystemTime(&st);
    wchar_t iso[32]{};
    swprintf_s(iso, L"%04u-%02u-%02uT%02u:%02u:%02uZ",
               st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    const DWORD isoBytes = static_cast<DWORD>((wcslen(iso) + 1) * sizeof(wchar_t));
    RegSetKeyValueW(HKEY_LOCAL_MACHINE, kServiceDiagKey, L"LastChildExitAt", REG_SZ, iso, isoBytes);
    if (hasExitCode) {
        RegSetKeyValueW(HKEY_LOCAL_MACHINE, kServiceDiagKey, L"LastChildExitCode", REG_DWORD, &exitCode, sizeof(exitCode));
    } else {
        RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, kServiceDiagKey, L"LastChildExitCode");
    }
    markHostFault(hasExitCode, exitCode);
}

// True if the host still ran, and then ended without force and without an error.
bool stopChild(HANDLE& child, HANDLE stopEvent) {
    if (!child) return false;
    const bool ran = WaitForSingleObject(child, 0) == WAIT_TIMEOUT;
    if (stopEvent) SetEvent(stopEvent);
    DWORD code = 1;
    const bool ended = WaitForSingleObject(child, 3000) == WAIT_OBJECT_0;
    const bool good = ran && ended && GetExitCodeProcess(child, &code) && code == 0;
    if (!ended) {
        TerminateProcess(child, 0);
        WaitForSingleObject(child, 1000);
    }
    CloseHandle(child);
    child = nullptr;
    if (stopEvent) ResetEvent(stopEvent);
    return good;
}

bool ensureSoftwareSasPolicy() {
    constexpr wchar_t kPolicyKey[] = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";
    constexpr wchar_t kValueName[] = L"SoftwareSASGeneration";
    DWORD current = 0;
    DWORD size = sizeof(current);
    const LSTATUS st = RegGetValueW(
        HKEY_LOCAL_MACHINE, kPolicyKey, kValueName,
        RRF_RT_REG_DWORD, nullptr, &current, &size);
    if (st == ERROR_SUCCESS && size == sizeof(current)) {
        return (current & 1u) != 0;
    }
    if (st != ERROR_FILE_NOT_FOUND) {
        return false;
    }
    const DWORD desired = 1;
    return RegSetKeyValueW(
        HKEY_LOCAL_MACHINE, kPolicyKey, kValueName,
        REG_DWORD, &desired, sizeof(desired)) == ERROR_SUCCESS;
}

// Null if there is one of this name already, because somebody else can have made it.
HANDLE createProtectedEvent(const wchar_t* name, const wchar_t* rights) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            rights, SDDL_REVISION_1, &sd, nullptr)) {
        return nullptr;
    }
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
    HANDLE h = CreateEventW(&sa, FALSE, FALSE, name);
    const DWORD err = GetLastError();
    LocalFree(sd);
    if (h && err == ERROR_ALREADY_EXISTS) {
        CloseHandle(h);
        return nullptr;
    }
    return h;
}

void invokeSendSas() {
    HMODULE mod = LoadLibraryExW(L"sas.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!mod) return;
    using SendSasFn = VOID (WINAPI*)(BOOL);
    if (auto fn = reinterpret_cast<SendSasFn>(GetProcAddress(mod, "SendSAS"))) {
        fn(FALSE);
    }
    FreeLibrary(mod);
}

VOID WINAPI serviceMain(DWORD, LPWSTR*) {
    gStatusHandle = RegisterServiceCtrlHandlerExW(kServiceName, serviceControlHandler, nullptr);
    if (!gStatusHandle) return;
    reportStatus(SERVICE_START_PENDING, NO_ERROR, 3000);

    WinHandle stopEvt{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    WinHandle sessEvt{CreateEventW(nullptr, FALSE, FALSE, nullptr)};
    WinHandle childStopEvt{CreateEventW(nullptr, TRUE, FALSE, kStopEventName)};
    gServiceStop = stopEvt;
    gSessionEvent = sessEvt;
    if (!stopEvt || !sessEvt || !childStopEvt) {
        reportStatus(SERVICE_STOPPED, GetLastError());
        return;
    }

    reportStatus(SERVICE_RUNNING);
    ensureFirewallRules(fs::join(executableDirectory(), L"TailRemote.exe"));
    WinHandle sasEvt{ensureSoftwareSasPolicy() ? createProtectedEvent(kSasEventName, L"D:P(A;;GA;;;SY)") : nullptr};
    // Windows does not say who stops a service. So the command `stop` says it here, and only an administrator can.
    WinHandle personEvt{createProtectedEvent(kPersonEventName, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)")};

    gQuitByPerson = keepHost({stopEvt, sessEvt, childStopEvt, sasEvt, personEvt,
                              WTSGetActiveConsoleSessionId, launchHostInSession, logChildExit});
    if (takesAddressDown(HostEnd::ServiceStop)) takeAddressDownForLogin();
    gServiceStop = nullptr;
    gSessionEvent = nullptr;
    reportStatus(SERVICE_STOPPED);
}

// Returns the process, which may still be ending, or null.
HANDLE stopUserHost() {
    HWND existing = FindWindowW(L"TailRemoteHost", nullptr);
    if (!existing) return nullptr;
    DWORD pid = 0;
    GetWindowThreadProcessId(existing, &pid);
    HANDLE proc = pid ? OpenProcess(SYNCHRONIZE, FALSE, pid) : nullptr;
    // While login is on, the host takes its Tailscale address down before it ends.
    const bool untilEnd = proc && LoginStore::isOnInFiles();
    PostMessageW(existing, WM_CLOSE, 0, 0);
    if (untilEnd) WaitForSingleObject(proc, 6000);
    else for (int i = 0; i < 30 && IsWindow(existing); ++i) Sleep(100);
    return proc;
}

bool queryServiceStatus(SC_HANDLE svc, SERVICE_STATUS_PROCESS& ssp) {
    DWORD needed = 0;
    return QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                                reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed) != FALSE;
}

bool isServiceDisabled(SC_HANDLE svc) {
    DWORD cfgBytes = 0;
    QueryServiceConfigW(svc, nullptr, 0, &cfgBytes);
    if (cfgBytes == 0) return false;
    std::vector<BYTE> buf(cfgBytes);
    auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buf.data());
    if (!QueryServiceConfigW(svc, cfg, cfgBytes, &cfgBytes)) return false;
    return cfg->dwStartType == SERVICE_DISABLED;
}

bool isCancelled(const std::atomic_bool* cancel) {
    return cancel && cancel->load(std::memory_order_relaxed);
}

bool waitWhileServiceState(SC_HANDLE svc, DWORD pendingState, DWORD timeoutMs,
                           const std::atomic_bool* cancel, DWORD& stateOut) {
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    for (;;) {
        SERVICE_STATUS_PROCESS ssp{};
        if (!queryServiceStatus(svc, ssp)) return false;
        stateOut = ssp.dwCurrentState;
        if (stateOut != pendingState) return true;
        if (isCancelled(cancel) || GetTickCount64() >= deadline) return false;
        Sleep(100);
    }
}

bool waitForServiceRunning(SC_HANDLE svc, DWORD timeoutMs,
                           const std::atomic_bool* cancel, DWORD* lastStateOut = nullptr) {
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    for (;;) {
        SERVICE_STATUS_PROCESS ssp{};
        if (!queryServiceStatus(svc, ssp)) return false;
        if (lastStateOut) *lastStateOut = ssp.dwCurrentState;
        if (ssp.dwCurrentState == SERVICE_RUNNING) return true;
        if (ssp.dwCurrentState == SERVICE_STOPPED) return false;
        if (isCancelled(cancel) || GetTickCount64() >= deadline) return false;
        Sleep(100);
    }
}

struct ScopedStaCom {
    bool initialized = false;
    ScopedStaCom() {
        initialized = SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE));
    }
    ~ScopedStaCom() {
        if (initialized) CoUninitialize();
    }
};

struct ScopedMutexLock {
    HANDLE h = nullptr;
    bool locked = false;
    ~ScopedMutexLock() {
        if (locked && h) ReleaseMutex(h);
    }
    bool acquire(HANDLE mutex, DWORD timeoutMs, const std::atomic_bool* cancel) {
        h = mutex;
        const ULONGLONG deadline = GetTickCount64() + timeoutMs;
        for (;;) {
            const DWORD wait = WaitForSingleObject(h, 100);
            if (wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED) {
                locked = true;
                return true;
            }
            if (wait != WAIT_TIMEOUT) return false;
            if (isCancelled(cancel) || GetTickCount64() >= deadline) return false;
        }
    }
};
} // namespace

void markHostFault(bool hasExitCode, DWORD exitCode, HKEY root) {
    // When somebody signs out, Windows ends the host, and may refuse to load the next one until the service goes
    // on in another session. That says nothing about the program, which has not run in that case.
    constexpr DWORD notLoaded = 0xC0000142, notLoadedAtSignOut = 0xC000026B; // from ntstatus.h
    if (hasExitCode && (exitCode == updater::kEndOfSession || exitCode == notLoaded || exitCode == notLoadedAtSignOut)) return;
    const uint64_t began = updater::lifeOf(GetCurrentProcess()).began;
    if (began) RegSetKeyValueW(root, kServiceDiagKey, kHostFaultValue, REG_QWORD, &began, sizeof(began));
}

uint64_t serviceWithHostFault(HKEY root) {
    uint64_t began = 0;
    DWORD size = sizeof(began);
    return RegGetValueW(root, kServiceDiagKey, kHostFaultValue, RRF_RT_REG_QWORD, nullptr, &began,
                        &size) == ERROR_SUCCESS ? began : 0;
}

bool keepHost(const HostKeeper& parts) {
    HANDLE child = nullptr;
    DWORD childSession = 0xFFFFFFFF;
    ULONGLONG lastSasMs = 0;
    bool hadFault = false; // of any host since the start of the service, not only of the last one
    while (WaitForSingleObject(parts.stop, 0) != WAIT_OBJECT_0) {
        DWORD active = parts.session();
        if (active != 0xFFFFFFFF && (!child || active != childSession)) {
            if (child && !stopChild(child, parts.stopHost)) hadFault = true;
            ResetEvent(parts.stopHost);
            child = parts.launch(active);
            childSession = child ? active : 0xFFFFFFFF;
        }
        HANDLE waits[4]{};
        DWORD count = 0;
        const DWORD stopIdx = count++;
        waits[stopIdx] = parts.stop;
        const DWORD sessIdx = count++;
        waits[sessIdx] = parts.sessionChanged;
        DWORD sasIdx = 0xFFFFFFFF;
        if (parts.sendSas) {
            sasIdx = count++;
            waits[sasIdx] = parts.sendSas;
        }
        DWORD childIdx = 0xFFFFFFFF;
        if (child) {
            childIdx = count++;
            waits[childIdx] = child;
        }
        DWORD result = WaitForMultipleObjects(count, waits, FALSE, child ? 5000 : 1000);
        if (result == WAIT_OBJECT_0 + stopIdx) break;
        if (result == WAIT_OBJECT_0 + sessIdx) {
            settings::refreshLocalKeyAcl();
        }
        if (sasIdx != 0xFFFFFFFF && result == WAIT_OBJECT_0 + sasIdx) {
            const ULONGLONG now = GetTickCount64();
            if (lastSasMs == 0 || now < lastSasMs || (now - lastSasMs) >= 500ULL) {
                lastSasMs = now == 0 ? 1ULL : now;
                invokeSendSas();
            }
            continue;
        }
        if (child && result == WAIT_OBJECT_0 + childIdx) {
            DWORD exitCode = 0;
            const bool hasExitCode = GetExitCodeProcess(child, &exitCode) != FALSE;
            const DWORD queryErr = hasExitCode ? ERROR_SUCCESS : GetLastError();
            const DWORD pid = GetProcessId(child);
            parts.logExit(pid, childSession, hasExitCode, exitCode, queryErr);
            hadFault = true;
            CloseHandle(child);
            child = nullptr;
            childSession = 0xFFFFFFFF;
            if (WaitForSingleObject(parts.stop, 1000) == WAIT_OBJECT_0) break;
        }
    }

    const bool good = stopChild(child, parts.stopHost);
    return good && !hadFault && parts.byPerson && WaitForSingleObject(parts.byPerson, 0) == WAIT_OBJECT_0;
}

void wakeDisplay() {
    syncInputDesktop();
    SetThreadExecutionState(ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED);
    SendNotifyMessageW(HWND_BROADCAST, WM_SYSCOMMAND, SC_MONITORPOWER, -1);
    INPUT nudge{};
    nudge.type = INPUT_MOUSE;
    nudge.mi.dwFlags = MOUSEEVENTF_MOVE;
    SendInput(1, &nudge, sizeof(nudge));
}

bool syncInputDesktop() {
    return syncThreadInputDesktop();
}

bool triggerRemoteSas() {
    WinHandle evt{OpenEventW(EVENT_MODIFY_STATE, FALSE, kSasEventName)};
    if (!evt) return false;
    return SetEvent(evt) != FALSE;
}

bool serviceInstalled() {
    ScHandle scm{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    if (!scm) return false;
    ScHandle svc{OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS)};
    if (!svc) return false;
    SERVICE_STATUS_PROCESS ssp{};
    return queryServiceStatus(svc, ssp);
}

ServiceChildExit lastServiceChildExit() {
    ServiceChildExit out;
    DWORD code = 0;
    DWORD codeSize = sizeof(code);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, kServiceDiagKey, L"LastChildExitCode",
                     RRF_RT_REG_DWORD, nullptr, &code, &codeSize) == ERROR_SUCCESS &&
        codeSize == sizeof(code)) {
        out.hasExitCode = true;
        out.exitCode = code;
    }
    wchar_t atBuf[64]{};
    DWORD atBytes = sizeof(atBuf);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, kServiceDiagKey, L"LastChildExitAt",
                     RRF_RT_REG_SZ, nullptr, atBuf, &atBytes) == ERROR_SUCCESS &&
        atBuf[0]) {
        for (const wchar_t* p = atBuf; *p; ++p) {
            if (*p >= 0x20 && *p < 0x7F) out.at.push_back(static_cast<char>(*p));
        }
    }
    return out;
}

bool serviceManaged() {
    ScHandle scm{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    if (!scm) return false;
    ScHandle svc{OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG)};
    SERVICE_STATUS_PROCESS ssp{};
    if (!svc) {
        svc.h = OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS);
        return svc && queryServiceStatus(svc, ssp);
    }
    if (!queryServiceStatus(svc, ssp)) return false;
    if (ssp.dwCurrentState == SERVICE_RUNNING || ssp.dwCurrentState == SERVICE_START_PENDING ||
        ssp.dwCurrentState == SERVICE_CONTINUE_PENDING) {
        return true;
    }
    return !isServiceDisabled(svc);
}

int installService() {
    const std::wstring exeDir = executableDirectory();
    const std::wstring exePath = fs::join(exeDir, L"TailRemote.exe");
    if (!fs::isTrustedServiceExecutable(exePath)) {
        std::fprintf(stderr, "Refusing to install service from an unprotected path.\n");
        return static_cast<int>(packSetupError(SetupStage::ServiceConfig, ERROR_ACCESS_DENIED));
    }
    // This process may run as another administrator than the person at the computer. That person
    // keeps the settings and the login files, also after the service is gone.
    settings::setUser(fs::sessionUserSidString());
    if (!settings::preserveServiceUser())
        return static_cast<int>(packSetupError(SetupStage::ServiceConfig, ERROR_ACCESS_DENIED));
    WinHandle userHost{stopUserHost()};
    ensureFirewallRules(exePath);
    std::wstring binPath = L"\"" + exePath + L"\" --service";

    struct WinScmOps {
        const std::wstring& binPath;
        ScHandle scm;
        ScHandle svc;

        static uint32_t lastErr() {
            DWORD e = GetLastError();
            return e ? e : ERROR_GEN_FAILURE;
        }
        uint32_t openScm() {
            scm.h = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
            return scm ? 0u : lastErr();
        }
        uint32_t openService() {
            svc.h = OpenServiceW(scm, kServiceName, SERVICE_ALL_ACCESS);
            return svc ? 0u : lastErr();
        }
        uint32_t createService() {
            svc.h = CreateServiceW(
                scm, kServiceName, kServiceDisplay, SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                binPath.c_str(), nullptr, nullptr, kServiceDeps, nullptr, nullptr);
            return svc ? 0u : lastErr();
        }
        uint32_t changeConfig() {
            return ChangeServiceConfigW(
                       svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                       binPath.c_str(), nullptr, nullptr, kServiceDeps, nullptr, nullptr, kServiceDisplay)
                       ? 0u
                       : lastErr();
        }
        uint32_t deleteService() {
            return DeleteService(svc) ? 0u : lastErr();
        }
        void closeService() {
            if (svc.h) {
                CloseServiceHandle(svc.h);
                svc.h = nullptr;
            }
        }
        void setDescription() {
            SERVICE_DESCRIPTIONW desc{const_cast<LPWSTR>(kServiceDesc)};
            ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
        }
        uint32_t queryStatus(ServiceStatusInfo& out) {
            SERVICE_STATUS_PROCESS ssp{};
            DWORD needed = 0;
            if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed)) {
                return lastErr();
            }
            out.currentState = ssp.dwCurrentState;
            out.win32ExitCode = ssp.dwWin32ExitCode;
            return 0u;
        }
        uint32_t startService() {
            return StartServiceW(svc, 0, nullptr) ? 0u : lastErr();
        }
        // Also after a step that left no handle.
        void startAgain() {
            if ((scm || openScm() == 0) && (svc || openService() == 0)) (void)startService();
        }
        void sleepMs(uint32_t ms) { Sleep(ms); }
        bool installed() { return serviceInstalled(); }
    } ops{binPath, {}, {}};

    std::string error;
    const uint32_t result = startRemoteUnlock(ops, error);
    if (result != 0 && !error.empty()) std::fprintf(stderr, "%s\n", error.c_str());
    // The caller starts the host of the user again. That one gives up while the old one still runs.
    if (result != 0 && userHost) WaitForSingleObject(userHost, 6000);
    return static_cast<int>(result);
}

int uninstallService() {
    settings::setUser(fs::sessionUserSidString());
    settings::useSavedServiceUser();
    ScHandle scm{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    if (!scm) return static_cast<int>(packSetupError(SetupStage::ServiceOpenScm, GetLastError()));
    ScHandle svc{OpenServiceW(scm, kServiceName, SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE)};
    if (!svc) {
        const DWORD err = GetLastError();
        if (err != ERROR_SERVICE_DOES_NOT_EXIST) return static_cast<int>(packSetupError(SetupStage::ServiceRemove, err));
    } else {
        // The login files may move only once the service no longer uses them.
        SERVICE_STATUS_PROCESS ssp{};
        if (!queryServiceStatus(svc, ssp))
            return static_cast<int>(packSetupError(SetupStage::ServiceRemove, GetLastError()));
        if (ssp.dwCurrentState != SERVICE_STOPPED) {
            SERVICE_STATUS status{};
            if (ssp.dwCurrentState != SERVICE_STOP_PENDING && !ControlService(svc, SERVICE_CONTROL_STOP, &status))
                return static_cast<int>(packSetupError(SetupStage::ServiceRemove, GetLastError()));
            DWORD state = ssp.dwCurrentState;
            if (!waitWhileServiceState(svc, SERVICE_STOP_PENDING, 10000, nullptr, state) || state != SERVICE_STOPPED)
                return static_cast<int>(packSetupError(SetupStage::ServiceRemove, ERROR_SERVICE_REQUEST_TIMEOUT));
        }
    }
    struct WinScmOps {
        SC_HANDLE svc;
        uint32_t deleteService() {
            if (!settings::restoreServiceUserAccess()) return ERROR_ACCESS_DENIED;
            if (!svc || DeleteService(svc)) return 0;
            const DWORD err = GetLastError();
            if (err == ERROR_SERVICE_MARKED_FOR_DELETE) return 0;
            (void)settings::preserveServiceUser(); // the service stays
            return err ? err : ERROR_GEN_FAILURE;
        }
        void startService() { if (svc) StartServiceW(svc, 0, nullptr); }
    } ops{svc};
    std::string error;
    const uint32_t result = endRemoteUnlock(ops, error);
    if (result != 0 && !error.empty()) std::fprintf(stderr, "%s\n", error.c_str());
    return static_cast<int>(result);
}

int startService() {
    ScHandle scm{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    if (!scm) return 1;
    ScHandle svc{OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG | SERVICE_START)};
    if (!svc) return 2;
    if (isServiceDisabled(svc)) return 5;

    SERVICE_STATUS_PROCESS ssp{};
    if (!queryServiceStatus(svc, ssp)) return 2;
    if (ssp.dwCurrentState == SERVICE_RUNNING) return 0;

    DWORD state = ssp.dwCurrentState;
    if (state == SERVICE_STOP_PENDING) {
        if (!waitWhileServiceState(svc, SERVICE_STOP_PENDING, 10000, nullptr, state)) return 6;
        if (state == SERVICE_RUNNING) return 0;
    }

    if (state != SERVICE_START_PENDING && state != SERVICE_CONTINUE_PENDING) {
        if (!StartServiceW(svc, 0, nullptr) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
            return 3;
        }
    }
    return waitForServiceRunning(svc, 10000, nullptr) ? 0 : 4;
}

int requestStartService() {
    auto exe = fs::join(executableDirectory(), L"TailRemote.exe");
    if (!fs::exists(exe)) return 1;
    ScopedStaCom com;
    SHELLEXECUTEINFOW sei{sizeof(sei)};
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = L"runas";
    sei.lpFile = exe.c_str();
    sei.lpParameters = L"--start-service";
    sei.nShow = SW_HIDE;
    if (!ShellExecuteExW(&sei)) {
        return GetLastError() == ERROR_CANCELLED ? 2 : 1;
    }
    if (sei.hProcess) {
        WinHandle proc{sei.hProcess};
        if (WaitForSingleObject(proc, 15000) != WAIT_OBJECT_0) return 3;
        DWORD exitCode = 1;
        if (!GetExitCodeProcess(proc, &exitCode) || exitCode != 0) return 1;
    }
    return 0;
}

bool askServiceToStop(SC_HANDLE service) {
    WinHandle byPerson{OpenEventW(EVENT_MODIFY_STATE, FALSE, kPersonEventName)};
    if (byPerson) SetEvent(byPerson);
    SERVICE_STATUS status{};
    if (ControlService(service, SERVICE_CONTROL_STOP, &status)) return true;
    const DWORD error = GetLastError();
    if (byPerson) ResetEvent(byPerson); // a later end has another reason
    SetLastError(error);
    return false;
}

int stopServiceForPerson() {
    ScHandle scm{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    if (!scm) return 1;
    ScHandle svc{OpenServiceW(scm, kServiceName, SERVICE_STOP)};
    return svc && askServiceToStop(svc) ? 0 : 1;
}

ServiceStartResult ensureServiceRunning(bool allowElevation, const std::atomic_bool* cancel) {
    if (isCancelled(cancel)) return {ServiceStartStatus::Cancelled, ""};
    ScHandle scm{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    if (!scm) return {ServiceStartStatus::Failed, "Could not connect to the Windows Service Control Manager."};

    bool canStart = true;
    bool canQueryConfig = true;
    ScHandle svc{OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG | SERVICE_START)};
    if (!svc) {
        canStart = false;
        svc.h = OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    }
    if (!svc) {
        canQueryConfig = false;
        svc.h = OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS);
    }
    if (!svc) {
        if (GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) {
            return {ServiceStartStatus::NotManaged, ""};
        }
        return {ServiceStartStatus::Failed, "Could not query the TailRemote service."};
    }

    SERVICE_STATUS_PROCESS ssp{};
    if (!queryServiceStatus(svc, ssp)) {
        return {ServiceStartStatus::Failed, "Could not query the TailRemote service status."};
    }
    if (ssp.dwCurrentState == SERVICE_RUNNING) {
        return {ServiceStartStatus::AlreadyRunning, ""};
    }
    if (canQueryConfig && isServiceDisabled(svc)) {
        return {ServiceStartStatus::NotManaged, ""};
    }

    WinHandle startGuard{CreateMutexW(nullptr, FALSE, L"Local\\TailRemote.ServiceStart")};
    ScopedMutexLock startLock;
    if (startGuard && !startLock.acquire(startGuard, 25000, cancel)) {
        if (isCancelled(cancel)) return {ServiceStartStatus::Cancelled, ""};
        return {ServiceStartStatus::InProgress, ""};
    }

    if (!queryServiceStatus(svc, ssp)) {
        return {ServiceStartStatus::Failed, "Could not query the TailRemote service status."};
    }
    if (ssp.dwCurrentState == SERVICE_RUNNING) {
        return {ServiceStartStatus::AlreadyRunning, ""};
    }
    if (ssp.dwCurrentState == SERVICE_START_PENDING || ssp.dwCurrentState == SERVICE_CONTINUE_PENDING) {
        DWORD lastState = ssp.dwCurrentState;
        if (waitForServiceRunning(svc, 10000, cancel, &lastState)) {
            return {ServiceStartStatus::AlreadyRunning, ""};
        }
        if (isCancelled(cancel)) return {ServiceStartStatus::Cancelled, ""};
        if (lastState != SERVICE_STOPPED) {
            return {ServiceStartStatus::Failed, "Timed out waiting for the TailRemote service to start."};
        }
        ssp.dwCurrentState = SERVICE_STOPPED;
    }
    if (canQueryConfig && isServiceDisabled(svc)) {
        return {ServiceStartStatus::NotManaged, ""};
    }
    if (ssp.dwCurrentState == SERVICE_STOP_PENDING) {
        DWORD state = ssp.dwCurrentState;
        if (!waitWhileServiceState(svc, SERVICE_STOP_PENDING, 10000, cancel, state)) {
            if (isCancelled(cancel)) return {ServiceStartStatus::Cancelled, ""};
            return {ServiceStartStatus::Failed, "Timed out waiting for the TailRemote service to stop."};
        }
        if (state == SERVICE_RUNNING) {
            return {ServiceStartStatus::AlreadyRunning, ""};
        }
    }

    bool needElevation = !canStart;
    if (canStart) {
        if (!StartServiceW(svc, 0, nullptr)) {
            const DWORD err = GetLastError();
            if (err == ERROR_ACCESS_DENIED) {
                needElevation = true;
            } else if (err != ERROR_SERVICE_ALREADY_RUNNING) {
                return {ServiceStartStatus::Failed, "Could not start the TailRemote service."};
            }
        }
    }

    if (needElevation) {
        if (!allowElevation) {
            return {ServiceStartStatus::Failed, "Administrator privileges are required to start the TailRemote service."};
        }
        auto dir = executableDirectory();
        auto exe = fs::join(dir, L"TailRemote.exe");
        if (!fs::exists(exe)) {
            return {ServiceStartStatus::Failed, "Could not locate TailRemote.exe."};
        }
        std::wstring cmd = L"\"" + exe + L"\" --request-start-service";
        STARTUPINFOW si{sizeof(si)};
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                            CREATE_NO_WINDOW, nullptr, dir.c_str(), &si, &pi)) {
            return {ServiceStartStatus::Failed, "Could not start the TailRemote service (administrator privileges required)."};
        }
        CloseHandle(pi.hThread);
        WinHandle proc{pi.hProcess};
        for (;;) {
            const DWORD wait = WaitForSingleObject(proc, 100);
            if (wait == WAIT_OBJECT_0) break;
            if (wait != WAIT_TIMEOUT) {
                return {ServiceStartStatus::Failed, "Could not start the TailRemote service."};
            }
            if (isCancelled(cancel)) return {ServiceStartStatus::Cancelled, ""};
        }
        DWORD exitCode = 1;
        if (!GetExitCodeProcess(proc, &exitCode)) {
            return {ServiceStartStatus::Failed, "Could not start the TailRemote service."};
        }
        if (exitCode == 2) {
            return {ServiceStartStatus::Cancelled, "Administrator approval was cancelled while starting the TailRemote service."};
        }
        if (exitCode == 3) {
            return {ServiceStartStatus::Failed, "Timed out waiting for the TailRemote service to start."};
        }
        if (exitCode != 0) {
            return {ServiceStartStatus::Failed, "Could not start the TailRemote service (administrator privileges required)."};
        }
    }

    if (!waitForServiceRunning(svc, 10000, cancel)) {
        if (isCancelled(cancel)) return {ServiceStartStatus::Cancelled, ""};
        return {ServiceStartStatus::Failed, "Timed out waiting for the TailRemote service to start."};
    }
    return {ServiceStartStatus::Started, ""};
}

int runService() {
    SERVICE_TABLE_ENTRYW table[] = {
        {const_cast<LPWSTR>(kServiceName), serviceMain},
        {nullptr, nullptr}
    };
    const int result = StartServiceCtrlDispatcherW(table) ? 0 : 1; // the service runs in this call
    return updater::endCode(gQuitByPerson, result);
}
} // namespace tv
