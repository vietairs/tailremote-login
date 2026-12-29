// Who may say that a person quit TailRemote: the menu of its icon and the command `stop`, and nobody else.
// It uses the window of the real program and the real command. Windows itself is replaced where a call would
// reach the TailRemote or the service of this computer.
#include <winsock2.h>
#include <windows.h>
#define wWinMain trayProgram // this test has its own start
#include "../host/Main.cpp"
#undef wWinMain
#include "cli/CliInternal.h"
#include "login_test.h"
#include "own_settings.h"
#include <winsvc.h>

namespace tv { int runPanel(HINSTANCE, std::wstring_view, int) { return 1; } }
namespace installer { int runInstaller(HINSTANCE, int) { return 1; } }

// The entries through which this program calls Windows.
extern "C" {
extern void *__imp_TrackPopupMenu, *__imp_FindWindowW, *__imp_OpenSCManagerW, *__imp_OpenServiceW, *__imp_QueryServiceStatusEx,
    *__imp_ControlService, *__imp_CloseServiceHandle, *__imp_OpenEventW, *__imp_ShellExecuteExW, *__imp_accept;
}

namespace {

void replaceCall(void*& entry, void* function) {
    DWORD before = 0;
    CHECK(VirtualProtect(&entry, sizeof(void*), PAGE_READWRITE, &before));
    entry = function;
    VirtualProtect(&entry, sizeof(void*), before, &before);
}

std::wstring className(DWORD pid) { return L"TailRemote-test-window-" + std::to_wstring(pid); }

BOOL WINAPI chooseQuit(HMENU, UINT, int, int, int, HWND, const RECT*) { return 2; }

// The window of the icon in a program of its own. It ends as the real one does.
int runWindow() {
    const OwnSettings ownSettings;
    replaceCall(__imp_TrackPopupMenu, reinterpret_cast<void*>(&chooseQuit));
    const auto name = className(GetCurrentProcessId());
    WNDCLASSW wc{};
    wc.lpfnWndProc = messages;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = name.c_str();
    if (!RegisterClassW(&wc) || !CreateWindowW(name.c_str(), L"", 0, 0, 0, 0, 0, nullptr, nullptr, wc.hInstance, nullptr)) return 3;
    SetTimer(nullptr, 0, 60000, [](HWND, UINT, UINT_PTR, DWORD) { ExitProcess(4); });
    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) DispatchMessageW(&msg);
    return updater::endCode(quitByPerson, 0);
}

struct Window {
    PROCESS_INFORMATION process{};
    HWND handle = nullptr;
    Window() {
        wchar_t self[MAX_PATH]{};
        GetModuleFileNameW(nullptr, self, MAX_PATH);
        std::wstring command = L"\"" + std::wstring(self) + L"\" --window";
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        // Panels of a TailRemote on this computer have another port, so the menu does not close them.
        SetEnvironmentVariableW(L"TAILREMOTE_PANEL_PORT", L"1024");
        CHECK(CreateProcessW(self, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &process));
        const auto name = className(process.dwProcessId);
        // Not FindWindowW, which this test replaces.
        for (int i = 0; i < 200 && !handle; ++i) {
            Sleep(50);
            handle = FindWindowExW(nullptr, nullptr, name.c_str(), nullptr);
        }
        CHECK(handle != nullptr);
    }
    ~Window() {
        TerminateProcess(process.hProcess, 1);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }
    DWORD code() {
        DWORD out = STILL_ACTIVE;
        return WaitForSingleObject(process.hProcess, 10000) == WAIT_OBJECT_0 && GetExitCodeProcess(process.hProcess, &out) ? out : STILL_ACTIVE;
    }
};

void testTheWindowKnowsAPerson() {
    struct Case { UINT message; WPARAM w; LPARAM l; DWORD code; const char* what; };
    for (const auto& [message, w, l, code, what] : {
             Case{WM_APP + 1, 0, WM_RBUTTONUP, updater::kQuitByPerson, "Quit in the menu"},
             Case{WM_CLOSE, updater::kQuitByPerson, 0, updater::kQuitByPerson, "the command stop"},
             Case{WM_CLOSE, 0, 0, 0, "an update, or another program"},
             Case{WM_CLOSE, 1, 0, 0, "a close with another reason"}}) {
        Window window;
        CHECK(PostMessageW(window.handle, message, w, l));
        SAME(window.code(), code, what);
    }
}

// Windows as the command `stop` sees it.
struct Pretended {
    HWND window = nullptr;
    bool hasService = false, mayStop = true, isStopped = false, wasMarked = false;
    HANDLE byPerson = nullptr;
    std::wstring program, parameters;
} pretended;
SC_HANDLE handleOf(bool there) { return reinterpret_cast<SC_HANDLE>(static_cast<INT_PTR>(there ? 1 : 0)); }

HWND WINAPI findWindow(LPCWSTR name, LPCWSTR) { return std::wstring_view(name) == L"TailRemoteHost" ? pretended.window : nullptr; }
SC_HANDLE WINAPI openManager(LPCWSTR, LPCWSTR, DWORD) { return handleOf(true); }
SC_HANDLE WINAPI openService(SC_HANDLE, LPCWSTR name, DWORD) { return handleOf(pretended.hasService && std::wstring_view(name) == L"TailRemote"); }
BOOL WINAPI closeService(SC_HANDLE) { return TRUE; }
BOOL WINAPI queryService(SC_HANDLE, SC_STATUS_TYPE, LPBYTE out, DWORD, LPDWORD) {
    reinterpret_cast<SERVICE_STATUS_PROCESS*>(out)->dwCurrentState = pretended.isStopped ? SERVICE_STOPPED : SERVICE_RUNNING;
    return TRUE;
}
BOOL WINAPI controlService(SC_HANDLE, DWORD control, LPSERVICE_STATUS) {
    // The service looks at the event after this, so it must be set by now.
    pretended.wasMarked = control == SERVICE_CONTROL_STOP && WaitForSingleObject(pretended.byPerson, 0) == WAIT_OBJECT_0;
    if (pretended.wasMarked) SetEvent(pretended.byPerson);
    pretended.isStopped = pretended.mayStop;
    if (!pretended.mayStop) SetLastError(ERROR_ACCESS_DENIED);
    return pretended.mayStop;
}
HANDLE WINAPI openEvent(DWORD, BOOL, LPCWSTR name) {
    HANDLE copy = nullptr;
    if (std::wstring_view(name) == L"Global\\TailRemote.StoppedByPerson")
        DuplicateHandle(GetCurrentProcess(), pretended.byPerson, GetCurrentProcess(), &copy, 0, FALSE, DUPLICATE_SAME_ACCESS);
    return copy;
}
BOOL WINAPI execute(SHELLEXECUTEINFOW* info) {
    pretended.program = info->lpFile;
    pretended.parameters = info->lpParameters;
    pretended.isStopped = true;
    return TRUE;
}

void testTheCommandStop() {
    replaceCall(__imp_FindWindowW, reinterpret_cast<void*>(&findWindow));
    replaceCall(__imp_OpenSCManagerW, reinterpret_cast<void*>(&openManager));
    replaceCall(__imp_OpenServiceW, reinterpret_cast<void*>(&openService));
    replaceCall(__imp_CloseServiceHandle, reinterpret_cast<void*>(&closeService));
    replaceCall(__imp_QueryServiceStatusEx, reinterpret_cast<void*>(&queryService));
    replaceCall(__imp_ControlService, reinterpret_cast<void*>(&controlService));
    replaceCall(__imp_OpenEventW, reinterpret_cast<void*>(&openEvent));
    replaceCall(__imp_ShellExecuteExW, reinterpret_cast<void*>(&execute));
    if (gFailed) return; // then the command would reach the real TailRemote
    pretended.byPerson = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    const auto isMarked = [] { return WaitForSingleObject(pretended.byPerson, 0) == WAIT_OBJECT_0; };

    SAME(cli::runStop(), 0, "nothing runs");
    {
        Window window;
        pretended.window = window.handle;
        SAME(cli::runStop(), 0, "without the service");
        SAME(window.code(), updater::kQuitByPerson, "without the service: the code of the program");
        pretended.window = nullptr;
    }
    CHECK(!isMarked());

    pretended.hasService = true;
    SAME(cli::runStop(), 0, "with the service, as an administrator");
    CHECK(pretended.wasMarked && isMarked() && pretended.program.empty());

    // Without the right to stop the service. This test lies in a folder that others can change, so
    // only the program of Windows may get the rights, and it cannot say that a person asked.
    pretended.mayStop = pretended.isStopped = pretended.wasMarked = false;
    SAME(cli::runStop(), 0, "with the service, as another person");
    CHECK(pretended.wasMarked);
    SAME(isMarked(), false, "a stop that was refused leaves no mark for a later one");
    CHECK(pretended.program.ends_with(L"\\sc.exe") && pretended.parameters == L"stop TailRemote");

    // What TailRemote.exe does with administrator rights.
    pretended.mayStop = true;
    pretended.isStopped = pretended.wasMarked = false;
    SAME(stopServiceForPerson(), 0, "with administrator rights");
    CHECK(pretended.wasMarked && isMarked());
    pretended.mayStop = false;
    SAME(stopServiceForPerson(), 1, "with administrator rights, but refused");
    CHECK(!isMarked());
    pretended.hasService = false;
    SAME(stopServiceForPerson(), 1, "the service is gone");
    CHECK(!isMarked());
    CloseHandle(pretended.byPerson);
}

// A listener that breaks, or one that waits until somebody closes it.
std::atomic<bool> breaks{false}, *quitWithIt = nullptr;
SOCKET WSAAPI acceptNobody(SOCKET listener, sockaddr*, int*) {
    int type = 0, size = sizeof(type);
    while (!breaks && getsockopt(listener, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&type), &size) == 0) Sleep(10);
    if (breaks && quitWithIt) *quitWithIt = true;
    WSASetLastError(breaks ? WSAENETDOWN : WSAENOTSOCK);
    return INVALID_SOCKET;
}

// Then the program must not end like one that a person quit.
void testAListenerThatBreaksIsAnError() {
    void* const real = __imp_accept;
    replaceCall(__imp_accept, reinterpret_cast<void*>(&acceptNobody));
    enum How { Quit, Breaks, BreaksAndQuit };
    struct Case { How how; bool good; const char* what; };
    for (const auto& one : {Case{Quit, true, "a person quits"}, Case{Breaks, false, "the listener breaks"},
                            Case{BreaksAndQuit, false, "the listener breaks, and a person quits at that moment"}}) {
        const TempFolder folder;
        CHECK(fs::createDirectories(folder.file(L"web")));
        const HANDLE page = CreateFileW(folder.file(L"web\\index.html").c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
        CHECK(page != INVALID_HANDLE_VALUE);
        CloseHandle(page);
        std::atomic_bool quit{false};
        breaks = false;
        quitWithIt = one.how == BreaksAndQuit ? &quit : nullptr;
        HostTestOptions options;
        options.webDirOverride = folder.file(L"web");
        options.transferDirectory = folder.path;
        options.listening = [&](int) { (one.how == Quit ? quit : breaks) = true; };
        std::string error;
        SAME(serve(true, quit, nullptr, nullptr, &options, &error), one.good, one.what);
        SAME(error, "", std::string(one.what) + ": no message at the screen");
    }
    replaceCall(__imp_accept, real);
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::strcmp(argv[1], "--window") == 0) return runWindow();
    const OwnSettings ownSettings;
    testTheWindowKnowsAPerson();
    testAListenerThatBreaksIsAnError();
    testTheCommandStop();
    return finishTests("test_quit_by_person");
}
