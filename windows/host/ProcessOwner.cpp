#include <winsock2.h>
#include "ProcessOwner.h"
#include "WinFs.h"
#include <iphlpapi.h>
#include <sddl.h>
#include <tlhelp32.h>
#include <winsvc.h>
#include <vector>

namespace tv {
namespace {

// The number of the process that made a socket, and when, as a file time.
struct SocketOwner {
    DWORD pid = 0;
    uint64_t made = 0;
};

// `clientPort` 0 finds the listener.
SocketOwner findOwner(int clientPort, int serverPort) {
    if (clientPort < 0 || clientPort > 65535 || serverPort <= 0 || serverPort > 65535) return {};
    const auto table = clientPort ? TCP_TABLE_OWNER_MODULE_CONNECTIONS : TCP_TABLE_OWNER_MODULE_LISTENER;
    ULONG size = 0;
    if (GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, table, 0) != ERROR_INSUFFICIENT_BUFFER || size == 0) return {};
    size += 4096; // the table may grow in between
    std::vector<BYTE> buf(size);
    if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, table, 0) != NO_ERROR) return {};
    const auto* rows = reinterpret_cast<const MIB_TCPTABLE_OWNER_MODULE*>(buf.data());
    const DWORD loopback = htonl(INADDR_LOOPBACK);
    const u_short client = htons(static_cast<u_short>(clientPort)), server = htons(static_cast<u_short>(serverPort));
    for (DWORD i = 0; i < rows->dwNumEntries; ++i) {
        const auto& row = rows->table[i];
        if (row.dwLocalAddr == loopback && static_cast<u_short>(row.dwLocalPort) == (clientPort ? client : server) &&
            (!clientPort || (row.dwRemoteAddr == loopback && static_cast<u_short>(row.dwRemotePort) == server)))
            return {row.dwOwningPid, static_cast<uint64_t>(row.liCreateTimestamp.QuadPart)};
    }
    return {};
}

uint64_t fileTime(const FILETIME& time) { return static_cast<uint64_t>(time.dwHighDateTime) << 32 | time.dwLowDateTime; }

// When a process began, or 0 if nobody knows.
uint64_t beganAt(HANDLE process) {
    FILETIME began{}, ended, kernel, user;
    return process && GetProcessTimes(process, &began, &ended, &kernel, &user) ? fileTime(began) : 0;
}

// The owner, or 0 if its start does not fit the socket.
DWORD processOf(const SocketOwner& owner) {
    HANDLE proc = owner.pid ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, owner.pid) : nullptr;
    const uint64_t began = beganAt(proc);
    if (proc) CloseHandle(proc);
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    // A start in the future only says that the clock was set back since.
    return owner.made && began > owner.made && began <= fileTime(now) ? 0 : owner.pid;
}

// For a process that this account may not look into.
bool startedBy(DWORD parent, DWORD pid, const wchar_t* image) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    bool found = false;
    for (BOOL more = Process32FirstW(snap, &pe); more && !found; more = Process32NextW(snap, &pe))
        if (pe.th32ProcessID == pid) {
            found = pe.th32ParentProcessID == parent && _wcsicmp(pe.szExeFile, image) == 0;
            break;
        }
    CloseHandle(snap);
    return found;
}

} // namespace

DWORD runningServiceProcess(const wchar_t* name) {
    DWORD pid = 0;
    if (SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)) {
        if (SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_QUERY_STATUS)) {
            SERVICE_STATUS_PROCESS ssp{};
            DWORD needed = 0;
            if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed) &&
                ssp.dwCurrentState == SERVICE_RUNNING) pid = ssp.dwProcessId;
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
    return pid;
}

Account processAccount(DWORD pid, uint64_t before) {
    Account out;
    HANDLE proc = pid ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) : nullptr;
    HANDLE token = nullptr, asked = nullptr;
    const uint64_t began = beganAt(proc);
    DWORD state = 0;
    const bool runs = began && began <= before && GetExitCodeProcess(proc, &state) && state == STILL_ACTIVE;
    // Processes of the system often allow the question who they are, but no copy of the token.
    if (runs && (OpenProcessToken(proc, TOKEN_QUERY | TOKEN_DUPLICATE, &token) || OpenProcessToken(proc, TOKEN_QUERY, &token))) {
        alignas(TOKEN_USER) BYTE user[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
        BYTE admins[SECURITY_MAX_SID_SIZE];
        DWORD size = sizeof(user), adminsSize = sizeof(admins);
        LPWSTR text = nullptr;
        if (GetTokenInformation(token, TokenUser, user, size, &size) &&
            ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(user)->User.Sid, &text)) {
            out.sid = text;
            LocalFree(text);
        }
        BOOL admin = FALSE;
        if (DuplicateToken(token, SecurityIdentification, &asked) &&
            CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admins, &adminsSize) &&
            CheckTokenMembership(asked, admins, &admin)) out.admin = admin != FALSE;
    }
    for (HANDLE h : {asked, token, proc}) if (h) CloseHandle(h);
    return out;
}

DWORD connectedProcess(int clientPort, int serverPort) {
    return clientPort ? findOwner(clientPort, serverPort).pid : 0;
}
DWORD listeningProcess(int port) { return processOf(findOwner(0, port)); }

Account connectedAccount(int clientPort, int serverPort) {
    const auto owner = clientPort ? findOwner(clientPort, serverPort) : SocketOwner{};
    return processAccount(owner.pid, owner.made);
}

bool isSystemProcess(DWORD pid, const wchar_t* service, const wchar_t* image) {
    if (pid == 0) return false;
    const DWORD servicePid = runningServiceProcess(service);
    if (servicePid != 0 && servicePid == pid) return true;
    if (HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)) {
        wchar_t path[MAX_PATH]{};
        DWORD n = ARRAYSIZE(path);
        const bool imageOk = QueryFullProcessImageNameW(proc, 0, path, &n) &&
            _wcsicmp(fs::filename(std::wstring_view(path, n)).c_str(), image) == 0;
        CloseHandle(proc);
        if (!imageOk) return false;
        const auto sid = processAccount(pid).sid;
        if (!sid.empty()) return sid == L"S-1-5-18";
    } else if (GetLastError() != ERROR_ACCESS_DENIED) {
        return false;
    }
    return servicePid != 0 && startedBy(servicePid, pid, image);
}

DWORD serviceThatStarted(DWORD pid, const wchar_t* service, const wchar_t* image) {
    const DWORD servicePid = runningServiceProcess(service);
    return servicePid != 0 && startedBy(servicePid, pid, image) ? servicePid : 0;
}

} // namespace tv
