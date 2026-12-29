#pragma once
#include <windows.h>
#include <cstdint>
#include <string>

namespace tv {

// Who runs a process. Without a `sid`, nobody knows.
struct Account {
    std::wstring sid;
    bool admin = false; // with administrator rights, not only a member of the group
};
// Empty for a process that has ended, and for one that began after `before`, a file time.
Account processAccount(DWORD pid, uint64_t before = UINT64_MAX);

// The process at the other end of a connection inside this computer, or 0. Its start time does not
// count here: when the clock was set back, a process can seem to begin after its connection.
DWORD connectedProcess(int clientPort, int serverPort);
// The account of that process. Here the start time counts.
Account connectedAccount(int clientPort, int serverPort);
// The process that listens on 127.0.0.1, or 0.
DWORD listeningProcess(int port);

// Whether the process is the running service itself, one that the service started from `image`,
// or another process of the system from `image`.
bool isSystemProcess(DWORD pid, const wchar_t* service, const wchar_t* image);
// The process of the running service, if it has started this one from `image`. Else 0.
DWORD serviceThatStarted(DWORD pid, const wchar_t* service, const wchar_t* image);

// The process of a running service, or 0.
DWORD runningServiceProcess(const wchar_t* name);

} // namespace tv
