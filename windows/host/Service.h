#pragma once
#include <windows.h>
#include <atomic>
#include <cstdint>
#include <functional>
#include <string>

namespace tv {
struct ServiceChildExit {
    bool hasExitCode = false;
    DWORD exitCode = 0;
    std::string at;
};
enum class ServiceStartStatus {
    NotManaged,
    AlreadyRunning,
    Started,
    InProgress,
    Cancelled,
    Failed,
};
struct ServiceStartResult {
    ServiceStartStatus status = ServiceStartStatus::Failed;
    std::string error;
};
void wakeDisplay();
bool syncInputDesktop();
bool triggerRemoteSas();
bool serviceInstalled();
bool serviceManaged();
ServiceChildExit lastServiceChildExit();
int installService();
int uninstallService();
int startService();
int requestStartService();
// For the command `stop`. The service then ends with updater::kQuitByPerson. Needs administrator rights.
bool askServiceToStop(SC_HANDLE service);
int stopServiceForPerson();
ServiceStartResult ensureServiceRunning(bool allowElevation, const std::atomic_bool* cancel = nullptr);
int runService();
// What the service needs to keep a host in the session at the screen.
struct HostKeeper {
    HANDLE stop, sessionChanged, stopHost;
    HANDLE sendSas, byPerson; // or null
    std::function<DWORD()> session;
    std::function<HANDLE(DWORD session)> launch;
    std::function<void(DWORD pid, DWORD session, bool hasExitCode, DWORD exitCode, DWORD queryErr)> logExit;
};
// The service tells the check after an update that one of its hosts crashed or ended by itself, also one that
// never listened. The mark is in a key that only administrators can change, and it names the service process
// by its start. So no other account can make or remove it, and an old one says nothing about a new service.
// `root` is another key only in tests.
void markHostFault(bool hasExitCode, DWORD exitCode, HKEY root = HKEY_LOCAL_MACHINE);
// When the last service process with such a host began, as a file time, or 0.
uint64_t serviceWithHostFault(HKEY root = HKEY_LOCAL_MACHINE);
// Works until `stop`. True if a person stopped the service, and no host had a fault before that: a crash,
// an end by itself, or an end by force. The service starts the next host then, so only this remembers it.
bool keepHost(const HostKeeper& parts);
}
