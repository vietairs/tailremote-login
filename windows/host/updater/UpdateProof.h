#pragma once
#include <windows.h>
#include <cstdint>
#include <functional>
#include <string>

namespace tv::updater {

// How long a program waits for an installer that it started: the copy, the end of the old version,
// the proof, and the way back.
inline constexpr DWORD kInstallerWaitMs = 300000;

// Milliseconds since the start of Windows, without the time in which the computer slept.
uint64_t awakeMs();

// What the host on this computer says about itself.
struct HostReply {
    bool reached = false;  // it answered at all
    bool answered = false; // it took the local key and sent its state
    std::string version;
    bool tailscale = false; // open over Tailscale
    bool direct = false;    // open over Direct Network
    bool login = false;     // the login is on
};
// `keyFile` empty is the file of this computer. Changes nothing, not even who may read that file.
HostReply askHost(int port = 17581, const std::wstring& keyFile = {});
struct ProofQuestion {
    std::string version;  // the new one
    std::wstring program; // its TailRemote.exe
    HostReply before;     // of the old version, before the update
    int port = 17581;
    std::wstring keyFile;
    std::wstring person; // the account that the host runs in, if it is not that of this process or the system
};
struct ProofTimes {
    uint64_t steadyMs = 15000; // without a break
    uint64_t limitMs = 90000;
    DWORD pauseMs = 1000;
};
// The account of a process, also for an administrator who asks about another person. Empty if unknown.
std::wstring accountOf(DWORD pid);
// Whether a process may see the key: the service of TailRemote, this account, which can read the key
// anyway, and `person`. Everybody can start our program and take the port, so the program is not enough.
bool mayBeHost(DWORD pid, const std::wstring& person);
// Asks the host that runs before the update, with some patience: a busy host must not look like one that
// is closed. A process that may not see the key counts as reached, but is not asked.
HostReply askRunningHost(const ProofQuestion& question);
// Whether the new version runs: for a while without a break, one and the same process answers with the
// new version, each way in that was open before is open again, and a login that was on is still on. If
// the old host did not take the key of this account, it is enough that the new program listens and
// answers. Another program on the port, or our program in the account of somebody else, proves nothing
// and never gets the key.
bool newVersionRuns(const ProofQuestion& question, const ProofTimes& times = {});
// What goodProcess says when the new version answers, but a login that was on is off. No process has this number.
constexpr DWORD kLostLogin = 0xFFFFFFFF;
// The process that answers as a running new version now, or 0.
DWORD goodProcess(const ProofQuestion& question);
// The time part alone. `process` gives the process that is good now, or 0.
bool staysGood(const std::function<DWORD()>& process, const ProofTimes& times,
               const std::function<uint64_t()>& clock, const std::function<void(DWORD)>& pause);

// One line in the system log, after the old version came back. `whole` false: some of its files did not.
void logPutBack(const std::string& newVersion, const std::string& oldVersion, bool whole);

} // namespace tv::updater
