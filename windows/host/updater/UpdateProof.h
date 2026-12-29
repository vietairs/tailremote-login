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
// A slow answer that is complete within this time is a good one.
inline constexpr DWORD kAnswerMs = 5000;
// `keyFile` empty is the file of this computer. Changes nothing, not even who may read that file.
// Each question makes a new connection, so it fails if the host takes no new one. `limitMs` is for everything
// together, from the connection to the end of the answer.
HostReply askHost(int port = 17581, const std::wstring& keyFile = {}, DWORD limitMs = kAnswerMs);
struct ProofQuestion {
    std::string version;  // the new one
    std::wstring program; // its TailRemote.exe
    HostReply before;     // of the old version, before the update
    int port = 17581;
    std::wstring keyFile;
    std::wstring person; // the account that the host runs in, if it is not that of this process or the system
    // The program that the update has started, if it is the host itself. Null with Remote Unlock, or if nobody
    // knows it. The caller closes it.
    HANDLE started = nullptr;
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
// The program at `path` that `parent` starts, as soon as it is there, or null after `timeoutMs`. The caller closes it.
HANDLE programStartedBy(DWORD parent, const std::wstring& path, DWORD timeoutMs);
// Asks the host that runs before the update, with some patience: a busy host must not look like one that
// is closed. A process that may not see the key counts as reached, but is not asked.
HostReply askRunningHost(const ProofQuestion& question);
// Whether the new version runs: for a while without a break, one and the same process answers with the
// new version, each way in that was open before is open again, and a login that was on is still on. If
// the old host did not take the key of this account, it is enough that the new program listens and
// answers. Another program on the port, or our program in the account of somebody else, proves nothing
// and never gets the key.
// If it ends before that, it has failed, also if it never listened, and also if somebody or something starts
// it again. A short time without a good answer in one run is no fault, if it then runs well. Only a person may
// quit it: if it ran well in the whole time until then, it counts as a version that runs.
bool newVersionRuns(const ProofQuestion& question, const ProofTimes& times = {});
// What goodProcess says when the new version answers, but a login that was on is off. No process has this number.
constexpr DWORD kLostLogin = 0xFFFFFFFF;
// What it says when the new version has the port, but does not answer as well as it must, or not at all.
constexpr DWORD kBadAnswer = 0xFFFFFFFE;
// For staysGood: a run of the new version has ended, and not because a person quit it.
constexpr DWORD kEnded = 0xFFFFFFFD;
// The process that answers as a running new version now, or 0.
DWORD goodProcess(const ProofQuestion& question);

// The exit code of TailRemote when a person quits it: from its menu, or with the command `stop`. With
// Remote Unlock, it is the exit code of the service. Nothing answers after a quit, so without it the
// check would take the new version for a broken one. A shutdown, a sign-out, the end for an update and
// other programs that ask are not a person who quits, or cannot be told from one.
// The program that checks can be the version before this one, so never change the code.
constexpr DWORD kQuitByPerson = 0x54525154;
constexpr int endCode(bool byPerson, int result) {
    return byPerson && result == 0 ? static_cast<int>(kQuitByPerson) : result;
}

// The code of a program that Windows ends because its session ends.
constexpr DWORD kEndOfSession = 0x40010004;

uint64_t fileTimeNow();
// When a process began and ended, as file times, or 0.
struct Life { uint64_t began = 0, ended = 0; };
Life lifeOf(HANDLE process);
// Keeps the program of a new version open, so that its end can be read later. Only the program itself, and
// those who may end it, can give it an exit code, and no other process gets its number in the meantime.
// It never forgets a run that ended badly, whatever runs after it.
class WatchedProgram {
public:
    // `start`: when the new version was started, as a file time. `marks`: where the service marks a fault.
    explicit WatchedProgram(uint64_t start = fileTimeNow(), HKEY marks = HKEY_LOCAL_MACHINE) : start_(start), marks_(marks) {}
    ~WatchedProgram();
    WatchedProgram(const WatchedProgram&) = delete;
    WatchedProgram& operator=(const WatchedProgram&) = delete;
    // What the update itself has started: the host, or the service that keeps one. So its end counts also if
    // nothing has listened until then.
    void watchFirst(DWORD process, bool isService);
    bool hasFirst() const { return firstId_ != 0; }
    // `host` listens now, in this session of Windows. `service` has started it, or is 0. True if this is
    // another run than before.
    bool see(DWORD host, DWORD service, DWORD session);
    // Nobody can say how the present run ends. So no quit counts from now on.
    void loseSight();
    // Whether the last run has ended, only because a person quit it, and none before it had a fault.
    bool wasQuit() const { return sure_ && !failed_ && endedByPerson(); }
    // Whether a run has ended in another way.
    bool hasFailed();

private:
    void close();
    bool endedByPerson() const;
    bool mayBeFollowedBy(DWORD service, DWORD session) const;

    uint64_t start_;
    HKEY marks_;
    DWORD hostId_ = 0, serviceId_ = 0, session_ = 0;
    DWORD firstId_ = 0;
    HANDLE host_ = nullptr, service_ = nullptr, first_ = nullptr;
    bool firstIsService_ = false;
    bool failed_ = false, sure_ = true;
};
// The time part alone. `process` gives the process that is good now, or 0. `wasQuit` says whether the last
// good one has ended because a person quit it. After an answer that was missing or bad, a quit no longer counts.
bool staysGood(const std::function<DWORD()>& process, const ProofTimes& times,
               const std::function<uint64_t()>& clock, const std::function<void(DWORD)>& pause,
               const std::function<bool()>& wasQuit = [] { return false; });

// One line in the system log, after the old version came back. `whole` false: some of its files did not.
void logPutBack(const std::string& newVersion, const std::string& oldVersion, bool whole);

} // namespace tv::updater
