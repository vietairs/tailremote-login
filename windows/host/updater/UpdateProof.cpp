#include <winsock2.h>
#include "UpdateProof.h"
#include "HttpClient.h"
#include "I18n.h"
#include "Json.h"
#include "ProcessOwner.h"
#include "ProtectedFs.h"
#include "Service.h"
#include "SettingsStore.h"
#include "UpdaterInternal.h"
#include <tlhelp32.h>
#include <memory>
#include <thread>

namespace tv::updater {
namespace {

// The program of a process, or empty if this account may not know it.
std::wstring programOf(DWORD pid) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process) return {};
    std::wstring path(32768, L'\0');
    DWORD n = static_cast<DWORD>(path.size());
    const bool known = QueryFullProcessImageNameW(process, 0, path.data(), &n) != FALSE;
    CloseHandle(process);
    path.resize(known ? n : 0);
    return path;
}

// The process that listens, if it can be the new version, or 0. `isNew`: it surely is.
DWORD newProcess(const ProofQuestion& question, bool* isNew = nullptr) {
    const DWORD process = listeningProcess(question.port);
    if (!mayBeHost(process, question.person)) return 0;
    const auto program = programOf(process);
    const bool same = detail::pathsEquivalent(program, question.program);
    if (isNew) *isNew = same;
    return same || program.empty() ? process : 0;
}

// The time limits of WinHTTP are for single steps, and end late. So another thread asks, and this one waits for
// it only for `limitMs`. A question that is late ends by itself soon after that.
http::ClientResponse askWithin(DWORD limitMs, int port, std::wstring headers) {
    struct Question {
        http::ClientResponse reply;
        HANDLE done = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        ~Question() { if (done) CloseHandle(done); }
    };
    const auto question = std::make_shared<Question>();
    const uint64_t start = awakeMs();
    std::thread([=] {
        http::RequestOptions request;
        request.path = L"/api/status";
        request.headers = headers.c_str();
        request.maxBytes = 1024 * 1024;
        request.shouldCancel = [=] { return awakeMs() - start >= limitMs; };
        const int limit = static_cast<int>(limitMs);
        question->reply = http::requestDirect(L"127.0.0.1", static_cast<uint16_t>(port), request, limit, limit, limit, limit);
        SetEvent(question->done);
    }).detach();
    if (WaitForSingleObject(question->done, limitMs) != WAIT_OBJECT_0) return {};
    return std::move(question->reply);
}

constexpr uint64_t kTicksPerSecond = 10000000;
uint64_t ticksOf(const FILETIME& time) { return static_cast<uint64_t>(time.dwHighDateTime) << 32 | time.dwLowDateTime; }

HANDLE openToWatch(DWORD pid) { return OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid); }

// How a process has ended, or STILL_ACTIVE.
DWORD codeOf(HANDLE process) {
    DWORD code = STILL_ACTIVE;
    if (!process || WaitForSingleObject(process, 0) != WAIT_OBJECT_0) return STILL_ACTIVE;
    // Without an answer, it counts as an error.
    return GetExitCodeProcess(process, &code) ? code : 1;
}

} // namespace

uint64_t awakeMs() {
    ULONGLONG now = 0;
    return QueryUnbiasedInterruptTime(&now) ? now / 10000 : GetTickCount64();
}

std::wstring accountOf(DWORD pid) {
    // Without this right, Windows tells an administrator nothing about the process of another person.
    fs::enableProcessPrivilege(SE_DEBUG_NAME);
    return processAccount(pid).sid;
}

bool mayBeHost(DWORD pid, const std::wstring& person) {
    if (pid == 0) return false;
    const auto account = accountOf(pid);
    if (!account.empty() && (account == accountOf(GetCurrentProcessId()) || account == person)) return true;
    return isSystemProcess(pid, L"TailRemote", L"TailRemote.exe");
}

HANDLE programStartedBy(DWORD parent, const std::wstring& path, DWORD timeoutMs) {
    for (const uint64_t start = awakeMs();; Sleep(20)) {
        HANDLE found = nullptr;
        const HANDLE all = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        PROCESSENTRY32W entry{};
        entry.dwSize = sizeof(entry);
        for (BOOL more = all != INVALID_HANDLE_VALUE && Process32FirstW(all, &entry); more && !found; more = Process32NextW(all, &entry))
            if (entry.th32ParentProcessID == parent && detail::pathsEquivalent(programOf(entry.th32ProcessID), path))
                found = openToWatch(entry.th32ProcessID);
        if (all != INVALID_HANDLE_VALUE) CloseHandle(all);
        if (found || awakeMs() - start >= timeoutMs) return found;
    }
}

HostReply askHost(int port, const std::wstring& keyFile, DWORD limitMs) {
    HostReply out;
    const std::string origin = "http://127.0.0.1:" + std::to_string(port);
    // Else WinHTTP uses the connection of the last question again, and a host that takes no new one looks healthy.
    std::wstring headers = L"Connection: close\r\nOrigin: " + i18n::toWide(origin) + L"\r\n";
    // With a path, this only reads. Without one, it also gives the folder of the settings to the
    // account of this process, and that can be another administrator than the person at the computer.
    const std::string key = settings::readLocalKey(keyFile.empty() ? settings::defaultLocalKeyPath() : keyFile);
    if (!key.empty()) headers += std::wstring(settings::kLocalKeyHeaderW) + L": " + i18n::toWide(key) + L"\r\n";
    const auto reply = askWithin(limitMs, port, headers);
    out.reached = reply.status != 0;
    if (key.empty() || reply.status != 200 || !reply.transportOk || reply.truncated) return out;
    const auto doc = JsonDoc::parse(reply.body);
    const auto status = doc.root();
    if (!status.isObject()) return out;
    out.answered = true;
    out.version = status["update"].str("current");
    out.tailscale = !status.str("url").empty();
    out.direct = status["direct"].boolean("enabled", false) && status["direct"].str("error").empty();
    out.login = status.boolean("login", false);
    return out;
}

HostReply askRunningHost(const ProofQuestion& question) {
    HostReply out;
    for (int i = 0; i < 3; ++i) {
        if (i) Sleep(1000);
        const DWORD process = listeningProcess(question.port);
        if (process == 0) break;
        if (!mayBeHost(process, question.person)) {
            out.reached = true;
            break;
        }
        // Longer than in the check: without this answer, the check would not know what must be open again.
        out = askHost(question.port, question.keyFile, 8000);
        if (out.answered) break;
    }
    return out;
}

DWORD goodProcess(const ProofQuestion& question) {
    bool isNew = false;
    const DWORD process = newProcess(question, &isNew);
    if (process == 0) return 0;
    const auto now = askHost(question.port, question.keyFile);
    // Not the process of a moment ago, if another one has taken its place. A host that ends closes its port first.
    if (listeningProcess(question.port) != process) return 0;
    if (!now.reached) return kBadAnswer;
    // The old host took the key, so the new one must take it too.
    if (!now.answered) return question.before.answered ? kBadAnswer : isNew ? process : 0;
    if (now.version != question.version) return kBadAnswer;
    const auto& before = question.before;
    // The host reads the login before its first answer, so it does not come later.
    if (before.login && !now.login) return kLostLogin;
    return (now.tailscale || !before.tailscale) && (now.direct || !before.direct) ? process : kBadAnswer;
}

uint64_t fileTimeNow() {
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    return ticksOf(now);
}

Life lifeOf(HANDLE process) {
    FILETIME began{}, ended{}, kernel, user;
    if (!process || !GetProcessTimes(process, &began, &ended, &kernel, &user)) return {};
    return {ticksOf(began), codeOf(process) == STILL_ACTIVE ? 0 : ticksOf(ended)};
}

WatchedProgram::~WatchedProgram() {
    close();
    if (first_) CloseHandle(first_);
}

void WatchedProgram::watchFirst(DWORD process, bool isService) {
    if (firstId_ || !process || !(first_ = openToWatch(process))) return;
    firstId_ = process;
    firstIsService_ = isService;
}

bool WatchedProgram::see(DWORD host, DWORD service, DWORD session) {
    if (host == hostId_) return false;
    hasFailed(); // for the last time for the run before
    const bool isFirst = hostId_ == 0 && sure_;
    if (hostId_) {
        // The port is free a moment before the end.
        WaitForSingleObject(host_, 5000);
        if (service_ && service != serviceId_) WaitForSingleObject(service_, 5000);
        if (!mayBeFollowedBy(service, session)) failed_ = true;
    }
    close();
    host_ = openToWatch(host);
    if (service) service_ = openToWatch(service);
    if (!host_ || (service && !service_)) {
        loseSight();
        return true;
    }
    hostId_ = host;
    serviceId_ = service;
    session_ = session;
    // The one that the update started may begin and listen as late as it likes.
    if (!isFirst || (service ? service : host) == firstId_) return true;
    const uint64_t began = lifeOf(service_ ? service_ : host_).began;
    // The program ends without an error if another one runs already. If this one began later, it is not that one.
    if (first_ && firstIsService_ == (service != 0) && codeOf(first_) == 0 && began >= lifeOf(first_).ended) failed_ = true;
    // If it began late, there can have been one before it that did not get so far.
    if (began == 0 || began > start_ + 5 * kTicksPerSecond) sure_ = false;
    return true;
}

void WatchedProgram::loseSight() {
    close();
    sure_ = false;
}

void WatchedProgram::close() {
    for (HANDLE* process : {&host_, &service_}) {
        if (*process) CloseHandle(*process);
        *process = nullptr;
    }
    hostId_ = serviceId_ = 0;
}

bool WatchedProgram::endedByPerson() const {
    // The service starts its host again after every other end. So there, only the end of the service counts.
    return service_ ? codeOf(service_) == kQuitByPerson && codeOf(host_) == 0 : codeOf(host_) == kQuitByPerson;
}

bool WatchedProgram::mayBeFollowedBy(DWORD service, DWORD session) const {
    if (endedByPerson()) return true;
    const DWORD host = codeOf(host_);
    // The service moves its host to the session at the screen. Windows ends all programs of a session that ends.
    if (service_ && service == serviceId_) return session != session_ && (host == 0 || host == kEndOfSession);
    // Somebody turned Remote Unlock on or off.
    return host == 0 && (service_ ? service == 0 && codeOf(service_) == 0 : service != 0);
}

bool WatchedProgram::hasFailed() {
    // After an end without an error, only the next run shows the reason.
    const DWORD host = codeOf(host_), service = codeOf(service_);
    if (host != STILL_ACTIVE && host != 0 && host != kEndOfSession && (service_ || host != kQuitByPerson)) failed_ = true;
    for (const DWORD code : {service, codeOf(first_)})
        if (code != STILL_ACTIVE && code != 0 && code != kEndOfSession && code != kQuitByPerson) failed_ = true;
    // The service has started the next host already, perhaps before the one with the fault listened.
    const uint64_t marked = serviceWithHostFault(marks_);
    for (const HANDLE process : {service_, firstIsService_ ? first_ : nullptr})
        if (marked && lifeOf(process).began == marked) failed_ = true;
    return failed_;
}

bool staysGood(const std::function<DWORD()>& process, const ProofTimes& times,
               const std::function<uint64_t()>& clock, const std::function<void(DWORD)>& pause,
               const std::function<bool()>& wasQuit) {
    const uint64_t start = clock();
    DWORD last = 0;
    uint64_t since = start, lastGood = 0;
    // Until the first good answer, the new version only starts. After it, each break is a fault.
    bool wasGood = false, hadBreak = false;
    for (;;) {
        DWORD found = process();
        const uint64_t now = clock();
        // Without the login, everybody who can reach the new version may use it. So it must end at once.
        if (found == kLostLogin || found == kEnded) return false;
        if (found == kBadAnswer) {
            found = 0;
            hadBreak = wasGood;
        } else if (found) {
            hadBreak = hadBreak || (wasGood && last == 0);
            wasGood = true;
            lastGood = now;
        } else if (wasGood && !hadBreak && now - lastGood <= times.steadyMs && wasQuit()) {
            return true; // A person may quit only a version that ran well until then.
        }
        if (now - start > times.limitMs) return false;
        if (found == 0 || found != last) {
            last = found;
            since = now;
        } else if (now - since >= times.steadyMs) {
            return true;
        }
        pause(times.pauseMs);
    }
}

bool newVersionRuns(const ProofQuestion& question, const ProofTimes& times) {
    WatchedProgram program;
    if (question.started) program.watchFirst(GetProcessId(question.started), false);
    const auto look = [&]() -> DWORD {
        if (!program.hasFirst()) program.watchFirst(runningServiceProcess(L"TailRemote"), true);
        // Also a run that does not answer well yet, because its end counts too.
        if (const DWORD host = newProcess(question)) {
            DWORD session = 0;
            ProcessIdToSessionId(host, &session);
            // It may have ended before it was open, and then another program can have its number.
            if (program.see(host, serviceThatStarted(host, L"TailRemote", L"TailRemote.exe"), session) &&
                listeningProcess(question.port) != host) program.loseSight();
        }
        return program.hasFailed() ? kEnded : goodProcess(question);
    };
    return staysGood(look, times, awakeMs, [](DWORD ms) { Sleep(ms); }, [&] { return program.wasQuit(); });
}

void logPutBack(const std::string& newVersion, const std::string& oldVersion, bool whole) {
    HANDLE log = RegisterEventSourceW(nullptr, L"TailRemote");
    if (!log) return;
    const std::wstring text = L"The update to TailRemote " + i18n::toWide(newVersion) +
        (whole ? L" did not succeed. The version before it is back: "
               : L" did not succeed. Some files of the version before it could not be put back: ") +
        i18n::toWide(oldVersion.empty() ? "unknown version" : oldVersion);
    const wchar_t* lines[] = {text.c_str()};
    ReportEventW(log, EVENTLOG_WARNING_TYPE, 0, 1002, nullptr, 1, 0, lines, nullptr);
    DeregisterEventSource(log);
}

} // namespace tv::updater
