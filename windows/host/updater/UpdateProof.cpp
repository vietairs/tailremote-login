#include <winsock2.h>
#include "UpdateProof.h"
#include "HttpClient.h"
#include "I18n.h"
#include "Json.h"
#include "ProcessOwner.h"
#include "ProtectedFs.h"
#include "SettingsStore.h"
#include "UpdaterInternal.h"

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

HostReply askHost(int port, const std::wstring& keyFile) {
    HostReply out;
    const std::string origin = "http://127.0.0.1:" + std::to_string(port);
    std::wstring headers = L"Origin: " + i18n::toWide(origin) + L"\r\n";
    // With a path, this only reads. Without one, it also gives the folder of the settings to the
    // account of this process, and that can be another administrator than the person at the computer.
    const std::string key = settings::readLocalKey(keyFile.empty() ? settings::defaultLocalKeyPath() : keyFile);
    if (!key.empty()) headers += std::wstring(settings::kLocalKeyHeaderW) + L": " + i18n::toWide(key) + L"\r\n";
    http::RequestOptions request;
    request.path = L"/api/status";
    request.headers = headers.c_str();
    request.maxBytes = 1024 * 1024;
    const auto reply = http::requestDirect(L"127.0.0.1", static_cast<uint16_t>(port), request, 1500, 1500, 2000, 5000);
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
        out = askHost(question.port, question.keyFile);
        if (out.answered) break;
    }
    return out;
}

DWORD goodProcess(const ProofQuestion& question) {
    const DWORD process = listeningProcess(question.port);
    if (!mayBeHost(process, question.person)) return 0;
    const auto program = programOf(process);
    const bool isNew = detail::pathsEquivalent(program, question.program);
    if (!isNew && !program.empty()) return 0;
    const auto now = askHost(question.port, question.keyFile);
    // Not the process of a moment ago, if another one has taken its place.
    if (!now.reached || listeningProcess(question.port) != process) return 0;
    if (!now.answered) return !question.before.answered && isNew ? process : 0;
    if (now.version != question.version) return 0;
    const auto& before = question.before;
    // The host reads the login before its first answer, so it does not come later.
    if (before.login && !now.login) return kLostLogin;
    return (now.tailscale || !before.tailscale) && (now.direct || !before.direct) ? process : 0;
}

bool staysGood(const std::function<DWORD()>& process, const ProofTimes& times,
               const std::function<uint64_t()>& clock, const std::function<void(DWORD)>& pause) {
    const uint64_t start = clock();
    DWORD last = 0;
    uint64_t since = start;
    for (;;) {
        const DWORD found = process();
        const uint64_t now = clock();
        // Without the login, everybody who can reach the new version may use it. So it must end at once.
        if (found == kLostLogin || now - start > times.limitMs) return false;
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
    return staysGood([&] { return goodProcess(question); }, times, awakeMs, [](DWORD ms) { Sleep(ms); });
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
