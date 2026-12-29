#include "Tailnet.h"
#include "LoginStore.h"
#include "SettingsStore.h"
#include "WinFs.h"
#include <windows.h>
#include <shlobj.h>
#include <wtsapi32.h>
#include <algorithm>
#include <thread>

namespace tv {
namespace {
struct Handle {
    HANDLE h = nullptr;
    ~Handle() { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
};

struct ScHandle {
    SC_HANDLE h = nullptr;
    ~ScHandle() { if (h) CloseServiceHandle(h); }
};

std::wstring queryTailscaleServiceBinaryPath() {
    ScHandle scm{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    if (!scm.h) return {};
    ScHandle svc{OpenServiceW(scm.h, L"Tailscale", SERVICE_QUERY_CONFIG)};
    if (!svc.h) return {};
    DWORD needed = 0;
    if (QueryServiceConfigW(svc.h, nullptr, 0, &needed) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER || needed == 0) {
        return {};
    }
    std::vector<BYTE> buf(needed);
    auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buf.data());
    if (!QueryServiceConfigW(svc.h, cfg, needed, &needed) || !cfg->lpBinaryPathName) {
        return {};
    }
    return cfg->lpBinaryPathName;
}

std::wstring resolveTailscaleExe() {
    PWSTR programFiles = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, 0, nullptr, &programFiles)) && programFiles) {
        auto exe = fs::join(fs::join(programFiles, L"Tailscale"), L"tailscale.exe");
        CoTaskMemFree(programFiles);
        if (fs::isRegularFile(exe)) return exe;
    } else if (programFiles) {
        CoTaskMemFree(programFiles);
    }
    auto exe = tailscaleCliFromServiceBinaryPath(queryTailscaleServiceBinaryPath());
    if (!exe.empty() && fs::isRegularFile(exe)) return exe;
    return {};
}

constexpr char kAddressUp[] = "tailscaleAddressUp";
bool runTailscale(std::wstring args, std::string& output, std::string& err, TailnetErrKind* kindOut, ULONGLONG timeoutMs);
} // namespace

bool isTailscaleInstalled() {
    return !resolveTailscaleExe().empty();
}

std::wstring executableDirectory() {
    std::wstring path(32768, L'\0');
    auto n = GetModuleFileNameW(nullptr, path.data(), DWORD(path.size()));
    if (!n || n == path.size()) return {};
    path.resize(n);
    return fs::parentPath(path);
}

bool tailscale(std::wstring args, std::string& output, std::string& err, TailnetErrKind* kindOut) {
    return runTailscale(std::move(args), output, err, kindOut, 8000);
}

namespace {
bool runTailscale(std::wstring args, std::string& output, std::string& err, TailnetErrKind* kindOut, ULONGLONG timeoutMs) {
    output.clear();
    if (kindOut) *kindOut = TailnetErrKind::None;
    auto fail = [&](TailnetErrKind kind, const char* msg) {
        if (kindOut) *kindOut = kind;
        err = msg;
        return false;
    };
    auto exe = resolveTailscaleExe();
    if (exe.empty())
        return fail(TailnetErrKind::Fatal, "Tailscale isn't installed.");
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    Handle reader, writer;
    if (!CreatePipe(&reader.h, &writer.h, &sa, 0))
        return fail(TailnetErrKind::Fatal, "Cannot create Tailscale pipe");
    SetHandleInformation(reader.h, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{sizeof(si)};
    si.dwFlags = STARTF_USESTDHANDLES;
    Handle discard{CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
    si.hStdError = discard.h;
    si.hStdOutput = writer.h;
    PROCESS_INFORMATION pi{};
    auto cmd = L"\"" + exe + L"\" " + args;
    if (!CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
        return fail(TailnetErrKind::Fatal, "Cannot start Tailscale");
    Handle proc{pi.hProcess}, thread{pi.hThread};
    CloseHandle(writer.h); writer.h = nullptr;
    auto end = GetTickCount64() + timeoutMs;
    for (;;) {
        DWORD available = 0, read = 0;
        if (!PeekNamedPipe(reader.h, nullptr, 0, nullptr, &available, nullptr)) break;
        if (available) {
            char buf[8192];
            if (!ReadFile(reader.h, buf, std::min<DWORD>(available, sizeof(buf)), &read, nullptr)) break;
            output.append(buf, read);
        } else if (WaitForSingleObject(proc.h, 20) == WAIT_OBJECT_0) {
            // Output can arrive between PeekNamedPipe and the process exiting.
            if (!PeekNamedPipe(reader.h, nullptr, 0, nullptr, &available, nullptr) || !available) break;
        }
        if (GetTickCount64() > end || output.size() > 4 * 1024 * 1024) {
            TerminateProcess(proc.h, 1);
            return fail(TailnetErrKind::Transient, "Tailscale timed out");
        }
    }
    WaitForSingleObject(proc.h, 1000);
    DWORD status = 1;
    GetExitCodeProcess(proc.h, &status);
    if (status) return fail(TailnetErrKind::Transient, "Tailscale command failed");
    return true;
}
} // namespace

void noteAddressUp() {
    if (settings::read().root().boolean(kAddressUp)) return;
    settings::update([](MutJsonVal root) { root.set(kAddressUp, true); });
}

void takeAddressDownForLogin() {
    if (!LoginStore::isOnInFiles()) return;
    const ULONGLONG end = GetTickCount64() + 3000;
    // Without Tailscale there is no address.
    const bool down = !isTailscaleInstalled() ||
        removeServeWith([end](std::wstring args, std::string& output, std::string& err, TailnetErrKind* kind) {
            const ULONGLONG now = GetTickCount64();
            return now < end && runTailscale(std::move(args), output, err, kind, end - now);
        });
    if (!settings::read().root().boolean(kAddressUp)) return;
    if (down) {
        settings::update([](MutJsonVal root) { root.erase(kAddressUp); });
        return;
    }
    wchar_t title[] = L"TailRemote could not take its Tailscale address down";
    wchar_t text[] = L"Do not sign in at that address until TailRemote runs again. To take it down, connect Tailscale, "
                     L"then start and quit TailRemote, or run `tailscale serve --https=7443 off`.";
    DWORD response = 0;
    WTSSendMessageW(WTS_CURRENT_SERVER_HANDLE,
                    settings::runningAsSystem() ? WTSGetActiveConsoleSessionId() : WTS_CURRENT_SESSION, title,
                    sizeof(title) - sizeof(wchar_t), text, sizeof(text) - sizeof(wchar_t), MB_OK | MB_ICONWARNING, 0,
                    &response, FALSE);
}

TailnetResult readTailnet() {
    TailnetResult out;
    std::string raw;
    if (!tailscale(L"status --json", raw, out.error, &out.errKind)) return out;
    auto stateDoc = JsonDoc::parse(raw);
    auto state = stateDoc.root();
    const std::string backendState = state.isObject() ? state.str("BackendState") : std::string{};
    if (backendState == "Starting") {
        out.errKind = TailnetErrKind::Transient;
        out.error = "Tailscale is reconnecting...";
        return out;
    }
    if (backendState != "Running") {
        out.errKind = TailnetErrKind::Fatal;
        out.error = "Connect to Tailscale";
        return out;
    }
    auto self = state["Self"];
    std::string dns = self.str("DNSName");
    if (dns.ends_with('.')) dns.pop_back();
    if (dns.empty()) {
        out.errKind = TailnetErrKind::Fatal;
        out.error = "Tailscale DNS unavailable";
        return out;
    }
    out.net.authority = dns + ":7443";
    self["TailscaleIPs"].forEachArray([&](JsonVal item) {
        auto ip = item.str();
        if (ip.empty()) return;
        out.net.selfIps.push_back(ip);
        if (out.net.ip.empty() && ip.find(':') == std::string::npos) out.net.ip = std::move(ip);
    });
    if (out.net.ip.empty()) {
        out.errKind = TailnetErrKind::Fatal;
        out.error = "Tailscale IPv4 unavailable";
        return out;
    }
    if (!self.boolean("Online", true)) {
        out.errKind = TailnetErrKind::Transient;
        out.error = "Tailscale is reconnecting...";
        return out;
    }
    state["CertDomains"].forEachArray([&](JsonVal item) {
        auto domain = item.str();
        if (!domain.empty()) out.net.certDomains.push_back(std::move(domain));
    });
    state["Peer"].forEachObject([&](std::string_view, JsonVal node) {
        auto name = node.str("DNSName");
        if (name.ends_with('.')) name.pop_back();
        TailnetPeer peer;
        peer.id = node.str("ID");
        peer.hostName = node.str("HostName");
        peer.name = resolvePeerDisplayName(peer.hostName, name);
        peer.dns = name;
        peer.os = node.str("OS");
        peer.curAddr = node.str("CurAddr");
        peer.peerRelay = node.str("PeerRelay");
        peer.relay = node.str("Relay");
        peer.lastSeen = node.str("LastSeen");
        peer.online = node.boolean("Online", false);
        peer.active = node.boolean("Active", false);
        node["TailscaleIPs"].forEachArray([&](JsonVal ip) {
            if (ip.isString()) peer.ips.push_back(ip.str());
        });
        out.net.peers.push_back(std::move(peer));
    });
    return out;
}

bool configureServe(const Tailnet& net, std::string& err, TailnetErrKind* kindOut) {
    return configureServeWith(net, err, kindOut, tailscale);
}
} // namespace tv
