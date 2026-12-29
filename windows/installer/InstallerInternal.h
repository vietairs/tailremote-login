#pragma once
#include "WinFs.h"
#include <windows.h>
#include <algorithm>
#include <cstdint>
#include <cwchar>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace installer {
extern std::wstring gVersion;
extern std::wstring gSetupExe;
extern std::wstring gPayloadDir;
extern DWORD gSetupUiPid;

struct DeferredUninstallCleanup {
    std::wstring commandLine;
    std::vector<wchar_t> environmentBlock;
};

inline std::vector<wchar_t> buildChildEnvironmentBlock(
    const wchar_t *parentEnvStrings,
    const std::vector<std::pair<std::wstring, std::wstring>> &overrides) {
    std::vector<std::wstring> entries;
    if (parentEnvStrings) {
        for (const wchar_t *p = parentEnvStrings; *p != L'\0'; p += wcslen(p) + 1) {
            std::wstring entry(p);
            bool overridden = false;
            if (!entry.empty() && entry[0] != L'=') {
                size_t eq = entry.find(L'=');
                if (eq != std::wstring::npos) {
                    std::wstring key = entry.substr(0, eq);
                    for (const auto &ov : overrides) {
                        if (_wcsicmp(key.c_str(), ov.first.c_str()) == 0) {
                            overridden = true;
                            break;
                        }
                    }
                }
            }
            if (!overridden) entries.push_back(std::move(entry));
        }
    }
    for (const auto &ov : overrides) {
        if (ov.first.empty()) continue;
        if (ov.first.find(L'=') != std::wstring::npos || ov.first.find(L'\0') != std::wstring::npos) continue;
        if (ov.second.find(L'\0') != std::wstring::npos) continue;
        entries.push_back(ov.first + L"=" + ov.second);
    }
    std::sort(entries.begin(), entries.end(), [](const std::wstring &a, const std::wstring &b) {
        size_t aEq = (!a.empty() && a[0] == L'=') ? a.size() : a.find(L'=');
        size_t bEq = (!b.empty() && b[0] == L'=') ? b.size() : b.find(L'=');
        int aLen = static_cast<int>(aEq == std::wstring::npos ? a.size() : aEq);
        int bLen = static_cast<int>(bEq == std::wstring::npos ? b.size() : bEq);
        int cmp = CompareStringOrdinal(a.c_str(), aLen, b.c_str(), bLen, TRUE);
        if (cmp != CSTR_EQUAL) return cmp == CSTR_LESS_THAN;
        return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_LESS_THAN;
    });
    std::vector<wchar_t> block;
    for (const auto &e : entries) {
        block.insert(block.end(), e.begin(), e.end());
        block.push_back(L'\0');
    }
    if (block.empty()) block.push_back(L'\0');
    block.push_back(L'\0');
    return block;
}

inline DeferredUninstallCleanup buildDeferredUninstallCleanup(
    const std::wstring &psExe,
    DWORD waitPid,
    const std::wstring &hostExe,
    const std::wstring &legacyUninstall,
    const std::wstring &targetDir,
    const wchar_t *parentEnvStrings,
    DWORD delayMs = 300) {
    std::wstring script;
    if (waitPid != 0) {
        script += L"Wait-Process -Id " + std::to_wstring(waitPid) + L" -ErrorAction SilentlyContinue; ";
    }
    if (delayMs > 0) {
        script += L"Start-Sleep -Milliseconds " + std::to_wstring(delayMs) + L"; ";
    }
    script +=
        // A virus scanner can hold the program for a moment after it ended.
        L"for ($i = 0; $env:TR_UNINSTALL_HOST -and $i -lt 40 -and (Test-Path -LiteralPath $env:TR_UNINSTALL_HOST); $i++) "
        L"{ if ($i) { Start-Sleep -Milliseconds 250 }; Remove-Item -LiteralPath $env:TR_UNINSTALL_HOST -Force -ErrorAction SilentlyContinue }; "
        L"if ($env:TR_UNINSTALL_LEGACY) { Remove-Item -LiteralPath $env:TR_UNINSTALL_LEGACY -Force -ErrorAction SilentlyContinue }; "
        L"if ($env:TR_UNINSTALL_DIR) { try { [System.IO.Directory]::Delete($env:TR_UNINSTALL_DIR, $false) } catch {} }";
    DeferredUninstallCleanup out;
    out.commandLine = L"\"" + psExe + L"\" -NoProfile -NonInteractive -WindowStyle Hidden -Command \"" + script + L"\"";
    out.environmentBlock = buildChildEnvironmentBlock(
        parentEnvStrings,
        {
            // Only what is there now. The cleanup can wait long for the window of a setup file, and TailRemote
            // can be installed again in that time.
            {L"TR_UNINSTALL_HOST", tv::fs::exists(hostExe) ? hostExe : std::wstring()},
            {L"TR_UNINSTALL_LEGACY", tv::fs::exists(legacyUninstall) ? legacyUninstall : std::wstring()},
            {L"TR_UNINSTALL_DIR", targetDir},
        });
    return out;
}

// The cleanup goes on after the uninstaller has ended. Not DETACHED_PROCESS: PowerShell then stops while
// it starts, and TailRemote.exe stays there. An installation refuses a folder that is not empty.
constexpr DWORD kCleanupProcessFlags = CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;

struct InstallerLaunchArgs {
    bool uninstall = false;
    bool silent = false;
    bool openPanelAfterSilent = false;
    std::optional<bool> silentRemoteUnlock;
    bool runInstallWorker = false;
    bool runUninstallWorker = false;
    std::wstring workerDir;
    bool workerSvc = true;
    bool workerDesk = false;
};

bool isElevated();
bool isServiceInstalled();
bool isSafeInstallDir(const std::wstring &dir, std::wstring &errOut);
std::wstring selfPath();
std::wstring defaultInstallDir();
bool hardenInstallDirAcl(const std::wstring &targetDir, std::wstring &errOut, DWORD *winErrOut = nullptr);
bool extractProtectedPayloadFromSetupExe(const std::wstring &setupExePath, std::wstring &stageDirOut,
                                         std::wstring &errOut, DWORD *winErrOut = nullptr);
// Whether a silent installation can start TailRemote for the person at the screen. An administrator who
// is connected over SSH cannot, and nobody can while no one is signed in.
bool canStartProgram();
// The account that such a TailRemote runs in, if it is not the account of the installer. Else empty.
std::wstring programStarter();
// `startProgram` is for a silent installation, and starts what is in the folder at that moment. False if
// it could not. It also gives the process to whoever asks, who then closes it. An update then also proves
// that the new version runs. If it does not, or if a file could not be exchanged, the version before is back
// and runs again.
bool performInstall(const std::wstring &targetDirStr, bool installService, bool desktopShortcut,
                    std::wstring &errOut, uint32_t *codeOut = nullptr,
                    const std::function<bool(HANDLE *)> &startProgram = {});
bool performUninstall(std::wstring &errOut, uint32_t *codeOut = nullptr);
InstallerLaunchArgs parseInstallerCommandLine(const std::wstring &defaultDir, std::string &langOut);
std::optional<int> runInstallerWorkerOrSilent(const InstallerLaunchArgs &args, const std::wstring &installDir);
bool runElevatedSetupWorker(HWND owner, bool uninstall, const std::wstring &dir, bool svc, bool desk,
                            std::wstring &errOut, uint32_t *codeOut = nullptr);
int runInstaller(HINSTANCE instance, int show);
} // namespace installer
