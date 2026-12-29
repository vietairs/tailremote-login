#include "InstallerInternal.h"
#include "Firewall.h"
#include "I18n.h"
#include "ProtectedFs.h"
#include "Service.h"
#include "ServiceLogin.h"
#include "SmallContainers.h"
#include "WinFs.h"
#include "updater/FileSwap.h"
#include "updater/UpdateProof.h"
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <tlhelp32.h>
#include <wrl/client.h>
#include <algorithm>
#include <cstdint>
#include <vector>

namespace installer {
using Microsoft::WRL::ComPtr;
std::wstring gVersion = L"1.0.0";
std::wstring gSetupExe;
std::wstring gPayloadDir;
DWORD gSetupUiPid = 0;

bool isElevated() {
    return tv::fs::isCurrentProcessElevated();
}

bool isServiceInstalled() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, L"TailRemote", SERVICE_QUERY_STATUS);
    bool exists = svc != nullptr;
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return exists;
}

namespace fs = tv::fs;

std::wstring selfPath() {
    wchar_t buf[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    return n ? std::wstring(buf, buf + n) : std::wstring();
}

std::wstring defaultInstallDir() {
    // Reuse existing install location if already installed
    for (HKEY root : {HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER}) {
        wchar_t buf[MAX_PATH]{};
        DWORD sz = sizeof(buf);
        if (RegGetValueW(root, L"Software\\TailRemote", L"InstallLocation", RRF_RT_REG_SZ, nullptr, buf, &sz) ==
                ERROR_SUCCESS &&
            wcslen(buf) > 0) {
            return buf;
        }
    }
    PWSTR pf = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, 0, nullptr, &pf)) && pf) {
        auto p = fs::join(pf, L"TailRemote");
        CoTaskMemFree(pf);
        return p;
    }
    return L"C:\\Program Files\\TailRemote";
}

static std::wstring normalizeDirPath(const std::wstring &p) {
    std::wstring s = fs::weaklyCanonical(p);
    while (s.size() > 3 && (s.back() == L'\\' || s.back() == L'/')) s.pop_back();
    return s;
}

static bool isRegisteredInstallDir(const std::wstring &candidate) {
    std::wstring candNorm = normalizeDirPath(candidate);
    if (candNorm.empty()) return false;
    for (HKEY root : {HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER}) {
        wchar_t buf[MAX_PATH]{};
        DWORD sz = sizeof(buf);
        if (RegGetValueW(root, L"Software\\TailRemote", L"InstallLocation", RRF_RT_REG_SZ, nullptr, buf, &sz) ==
                ERROR_SUCCESS &&
            wcslen(buf) > 0) {
            if (_wcsicmp(candNorm.c_str(), normalizeDirPath(buf).c_str()) == 0)
                return true;
        }
    }
    return false;
}

bool isSafeInstallDir(const std::wstring &dir, std::wstring &errOut) {
    if (dir.empty() || !fs::isAbsolute(dir)) {
        errOut = L"Please choose a valid install folder.";
        return false;
    }
    auto norm = fs::normalize(dir);
    if (fs::isRootPath(norm)) {
        errOut = L"Choose a folder inside the drive.";
        return false;
    }
    if (!fs::exists(norm)) return true;
    if (!fs::isDirectory(norm)) {
        errOut = L"Selected path is not a folder.";
        return false;
    }
    if (fs::isEmptyDir(norm)) return true;
    if (isRegisteredInstallDir(norm)) return true;
    errOut = L"Selected folder is not empty. Choose an empty folder or the existing TailRemote folder.";
    return false;
}

static bool runHidden(const std::wstring &exe, const std::wstring &cmdLine, DWORD timeoutMs = 45000,
                      DWORD *exitOut = nullptr, DWORD *launchErrOut = nullptr, bool *timedOutOut = nullptr) {
    if (launchErrOut) *launchErrOut = 0;
    if (timedOutOut) *timedOutOut = false;
    std::wstring cmd = cmdLine;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exe.empty() ? nullptr : exe.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        if (launchErrOut) *launchErrOut = GetLastError();
        return false;
    }
    DWORD wait = WaitForSingleObject(pi.hProcess, timeoutMs);
    DWORD code = 1;
    if (wait == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &code);
    } else if (wait == WAIT_TIMEOUT && timedOutOut) {
        *timedOutOut = true;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (exitOut) *exitOut = code;
    return wait == WAIT_OBJECT_0;
}

static void updateSystemPath(const std::wstring &dir, bool add) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment", 0,
                      KEY_READ | KEY_WRITE, &key) != ERROR_SUCCESS)
        return;
    DWORD type = 0, size = 0;
    if (RegQueryValueExW(key, L"Path", nullptr, &type, nullptr, &size) == ERROR_SUCCESS && size > 0) {
        std::wstring cur(size / sizeof(wchar_t), L'\0');
        if (RegQueryValueExW(key, L"Path", nullptr, &type, reinterpret_cast<LPBYTE>(cur.data()), &size) ==
            ERROR_SUCCESS) {
            while (!cur.empty() && cur.back() == L'\0') cur.pop_back();
            std::vector<std::wstring> parts;
            size_t pos = 0;
            bool exists = false;
            while (pos <= cur.size()) {
                size_t semi = cur.find(L';', pos);
                std::wstring item = cur.substr(pos, semi == std::wstring::npos ? std::wstring::npos : semi - pos);
                if (!item.empty()) {
                    if (_wcsicmp(item.c_str(), dir.c_str()) == 0) {
                        exists = true;
                        if (!add) {
                            if (semi == std::wstring::npos) break;
                            pos = semi + 1;
                            continue;
                        }
                    }
                    parts.push_back(item);
                }
                if (semi == std::wstring::npos) break;
                pos = semi + 1;
            }
            if ((add && !exists) || (!add && exists)) {
                if (add) parts.push_back(dir);
                std::wstring joined;
                for (size_t i = 0; i < parts.size(); ++i) {
                    if (i) joined += L';';
                    joined += parts[i];
                }
                RegSetValueExW(key, L"Path", 0, REG_EXPAND_SZ, reinterpret_cast<const BYTE *>(joined.c_str()),
                               DWORD((joined.size() + 1) * sizeof(wchar_t)));
                SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, reinterpret_cast<LPARAM>(L"Environment"),
                                    SMTO_ABORTIFHUNG, 1000, nullptr);
            }
        }
    }
    RegCloseKey(key);
}

static void createShortcutAt(const KNOWNFOLDERID &folderId, const std::wstring &targetExe) {
    PWSTR folder = nullptr;
    if (FAILED(SHGetKnownFolderPath(folderId, 0, nullptr, &folder)) || !folder)
        return;
    auto linkPath = fs::join(folder, L"TailRemote.lnk");
    CoTaskMemFree(folder);

    ComPtr<IShellLinkW> link;
    if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link))))
        return;
    link->SetPath(targetExe.c_str());
    link->SetWorkingDirectory(fs::parentPath(targetExe).c_str());
    link->SetDescription(L"TailRemote Remote Desktop");
    link->SetIconLocation(targetExe.c_str(), 0);
    ComPtr<IPersistFile> pf;
    if (SUCCEEDED(link.As(&pf))) {
        pf->Save(linkPath.c_str(), TRUE);
    }
}

static void removeShortcutAt(const KNOWNFOLDERID &folderId) {
    PWSTR folder = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(folderId, 0, nullptr, &folder)) && folder) {
        fs::removePath(fs::join(folder, L"TailRemote.lnk"));
        CoTaskMemFree(folder);
    }
}

static void createStartMenuShortcut(const std::wstring &targetExe) {
    createShortcutAt(FOLDERID_CommonPrograms, targetExe);
}

static void createDesktopShortcut(const std::wstring &targetExe) {
    createShortcutAt(FOLDERID_PublicDesktop, targetExe);
}

static void removeShortcuts() {
    removeShortcutAt(FOLDERID_CommonPrograms);
    removeShortcutAt(FOLDERID_PublicDesktop);
    removeShortcutAt(FOLDERID_Desktop);
}

static void stopRunningInstances() {
    if (HWND h = FindWindowW(L"TailRemote.NativePanel", nullptr)) PostMessageW(h, WM_CLOSE, 0, 0);
    if (HWND h = FindWindowW(L"TailRemoteHost", nullptr)) {
        DWORD pid = 0;
        GetWindowThreadProcessId(h, &pid);
        HANDLE proc = pid && tv::LoginStore::isOnInFiles() ? OpenProcess(SYNCHRONIZE, FALSE, pid) : nullptr;
        PostMessageW(h, WM_CLOSE, 0, 0);
        if (proc) {
            // While login is on, the host takes its Tailscale address down before it ends.
            WaitForSingleObject(proc, 6000);
            CloseHandle(proc);
        }
    }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE svc = OpenServiceW(scm, L"TailRemote", SERVICE_STOP | SERVICE_QUERY_STATUS);
        if (svc) {
            SERVICE_STATUS st{};
            ControlService(svc, SERVICE_CONTROL_STOP, &st);
            for (int i = 0; i < 50; ++i) {
                Sleep(200);
                SERVICE_STATUS_PROCESS ssp{};
                DWORD needed = 0;
                if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp),
                                         &needed) &&
                    ssp.dwCurrentState == SERVICE_STOPPED)
                    break;
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
    const DWORD selfPid = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.th32ProcessID == selfPid || (gSetupUiPid && pe.th32ProcessID == gSetupUiPid)) continue;
                if (_wcsicmp(pe.szExeFile, L"TailRemote.Panel.exe") == 0 ||
                    _wcsicmp(pe.szExeFile, L"TailRemote.exe") == 0) {
                    if (HANDLE proc = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pe.th32ProcessID)) {
                        TerminateProcess(proc, 1);
                        WaitForSingleObject(proc, 3000);
                        CloseHandle(proc);
                    }
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }
    Sleep(250);
}

bool hardenInstallDirAcl(const std::wstring &targetDir, std::wstring &errOut, DWORD *winErrOut) {
    DWORD secErr = 0;
    if (!fs::applyProtectedInstallSecurity(targetDir, true, &secErr)) {
        if (winErrOut) *winErrOut = secErr;
        errOut = L"Could not set up the install folder.";
        return false;
    }
    if (winErrOut) *winErrOut = 0;
    return true;
}

static std::vector<std::wstring> readManifestLines(const std::wstring &manifestPath) {
    std::vector<std::wstring> out;
    HANDLE f = CreateFileW(manifestPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return out;
    LARGE_INTEGER sz{};
    std::string raw;
    if (GetFileSizeEx(f, &sz) && sz.QuadPart > 0 && sz.QuadPart <= 4 * 1024 * 1024) {
        raw.resize(static_cast<size_t>(sz.QuadPart));
        size_t done = 0;
        while (done < raw.size()) {
            DWORD got = 0;
            DWORD want = static_cast<DWORD>(std::min<size_t>(raw.size() - done, 1024u * 1024u));
            if (!ReadFile(f, raw.data() + done, want, &got, nullptr) || got == 0) {
                raw.resize(done);
                break;
            }
            done += got;
        }
    }
    CloseHandle(f);
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t nl = raw.find('\n', pos);
        if (nl == std::string::npos) nl = raw.size();
        size_t end = nl;
        while (end > pos && (raw[end - 1] == '\r' || raw[end - 1] == '\n')) --end;
        if (end > pos) out.emplace_back(tv::i18n::toWide(std::string_view(raw.data() + pos, end - pos)));
        pos = (nl < raw.size()) ? (nl + 1) : raw.size();
    }
    return out;
}

static bool hasReparsePoint(const std::wstring &p) {
    return fs::isReparsePoint(p);
}

// Deletes the files of the version before that the new one no longer has.
static void removeRetiredFiles(const std::wstring &targetDir, const std::vector<std::wstring> &previousRelPaths,
                               const std::vector<std::wstring> &installedRelPaths) {
    auto lowerW = [](std::wstring s) {
        std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) { return wchar_t(towlower(c)); });
        return s;
    };
    std::vector<std::wstring> currentSet;
    currentSet.reserve(installedRelPaths.size());
    for (const auto &rel : installedRelPaths) {
        tv::insertUnique(currentSet, lowerW(fs::normalize(rel)));
    }
    std::vector<std::wstring> candidateDirs;
    for (const auto &oldRel : previousRelPaths) {
        if (!fs::isSafeRelative(oldRel)) continue;
        auto normRel = fs::normalize(oldRel);
        if (tv::containsValue(currentSet, lowerW(normRel))) continue;
        auto full = fs::normalize(fs::join(targetDir, normRel));
        fs::removePath(full);
        for (auto p = fs::parentPath(full); _wcsicmp(p.c_str(), targetDir.c_str()) != 0 && p != fs::parentPath(p);
             p = fs::parentPath(p)) {
            tv::insertUnique(candidateDirs, p);
        }
    }
    tv::insertionSort(candidateDirs.begin(), candidateDirs.end(),
                      [](const auto &a, const auto &b) { return a.size() > b.size(); });
    for (const auto &d : candidateDirs) {
        fs::removePath(d);
    }
}

static void writeManifest(const std::wstring &manifestPath, const std::vector<std::wstring> &installedRelPaths) {
    std::string buf;
    for (const auto &rel : installedRelPaths) {
        buf += tv::i18n::toUtf8(rel);
        buf.push_back('\n');
    }
    HANDLE f = CreateFileW(manifestPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    size_t done = 0;
    while (done < buf.size()) {
        DWORD written = 0;
        DWORD want = static_cast<DWORD>(std::min<size_t>(buf.size() - done, 1024u * 1024u));
        if (!WriteFile(f, buf.data() + done, want, &written, nullptr) || written == 0) break;
        done += written;
    }
    CloseHandle(f);
    // The protected folder protects the file too, so an error here is none of the installation.
    fs::applyProtectedInstallSecurity(manifestPath, false);
}

static std::wstring installedVersion() {
    wchar_t buf[64]{};
    DWORD sz = sizeof(buf);
    return RegGetValueW(HKEY_LOCAL_MACHINE, L"Software\\TailRemote", L"Version", RRF_RT_REG_SZ, nullptr, buf, &sz) ==
                   ERROR_SUCCESS
               ? buf
               : L"";
}

bool performInstall(const std::wstring &targetDirStr, bool installService, bool desktopShortcut,
                    std::wstring &errOut, uint32_t *codeOut, const std::function<bool(HANDLE *)> &startProgram) {
    if (codeOut) *codeOut = 0;
    auto failCode = [&](uint32_t code) {
        if (codeOut) *codeOut = code;
        return false;
    };
    auto failStage = [&](tv::SetupStage stage, uint32_t winErr = 0) {
        return failCode(tv::packSetupError(stage, winErr));
    };

    std::wstring targetDir = fs::stripTrailingSeparators(fs::normalize(targetDirStr));
    if (!isSafeInstallDir(targetDir, errOut)) {
        return failStage(tv::SetupStage::InvalidInstallDir);
    }

    std::wstring ownedStageDir;
    std::wstring sourceRoot;
    if (!gSetupExe.empty()) {
        DWORD extractErr = 0;
        if (!extractProtectedPayloadFromSetupExe(gSetupExe, ownedStageDir, errOut, &extractErr)) {
            return failStage(tv::SetupStage::ExtractPayload, extractErr);
        }
        sourceRoot = ownedStageDir;
    } else {
        sourceRoot = gPayloadDir.empty() ? fs::parentPath(selfPath()) : gPayloadDir;
    }
    auto cleanupOwned = [&] {
        if (!ownedStageDir.empty()) {
            fs::removeAll(ownedStageDir);
        }
    };

    if (hasReparsePoint(sourceRoot)) {
        cleanupOwned();
        errOut = L"Could not unpack the installer files.";
        return failStage(tv::SetupStage::ExtractPayload);
    }
    if (fs::exists(fs::join(fs::join(sourceRoot, L"TailRemote"), L"TailRemote.exe")))
        sourceRoot = fs::join(sourceRoot, L"TailRemote");
    if (hasReparsePoint(sourceRoot) || !fs::exists(fs::join(sourceRoot, L"TailRemote.exe"))) {
        cleanupOwned();
        errOut = L"The installer files are incomplete.";
        return failStage(tv::SetupStage::ExtractPayload, ERROR_FILE_NOT_FOUND);
    }

    auto hostExe = fs::join(targetDir, L"TailRemote.exe");
    const bool isUpdate = fs::exists(hostExe);
    const bool hadService = isServiceInstalled();
    // Only a silent update must prove itself. In the window, a person sits at the computer.
    const bool askProof = isUpdate && startProgram;
    tv::updater::ProofQuestion question{tv::i18n::toUtf8(gVersion), hostExe};
    if (askProof) {
        question.person = programStarter();
        question.before = tv::updater::askRunningHost(question);
    }
    // Then neither the new version nor the old one could start after the exchange.
    if (askProof && question.before.reached && !installService && !canStartProgram()) {
        cleanupOwned();
        errOut = L"Nobody is signed in at the screen of this computer, so TailRemote could not start again.";
        return failCode(ERROR_NO_SUCH_LOGON_SESSION);
    }

    // Until all files are there, TailRemote keeps running, so an error up to here changes nothing.
    bool madeDir = false;
    if (!fs::createDirectories(targetDir, &madeDir) || hasReparsePoint(targetDir)) {
        DWORD dirErr = GetLastError();
        cleanupOwned();
        errOut = L"Could not prepare the install folder.";
        return failStage(tv::SetupStage::PrepareInstallDir, dirErr);
    }
    auto removeMadeDir = [&] {
        if (madeDir) fs::removePath(targetDir); // only if it is empty
    };

    // Apply protected DACL and Administrators ownership to the install directory.
    DWORD aclErr = 0;
    if (!hardenInstallDirAcl(targetDir, errOut, &aclErr)) {
        removeMadeDir();
        cleanupOwned();
        return failStage(tv::SetupStage::HardenPermissions, aclErr);
    }

    tv::updater::FileSwap swap;
    auto failSwap = [&] {
        const uint32_t code = tv::packSetupError(
            swap.protectionFailed() ? tv::SetupStage::HardenPermissions : tv::SetupStage::CopyFiles, swap.error());
        errOut = tv::formatSetupError(code);
        return failCode(code);
    };
    const bool prepared = swap.prepare(sourceRoot, targetDir, true);
    cleanupOwned();
    if (!prepared) {
        removeMadeDir();
        return failSwap();
    }

    auto setRegSz = [](HKEY root, const wchar_t *sub, const wchar_t *name, const std::wstring &val) {
        RegSetKeyValueW(root, sub, name, REG_SZ, val.c_str(), DWORD((val.size() + 1) * sizeof(wchar_t)));
    };
    auto setRegDw = [](HKEY root, const wchar_t *sub, const wchar_t *name, DWORD val) {
        RegSetKeyValueW(root, sub, name, REG_DWORD, &val, sizeof(val));
    };
    constexpr auto kAppKey = L"Software\\TailRemote";
    constexpr auto kUninstKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\TailRemote";

    uint32_t serviceCode = 0; // why Remote Unlock did not change
    bool started = false;
    auto changeService = [&](const wchar_t *action, DWORD timeoutMs, tv::SetupStage lateStage, tv::SetupStage stage) {
        DWORD svcCode = 1, launchErr = 0;
        bool timedOut = false;
        if (!runHidden(hostExe, L"\"" + hostExe + L"\" " + action, timeoutMs, &svcCode, &launchErr, &timedOut))
            return timedOut ? tv::packSetupError(lateStage, ERROR_TIMEOUT) : tv::packSetupError(stage, launchErr);
        if (svcCode == 0) return 0u;
        return tv::isPackedSetupError(svcCode) ? uint32_t(svcCode) : tv::packSetupError(stage, svcCode);
    };

    tv::updater::FileSwap::Steps steps;
    steps.stop = stopRunningInstances;
    steps.start = [&] {
        tv::ensureFirewallRules(hostExe);

        // Start Menu shortcut (always) + optional Desktop shortcut & system PATH
        createStartMenuShortcut(hostExe);
        if (desktopShortcut) createDesktopShortcut(hostExe);
        updateSystemPath(targetDir, true);

        // Registry metadata + Add/Remove Programs. The version follows once the new one stays.
        setRegSz(HKEY_LOCAL_MACHINE, kAppKey, L"InstallLocation", targetDir);
        setRegSz(HKEY_LOCAL_MACHINE, kUninstKey, L"DisplayName", L"TailRemote");
        setRegSz(HKEY_LOCAL_MACHINE, kUninstKey, L"Publisher", L"TailRemote");
        setRegSz(HKEY_LOCAL_MACHINE, kUninstKey, L"DisplayIcon", hostExe);
        setRegSz(HKEY_LOCAL_MACHINE, kUninstKey, L"InstallLocation", targetDir);
        setRegSz(HKEY_LOCAL_MACHINE, kUninstKey, L"UninstallString",
                 L"\"" + hostExe + L"\" --setup --uninstall");
        setRegSz(HKEY_LOCAL_MACHINE, kUninstKey, L"QuietUninstallString",
                 L"\"" + hostExe + L"\" --setup --uninstall /VERYSILENT");
        setRegDw(HKEY_LOCAL_MACHINE, kUninstKey, L"NoModify", 1);
        setRegDw(HKEY_LOCAL_MACHINE, kUninstKey, L"NoRepair", 1);

        if (installService)
            serviceCode = changeService(L"--install-service", 20000, tv::SetupStage::ServiceStart, tv::SetupStage::ServiceLaunch);
        else if (isServiceInstalled() || tv::settings::serviceLoginFolderUsed())
            serviceCode = changeService(L"--uninstall-service", 15000, tv::SetupStage::ServiceRemove, tv::SetupStage::ServiceRemove);
        // A computer that nobody is signed in to can be reached only through the service.
        if (askProof && hadService && installService && serviceCode != 0 && tv::startService() != 0) return false;
        // With the service, the program is only the icon.
        if (startProgram) started = startProgram(isServiceInstalled() ? nullptr : &question.started);
        return true;
    };
    if (askProof) {
        steps.proven = [&] {
            // TailRemote did not run before, and nobody is signed in for whom it could start.
            if (!started && !question.before.reached && !hadService) return true;
            return tv::updater::newVersionRuns(question);
        };
    }
    steps.startOld = [&] {
        // The service can also belong to a copy in another folder, which this installation has stopped.
        if (hadService && isServiceInstalled()) tv::startService();
        if (!isUpdate) return;
        if (hadService && !isServiceInstalled())
            changeService(L"--install-service", 20000, tv::SetupStage::ServiceStart, tv::SetupStage::ServiceLaunch);
        else if (!hadService && isServiceInstalled())
            changeService(L"--uninstall-service", 15000, tv::SetupStage::ServiceRemove, tv::SetupStage::ServiceRemove);
        // In the window, the window itself starts it.
        if (startProgram) startProgram(nullptr);
    };

    const bool stays = swap.exchange(steps);
    if (question.started) CloseHandle(question.started);
    if (!stays) {
        removeMadeDir();
        if (isUpdate) {
            const auto &before = question.before.version;
            tv::updater::logPutBack(tv::i18n::toUtf8(gVersion), before.empty() ? tv::i18n::toUtf8(installedVersion()) : before,
                                    swap.isBack());
        }
        if (swap.error() != 0) return failSwap();
        errOut = L"The new version did not run, so the version before it is back.";
        return failCode(serviceCode ? serviceCode : ERROR_INSTALL_FAILURE);
    }

    // The new version stays. Only now the traces of the old one go.
    auto manifestPath = fs::join(targetDir, L"install-manifest.txt");
    auto installedRelPaths = swap.files();
    installedRelPaths.push_back(L"install-manifest.txt");
    removeRetiredFiles(targetDir, readManifestLines(manifestPath), installedRelPaths);
    writeManifest(manifestPath, installedRelPaths);
    setRegSz(HKEY_LOCAL_MACHINE, kAppKey, L"Version", gVersion);
    setRegSz(HKEY_LOCAL_MACHINE, kUninstKey, L"DisplayVersion", gVersion);
    swap.finish();

    if (serviceCode != 0) {
        errOut = tv::formatSetupError(serviceCode);
        return failCode(serviceCode);
    }
    return true;
}

bool performUninstall(std::wstring &errOut, uint32_t *codeOut) {
    if (codeOut) *codeOut = 0;
    std::wstring targetDir = fs::stripTrailingSeparators(fs::normalize(defaultInstallDir()));
    auto hostExe = fs::join(targetDir, L"TailRemote.exe");
    const bool safe = tv::mayUninstall([&] {
        if (fs::exists(hostExe)) runHidden(hostExe, L"\"" + hostExe + L"\" --uninstall-service", 15000);
        // This program has the same code, if the installed one is gone.
        else if (tv::settings::serviceLoginFolderUsed()) tv::uninstallService();
    });
    if (!safe) {
        const uint32_t code = tv::packSetupError(tv::SetupStage::LoginFiles);
        if (codeOut) *codeOut = code;
        errOut = tv::formatSetupError(code, true);
        return false;
    }
    stopRunningInstances();
    tv::removeFirewallRules();

    removeShortcuts();
    updateSystemPath(targetDir, false);
    RegDeleteKeyValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", L"TailRemote");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TailRemote");
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\TailRemote");
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"Software\\TailRemote");

    // Remove only TailRemote-installed files (manifest-driven, never recursive delete of user files)
    if (!targetDir.empty() && fs::isAbsolute(targetDir) && !fs::isRootPath(targetDir) &&
        fs::isDirectory(targetDir)) {
        std::vector<std::wstring> relFiles;
        auto manifestPath = fs::join(targetDir, L"install-manifest.txt");
        if (fs::isRegularFile(manifestPath)) {
            relFiles = readManifestLines(manifestPath);
        } else {
            // Fallback for legacy installs predating install-manifest.txt
            relFiles = {
                L"TailRemote.exe", L"tailremote.com", L"LICENSE", L"THIRD_PARTY_LICENSES.md",
                L"Uninstall.exe", L"install-manifest.txt",
            };
            auto webDir = fs::join(targetDir, L"Web");
            if (fs::isDirectory(webDir)) {
                fs::forEachRecursive(webDir, [&](const fs::DirEntry &entry) {
                    if (entry.isRegularFile()) {
                        relFiles.push_back(fs::join(L"Web", entry.relPath));
                    }
                });
            }
        }

        std::vector<std::wstring> candidateDirs;
        auto selfNorm = fs::normalize(selfPath());
        for (const auto &rel : relFiles) {
            if (!fs::isSafeRelative(rel)) continue;
            auto full = fs::normalize(fs::join(targetDir, rel));
            if (_wcsicmp(full.c_str(), selfNorm.c_str()) == 0) continue;
            fs::removePath(full);
            for (auto p = fs::parentPath(full); _wcsicmp(p.c_str(), targetDir.c_str()) != 0 && p != fs::parentPath(p);
                 p = fs::parentPath(p)) {
                tv::insertUnique(candidateDirs, p);
            }
        }
        fs::removePath(manifestPath);
        fs::removeAll(fs::join(targetDir, tv::updater::kSwapFolder)); // of an update that ended in the middle

        // Remove empty subdirectories bottom-up (deepest first; removePath refuses non-empty dirs)
        tv::insertionSort(candidateDirs.begin(), candidateDirs.end(),
                          [](const auto &a, const auto &b) { return a.size() > b.size(); });
        for (const auto &d : candidateDirs) {
            fs::removePath(d);
        }

        // Elevated deferred cleanup: wait for the setup UI (or self) to exit, then delete
        // TailRemote.exe / legacy Uninstall.exe and remove targetDir only if empty.
        auto legacyUninstall = fs::join(targetDir, L"Uninstall.exe");
        DWORD waitPid = gSetupUiPid ? gSetupUiPid : GetCurrentProcessId();
        wchar_t sysDir[MAX_PATH]{};
        GetSystemDirectoryW(sysDir, ARRAYSIZE(sysDir));
        auto psExe = fs::join(fs::join(fs::join(sysDir, L"WindowsPowerShell"), L"v1.0"), L"powershell.exe");
        wchar_t *parentEnv = GetEnvironmentStringsW();
        auto cleanup = buildDeferredUninstallCleanup(psExe, waitPid, hostExe, legacyUninstall, targetDir, parentEnv);
        if (parentEnv) FreeEnvironmentStringsW(parentEnv);
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        // Not in the folder of the caller: that can be the program folder, or one that others may change.
        if (CreateProcessW(psExe.c_str(), cleanup.commandLine.data(), nullptr, nullptr, FALSE,
                           kCleanupProcessFlags, cleanup.environmentBlock.data(), sysDir, &si, &pi)) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        } else {
            // Only here. Windows would also delete the program of a new installation at the next restart.
            MoveFileExW(hostExe.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
            MoveFileExW(legacyUninstall.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
        }
    }
    (void)errOut;
    return true;
}

} // namespace installer
