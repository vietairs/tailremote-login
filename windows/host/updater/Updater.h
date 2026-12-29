#pragma once
#include "update_core.h"
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace tv::updater {

struct UpdateInfo {
    std::string version;
    std::string notes; // localized for requested language, fallback to English notes
    std::vector<std::string> urls;
    std::string sha256;
    bool isSetup = false;
};

struct CheckResult {
    bool ok = false;
    bool updateAvailable = false;
    std::string currentVersion;
    std::string error;
    UpdateInfo info;
};

enum class ApplyStage {
    Downloading,
    Verifying,
    Installing
};

struct ApplyResult {
    bool ok = false;
    bool refused = false; // by the host, with its text in `error`
    std::string error;
};

enum class RemotePhase {
    Idle,
    Available,
    Downloading,
    Verifying,
    Installing,
    Error
};

struct RemoteSnapshot {
    std::string current;
    std::string available;
    std::string notes;
    RemotePhase phase = RemotePhase::Idle;
    double progress = 0.0;
    std::string error;
};

// Thread-safe host update coordinator for Web remote 1-click updates.
class RemoteManager {
public:
    using StateCallback = std::function<void(const RemoteSnapshot&)>;

    RemoteManager();
    ~RemoteManager();

    void setOnStateChanged(StateCallback cb);
    RemoteSnapshot snapshot() const;

    // Triggers a non-blocking check if not currently checking/installing.
    void checkAsync(const std::string& resolvedLang, const std::string& skippedVersion);

    // Triggers a non-blocking silent check if at least minIntervalMs has elapsed since the last check.
    void checkIfStale(const std::string& resolvedLang, const std::string& skippedVersion,
                      uint64_t minIntervalMs = 5ULL * 60ULL * 1000ULL);

    // Synchronously checks for updates and updates host-owned state (unless an install is in flight).
    CheckResult checkNow(const std::string& resolvedLang, bool manual, const std::string& skippedVersion);

    // Starts install if available (or retrying after error); idempotent if already in flight.
    // Refreshes stale manifests on the install worker before selecting the download.
    // Returns false if no update is available.
    bool installAvailable(bool relaunchPanel = false,
                          unsigned long panelPid = 0,
                          const std::string& manualRefreshLang = {});

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

// The whole version of this build, for example "2.5.1-login.1".
std::string currentVersion();

// True if both texts are versions and remote is the newer one.
bool isNewerVersion(const std::string& remote, const std::string& current);

// Returns true if this executable appears to be an installed build (vs portable zip).
bool isInstalledBuild();

// Computes lowercase 64-hex SHA-256 of a file using Windows CNG (BCrypt).
std::string computeFileSha256(const std::wstring& filePath);

struct SignerIdentity {
    std::wstring organization;
    std::wstring commonName;
    std::wstring displayName;
};

// Returns the raw WinVerifyTrust status for a file (ERROR_SUCCESS on valid signature).
long verifyAuthenticodeSignature(const std::wstring& filePath);

// Checks whether a PE file has a valid Authenticode signature via WinVerifyTrust.
bool isAuthenticodeSigned(const std::wstring& filePath);

// Extracts the Authenticode signer subject fields from a signed PE file.
SignerIdentity queryAuthenticodeSigner(const std::wstring& filePath);

// Returns true if the candidate has the same maker as the installed program.
bool isTrustedUpdatePublisher(const SignerIdentity& candidate, const SignerIdentity& installedSelf);

// Returns true if the path has an executable payload extension (.exe, .com, .dll).
bool isExecutablePayloadPath(const std::wstring& filePath);

// Verifies WinVerifyTrust signature and publisher pinning for an update binary.
bool verifyTrustedUpdateBinary(const std::wstring& filePath, const SignerIdentity& installedSelf);

// Looks for an update in our signed list. Refuses a list that none of `keys` signed, and one whose
// entry for this computer names a file that is not below `filesUrl`.
CheckResult checkForUpdates(const std::string& resolvedLang, bool manual,
                            const std::string& skippedVersion,
                            const std::wstring& manifestUrlOverride = L"",
                            const char* const* keys = update_keys(),
                            const char* filesUrl = update_files_url());

// Downloads (with URL fallback), verifies SHA-256 (+ Authenticode if current binary is signed),
// and launches either the silent setup installer or the portable --apply-update helper.
ApplyResult downloadAndApplyUpdate(const UpdateInfo& info,
                                   bool relaunchPanel,
                                   unsigned long panelPid,
                                   const std::function<void(ApplyStage)>& onStage = nullptr,
                                   const std::function<void(double)>& onProgress = nullptr);

// Entry point for `TailRemote.exe --apply-update <sourceDir> <targetDir> <relaunchPanel> <panelPid> <version>`.
// Brings the files before back if the new version does not run.
int runApplyUpdate(const std::vector<std::wstring>& args);

} // namespace tv::updater
