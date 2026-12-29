#pragma once
#include "Json.h"
#include <cstddef>
#include <functional>
#include <string>
#include <string_view>

namespace tv::settings {

inline constexpr const char* kLocalKeyHeader = "X-TailRemote-Local";
inline constexpr const wchar_t* kLocalKeyHeaderW = L"X-TailRemote-Local";
inline constexpr size_t kLocalKeyBytes = 32;
inline constexpr size_t kLocalKeyHexLen = kLocalKeyBytes * 2;

bool isValidDeviceId(std::string_view id);
std::string loadOrCreateDeviceId();

// Thread-safe read of %LOCALAPPDATA%\TailRemote\settings.json (returns {} on missing/corrupt).
JsonDoc read();
// With Remote Unlock the host runs as SYSTEM, and nobody may be signed in. So the user who may open
// the settings is saved when Remote Unlock goes on, and gets access again when it goes off. The
// user of setUser() goes first, so the settings and the login files always go to the same account.
bool preserveServiceUser();
bool restoreServiceUserAccess();
// Makes the saved user the one of setUser(), if there is none.
void useSavedServiceUser();

// Thread-safe atomic read-modify-write of %LOCALAPPDATA%\TailRemote\settings.json.
// Holds a process-wide mutex across read -> mutate -> atomic temp-file replace.
bool update(const std::function<void(MutJsonVal)>& mutate, std::string* err = nullptr);

std::string generateLocalKey();
bool isValidLocalKey(std::string_view key);
std::wstring defaultLocalKeyPath();
bool writeLocalKey(std::string_view key, const std::wstring& pathOverride = {}, std::string* err = nullptr);
std::string readLocalKey(const std::wstring& pathOverride = {});
void removeLocalKey(std::string_view expectedKey = {}, const std::wstring& pathOverride = {});
bool refreshLocalKeyAcl(const std::wstring& pathOverride = {}, bool onlyIfUserChanged = false);
bool verifyLocalKeyAcl(const std::wstring& path, bool checkRead = true);

bool runningAsSystem();
bool runningAsAdministrator(); // also true for the system
// The account whose files an administrator changes in this process, instead of its own.
void setUser(const std::wstring& sid);

// The folder of the login files. Empty if the system names none.
std::wstring loginFolder();
// The settings folder, for a host that runs as the user.
std::wstring userLoginFolder();
// With Remote Unlock the host runs as SYSTEM, and the person at the computer may change the
// settings folder. So the login files have their own folder then, which only the system and
// administrators may open.
std::wstring serviceLoginFolder();
bool isServiceLoginFolder(const std::wstring& folder);
// Whether the login files are in the folder of the service. Only an administrator can change this.
bool serviceLoginFolderUsed();
bool setServiceLoginFolderUsed(bool used);
// False if the folder is missing, a link, or open to another account.
bool serviceLoginFolderIsSafe();
// False if it exists already and is not safe.
bool createServiceLoginFolder();
// For tests, so that they never change the settings of this computer.
void setSettingsFolder(std::wstring folder);
// For tests. The folder of the service starts as not used.
void setLoginFolder(std::wstring folder, std::wstring serviceFolder = {}, bool asSystem = false);

// Only "file not found" counts as NotFound, so an error is never taken for a computer without a
// login. A file that other accounts may change is Unreadable.
enum class FileRead { NotFound, Unreadable, Ok };
// `account` receives the owner of the file, or nothing for the system and administrators.
FileRead readPrivateFile(const std::wstring& path, size_t maxBytes, std::string& out, std::wstring* account = nullptr);
// Only the system, administrators and the user may open the file, from the moment it exists. In
// the folder of the service, the user may not either.
bool writePrivateFile(const std::wstring& path, std::string_view payload, const char* label, std::string* err = nullptr);

// Keeps other TailRemote processes from changing the login files. Waits up to 10 seconds.
class LoginFilesLock {
public:
    explicit LoginFilesLock(const std::wstring& folder);
    ~LoginFilesLock();
    LoginFilesLock(const LoginFilesLock&) = delete;
    LoginFilesLock& operator=(const LoginFilesLock&) = delete;
    explicit operator bool() const { return file_ != nullptr; }

private:
    void* file_ = nullptr;
};

} // namespace tv::settings
