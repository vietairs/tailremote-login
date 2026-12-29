#pragma once
#include "Json.h"
#include "ProcessOwner.h"
#include "SettingsStore.h"
#include "login_core.h"
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace tv {

using Bytes = std::vector<uint8_t>;
std::string base64url(const void* data, size_t n);
bool fromBase64url(std::string_view text, Bytes& out);
inline bool base64urlField(JsonVal body, const char* key, Bytes& out) {
    return body[key].isString() && fromBase64url(body.str(key), out);
}

// What the browser sent after a passkey prompt.
struct PasskeyReply {
    login_client_data_t client{};
    Bytes credential, authData;
    bool read(JsonVal body);
};

// The login of this computer: the shared core behind one lock, and its files.
class LoginStore {
public:
    struct Check {
        login_decision_t decision;
        login_state_t state;
        uint64_t signIn; // the valid sign-in of the caller, else 0
    };
    struct SignIn {
        enum Kind { Ok, Wait, Busy, Refused } kind = Refused;
        login_result_t reason = LOGIN_UNAVAILABLE;
        uint32_t seconds = 0;
        std::string cookie;
        uint64_t id = 0;
    };
    struct Reply {
        int status = 200;
        std::string error;
        std::string code; // the new one-time code
        MutJsonDoc body = MutJsonDoc::object();
    };

    // Tests replace these before open().
    std::function<uint64_t()> now;
    std::function<bool(const std::string& password, const uint8_t* salt, uint32_t rounds, uint8_t* out)> hash;
    std::function<bool(uint8_t* out, size_t n)> random;

    // Until open(), the login is off and nothing is saved.
    LoginStore();
    LoginStore(const LoginStore&) = delete;
    LoginStore& operator=(const LoginStore&) = delete;

    // Reads the files. If the folder of the service is missing or another account could change it,
    // remote access is refused until a reset.
    void open(const std::wstring& folder);
    // The same while no other TailRemote process can change the files.
    void openLocked(const std::wstring& folder);

    bool isOn(); // a sign-in is needed, also while the login file is damaged
    Check check(login_from_t from, const std::string& method, const std::string& path, const char* cookie);
    void setSite(const char* origin);

    SignIn signIn(const std::string& typed, login_from_t from, const std::string& address, const std::string& name);
    SignIn signIn(const PasskeyReply& reply, const Bytes& user, const Bytes& signature, const std::string& address,
                  const std::string& name);
    bool endSignIn(uint64_t id);
    void endDirectSignIns();
    bool isAlive(uint64_t signIn);
    bool desktopOpened(uint64_t signIn); // false if the sign-in ended while the offer was handled
    void desktopClosed(uint64_t signIn);
    // True once after sign-ins began or ended.
    bool takeChanged() { return changed_.exchange(false); }

    // Options for the browser's prompt, with a new challenge. False if passkeys cannot be used now.
    bool passkeyOptions(login_purpose_t purpose, const std::string& address, MutJsonVal out);
    // LOGIN_UNAVAILABLE if the sign-in ended meanwhile. A filled `error` is a failed write.
    login_result_t savePasskey(const PasskeyReply& reply, const Bytes& key, int32_t algorithm, const std::string& name,
                               uint64_t signIn, std::string& error);
    bool removePasskey(uint64_t id, std::string& error);

    void lists(MutJsonVal out, uint64_t current = 0);
    // One action of /api/login or of the command line. The caller has proved to be the owner.
    Reply perform(JsonVal body, const Account& caller = {});
    // With Remote Unlock, the local key goes to whoever sits at the computer. So the account
    // counts too: only the one that turned login on, or an administrator, may manage it.
    bool needsAccount();
    bool mayManage(const Account& caller);

    // What the files on disk say now, without changing them.
    static bool isOnInFiles();
    static constexpr char kOtherAccount[] = "Only the account that turned login on may do this, or an administrator. "
                                            "An administrator needs a terminal that runs as administrator.";
    static std::string cookie(login_from_t from, const char* token = nullptr);
    // Every place that sets or checks a password must hash it here, so that the same typed text
    // always gives the same bytes.
    static bool passwordHash(const std::string& password, const uint8_t* salt, uint32_t rounds, uint8_t* out);
    static bool systemRandom(uint8_t* out, size_t n);
    static std::wstring loginPath(const std::wstring& folder);
    // The salt that login.dat holds on disk now.
    static bool savedSalt(const std::wstring& folder, uint8_t out[LOGIN_SALT_LEN]);

private:
    class Guard;
    struct Waiter { bool direct; const std::string& address; bool go; };

    void load(settings::FileRead found, const std::string& bytes, bool marker);
    settings::FileRead readLogin();
    bool prepareService(const Account& caller, bool renew, std::string& error);
    void saveMarker(bool on);
    login_result_t save(const std::function<login_result_t()>& body, std::string& error);
    void saveSignIns();
    bool retryIsDue(uint64_t time) const;
    login_state_t state(login_from_t from = LOGIN_FROM_COMPUTER, const char* cookie = nullptr);
    void refuse(Reply& reply);
    SignIn finish(login_from_t from, const std::function<login_result_t(const uint8_t*, char*, uint64_t*)>& use);
    bool enterLine(bool direct, const std::string& address);
    void leaveLine();

    std::mutex mutex_;
    std::unique_ptr<uint64_t[]> memory_;
    login_core_t* core_;
    std::wstring folder_;
    bool service_ = false; // the files are in the folder of the service
    bool closed_ = false;  // and this process may not open them
    std::string owner_;    // the account that turned login on, with `service_`
    std::atomic<bool> changed_{false};
    // When the last write of sign-ins.dat failed. One retry goes at once, the others wait.
    bool saveFailed_ = false, retryAtOnce_ = false;
    uint64_t saveFailedAt_ = 0;

    // Password hashes run one at a time. Four more may wait for each listener, one for each address.
    std::mutex lineMutex_;
    std::condition_variable lineMoved_;
    std::vector<Waiter*> waiting_;
    bool hashing_ = false;
};

// Moves the login files into the folder of the service, unless they are there already. Nothing
// is removed before the copies are checked. If this fails, the service refuses remote access.
bool useServiceLoginFolder(std::string& error);
// Moves them back. `removeService` runs after the copies are checked, and before the old files go.
bool leaveServiceLoginFolder(const std::function<bool()>& removeService, std::string& error);

} // namespace tv
