#include "LoginStore.h"
#include "I18n.h"
#include "Tailnet.h"
#include "WinFs.h"
#include "login_crypto.h"
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <cstring>
#include <ctime>

namespace tv {
namespace {

constexpr uint64_t kRetrySeconds = 30;
constexpr char kNoRandom[] = "The system gave no random bytes.";
constexpr char kNotSafe[] = "Another account can change the folder of the login files.";

std::wstring markerPath(const std::wstring& folder) { return fs::join(folder, L"login.required"); }
std::wstring signInsPath(const std::wstring& folder) { return fs::join(folder, L"sign-ins.dat"); }
std::wstring ownerPath(const std::wstring& folder) { return fs::join(folder, L"login.owner"); }

bool exists(const std::wstring& path) {
    if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES) return true;
    const DWORD error = GetLastError();
    return error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND;
}

std::string idText(uint64_t id) {
    char text[LOGIN_ID_SIZE];
    login_id_text(id, text);
    return text;
}

bool serviceFolderIsReady() { return settings::serviceLoginFolderUsed() && settings::serviceLoginFolderIsSafe(); }

bool startToUseServiceFolder(std::string& error) {
    if (settings::serviceLoginFolderUsed() || settings::setServiceLoginFolderUsed(true)) return true;
    error = "Could not write to the registry.";
    return false;
}

// A new folder instead of one that is missing or not safe. The old one stays under another name.
bool renewServiceFolder(std::string& error) {
    const auto folder = settings::serviceLoginFolder();
    if (!settings::serviceLoginFolderIsSafe()) {
        const auto old = folder + L".old-" + std::to_wstring(GetTickCount64());
        if ((exists(folder) && !MoveFileExW(folder.c_str(), old.c_str(), 0)) || !settings::createServiceLoginFolder()) {
            error = "Could not replace the folder " + i18n::toUtf8(folder) + ".";
            return false;
        }
    }
    return startToUseServiceFolder(error);
}

} // namespace

std::string base64url(const void* data, size_t n) {
    static constexpr char kDigits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const auto* in = static_cast<const uint8_t*>(data);
    std::string out;
    uint32_t bits = 0;
    int count = 0;
    for (size_t i = 0; i < n; ++i) {
        bits = bits << 8 | in[i];
        for (count += 8; count >= 6;) out += kDigits[bits >> (count -= 6) & 63];
    }
    if (count) out += kDigits[bits << (6 - count) & 63];
    return out;
}

bool fromBase64url(std::string_view text, Bytes& out) {
    out.clear();
    for (int i = 0; i < 2 && text.ends_with('='); ++i) text.remove_suffix(1);
    if (text.size() % 4 == 1) return false;
    uint32_t bits = 0;
    int count = 0;
    for (char c : text) {
        uint32_t digit;
        if (c >= 'A' && c <= 'Z') digit = c - 'A';
        else if (c >= 'a' && c <= 'z') digit = c - 'a' + 26;
        else if (c >= '0' && c <= '9') digit = c - '0' + 52;
        else if (c == '-' || c == '+') digit = 62;
        else if (c == '_' || c == '/') digit = 63;
        else return false;
        bits = bits << 6 | digit;
        if ((count += 6) >= 8) out.push_back(static_cast<uint8_t>(bits >> (count -= 8)));
    }
    return true;
}

bool PasskeyReply::read(JsonVal body) {
    Bytes bytes;
    if (!base64urlField(body, "clientDataJSON", bytes) || !base64urlField(body, "id", credential) ||
        !base64urlField(body, "authenticatorData", authData)) return false;
    auto page = JsonDoc::parse({reinterpret_cast<const char*>(bytes.data()), bytes.size()});
    if (!page.isObject()) return false;
    std::string text[3];
    const char* sent[3]{};
    static constexpr const char* kKeys[] = {"type", "challenge", "origin"};
    for (int i = 0; i < 3; ++i) {
        text[i] = page.root().str(kKeys[i]);
        // The core reads text up to the first NUL.
        if (page[kKeys[i]].isString() && text[i].find('\0') == std::string::npos) sent[i] = text[i].c_str();
    }
    // Safari leaves crossOrigin out.
    const auto framed = page["crossOrigin"];
    login_read_client_data(&client, bytes.data(), bytes.size(), sent[0], sent[1], sent[2],
                           framed && (!framed.isBool() || framed.boolean()), page.root().contains("topOrigin"));
    return true;
}

// The lock. Saves the sign-ins when it ends, if they changed.
class LoginStore::Guard {
public:
    explicit Guard(LoginStore& store) : store_(store) { store.mutex_.lock(); }
    ~Guard() {
        store_.saveSignIns();
        store_.mutex_.unlock();
    }
    Guard(const Guard&) = delete;
    Guard& operator=(const Guard&) = delete;

private:
    LoginStore& store_;
};

LoginStore::LoginStore()
    : now([] { return static_cast<uint64_t>(std::time(nullptr)); }),
      hash(passwordHash),
      random(systemRandom),
      memory_(new uint64_t[login_core_size() / sizeof(uint64_t) + 1]),
      core_(reinterpret_cast<login_core_t*>(memory_.get())) {
    load(settings::FileRead::NotFound, {}, false);
}

void LoginStore::load(settings::FileRead found, const std::string& bytes, bool marker) {
    const login_file_t kind = found == settings::FileRead::Ok ? LOGIN_FILE_BYTES
        : found == settings::FileRead::NotFound ? LOGIN_FILE_NOT_FOUND : LOGIN_FILE_UNREADABLE;
    login_load(core_, kind, bytes.data(), bytes.size(), marker);
}

settings::FileRead LoginStore::readLogin() {
    std::string bytes;
    const auto found = folder_.empty() ? settings::FileRead::Unreadable
                                       : settings::readPrivateFile(loginPath(folder_), LOGIN_FILE_MAX, bytes);
    load(found, bytes, folder_.empty() || exists(markerPath(folder_)));
    return found;
}

void LoginStore::open(const std::wstring& folder) {
    std::lock_guard lock(mutex_);
    folder_ = folder;
    saveFailed_ = false;
    const bool forService = settings::isServiceLoginFolder(folder);
    service_ = forService && settings::runningAsAdministrator();
    closed_ = forService && !service_;
    owner_.clear();
    if (service_ ? !serviceFolderIsReady() : closed_ && !exists(folder)) {
        load(settings::FileRead::Unreadable, {}, true);
        return;
    }
    const auto found = readLogin();
    if (folder.empty() || closed_) return;
    std::string bytes;
    if (service_) settings::readPrivateFile(ownerPath(folder), LOGIN_FILE_MAX, owner_);
    if (settings::readPrivateFile(signInsPath(folder), LOGIN_FILE_MAX, bytes) == settings::FileRead::Ok)
        login_load_sign_ins(core_, bytes.data(), bytes.size());
    const auto loaded = state();
    if (found == settings::FileRead::Ok && !loaded.damaged) saveMarker(loaded.on);
}

void LoginStore::openLocked(const std::wstring& folder) {
    settings::LoginFilesLock lock(folder);
    open(folder);
}

std::wstring LoginStore::loginPath(const std::wstring& folder) { return fs::join(folder, L"login.dat"); }

bool LoginStore::isOnInFiles() {
    const auto folder = settings::loginFolder();
    if (settings::isServiceLoginFolder(folder)) {
        // Others cannot read the files of the service, but they can see whether there is a marker.
        if (!settings::runningAsAdministrator()) return !exists(folder) || exists(markerPath(folder));
        if (!serviceFolderIsReady()) return true;
    }
    LoginStore store;
    store.folder_ = folder;
    store.readLogin();
    return store.state().on;
}

bool LoginStore::savedSalt(const std::wstring& folder, uint8_t out[LOGIN_SALT_LEN]) {
    LoginStore store;
    std::string bytes;
    const auto found = settings::readPrivateFile(loginPath(folder), LOGIN_FILE_MAX, bytes);
    store.load(found, bytes, true);
    uint32_t rounds = 0;
    return login_password_params(store.core_, out, &rounds);
}

void LoginStore::saveMarker(bool on) {
    if (folder_.empty()) return;
    const auto path = markerPath(folder_);
    if (!on) DeleteFileW(path.c_str());
    else if (!exists(path)) (void)settings::writePrivateFile(path, {}, "login marker");
}

// Runs a change that login.dat must hold. If it cannot be written, the change is undone.
login_result_t LoginStore::save(const std::function<login_result_t()>& body, std::string& error) {
    Guard guard(*this);
    const size_t words = login_core_size() / sizeof(uint64_t) + 1;
    std::vector<uint64_t> before(memory_.get(), memory_.get() + words);
    const auto result = body();
    if (result != LOGIN_OK || folder_.empty()) return result;
    std::string out(LOGIN_FILE_MAX, '\0');
    out.resize(login_save(core_, reinterpret_cast<uint8_t*>(out.data()), out.size()));
    if (out.empty()) return result; // login was never set up, so there is nothing to keep
    if (!settings::writePrivateFile(loginPath(folder_), out, "login file", &error)) {
        std::copy(before.begin(), before.end(), memory_.get());
        error = "Could not save the login: " + error;
        return LOGIN_UNAVAILABLE;
    }
    saveMarker(state().on);
    return result;
}

void LoginStore::saveSignIns() {
    const uint64_t time = now();
    const bool changed = login_sign_ins_unsaved(core_, time);
    if (!changed && !retryIsDue(time)) return;
    // A retry alone is no change.
    if (changed) changed_ = true;
    std::string out(LOGIN_FILE_MAX, '\0');
    out.resize(login_save_sign_ins(core_, time, reinterpret_cast<uint8_t*>(out.data()), out.size()));
    if (folder_.empty() || out.empty()) return;
    if (settings::writePrivateFile(signInsPath(folder_), out, "sign-ins")) {
        saveFailed_ = false;
        return;
    }
    // The old file could bring back a sign-in that has ended.
    DeleteFileW(signInsPath(folder_).c_str());
    retryAtOnce_ = !saveFailed_;
    saveFailed_ = true;
    saveFailedAt_ = time;
}

bool LoginStore::retryIsDue(uint64_t time) const {
    // A clock that jumped back must not hold the retry up.
    return saveFailed_ && (retryAtOnce_ || time < saveFailedAt_ || time - saveFailedAt_ >= kRetrySeconds);
}

login_state_t LoginStore::state(login_from_t from, const char* cookie) {
    login_state_t out{};
    login_state(core_, from, cookie, now(), &out);
    return out;
}

bool LoginStore::isOn() {
    Guard guard(*this);
    return state().on;
}

LoginStore::Check LoginStore::check(login_from_t from, const std::string& method, const std::string& path,
                                    const char* cookie) {
    Guard guard(*this);
    Check out{LOGIN_ALLOW, state(from, cookie), 0};
    // The core reads text up to the first NUL and could see another route than the host.
    if (method.find('\0') != std::string::npos || path.find('\0') != std::string::npos) {
        if (out.state.on) out.decision = LOGIN_HOST_ONLY;
    } else {
        out.decision = login_check(core_, from, method.c_str(), path.c_str(), cookie, now(), &out.signIn);
    }
    return out;
}

void LoginStore::setSite(const char* origin) {
    Guard guard(*this);
    login_set_site(core_, origin);
}

// ---- Signing in and out ----

bool LoginStore::enterLine(bool direct, const std::string& address) {
    std::unique_lock lock(lineMutex_);
    if (!hashing_) return hashing_ = true;
    int others = 0;
    for (const auto* other : waiting_) {
        if (other->direct == direct && (++others == 4 || other->address == address)) return false;
    }
    Waiter me{direct, address, false};
    waiting_.push_back(&me);
    lineMoved_.wait(lock, [&] { return me.go; });
    return true;
}

void LoginStore::leaveLine() {
    std::lock_guard lock(lineMutex_);
    if (waiting_.empty()) {
        hashing_ = false;
        return;
    }
    waiting_.front()->go = true;
    waiting_.erase(waiting_.begin());
    lineMoved_.notify_all();
}

LoginStore::SignIn LoginStore::finish(login_from_t from,
                                      const std::function<login_result_t(const uint8_t*, char*, uint64_t*)>& use) {
    SignIn out;
    uint8_t bytes[LOGIN_SIGN_IN_RANDOM];
    if (!random(bytes, sizeof(bytes))) return out;
    char token[LOGIN_TOKEN_SIZE]{};
    {
        Guard guard(*this);
        out.reason = use(bytes, token, &out.id);
    }
    if (out.reason == LOGIN_OK) {
        out.kind = SignIn::Ok;
        out.cookie = cookie(from, token);
    }
    return out;
}

LoginStore::SignIn LoginStore::signIn(const std::string& typed, login_from_t from, const std::string& address,
                                      const std::string& name) {
    SignIn out;
    {
        Guard guard(*this);
        out.seconds = login_begin_attempt(core_, from, address.c_str(), now());
    }
    if (out.seconds) {
        out.kind = SignIn::Wait;
        return out;
    }
    // A code holds no NUL, so such text can only be a password.
    if (typed.find('\0') == std::string::npos && login_is_code(typed.c_str())) {
        return finish(from, [&](const uint8_t* bytes, char* token, uint64_t* id) {
            return login_use_code(core_, from, address.c_str(), name.c_str(), typed.c_str(), bytes, now(), token, id);
        });
    }
    if (!enterLine(from == LOGIN_FROM_DIRECT, address)) {
        Guard guard(*this);
        login_give_back_attempt(core_, from, address.c_str());
        out.kind = SignIn::Busy;
        return out;
    }
    uint8_t salt[LOGIN_SALT_LEN], hashed[LOGIN_HASH_LEN];
    uint32_t rounds = 0;
    bool ready;
    {
        Guard guard(*this);
        ready = login_password_params(core_, salt, &rounds);
    }
    ready = ready && hash(typed, salt, rounds, hashed);
    leaveLine();
    if (!ready) return out;
    return finish(from, [&](const uint8_t* bytes, char* token, uint64_t* id) {
        return login_use_password(core_, from, address.c_str(), name.c_str(), hashed, bytes, now(), token, id);
    });
}

LoginStore::SignIn LoginStore::signIn(const PasskeyReply& reply, const Bytes& user, const Bytes& signature,
                                      const std::string& address, const std::string& name) {
    return finish(LOGIN_FROM_TAILSCALE, [&](const uint8_t* bytes, char* token, uint64_t* id) {
        return login_use_passkey(core_, address.c_str(), name.c_str(), &reply.client, reply.credential.data(),
                                 reply.credential.size(), user.data(), user.size(), reply.authData.data(),
                                 reply.authData.size(), signature.data(), signature.size(), bytes, now(), token, id);
    });
}

std::string LoginStore::cookie(login_from_t from, const char* token) {
    char out[LOGIN_COOKIE_SIZE];
    login_set_cookie(from, token, out);
    return out;
}

bool LoginStore::endSignIn(uint64_t id) {
    Guard guard(*this);
    return login_end_sign_in(core_, id);
}

void LoginStore::endDirectSignIns() {
    Guard guard(*this);
    login_end_listener(core_, LOGIN_FROM_DIRECT);
}

bool LoginStore::isAlive(uint64_t signIn) {
    Guard guard(*this);
    return login_sign_in_alive(core_, signIn);
}

bool LoginStore::desktopOpened(uint64_t signIn) {
    Guard guard(*this);
    return login_desktop_opened(core_, signIn);
}

void LoginStore::desktopClosed(uint64_t signIn) {
    Guard guard(*this);
    login_desktop_closed(core_, signIn, now());
}

// ---- Passkeys ----

bool LoginStore::passkeyOptions(login_purpose_t purpose, const std::string& address, MutJsonVal out) {
    uint8_t bytes[LOGIN_CHALLENGE_LEN], user[LOGIN_USER_ID_LEN];
    if (!random(bytes, sizeof(bytes))) return false;
    Guard guard(*this);
    char challenge[LOGIN_TOKEN_SIZE];
    if (!login_make_challenge(core_, purpose, address.c_str(), bytes, now(), challenge)) return false;
    const char* site = login_site_name(core_);
    out.set("challenge", challenge).set("timeout", LOGIN_CHALLENGE_SECONDS * 1000);
    if (purpose != LOGIN_TO_SAVE_PASSKEY) {
        out.set("rpId", site).set("userVerification", "required");
        return true;
    }
    if (!login_user_id(core_, user)) return false;
    const std::string name = deviceName();
    out.addObj("rp").set("id", site).set("name", name);
    out.addObj("user").set("id", base64url(user, sizeof(user))).set("name", name).set("displayName", name);
    auto kinds = out.addArr("pubKeyCredParams");
    for (const int kind : {LOGIN_ES256, LOGIN_RS256}) kinds.pushObj().set("type", "public-key").set("alg", kind);
    auto saved = out.addArr("excludeCredentials");
    login_passkey_t passkey;
    for (size_t i = 0; login_passkey_at(core_, i, &passkey); ++i)
        saved.pushObj().set("type", "public-key").set("id", base64url(passkey.credential, passkey.credential_n));
    out.addObj("authenticatorSelection").set("residentKey", "required").set("requireResidentKey", true)
        .set("userVerification", "required");
    out.set("attestation", "none");
    return true;
}

login_result_t LoginStore::savePasskey(const PasskeyReply& reply, const Bytes& key, int32_t algorithm,
                                       const std::string& name, uint64_t signIn, std::string& error) {
    uint8_t bytes[LOGIN_PASSKEY_RANDOM];
    if (!random(bytes, sizeof(bytes))) {
        error = kNoRandom;
        return LOGIN_UNAVAILABLE;
    }
    return save([&] {
        if (!login_sign_in_alive(core_, signIn)) return LOGIN_UNAVAILABLE;
        return login_save_passkey(core_, name.c_str(), &reply.client, reply.credential.data(), reply.credential.size(),
                                  key.data(), key.size(), algorithm, reply.authData.data(), reply.authData.size(), bytes,
                                  now());
    }, error);
}

bool LoginStore::removePasskey(uint64_t id, std::string& error) {
    return save([&] { return login_remove_passkey(core_, id) ? LOGIN_OK : LOGIN_UNAVAILABLE; }, error) == LOGIN_OK;
}

// ---- Lists and actions ----

void LoginStore::lists(MutJsonVal out, uint64_t current) {
    Guard guard(*this);
    auto signIns = out.addArr("signIns");
    login_sign_in_t s;
    for (size_t i = 0; login_sign_in_at(core_, i, now(), &s); ++i) {
        signIns.pushObj().set("id", idText(s.id)).set("name", s.name)
            .set("listener", s.from == LOGIN_FROM_DIRECT ? "direct" : "tailscale")
            .set("method", s.method == LOGIN_BY_PASSKEY ? "passkey" : s.method == LOGIN_BY_CODE ? "code" : "password")
            .set("address", s.address).set("createdAt", s.created_at).set("lastUsedAt", s.last_used_at)
            .set("current", s.id == current);
    }
    auto passkeys = out.addArr("passkeys");
    login_passkey_t p;
    for (size_t i = 0; login_passkey_at(core_, i, &p); ++i) {
        passkeys.pushObj().set("id", idText(p.id)).set("name", p.name).set("createdAt", p.created_at)
            .set("currentName", p.current_name);
    }
}

// Why the core refused an action of the owner.
void LoginStore::refuse(Reply& reply) {
    const auto current = state();
    reply.status = 409;
    reply.error = current.damaged ? "The login file is missing or damaged. Run `tailremote login reset`."
        : current.password_set ? "Login is off. Run `tailremote login on`."
                           : "No password is set. Run `tailremote login set-password`.";
}

bool LoginStore::needsAccount() {
    Guard guard(*this);
    return service_;
}

bool LoginStore::mayManage(const Account& caller) {
    Guard guard(*this);
    if (!service_) return true;
    if (caller.sid.empty()) return false;
    const auto current = state();
    return caller.admin || (!current.on && !current.password_set) || i18n::toUtf8(caller.sid) == owner_;
}

// Before a change that turns login on. `renew` also replaces a folder that is missing or not safe.
bool LoginStore::prepareService(const Account& caller, bool renew, std::string& error) {
    Guard guard(*this);
    if (!service_) return true;
    if (renew && !renewServiceFolder(error)) return false;
    const bool owned = state().on && !owner_.empty();
    if (owned && !renew) return true;
    // A new folder has no note of the owner yet.
    const std::string sid = owned ? owner_ : i18n::toUtf8(caller.sid);
    if (!settings::writePrivateFile(ownerPath(folder_), sid, "account of the login", &error)) return false;
    owner_ = sid;
    return true;
}

LoginStore::Reply LoginStore::perform(JsonVal body, const Account& caller) {
    Reply reply;
    auto out = reply.body.root();
    const auto fail = [&](int status, const char* error) {
        reply.status = status;
        reply.error = error;
    };
    const auto change = [&](const std::function<login_result_t()>& action) {
        const auto result = save(action, reply.error);
        if (!reply.error.empty()) {
            reply.status = 500;
        } else if (result != LOGIN_OK) {
            Guard guard(*this);
            refuse(reply);
        }
    };
    const std::string action = body.str("action");
    if (!mayManage(caller)) {
        fail(403, kOtherAccount);
    } else if (action == "status" || action == "devices") {
    } else if (closed_) {
        fail(409, "The login files belong to Remote Unlock. Turn Remote Unlock on or off in the TailRemote window, then try again.");
    } else if (action == "set-password" || action == "reset") {
        Bytes salt, hashed;
        uint8_t user[LOGIN_USER_ID_LEN];
        const int64_t rounds = body.i64("rounds");
        if (!base64urlField(body, "salt", salt) || salt.size() != LOGIN_SALT_LEN || !base64urlField(body, "hash", hashed) ||
            hashed.size() != LOGIN_HASH_LEN || rounds < LOGIN_ROUNDS || rounds > LOGIN_ROUNDS * 10) {
            fail(400, "Supply salt, rounds and hash.");
        } else if (!random(user, sizeof(user))) {
            fail(500, kNoRandom);
        } else if (!prepareService(caller, action == "reset", reply.error)) {
            reply.status = 500;
        } else {
            change([&] {
                return login_set_password(core_, salt.data(), static_cast<uint32_t>(rounds), hashed.data(), action == "reset",
                                          user, now());
            });
        }
    } else if (action == "on" || action == "off") {
        if (action == "on" && !prepareService(caller, false, reply.error)) reply.status = 500;
        else change([&] { return login_set_on(core_, action == "on", now()); });
    } else if (action == "sign-out-all") {
        change([&] { return login_sign_out_all(core_, now()); });
    } else if (action == "remove") {
        const uint64_t id = login_id_parse(body.str("id").c_str());
        if (!endSignIn(id) && !removePasskey(id, reply.error)) {
            if (reply.error.empty()) fail(404, "No sign-in or passkey has this ID.");
            else reply.status = 500;
        }
    } else if (action == "code") {
        uint8_t bytes[LOGIN_CODE_LEN];
        char code[LOGIN_CODE_SIZE];
        if (!random(bytes, sizeof(bytes))) {
            fail(500, kNoRandom);
        } else {
            Guard guard(*this);
            if (login_make_code(core_, bytes, now(), code) == LOGIN_OK) reply.code = code;
            else refuse(reply);
        }
    } else {
        fail(400, "Unknown login action.");
    }
    if (!reply.error.empty()) return reply;
    if (!reply.code.empty()) out.set("code", reply.code).set("expiresIn", LOGIN_CODE_SECONDS);
    {
        Guard guard(*this);
        const auto current = state();
        out.set("login", current.damaged ? "damaged" : current.on ? "on" : "off").set("passwordSet", current.password_set);
    }
    lists(out);
    return reply;
}

// ---- Remote Unlock ----

namespace {
constexpr const wchar_t* kFiles[] = {L"login.dat", L"sign-ins.dat", L"login.owner", L"login.required"};

void removeLoginFiles(const std::wstring& folder) {
    for (const auto* name : kFiles) DeleteFileW(fs::join(folder, name).c_str());
}

bool hasLogin(const std::wstring& folder) { return exists(LoginStore::loginPath(folder)) || exists(markerPath(folder)); }

// Makes `to` hold what `from` holds, and reads it again.
bool copyLoginFiles(const std::wstring& from, const std::wstring& to, std::string& error) {
    using settings::FileRead;
    std::wstring account;
    for (const std::wstring_view name : kFiles) {
        const auto source = fs::join(from, name), target = fs::join(to, name);
        std::string bytes, copied;
        auto found = settings::readPrivateFile(source, LOGIN_FILE_MAX, bytes, name == L"login.dat" ? &account : nullptr);
        // Without sign-ins everyone signs in again. Without an owner an administrator decides.
        if (found == FileRead::Unreadable && (name == L"sign-ins.dat" || name == L"login.owner")) found = FileRead::NotFound;
        // The file of a user tells who turned login on.
        if (name == L"login.owner" && !account.empty() && settings::isServiceLoginFolder(to)) {
            bytes = i18n::toUtf8(account);
            found = FileRead::Ok;
        }
        const bool copiedWell = found == FileRead::Ok
            ? settings::writePrivateFile(target, bytes, "login files", &error) &&
                  settings::readPrivateFile(target, LOGIN_FILE_MAX, copied) == FileRead::Ok && copied == bytes
            : found == FileRead::NotFound && (DeleteFileW(target.c_str()) || !exists(target));
        if (copiedWell) continue;
        error = "Could not move " + i18n::toUtf8(source) + ". " + error;
        return false;
    }
    return true;
}
} // namespace

bool useServiceLoginFolder(std::string& error) {
    if (settings::serviceLoginFolderUsed()) {
        if (settings::serviceLoginFolderIsSafe()) return true;
        error = kNotSafe;
        return false;
    }
    const auto from = settings::userLoginFolder(), to = settings::serviceLoginFolder();
    if (!settings::createServiceLoginFolder()) {
        error = kNotSafe;
        return false;
    }
    settings::LoginFilesLock lock(from);
    // Files that only the folder of the service has are not old copies.
    if ((hasLogin(from) || !hasLogin(to)) && !copyLoginFiles(from, to, error)) return false;
    if (!startToUseServiceFolder(error)) return false;
    removeLoginFiles(from);
    return true;
}

bool leaveServiceLoginFolder(const std::function<bool()>& removeService, std::string& error) {
    if (!settings::serviceLoginFolderUsed()) return removeService();
    const auto from = settings::serviceLoginFolder(), to = settings::userLoginFolder();
    if (!settings::serviceLoginFolderIsSafe()) {
        error = kNotSafe;
        return false;
    }
    settings::LoginFilesLock lock(to);
    if (!copyLoginFiles(from, to, error) || !removeService() || !settings::setServiceLoginFolderUsed(false)) {
        removeLoginFiles(to);
        return false;
    }
    removeLoginFiles(from);
    DeleteFileW(fs::join(from, L"login.lock").c_str());
    RemoveDirectoryW(from.c_str());
    return true;
}

// ---- System calls ----

bool LoginStore::passwordHash(const std::string& password, const uint8_t* salt, uint32_t rounds, uint8_t* out) {
    const std::wstring wide = i18n::toWide(password);
    // The composed form is at most three times as long.
    std::wstring composed(wide.size() * 3 + 1, L'\0');
    const int n = NormalizeString(NormalizationC, wide.data(), static_cast<int>(wide.size()), composed.data(),
                                  static_cast<int>(composed.size()));
    if (n <= 0) return false;
    composed.resize(static_cast<size_t>(n));
    const std::string text = i18n::toUtf8(composed);
    return login_pbkdf2(text.data(), text.size(), salt, rounds, out);
}

bool LoginStore::systemRandom(uint8_t* out, size_t n) {
    return BCryptGenRandom(nullptr, out, static_cast<ULONG>(n), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

} // namespace tv
