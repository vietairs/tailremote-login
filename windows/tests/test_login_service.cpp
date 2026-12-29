// The login with Remote Unlock. Temporary folders stand for the settings folder and for the
// folder of the service, and no service is installed.
#include "login_test.h"
#include "own_settings.h"
#include "../panel/Model.h"
#include "cli/CliInternal.h"
#include "I18n.h"
#include "ProtectedFs.h"
#include "ServiceLogin.h"
#include <aclapi.h>
#include <sddl.h>
#include <winsvc.h>

extern "C" void* __imp_GetProcessTimes; // the entry through which this program calls GetProcessTimes

namespace {

const Account kFirst{L"S-1-5-21-1-2-3-1001"}, kSecond{L"S-1-5-21-1-2-3-1002"}, kAdmin{L"S-1-5-21-1-2-3-500", true};
const std::string kOn = R"({"action":"on"})", kOff = R"({"action":"off"})", kStatus = R"({"action":"status"})";
constexpr wchar_t kSafe[] = L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

struct Folders {
    TempFolder user, root;
    std::wstring service = root.file(L"TailRemoteLogin");
    explicit Folders(bool started = true) {
        settings::setLoginFolder(user.path, service, true);
        if (started) CHECK(use());
    }
    ~Folders() { settings::setLoginFolder({}); }
    std::string error;
    bool use() { error.clear(); return useServiceLoginFolder(error); }
    bool leave(bool removed = true) { error.clear(); return leaveServiceLoginFolder([removed] { return removed; }, error); }
    std::unique_ptr<LoginStore> open(const std::wstring& folder) {
        auto store = std::make_unique<LoginStore>();
        prepare(*store);
        store->open(folder);
        return store;
    }
    std::unique_ptr<LoginStore> open() { return open(service); }
    std::unique_ptr<LoginStore> openAsUser() { return open(user.path); }
    std::wstring file(const wchar_t* name) const { return fs::join(service, name); }
};

bool exists(const std::wstring& path) { return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES; }
int act(LoginStore& store, const std::string& body, const Account& caller) {
    const auto doc = JsonDoc::parse(body);
    return store.perform(doc.root(), caller).status;
}
bool works(LoginStore& store, const std::string& body, const Account& caller = kFirst) { return act(store, body, caller) == 200; }
login_decision_t decision(LoginStore& store, const std::string& cookie = {}, login_from_t from = LOGIN_FROM_TAILSCALE) {
    return store.check(from, "GET", "/api/status", cookie.empty() ? nullptr : cookie.c_str()).decision;
}
std::string signIn(LoginStore& store) {
    const auto result = store.signIn(kPassword, LOGIN_FROM_TAILSCALE, "100.64.0.9", "Test");
    CHECK(result.kind == LoginStore::SignIn::Ok);
    return result.cookie.substr(0, result.cookie.find(';'));
}
std::string security(const std::wstring& path) {
    std::vector<BYTE> sd(4096);
    DWORD size = 0;
    LPWSTR text = nullptr;
    constexpr SECURITY_INFORMATION what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    if (!GetFileSecurityW(path.c_str(), what, sd.data(), static_cast<DWORD>(sd.size()), &size) ||
        !ConvertSecurityDescriptorToStringSecurityDescriptorW(sd.data(), SDDL_REVISION_1, what, &text, nullptr)) return "none";
    const std::string out = i18n::toUtf8(text);
    LocalFree(text);
    return out;
}
void protect(const std::wstring& path, const std::wstring& sddl) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr));
    // The link itself, not what it points to.
    HANDLE file = CreateFileW(path.c_str(), WRITE_DAC | WRITE_OWNER, 0, nullptr, OPEN_EXISTING,
                              FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    CHECK(SetKernelObjectSecurity(file, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd));
    CloseHandle(file);
    LocalFree(sd);
}
std::wstring ownSid() { return fs::currentUserSidString(); }

// ---- The folder ----

void testOnlyTheSystemAndAdministratorsMayOpenTheFiles() {
    Folders folders;
    const auto store = folders.open();
    SAME(decision(*store), LOGIN_ALLOW, "login off");
    CHECK(!store->isOn());
    CHECK(works(*store, passwordBody()));
    signIn(*store);
    SAME(security(folders.service), i18n::toUtf8(kSafe), "folder");
    for (const auto* name : {L"login.dat", L"login.required", L"sign-ins.dat", L"login.owner"})
        SAME(security(folders.file(name)), "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)", i18n::toUtf8(name));
    CHECK(!folders.user.has(L"login.dat") && !folders.user.has(L"login.required"));
    SAME(decision(*folders.open()), LOGIN_NEED_SIGN_IN, "restart");
    CHECK(LoginStore::isOnInFiles());
    CHECK(works(*store, kOff));
    CHECK(!LoginStore::isOnInFiles());
}

void testAFolderThatIsNotSafeRefusesRemoteAccess() {
    const auto refused = [](Folders& folders, const std::string& what) {
        const auto before = security(folders.service);
        CHECK(!folders.use());
        const auto store = folders.open();
        for (const auto from : {LOGIN_FROM_TAILSCALE, LOGIN_FROM_DIRECT}) SAME(decision(*store, {}, from), LOGIN_DAMAGED, what);
        SAME(decision(*store, {}, LOGIN_FROM_COMPUTER), LOGIN_ALLOW, what);
        CHECK(LoginStore::isOnInFiles());
        SAME(security(folders.service), before, what); // not repaired
        for (const auto& body : {kOff, kOn, passwordBody(), passwordBody("reset")}) CHECK(!works(*store, body, kFirst));
        for (const auto& body : {kOff, kOn, passwordBody()}) CHECK(!works(*store, body, kAdmin));
        CHECK(!folders.leave());
        SAME(decision(*folders.open()), LOGIN_DAMAGED, what);
        // Only a reset by an administrator makes a new folder.
        CHECK(works(*store, passwordBody("reset"), kAdmin));
        SAME(security(folders.service), i18n::toUtf8(kSafe), what);
        SAME(decision(*folders.open()), LOGIN_NEED_SIGN_IN, what);
        signIn(*folders.open());
        CHECK(folders.use());
    };
    for (const bool on : {true, false}) {
        const auto prepared = [&](const std::function<void(Folders&)>& spoil, const std::string& what) {
            Folders folders;
            if (on) CHECK(works(*folders.open(), passwordBody()));
            spoil(folders);
            refused(folders, what + (on ? ", login on" : ", login off"));
        };
        prepared([](Folders& f) { fs::removeAll(f.service); }, "missing");
        prepared([](Folders& f) { CHECK(MoveFileExW(f.service.c_str(), f.root.file(L"elsewhere").c_str(), 0)); }, "moved");
        // 0x40 allows only deleting what is in the folder.
        for (const std::wstring extra : {L"(A;OICI;FA;;;BU)", L"(A;OICI;FR;;;WD)", L"(A;;0x40;;;BU)"})
            prepared([&](Folders& f) { protect(f.service, kSafe + extra); }, "open to others");
        prepared([](Folders& f) { protect(f.service, L"O:" + ownSid() + L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"); }, "owned by another account");
        prepared([](Folders& f) {
            const auto elsewhere = f.root.file(L"elsewhere");
            CHECK(MoveFileExW(f.service.c_str(), elsewhere.c_str(), 0));
            if (CreateSymbolicLinkW(f.service.c_str(), elsewhere.c_str(), SYMBOLIC_LINK_FLAG_DIRECTORY))
                protect(f.service, kSafe);
            else
                std::puts("SKIPPED: a link as folder. This account may not create links.");
        }, "a link");
    }
    // The folder is safe, but others may write the file in it.
    Folders folders;
    CHECK(works(*folders.open(), passwordBody()));
    protect(folders.file(L"login.dat"), L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)");
    SAME(decision(*folders.open()), LOGIN_DAMAGED, "file open to others");
    CHECK(works(*folders.open(), passwordBody("reset"), kAdmin));
    SAME(decision(*folders.open()), LOGIN_NEED_SIGN_IN, "file open to others");
}

void testAFolderThatAnotherAccountMadeIsNotUsed() {
    Folders folders(false);
    CHECK(CreateDirectoryW(folders.service.c_str(), nullptr));
    CHECK(!folders.use());
    CHECK(!settings::serviceLoginFolderUsed());
    SAME(decision(*folders.open()), LOGIN_DAMAGED, "first start");
    CHECK(works(*folders.open(), passwordBody("reset"), kAdmin));
    SAME(decision(*folders.open()), LOGIN_NEED_SIGN_IN, "after a reset");
}

// ---- Switching Remote Unlock on and off ----

void testTheLoginSurvivesRemoteUnlockOnAndOff() {
    Folders folders(false);
    auto store = folders.openAsUser();
    CHECK(perform(*store, passwordBody()).error.empty());
    const auto cookie = signIn(*store);
    // As if the host of this user had written it.
    protect(folders.user.file(L"login.dat"), L"O:" + ownSid() + L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;" + ownSid() + L")");
    const Account user{ownSid()};
    for (int i = 0; i < 2; ++i) {
        CHECK(folders.use());
        for (const auto* name : {L"login.dat", L"login.required", L"sign-ins.dat", L"login.owner"}) CHECK(!folders.user.has(name));
        store = folders.open();
        SAME(decision(*store), LOGIN_NEED_SIGN_IN, "with Remote Unlock");
        SAME(decision(*store, cookie), LOGIN_ALLOW, "with Remote Unlock");
        CHECK(!store->mayManage(kSecond));
        CHECK(store->mayManage(user));
        CHECK(folders.use()); // the next start

        CHECK(folders.leave());
        CHECK(!exists(folders.service));
        store = folders.openAsUser();
        SAME(decision(*store), LOGIN_NEED_SIGN_IN, "without Remote Unlock");
        SAME(decision(*store, cookie), LOGIN_ALLOW, "without Remote Unlock");
        CHECK(!store->needsAccount());
    }
    CHECK(perform(*store, kOff).error.empty());
    CHECK(folders.use());
    SAME(decision(*folders.open()), LOGIN_ALLOW, "login off");
}

void testRemoteUnlockWithoutALoginLeavesNoFiles() {
    Folders folders;
    CHECK(folders.leave());
    CHECK(!exists(folders.service));
    for (const auto* name : {L"login.dat", L"login.required", L"sign-ins.dat", L"login.owner"}) CHECK(!folders.user.has(name));
    CHECK(!folders.openAsUser()->isOn());
}

void testAMoveThatFailsChangesNothing() {
    const auto hold = [](const std::wstring& path) {
        return CreateFileW(path.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    };
    Folders folders(false);
    CHECK(perform(*folders.openAsUser(), passwordBody()).error.empty());
    const auto login = folders.user.file(L"login.dat");
    HANDLE held = hold(login);
    CHECK(!folders.use());
    CHECK(folders.error.find("login.dat") != std::string::npos);
    CHECK(!settings::serviceLoginFolderUsed());
    // The service would start without the login, so it refuses.
    SAME(decision(*folders.open()), LOGIN_DAMAGED, "not moved");
    CloseHandle(held);
    SAME(decision(*folders.openAsUser()), LOGIN_NEED_SIGN_IN, "as before");
    CHECK(folders.use());
    SAME(decision(*folders.open()), LOGIN_NEED_SIGN_IN, "moved");

    held = hold(folders.file(L"login.dat"));
    CHECK(!folders.leave());
    CloseHandle(held);
    CHECK(settings::serviceLoginFolderUsed());
    CHECK(!folders.leave(false)); // the service cannot be removed
    CHECK(settings::serviceLoginFolderUsed());
    CHECK(!folders.user.has(L"login.dat"));
    SAME(decision(*folders.open()), LOGIN_NEED_SIGN_IN, "still there");
    CHECK(folders.leave());
    SAME(decision(*folders.openAsUser()), LOGIN_NEED_SIGN_IN, "moved back");
}

void testADamagedLoginStaysDamaged() {
    Folders folders(false);
    CHECK(perform(*folders.openAsUser(), passwordBody()).error.empty());
    DeleteFileW(folders.user.file(L"login.dat").c_str());
    CHECK(folders.use());
    SAME(decision(*folders.open()), LOGIN_DAMAGED, "with Remote Unlock");
    CHECK(folders.leave());
    SAME(decision(*folders.openAsUser()), LOGIN_DAMAGED, "without Remote Unlock");
}

// The note where the files are is lost, but the files are not.
void testFilesThatOnlyTheServiceHasAreKept() {
    Folders folders;
    CHECK(works(*folders.open(), passwordBody()));
    settings::setServiceLoginFolderUsed(false);
    SAME(decision(*folders.open()), LOGIN_DAMAGED, "note lost");
    CHECK(folders.use());
    SAME(decision(*folders.open()), LOGIN_NEED_SIGN_IN, "found");
}

// ---- Accounts ----

void testOnlyTheOwnerOrAnAdministratorMayManageTheLogin() {
    Folders folders;
    auto store = folders.open();
    CHECK(store->mayManage(kFirst) && store->mayManage(kSecond));
    CHECK(!store->mayManage({}));
    SAME(act(*store, passwordBody(), {}), 403, "unknown account");
    CHECK(works(*store, passwordBody(), kFirst));
    for (int i = 0; i < 2; ++i) {
        for (const auto& body : {kStatus, kOff, kOn, passwordBody(), passwordBody("reset"), std::string(R"({"action":"code"})"),
                                 std::string(R"({"action":"devices"})"), std::string(R"({"action":"sign-out-all"})")}) {
            SAME(act(*store, body, kSecond), 403, body);
            SAME(act(*store, body, {}), 403, body);
        }
        CHECK(store->mayManage(kFirst) && store->mayManage(kAdmin));
        store = folders.open(); // restart
    }
    SAME(decision(*store), LOGIN_NEED_SIGN_IN, "still on");

    // A new password from an administrator does not take the login away from its owner.
    CHECK(works(*store, passwordBody(), kAdmin));
    CHECK(folders.open()->mayManage(kFirst));
    CHECK(works(*store, kOff, kFirst));
    CHECK(!store->mayManage(kSecond));
    // Another administrator turns it on, and has it then.
    CHECK(works(*store, kOn, kAdmin));
    store = folders.open();
    CHECK(!store->mayManage(kFirst));
    CHECK(store->mayManage({kAdmin.sid}));

    // Without a note of the owner, only an administrator is left.
    DeleteFileW(folders.file(L"login.owner").c_str());
    store = folders.open();
    CHECK(!store->mayManage({kAdmin.sid}));
    CHECK(store->mayManage(kAdmin));
}

void testAResetInANewFolderKeepsTheOwner() {
    for (const auto& caller : {kFirst, kAdmin}) {
        Folders folders;
        const auto store = folders.open();
        CHECK(works(*store, passwordBody(), kFirst));
        fs::removeAll(folders.service); // while the host runs
        CHECK(works(*store, passwordBody("reset"), caller));
        const auto restarted = folders.open();
        SAME(decision(*restarted), LOGIN_NEED_SIGN_IN, "after a reset");
        CHECK(restarted->mayManage(kFirst));
        CHECK(!restarted->mayManage(kSecond) && !restarted->mayManage({kAdmin.sid}));
    }
}

void testAnOwnerThatCannotBeSavedChangesNothing() {
    Folders folders;
    CreateDirectoryW(folders.file(L"login.owner").c_str(), nullptr);
    const auto store = folders.open();
    SAME(act(*store, passwordBody(), kFirst), 500, "set-password");
    CHECK(!store->isOn());
    CHECK(!exists(folders.file(L"login.dat")));
}

void testASecondAccountIsRefusedOnEveryRouteOfTheOwner() {
    Folders folders;
    Host host(false);
    host.state.login.open(folders.service);
    Account caller = kFirst;
    host.state.accountOfCaller = [&](int client, int server) {
        CHECK(client > 0 && server == host.port);
        return caller;
    };
    const auto accessCode = [&] {
        std::lock_guard lock(host.state.mutex);
        return host.state.directCfg.token;
    };
    SAME(host.act(passwordBody()).status, 200, "owner");
    const auto cookie = host.signIn(LOGIN_FROM_TAILSCALE);
    const auto id = first(lists(host.state.login)["signIns"]).str("id");
    const auto code = accessCode();
    const std::vector<std::pair<std::string, std::string>> routes = {
        {"GET", "/api/auth/devices"}, {"DELETE", "/api/auth/devices/" + id}, {"DELETE", "/api/auth/passkeys/" + id},
        {"POST", "/api/update/install"}};
    for (const auto& other : {kSecond, Account{}}) {
        caller = other;
        for (const auto& body : {passwordBody("set-password", "another long password"), passwordBody("reset"), kOff, kStatus}) {
            const auto reply = host.act(body);
            SAME(reply.status, 403, body);
            SAME(reply.json.root().str("error"), LoginStore::kOtherAccount, body);
        }
        for (const auto& [method, path] : routes) {
            const auto reply = host.request(method, path, LOGIN_FROM_COMPUTER);
            SAME(reply.status, 403, path);
            SAME(reply.json.root().str("error"), LoginStore::kOtherAccount, path);
        }
        SAME(host.get("/api/status", LOGIN_FROM_COMPUTER).status, 200, "other routes");
        // Past the gate. This server has no such route.
        SAME(host.request("POST", "/api/update/check", LOGIN_FROM_COMPUTER).status, 404, "looking for an update");
    }
    SAME(accessCode(), code, "access code");
    SAME(host.get("/api/status", LOGIN_FROM_TAILSCALE, cookie).status, 200, "still signed in");
    SAME(host.get("/api/auth/devices", LOGIN_FROM_TAILSCALE, cookie).status, 200, "a signed-in device");
    host.signIn(LOGIN_FROM_DIRECT); // with the first password
    caller = kFirst;
    SAME(host.request("DELETE", routes[1].second, LOGIN_FROM_COMPUTER).status, 200, "owner");
    caller = kAdmin;
    SAME(host.act(kOff).status, 200, "administrator");
    CHECK(accessCode() != code);

    // The real question who is asking. Here it is this process.
    caller = kSecond;
    SAME(host.act(kOn).status, 403, "second account");
    host.state.accountOfCaller = nullptr;
    SAME(host.act(kOn).status, 200, "this process");
    CHECK(folders.open()->mayManage({ownSid()}));
}

// Everybody at the computer has the local key there. But only the owner of the login decides
// what runs on the computer that the login protects.
void testOnlyTheOwnerStartsAnUpdateWhileLoginIsOn() {
    Folders folders;
    Host host(false, {}, true);
    host.state.login.open(folders.service);
    Account caller = kFirst;
    host.state.accountOfCaller = [&](int, int) { return caller; };
    const auto install = [&](const Account& who, login_from_t from = LOGIN_FROM_COMPUTER, const std::string& cookie = {}) {
        caller = who;
        return host.request("POST", "/api/update/install", from, {.cookie = cookie});
    };
    // Past the gate, the updater itself says that it has nothing.
    const auto allowed = [&](const Reply& reply, const std::string& what) {
        SAME(reply.status, 409, what);
        SAME(reply.json.root().str("error"), "No update available.", what);
    };
    const auto refused = [&](const Reply& reply, const std::string& what) {
        SAME(reply.status, 403, what);
        SAME(reply.json.root().str("error"), LoginStore::kOtherAccount, what);
    };
    for (const auto& who : {kFirst, kSecond, kAdmin, Account{}}) allowed(install(who), "login off");
    caller = kFirst;
    SAME(host.act(passwordBody()).status, 200, "owner");
    for (const auto& who : {kFirst, kAdmin}) allowed(install(who), "login on");
    for (const auto& who : {kSecond, Account{}}) refused(install(who), "login on");
    // From another device the sign-in counts, whoever sits at the computer.
    allowed(install(kSecond, LOGIN_FROM_TAILSCALE, host.signIn(LOGIN_FROM_TAILSCALE)), "after a sign-in");
    SAME(install(kFirst, LOGIN_FROM_TAILSCALE).status, 401, "not signed in");
    // Off with a saved password is off.
    caller = kFirst;
    SAME(host.act(kOff).status, 200, "off");
    allowed(install(kSecond), "login off again");
    caller = kFirst;
    SAME(host.act(kOn).status, 200, "on");

    DeleteFileW(folders.file(L"login.dat").c_str());
    host.state.login.open(folders.service);
    SAME(decision(host.state.login), LOGIN_DAMAGED, "damaged");
    for (const auto& who : {kFirst, kAdmin}) allowed(install(who), "damaged");
    for (const auto& who : {kSecond, Account{}}) refused(install(who), "damaged");
    SAME(install(kFirst, LOGIN_FROM_TAILSCALE).code(), "login-damaged", "damaged, from another device");
}

// The window shows the text of the host when another account may not start the update.
void testTheWindowLearnsWhyAnUpdateIsRefused() {
    http::Server host;
    int status = 403;
    std::string text = LoginStore::kOtherAccount;
    host.Post("/api/update/install", [&](const Req&, Res& res) { replyError(res, text, status); });
    const int port = host.bind_to_any_port("127.0.0.1");
    SetEnvironmentVariableW(L"TAILREMOTE_PANEL_PORT", std::to_wstring(port).c_str());
    SAME(panel::apiPort(), port, "port of the window");
    std::thread thread([&] { host.listen_after_bind(); });
    bool reachable = false;
    std::string refusal;
    CHECK(!panel::startHostUpdateInstall(true, 1, reachable, refusal));
    CHECK(reachable);
    SAME(refusal, LoginStore::kOtherAccount, "another account");
    // Every other fault looks as before.
    status = 409;
    text = "No update available.";
    CHECK(!panel::startHostUpdateInstall(true, 1, reachable, refusal));
    CHECK(reachable);
    SAME(refusal, "", "no update");
    host.stop();
    thread.join();
    CHECK(!panel::startHostUpdateInstall(true, 1, reachable, refusal));
    CHECK(!reachable && refusal.empty());
}

void testWhoOwnsAProcess() {
    Host host;
    const Account self = processAccount(GetCurrentProcessId());
    CHECK(self.sid == ownSid());
    CHECK(self.admin);
    SAME(listeningProcess(host.port), GetCurrentProcessId(), "listener");
    CHECK(!isSystemProcess(GetCurrentProcessId(), L"TailRemote", L"test_login_service.exe"));
    for (const auto& [client, server] : {std::pair(0, host.port), {-1, host.port}, {70000, host.port}, {1, host.port}, {1, 0}})
        CHECK(connectedAccount(client, server).sid.empty());
    CHECK(processAccount(0).sid.empty());
    CHECK(!isSystemProcess(0, L"TailRemote", L"TailRemote.exe"));

    // The task scheduler runs as the system on every Windows.
    DWORD pid = 0, needed = 0;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    SC_HANDLE service = scm ? OpenServiceW(scm, L"Schedule", SERVICE_QUERY_STATUS) : nullptr;
    SERVICE_STATUS_PROCESS status{};
    if (service && QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status), sizeof(status), &needed))
        pid = status.dwProcessId;
    if (service) CloseServiceHandle(service);
    if (scm) CloseServiceHandle(scm);
    if (!pid) return void(std::puts("SKIPPED: a process of the system. The task scheduler does not run."));
    CHECK(isSystemProcess(pid, L"Schedule", L"other.exe"));
    CHECK(isSystemProcess(pid, L"No such service", L"svchost.exe"));
    CHECK(!isSystemProcess(pid, L"No such service", L"TailRemote.exe"));
}

void testOnlyTheProcessThatMadeAConnectionCounts() {
    FILETIME began{}, other{};
    CHECK(GetProcessTimes(GetCurrentProcess(), &began, &other, &other, &other));
    const uint64_t start = static_cast<uint64_t>(began.dwHighDateTime) << 32 | began.dwLowDateTime;
    CHECK(processAccount(GetCurrentProcessId(), start).sid == ownSid());
    for (const uint64_t earlier : {start - 1, uint64_t{0}}) {
        const auto account = processAccount(GetCurrentProcessId(), earlier);
        CHECK(account.sid.empty() && !account.admin);
    }

    // Another process connects, gives the connection to this one, and ends.
    Host host;
    SECURITY_ATTRIBUTES inherit{sizeof(inherit), nullptr, TRUE};
    HANDLE inRead = nullptr, inWrite = nullptr, outRead = nullptr, outWrite = nullptr;
    CHECK(CreatePipe(&inRead, &inWrite, &inherit, 0) && CreatePipe(&outRead, &outWrite, &inherit, 0));
    SetHandleInformation(inWrite, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(outRead, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si{sizeof(si)};
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = inRead;
    si.hStdOutput = outWrite;
    PROCESS_INFORMATION child{};
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring command = L"\"" + std::wstring(self) + L"\" connect " + std::to_wstring(host.port) + L" " +
        std::to_wstring(GetCurrentProcessId());
    CHECK(CreateProcessW(self, command.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si, &child));
    CloseHandle(inRead);
    CloseHandle(outWrite);
    WSAPROTOCOL_INFOW info{};
    DWORD n = 0;
    CHECK(ReadFile(outRead, &info, sizeof(info), &n, nullptr) && n == sizeof(info));
    const SOCKET fd = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info, 0, 0);
    CHECK(fd != INVALID_SOCKET);
    sockaddr_in own{};
    int size = sizeof(own);
    CHECK(getsockname(fd, reinterpret_cast<sockaddr*>(&own), &size) == 0);
    const int port = ntohs(own.sin_port);
    SAME(connectedProcess(port, host.port), child.dwProcessId, "the process that connected");
    CHECK(connectedAccount(port, host.port).sid == ownSid());
    CloseHandle(inWrite); // the child ends now
    CHECK(WaitForSingleObject(child.hProcess, 10000) == WAIT_OBJECT_0);
    // Windows keeps the number while anybody holds a handle, as this test does here.
    CHECK(connectedAccount(port, host.port).sid.empty());
    for (HANDLE h : {child.hProcess, child.hThread, outRead}) CloseHandle(h);
    CHECK(connectedAccount(port, host.port).sid.empty());
    // The connection itself still works.
    const std::string request = "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    CHECK(send(fd, request.data(), static_cast<int>(request.size()), 0) == static_cast<int>(request.size()));
    char answer[16];
    CHECK(recv(fd, answer, sizeof(answer), 0) > 0);
    closesocket(fd);
}

// While it lives, every process seems to have begun at the given file time.
class BeganAt {
public:
    explicit BeganAt(FILETIME time) { time_ = time; put(reinterpret_cast<void*>(&times)); }
    ~BeganAt() { put(real_); }

private:
    static BOOL WINAPI times(HANDLE, LPFILETIME began, LPFILETIME ended, LPFILETIME kernel, LPFILETIME user) {
        *began = time_;
        *ended = *kernel = *user = {};
        return TRUE;
    }
    static void put(void* function) {
        DWORD before = 0;
        CHECK(VirtualProtect(&__imp_GetProcessTimes, sizeof(void*), PAGE_READWRITE, &before));
        __imp_GetProcessTimes = function;
        VirtualProtect(&__imp_GetProcessTimes, sizeof(void*), before, &before);
    }
    static inline FILETIME time_{};
    void* real_ = __imp_GetProcessTimes;
};

SOCKET connectTo(int port) {
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(static_cast<uint16_t>(port));
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const SOCKET fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (connect(fd, reinterpret_cast<sockaddr*>(&to), sizeof(to)) == 0) return fd;
    closesocket(fd);
    return INVALID_SOCKET;
}

// After the clock was set back, a process can seem to have begun after its own connection.
void testTheStartTimeOfAProcessCountsOnlyForItsAccount() {
    Host host;
    const SOCKET fd = connectTo(host.port);
    CHECK(fd != INVALID_SOCKET);
    sockaddr_in own{};
    int size = sizeof(own);
    CHECK(getsockname(fd, reinterpret_cast<sockaddr*>(&own), &size) == 0);
    const int port = ntohs(own.sin_port);
    CHECK(connectedAccount(port, host.port).sid == ownSid());
    Sleep(100);
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    {
        const BeganAt later(now);
        SAME(connectedProcess(port, host.port), GetCurrentProcessId(), "the process");
        CHECK(connectedAccount(port, host.port).sid.empty());
    }
    CHECK(connectedAccount(port, host.port).sid == ownSid());
    closesocket(fd);
}

int connectForTheParent(int port, DWORD parent) {
    WSADATA wsa{};
    WSAStartup(MAKEWORD(2, 2), &wsa);
    const SOCKET fd = connectTo(port);
    WSAPROTOCOL_INFOW info{};
    DWORD n = 0;
    char end;
    if (fd == INVALID_SOCKET || WSADuplicateSocketW(fd, parent, &info) != 0) return 1;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), &info, sizeof(info), &n, nullptr);
    (void)ReadFile(GetStdHandle(STD_INPUT_HANDLE), &end, 1, &n, nullptr);
    return 0;
}

// ---- The service manager ----

// Stands for the service manager of Windows. `seen` notes each step and where the login was then.
struct FakeServices {
    Folders& folders;
    bool there = false;
    uint32_t createError = 0, changeError = 0, startError = 0, deleteError = 0;
    std::string seen;
    void note(const char* step) {
        seen += std::string(step) + (folders.user.has(L"login.dat") ? "+user" : "") +
            (exists(folders.file(L"login.dat")) ? "+service" : "") + " ";
    }
    uint32_t openScm() { return 0; }
    uint32_t openService() { return there ? 0u : kWinErrServiceDoesNotExist; }
    uint32_t createService() {
        note("create");
        there = createError == 0;
        return createError;
    }
    uint32_t changeConfig() { return changeError; }
    uint32_t deleteService() {
        note("delete");
        if (!deleteError) there = false;
        return deleteError;
    }
    void closeService() {}
    void setDescription() {}
    uint32_t queryStatus(ServiceStatusInfo& out) {
        out.currentState = running ? kSvcRunning : kSvcStopped;
        return 0;
    }
    uint32_t startService() {
        note("start");
        running = startError == 0;
        return startError;
    }
    void startAgain() { if (there) startService(); }
    void sleepMs(uint32_t) {}
    bool installed() { return there; }
    bool running = false;
};

void testTheOrderWhenRemoteUnlockGoesOnAndOff() {
    std::string error;
    const auto prepared = [](Folders& folders) { CHECK(perform(*folders.openAsUser(), passwordBody()).error.empty()); };
    const auto stage = [](uint32_t code) { return static_cast<int>(unpackSetupStage(code)); };
    {
        Folders folders(false);
        prepared(folders);
        FakeServices services{folders};
        SAME(startRemoteUnlock(services, error), 0, "on");
        SAME(services.seen, "create+service start+service ", "the files are there before the service");
        SAME(decision(*folders.open()), LOGIN_NEED_SIGN_IN, "on");
        services.seen.clear();
        SAME(endRemoteUnlock(services, error), 0, "off");
        SAME(services.seen, "delete+user+service ", "the copies are there before the service goes");
        SAME(decision(*folders.openAsUser()), LOGIN_NEED_SIGN_IN, "off");
        CHECK(!exists(folders.service));
    }
    {
        // Windows does not make the service.
        Folders folders(false);
        prepared(folders);
        FakeServices services{folders};
        services.createError = ERROR_ACCESS_DENIED;
        SAME(stage(startRemoteUnlock(services, error)), static_cast<int>(SetupStage::ServiceConfig), "not made");
        CHECK(!settings::serviceLoginFolderUsed());
        SAME(decision(*folders.openAsUser()), LOGIN_NEED_SIGN_IN, "not made");
    }
    {
        // The service is there but does not start. It keeps the files.
        Folders folders(false);
        prepared(folders);
        FakeServices services{folders};
        services.startError = ERROR_SERVICE_DISABLED;
        SAME(stage(startRemoteUnlock(services, error)), static_cast<int>(SetupStage::ServiceStart), "not started");
        SAME(decision(*folders.open()), LOGIN_NEED_SIGN_IN, "not started");
        CHECK(!folders.user.has(L"login.dat"));

        // Windows does not remove the service.
        services.deleteError = ERROR_ACCESS_DENIED;
        SAME(stage(endRemoteUnlock(services, error)), static_cast<int>(SetupStage::ServiceRemove), "not removed");
        SAME(decision(*folders.open()), LOGIN_NEED_SIGN_IN, "not removed");
        CHECK(!folders.user.has(L"login.dat"));

        // The files cannot be read. The service stays and runs again.
        services.deleteError = services.startError = 0;
        services.seen.clear();
        HANDLE held = CreateFileW(folders.file(L"login.dat").c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        SAME(stage(endRemoteUnlock(services, error)), static_cast<int>(SetupStage::LoginFiles), "not moved back");
        CloseHandle(held);
        SAME(services.seen, "start+service ", "not moved back");
        CHECK(services.there && services.running);
    }
    {
        // The files cannot be moved, so nothing asks for a service.
        Folders folders(false);
        prepared(folders);
        FakeServices services{folders};
        HANDLE held = CreateFileW(folders.user.file(L"login.dat").c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        SAME(stage(startRemoteUnlock(services, error)), static_cast<int>(SetupStage::LoginFiles), "not moved");
        CloseHandle(held);
        SAME(services.seen, "", "not moved");
        SAME(decision(*folders.openAsUser()), LOGIN_NEED_SIGN_IN, "not moved");
    }
}

void testWhatRanBeforeAFailureRunsAgain() {
    std::string error;
    const auto stage = [](uint32_t code) { return static_cast<int>(unpackSetupStage(code)); };
    {
        // An update has stopped the service, and the files cannot be moved.
        Folders folders(false);
        CHECK(perform(*folders.openAsUser(), passwordBody()).error.empty());
        FakeServices services{folders, true};
        HANDLE held = CreateFileW(folders.user.file(L"login.dat").c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        SAME(stage(startRemoteUnlock(services, error)), static_cast<int>(SetupStage::LoginFiles), "not moved");
        CloseHandle(held);
        SAME(services.seen, "start+user ", "not moved");
        CHECK(services.running);
    }
    {
        // Windows does not change the service.
        Folders folders;
        FakeServices services{folders, true};
        services.changeError = ERROR_ACCESS_DENIED;
        SAME(stage(startRemoteUnlock(services, error)), static_cast<int>(SetupStage::ServiceConfig), "not changed");
        CHECK(services.running);
    }
    {
        // Windows does not remove the service.
        Folders folders;
        FakeServices services{folders, true};
        services.deleteError = ERROR_ACCESS_DENIED;
        SAME(stage(endRemoteUnlock(services, error)), static_cast<int>(SetupStage::ServiceRemove), "not removed");
        CHECK(services.there && services.running);
    }
}

void testAnUninstallNeverLosesTheLogin() {
    Folders folders;
    CHECK(works(*folders.open(), passwordBody()));
    // Nothing ended the service, for example because TailRemote.exe is gone.
    CHECK(!mayUninstall([] {}));
    FakeServices services{folders, true};
    std::string error;
    CHECK(mayUninstall([&] { SAME(endRemoteUnlock(services, error), 0, "removed"); }));
    CHECK(!services.there);
    SAME(decision(*folders.openAsUser()), LOGIN_NEED_SIGN_IN, "a later installation");
    // Without Remote Unlock, or with login off, nothing can be lost.
    CHECK(mayUninstall([] {}));
    CHECK(folders.use());
    CHECK(works(*folders.open(), kOff, kAdmin));
    CHECK(mayUninstall([] {}));
}

// A process without administrator rights cannot open the files. It still sees whether login is on.
void testAProcessWithoutRightsChangesNothing() {
    Folders folders;
    CHECK(works(*folders.open(), passwordBody()));
    HANDLE token = nullptr, limited = nullptr;
    BYTE admins[SECURITY_MAX_SID_SIZE];
    DWORD size = sizeof(admins);
    CHECK(CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admins, &size));
    SID_AND_ATTRIBUTES off{admins, 0};
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &token));
    CHECK(CreateRestrictedToken(token, DISABLE_MAX_PRIVILEGE, 1, &off, 0, nullptr, 0, nullptr, &limited));
    settings::setLoginFolder(folders.user.path, folders.service, false);
    settings::setServiceLoginFolderUsed(true);
    const auto asUser = [&](const std::function<void()>& work) {
        CHECK(ImpersonateLoggedOnUser(limited));
        CHECK(!settings::runningAsAdministrator());
        work();
        CHECK(RevertToSelf());
    };
    CHECK(settings::loginFolder() == folders.service);
    asUser([&] {
        std::string bytes;
        CHECK(settings::readPrivateFile(folders.file(L"login.dat"), LOGIN_FILE_MAX, bytes) == settings::FileRead::Unreadable);
        CHECK(LoginStore::isOnInFiles());
        // A host of this user, for example while the service is disabled.
        const auto store = folders.open();
        SAME(decision(*store), LOGIN_DAMAGED, "login on");
        for (const auto& body : {kOff, passwordBody("reset")}) SAME(act(*store, body, {}), 409, body);
        CHECK(!settings::LoginFilesLock(folders.service));
    });
    CHECK(works(*folders.open(), kOff, kAdmin));
    asUser([&] { CHECK(!LoginStore::isOnInFiles()); });
    DeleteFileW(folders.file(L"login.dat").c_str());
    asUser([&] { SAME(decision(*folders.open()), LOGIN_ALLOW, "never set up"); });
    fs::removeAll(folders.service);
    asUser([&] {
        CHECK(LoginStore::isOnInFiles());
        SAME(decision(*folders.open()), LOGIN_DAMAGED, "folder missing");
    });
    CloseHandle(limited);
    CloseHandle(token);
}

// ---- The command ----

void testTheCommandAsksOnlyTheService() {
    Folders folders;
    const auto host = folders.open();
    host->hash = LoginStore::passwordHash;
    std::vector<std::string> lines, sent;
    int answers = 0;
    bool running = true;
    cli::LoginCommand command;
    command.folder = folders.service;
    command.service = true;
    command.hostIsService = [&] { return answers-- > 0; };
    command.out = [&](const std::string& line) { lines.push_back(line); };
    command.failed = [&](const std::string& line) {
        lines.push_back(line);
        return 1;
    };
    command.readInput = [] { return kPassword; };
    command.replaceAccessCode = [] { CHECK(false); };
    command.send = [&](const std::string& body) {
        cli::LoginCommand::Reply reply;
        sent.push_back(body);
        if (!running) {
            reply.kind = cli::LoginCommand::Reply::NotRunning;
            return reply;
        }
        auto done = host->perform(JsonDoc::parse(body).root(), kFirst);
        reply.error = done.error;
        if (!done.error.empty()) return reply;
        reply.kind = cli::LoginCommand::Reply::Host;
        reply.body = JsonDoc::parse(done.body.dump());
        return reply;
    };
    SAME(command.run({"set-password", "--stdin"}), 1, "another process has the port");
    CHECK(lines.back().starts_with("Remote Unlock is on, but its service does not answer."));
    CHECK(sent.empty());
    answers = 1;
    SAME(command.run({"set-password", "--stdin"}), 1, "the service went away");
    CHECK(lines.back().starts_with("The password may not be saved."));
    answers = 2;
    SAME(command.run({"set-password", "--stdin"}), 0, "set-password");
    signIn(*host);

    // The command never writes the files itself.
    running = false;
    answers = 9;
    for (const char* action : {"off", "status", "code"}) {
        SAME(command.run({action}), 1, action);
        SAME(lines.back(), cli::kNotRunning, action);
    }
    CHECK(folders.open()->isOn());
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 4 && std::strcmp(argv[1], "connect") == 0) return connectForTheParent(std::atoi(argv[2]), std::strtoul(argv[3], nullptr, 10));
    if (!settings::runningAsAdministrator()) {
        std::puts("SKIPPED: test_login_service needs administrator rights.");
        // CTest reports 77 as skipped. GitHub sets CI, and there a skip is a failure.
        char ci[8];
        return GetEnvironmentVariableA("CI", ci, sizeof(ci)) ? 1 : 77;
    }
    const OwnSettings ownSettings;
    testOnlyTheSystemAndAdministratorsMayOpenTheFiles();
    testAFolderThatIsNotSafeRefusesRemoteAccess();
    testAFolderThatAnotherAccountMadeIsNotUsed();
    testTheLoginSurvivesRemoteUnlockOnAndOff();
    testRemoteUnlockWithoutALoginLeavesNoFiles();
    testAMoveThatFailsChangesNothing();
    testADamagedLoginStaysDamaged();
    testFilesThatOnlyTheServiceHasAreKept();
    testOnlyTheOwnerOrAnAdministratorMayManageTheLogin();
    testAResetInANewFolderKeepsTheOwner();
    testAnOwnerThatCannotBeSavedChangesNothing();
    testASecondAccountIsRefusedOnEveryRouteOfTheOwner();
    testOnlyTheOwnerStartsAnUpdateWhileLoginIsOn();
    testTheWindowLearnsWhyAnUpdateIsRefused();
    testWhoOwnsAProcess();
    testOnlyTheProcessThatMadeAConnectionCounts();
    testTheStartTimeOfAProcessCountsOnlyForItsAccount();
    testTheOrderWhenRemoteUnlockGoesOnAndOff();
    testWhatRanBeforeAFailureRunsAgain();
    testAnUninstallNeverLosesTheLogin();
    testAProcessWithoutRightsChangesNothing();
    testTheCommandAsksOnlyTheService();
    return finishTests("test_login_service");
}
