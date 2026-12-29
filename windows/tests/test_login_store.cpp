#include "login_test.h"
#include "own_settings.h"
#include "cli/Cli.h"
#include "cli/CliInternal.h"
#include "login_vectors.h"
#include "updater/Updater.h"
#include <aclapi.h>
#include <io.h>
#include <sddl.h>

namespace {

struct Files {
    TempFolder folder;
    std::wstring login = LoginStore::loginPath(folder.path), signIns = folder.file(L"sign-ins.dat"), marker = folder.file(L"login.required");
    std::unique_ptr<LoginStore> open() {
        auto store = std::make_unique<LoginStore>();
        prepare(*store);
        store->open(folder.path);
        return store;
    }
    void write(const std::wstring& path, const std::string& bytes) { CHECK(settings::writePrivateFile(path, bytes, "test file")); }
    std::string read(const std::wstring& path) {
        std::string out;
        settings::readPrivateFile(path, LOGIN_FILE_MAX, out);
        return out;
    }
};

std::string signIn(LoginStore& store, const std::string& typed = kPassword, login_from_t from = LOGIN_FROM_TAILSCALE) {
    const auto result = store.signIn(typed, from, "100.64.0.9", "Test");
    CHECK(result.kind == LoginStore::SignIn::Ok);
    return result.cookie.substr(0, result.cookie.find(';'));
}
login_decision_t decision(LoginStore& store, const std::string& cookie = {}, login_from_t from = LOGIN_FROM_TAILSCALE) {
    return store.check(from, "GET", "/api/status", cookie.empty() ? nullptr : cookie.c_str()).decision;
}
bool works(LoginStore& store, const std::string& body) { return perform(store, body).error.empty(); }
const std::string kOn = R"({"action":"on"})", kOff = R"({"action":"off"})";

// ---- Files ----

void testSharedFileRows() {
    gClock = VECTOR_NOW;
    for (const auto& row : LOGIN_FILES) {
        Files files;
        const std::string found = row.found, expected = row.expect;
        if (found == "bytes") files.write(files.login, textOf(unhex(row.bytes)));
        if (found == "unreadable") CreateDirectoryW(files.login.c_str(), nullptr);
        if (row.marker) files.write(files.marker, "");
        const auto store = files.open();
        SAME(decision(*store), expected == "off" ? LOGIN_ALLOW : expected == "on" ? LOGIN_NEED_SIGN_IN : LOGIN_DAMAGED, row.name);
        SAME(store->isOn(), expected != "off", row.name);
        SAME(decision(*store, {}, LOGIN_FROM_COMPUTER), LOGIN_ALLOW, row.name);
        // Another process sees the same.
        settings::setLoginFolder(files.folder.path);
        SAME(LoginStore::isOnInFiles(), expected != "off", row.name);
    }
    for (const auto& row : SIGN_IN_FILES) {
        Files files;
        files.write(files.login, textOf(unhex(row.login)));
        files.write(files.signIns, textOf(unhex(row.bytes)));
        const auto all = lists(*files.open());
        SAME(all["signIns"].size(), row.expect > 0 ? row.expect : 0, row.name);
    }
    gClock = 1900000000;
}

void testLoginIsOffUntilAPasswordIsSet() {
    Files files;
    const auto store = files.open();
    CHECK(!store->isOn());
    SAME(decision(*store), LOGIN_ALLOW, "off");
    CHECK(!works(*store, kOn));
    CHECK(!works(*store, R"({"action":"code"})"));
    CHECK(!works(*store, R"({"action":"nonsense"})"));
    CHECK(!works(*store, R"({"action":"set-password","salt":"AA","rounds":1,"hash":"AA"})"));
    CHECK(!files.folder.has(L"login.dat") && !files.folder.has(L"login.required"));
    CHECK(works(*store, passwordBody()));
    SAME(decision(*files.open()), LOGIN_NEED_SIGN_IN, "on");
    CHECK(files.folder.has(L"login.required"));
    CHECK(works(*store, kOff));
    SAME(decision(*files.open()), LOGIN_ALLOW, "off again");
    CHECK(!files.folder.has(L"login.required"));
}

void testAnUnusableLoginFileRefusesRemoteAccess() {
    Files files;
    CHECK(works(*files.open(), passwordBody()));
    const auto good = files.read(files.login);
    CHECK(!good.empty());
    const auto refused = [&](const std::string& what) {
        const auto store = files.open();
        CHECK(store->isOn());
        for (const auto from : {LOGIN_FROM_TAILSCALE, LOGIN_FROM_DIRECT}) SAME(decision(*store, {}, from), LOGIN_DAMAGED, what);
        SAME(decision(*store, {}, LOGIN_FROM_COMPUTER), LOGIN_ALLOW, what);
        CHECK(!works(*store, kOff));
        CHECK(!works(*store, passwordBody()));
        CHECK(files.folder.has(L"login.required"));
    };
    DeleteFileW(files.login.c_str());
    refused("removed while the marker exists");
    for (const auto& bytes : {std::string(), good.substr(1), good + '\0', std::string(good.size(), '\7'), std::string(20000, '\0')}) {
        files.write(files.login, bytes);
        refused("damaged");
    }
    files.write(files.login, good);
    SAME(decision(*files.open()), LOGIN_NEED_SIGN_IN, "good again");
    const auto protect = [&](const wchar_t* sddl) {
        PSECURITY_DESCRIPTOR sd = nullptr;
        ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr);
        CHECK(SetFileSecurityW(files.login.c_str(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd));
        LocalFree(sd);
    };
    protect(L"D:P(A;;FA;;;WD)");
    refused("others may write it");
    DeleteFileW(files.login.c_str());
    const auto elsewhere = files.folder.file(L"elsewhere");
    files.write(elsewhere, good);
    if (CreateSymbolicLinkW(files.login.c_str(), elsewhere.c_str(), 0)) refused("a link");
    else std::puts("SKIPPED: a link as login file. This account may not create links.");
    DeleteFileW(files.login.c_str());
    CreateDirectoryW(files.login.c_str(), nullptr);
    refused("a folder");
    RemoveDirectoryW(files.login.c_str());

    const auto store = files.open();
    const auto status = perform(*store, R"({"action":"status"})");
    SAME(JsonDoc::parse(status.body.dump()).root().str("login"), "damaged", "status");
    CHECK(works(*store, passwordBody("reset")));
    SAME(decision(*files.open()), LOGIN_NEED_SIGN_IN, "after a reset");
}

void testMarkerIsRepaired() {
    Files files;
    CHECK(works(*files.open(), passwordBody()));
    DeleteFileW(files.marker.c_str());
    CHECK(files.open()->isOn());
    CHECK(files.folder.has(L"login.required"));
}

// Only the system, administrators and the user of this computer may read or change the files.
void testOthersCannotReadTheFiles() {
    Files files;
    const auto store = files.open();
    CHECK(works(*store, passwordBody()));
    signIn(*store);
    for (const auto& path : {files.login, files.signIns, files.marker}) CHECK(settings::verifyLocalKeyAcl(path, true));
}

void testAChangeThatCannotBeSavedIsUndone() {
    Files files;
    const auto store = files.open();
    CHECK(works(*store, passwordBody()));
    const auto cookie = signIn(*store);
    HANDLE held = CreateFileW(files.login.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    CHECK(held != INVALID_HANDLE_VALUE);
    SAME(perform(*store, kOff).status, 500, "off");
    SAME(perform(*store, passwordBody("reset", "another long password")).status, 500, "reset");
    CloseHandle(held);
    SAME(decision(*store), LOGIN_NEED_SIGN_IN, "still on");
    SAME(decision(*store, cookie), LOGIN_ALLOW, "still signed in");
    SAME(decision(*files.open()), LOGIN_NEED_SIGN_IN, "on disk");
}

// Settings that cannot be read are written new. The login does not depend on them.
void testRewrittenSettingsKeepLoginOn() {
    Files files;
    CHECK(works(*files.open(), passwordBody()));
    for (const char* text : {"not json", "{}\n"}) {
        files.write(files.folder.file(L"settings.json"), text);
        SAME(decision(*files.open()), LOGIN_NEED_SIGN_IN, text);
    }
}

// ---- Sign-ins ----

void testSignInSurvivesARestartAndEndsInTime() {
    constexpr uint64_t day = 86400;
    Files files;
    CHECK(works(*files.open(), passwordBody()));
    const auto unused = signIn(*files.open());
    SAME(decision(*files.open(), unused), LOGIN_ALLOW, "restart");
    gClock += 30 * day;
    SAME(decision(*files.open(), unused), LOGIN_NEED_SIGN_IN, "unused for 30 days");
    const auto used = signIn(*files.open());
    for (int i = 0; i < 8; ++i) {
        gClock += 11 * day;
        SAME(decision(*files.open(), used), LOGIN_ALLOW, "in use");
    }
    gClock += 2 * day;
    SAME(decision(*files.open(), used), LOGIN_NEED_SIGN_IN, "after 90 days");
}

void testDamagedOrOldSignInsFile() {
    Files files;
    auto store = files.open();
    CHECK(works(*store, passwordBody()));
    const auto cookie = signIn(*store);
    const auto old = files.read(files.signIns);
    files.write(files.signIns, "junk");
    store = files.open();
    SAME(decision(*store, cookie), LOGIN_NEED_SIGN_IN, "damaged");
    const auto second = signIn(*store);
    SAME(decision(*files.open(), second), LOGIN_ALLOW, "written again");
    CHECK(works(*store, R"({"action":"sign-out-all"})"));
    SAME(decision(*store, second), LOGIN_NEED_SIGN_IN, "signed out");
    files.write(files.signIns, old);
    SAME(decision(*files.open(), cookie), LOGIN_NEED_SIGN_IN, "an old file");
}

void testASignOutThatCannotBeSavedDoesNotComeBack() {
    Files files;
    const auto store = files.open();
    CHECK(works(*store, passwordBody()));
    const auto result = store->signIn(kPassword, LOGIN_FROM_DIRECT, "a", "Test");
    const auto cookie = result.cookie.substr(0, result.cookie.find(';'));
    DeleteFileW(files.signIns.c_str());
    CreateDirectoryW(files.signIns.c_str(), nullptr);
    CHECK(store->endSignIn(result.id));
    SAME(decision(*files.open(), cookie, LOGIN_FROM_DIRECT), LOGIN_NEED_SIGN_IN, "on disk");
    RemoveDirectoryW(files.signIns.c_str());
    SAME(decision(*store, cookie, LOGIN_FROM_DIRECT), LOGIN_NEED_SIGN_IN, "in memory");
    CHECK(files.folder.has(L"sign-ins.dat"));
}

void testAFailedSaveIsTriedAgainButNotOnEveryCall() {
    Files files;
    const auto store = files.open();
    CHECK(works(*store, passwordBody()));
    const auto cookie = signIn(*store);
    CHECK(store->takeChanged());
    DeleteFileW(files.signIns.c_str());
    CreateDirectoryW(files.signIns.c_str(), nullptr);
    gClock += 3600;
    SAME(decision(*store, cookie), LOGIN_ALLOW, "blocked");
    CHECK(store->takeChanged());
    for (int i = 0; i < 100; ++i) SAME(decision(*store, cookie), LOGIN_ALLOW, "blocked");
    CHECK(!store->takeChanged()); // only the change counts, not a retry

    // The retry at once has gone, so the next one waits.
    RemoveDirectoryW(files.signIns.c_str());
    gClock += 29;
    SAME(decision(*store, cookie), LOGIN_ALLOW, "too early");
    CHECK(!files.folder.has(L"sign-ins.dat"));
    gClock += 1;
    SAME(decision(*store, cookie), LOGIN_ALLOW, "later");
    CHECK(files.folder.has(L"sign-ins.dat"));
    SAME(decision(*files.open(), cookie), LOGIN_ALLOW, "restart");
}

void testListsAndRemove() {
    Files files;
    const auto store = files.open();
    CHECK(works(*store, passwordBody()));
    signIn(*store);
    signIn(*store, kPassword, LOGIN_FROM_DIRECT);
    const auto all = lists(*store);
    SAME(all["signIns"].size(), 2, "sign-ins");
    const auto row = first(all["signIns"]);
    SAME(row.str("listener") + first(all["signIns"], 1).str("listener"), "tailscaledirect", "listeners");
    SAME(row.str("method"), "password", "method");
    SAME(row.str("address"), "100.64.0.9", "address");
    SAME(row.i64("createdAt"), gClock.load(), "time");
    const auto body = "{\"action\":\"remove\",\"id\":\"" + row.str("id") + "\"}";
    CHECK(works(*store, body));
    SAME(perform(*store, body).status, 404, "again");
    store->endDirectSignIns();
    SAME(lists(*store)["signIns"].size(), 0, "sign-ins");
}

void testPasswordText() {
    const uint8_t salt[LOGIN_SALT_LEN] = {1};
    uint8_t a[LOGIN_HASH_LEN], b[LOGIN_HASH_LEN], c[LOGIN_HASH_LEN];
    CHECK(LoginStore::passwordHash("caf\xC3\xA9 caf\xC3\xA9 caf\xC3\xA9", salt, 1000, a));
    CHECK(LoginStore::passwordHash("cafe\xCC\x81 cafe\xCC\x81 cafe\xCC\x81", salt, 1000, b));
    CHECK(std::memcmp(a, b, sizeof(a)) == 0);
    // Plain text is hashed as it is, so that another host gives the same bytes.
    CHECK(LoginStore::passwordHash(kPassword, salt, 1000, a));
    CHECK(login_pbkdf2(kPassword.data(), kPassword.size(), salt, 1000, c));
    CHECK(std::memcmp(a, c, sizeof(a)) == 0);
    // Emoji, a character that Unicode has not assigned, and a private one.
    for (const std::string text : {"\xF0\x9F\x98\x80 emoji password", "\xF0\x9F\xAB\xAF unassigned 1", "\xCD\xB8 unassigned 2", "\xEE\x80\x80 private use"}) {
        CHECK(LoginStore::passwordHash(text, salt, 1000, a));
        CHECK(login_pbkdf2(text.data(), text.size(), salt, 1000, c));
        SAME(std::memcmp(a, c, sizeof(a)), 0, text);
    }
}

// ---- Commands ----

using Command = cli::LoginCommand;

struct Terminal {
    std::vector<std::string> typed, lines, sent;
    std::string text() const {
        std::string all;
        for (const auto& line : lines) all += line + "\n";
        return all;
    }
};

Command::Reply answer(LoginStore& store, const std::string& body) {
    auto done = perform(store, body);
    Command::Reply reply;
    reply.error = done.error;
    if (!done.error.empty()) return reply;
    reply.kind = Command::Reply::Host;
    reply.body = JsonDoc::parse(done.body.dump());
    return reply;
}
Command::Reply notRunning() {
    Command::Reply reply;
    reply.kind = Command::Reply::NotRunning;
    return reply;
}
Command::Reply noAnswer() {
    Command::Reply reply;
    reply.error = "No answer.";
    return reply;
}

// The real password hash runs here, with the full number of rounds.
Command command(Files& files, Terminal& terminal, LoginStore* host = nullptr) {
    Command command;
    command.folder = files.folder.path;
    command.service = false;
    command.out = [&terminal](const std::string& line) { terminal.lines.push_back(line); };
    command.failed = [&terminal](const std::string& line) {
        terminal.lines.push_back(line);
        return 1;
    };
    const auto next = [&terminal]() -> std::optional<std::string> {
        if (terminal.typed.empty()) return std::nullopt;
        auto text = terminal.typed.front();
        terminal.typed.erase(terminal.typed.begin());
        return text;
    };
    command.askPassword = [next](const std::string&) { return next(); };
    command.readInput = [next] { return next().value_or(""); };
    command.replaceAccessCode = [&terminal] { terminal.lines.push_back("(new access code)"); };
    command.send = [&terminal, host](const std::string& body) {
        terminal.sent.push_back(body);
        return host ? answer(*host, body) : notRunning();
    };
    return command;
}
std::unique_ptr<LoginStore> openReal(Files& files) {
    auto store = files.open();
    store->hash = LoginStore::passwordHash;
    return store;
}

void testCommandsWithoutAHostChangeTheFiles() {
    Files files;
    Terminal terminal;
    auto login = command(files, terminal);
    SAME(login.run({"status"}), 0, "status");
    SAME(terminal.text(), "Login:    off\nPassword: not set\nSign-ins: 0\nPasskeys: 0\n", "status");
    terminal.lines.clear();
    terminal.typed = {kPassword, kPassword};
    SAME(login.run({"set-password"}), 0, "set-password");
    SAME(terminal.text(), "(new access code)\nThe password is set and login is on. Every device was signed out.\n"
                          "Run `tailremote login code` to sign in a phone or another computer.\n", "set-password");
    signIn(*openReal(files));
    terminal.lines.clear();
    SAME(login.run({"devices"}), 0, "devices");
    CHECK(terminal.text().find("Test (tailscale, password, 100.64.0.9), last used 2030-") != std::string::npos);
    CHECK(terminal.text().find("Passkeys: none") != std::string::npos);
    terminal.lines.clear();
    SAME(login.run({"code"}), 1, "code");
    SAME(terminal.text(), "TailRemote is not running. Run `tailremote start` first.\n", "code");
    SAME(login.run({"remove", "00000000000000a1"}), 1, "remove");
    SAME(login.run({"sign-out-all"}), 0, "sign-out-all");
    SAME(lists(*files.open())["signIns"].size(), 0, "sign-ins");
    terminal.lines.clear();
    SAME(login.run({"off"}), 0, "off");
    SAME(terminal.lines.front(), "(new access code)", "off");
    CHECK(!files.open()->isOn());
    SAME(login.run({"on"}), 0, "on");
    CHECK(files.open()->isOn());

    DeleteFileW(files.login.c_str());
    SAME(login.run({"off"}), 1, "damaged");
    terminal.lines.clear();
    SAME(login.run({"status"}), 0, "damaged");
    SAME(terminal.lines.front(), "Login:    damaged", "damaged");
    SAME(terminal.lines.back(), "The login file is missing or damaged, so remote access is refused. Run `tailremote login reset`.", "damaged");
    terminal.typed = {"another long password"};
    SAME(login.run({"reset", "--stdin"}), 0, "reset");
    signIn(*openReal(files), "another long password");
}

void testTheRequestThatSetsAPasswordDoesNotHoldIt() {
    Files files;
    Terminal terminal;
    const auto host = files.open();
    terminal.typed = {kPassword, kPassword};
    SAME(command(files, terminal, host.get()).run({"set-password"}), 0, "set-password");
    CHECK(host->isOn());
    SAME(terminal.sent.size(), 1, "requests");
    const auto body = JsonDoc::parse(terminal.sent[0]);
    std::string keys;
    body.root().forEachObject([&](std::string_view key, JsonVal) { keys += std::string(key) + " "; });
    SAME(keys, "action salt rounds hash ", "keys");
    CHECK(terminal.sent[0].find(kPassword) == std::string::npos);
    CHECK(terminal.sent[0].find(tv::base64url(kPassword.data(), kPassword.size())) == std::string::npos);
    CHECK(terminal.text().find(kPassword) == std::string::npos);
}

void testAPasswordThatDidNotReachTheFileIsReported() {
    Files files, others;
    // Something answers, but it is not the host of this folder.
    const auto other = others.open();
    for (const char* action : {"set-password", "reset"}) {
        Terminal terminal;
        terminal.typed = {kPassword};
        SAME(command(files, terminal, other.get()).run({action, "--stdin"}), 1, action);
        CHECK(terminal.lines.back().starts_with("The password was not saved. "));
    }
    CHECK(!files.folder.has(L"login.dat"));
}

void testACommandWithoutAHostWaitsForTheFileLock() {
    Files files;
    Terminal terminal;
    terminal.typed = {kPassword};
    auto login = command(files, terminal);
    std::atomic<int> result{-1};
    std::thread thread;
    {
        settings::LoginFilesLock lock(files.folder.path);
        CHECK(static_cast<bool>(lock));
        thread = std::thread([&] { result = login.run({"set-password", "--stdin"}); });
        Sleep(2000);
        SAME(result.load(), -1, "waits");
        CHECK(!files.folder.has(L"login.dat"));
    }
    thread.join();
    SAME(result.load(), 0, "set-password");
    CHECK(files.open()->isOn());
}

void testAHostThatDoesNotTakeAChangeOverIsReported() {
    Files files;
    Terminal terminal;
    auto login = command(files, terminal);
    int calls = 0;
    std::function<Command::Reply(const std::string&)> later;
    login.send = [&](const std::string& body) { return ++calls == 1 ? notRunning() : later(body); };
    CHECK(works(*files.open(), passwordBody()));
    later = [](const std::string&) { return noAnswer(); };
    SAME(login.run({"sign-out-all"}), 1, "no answer");

    // This host has read the files after the change, so the sign-in is gone there too.
    const auto id = [&] {
        signIn(*files.open());
        const auto all = lists(*files.open());
        return first(all["signIns"]).str("id");
    };
    calls = 0;
    later = [&](const std::string& body) { return answer(*files.open(), body); };
    SAME(login.run({"remove", id()}), 0, "remove");
    SAME(calls, 3, "requests");

    const auto next = id();
    calls = 0;
    later = [&](const std::string& body) {
        if (body.find("devices") == std::string::npos) return noAnswer();
        Command::Reply reply;
        reply.kind = Command::Reply::Host;
        reply.body = JsonDoc::parse("{\"signIns\":[{\"id\":\"" + next + "\"}]}");
        return reply;
    };
    SAME(login.run({"remove", next}), 1, "still there");
}

void testPasswordRulesOfTheCommand() {
    Files files;
    Terminal terminal;
    auto login = command(files, terminal);
    const std::vector<std::pair<std::vector<std::string>, const char*>> cases = {
        {{"only 14 chars.", "only 14 chars."}, "The password needs at least 15 characters."},
        {{"14 \xC3\xA9\xC3\xA9\xC3\xA9\xC3\xA9\xC3\xA9\xC3\xA9\xC3\xA9\xC3\xA9\xC3\xA9\xC3\xA9\xC3\xA9"}, "The password needs at least 15 characters."},
        {{kPassword, kPassword + "x"}, "The two passwords are not the same."},
        {{std::string(1001, 'a')}, "The password is too long."},
        {{std::string(20, '\xFF')}, "The password is not UTF-8 text."},
        {{}, "There is no terminal to type the password. Use --stdin."}};
    for (const auto& [typed, expected] : cases) {
        terminal.typed = typed;
        SAME(login.run({"set-password"}), 1, expected);
        SAME(terminal.lines.back(), expected, "message");
    }
    terminal.typed = {kPassword, kPassword};
    SAME(login.run({"set-password", kPassword}), 1, "the password must not be an argument");
    SAME(login.run({"nonsense"}), 2, "nonsense");
    SAME(login.run({"off", "now"}), 2, "off now");
    SAME(login.run({"remove"}), 2, "remove");
    SAME(login.run({}), 0, "help");
    CHECK(terminal.lines.back().starts_with("Usage: tailremote login status | set-password [--stdin]"));
    CHECK(terminal.sent.empty());
    CHECK(!files.folder.has(L"login.dat"));
}

void testRemainingPasskeysAreListedAfterANewPassword() {
    Files files;
    Terminal terminal;
    auto login = command(files, terminal);
    login.send = [&](const std::string& body) {
        CHECK(works(*files.open(), body));
        Command::Reply reply;
        reply.kind = Command::Reply::Host;
        reply.body = JsonDoc::parse(R"({"login":"on","passkeys":[{"id":"00000000000000a1","name":"iPhone","createdAt":1900000000,"currentName":false}]})");
        return reply;
    };
    terminal.typed = {kPassword};
    SAME(login.run({"set-password", "--stdin"}), 0, "set-password");
    CHECK(terminal.text().find("  - 00000000000000a1  iPhone, saved 2030-03-1") != std::string::npos);
    CHECK(terminal.text().find(", made for another computer name\n") != std::string::npos);
    CHECK(terminal.text().find("run `tailremote login reset`") != std::string::npos);
}

// ---- Updates ----

void testLoginDoesNotStopTheInstaller() {
    Files files;
    settings::setLoginFolder(files.folder.path);
    updater::UpdateInfo info;
    info.version = "99.0.0";
    const auto store = files.open();
    for (const bool on : {false, true}) {
        if (on) CHECK(works(*store, passwordBody()));
        SAME(LoginStore::isOnInFiles(), on, "login");
        // The installer looks at the update itself. This one names no file, so nothing is downloaded.
        const auto result = updater::downloadAndApplyUpdate(info, false, 0);
        CHECK(!result.ok);
        SAME(result.error, "Invalid update metadata", on ? "login on" : "login off");
    }
    CHECK(works(*store, kOff));
}

void testTheUpdateCommandSaysWhyItIsRefused() {
    SAME(cli::updateRefusal(R"({"error":"No update available."})"), "No update available.", "command");
    const std::string other = LoginStore::kOtherAccount;
    SAME(cli::updateRefusal("{\"error\":\"" + other + "\"}"), other, "another account");
    for (const char* reply : {"", "[]", "{}"}) SAME(cli::updateRefusal(reply), "Could not start update.", "command");
}

void testTheHelpNamesOurGuide() {
    TempFolder folder;
    const auto path = folder.file(L"help.txt");
    std::fflush(stdout);
    const int before = _dup(_fileno(stdout));
    FILE* file = nullptr;
    CHECK(_wfopen_s(&file, path.c_str(), L"wb") == 0 && file);
    if (!file || before < 0) return;
    _dup2(_fileno(file), _fileno(stdout));
    const int result = runCli({"tailremote", "--help"}, false);
    std::fflush(stdout);
    _dup2(before, _fileno(stdout));
    _close(before);
    std::fclose(file);
    SAME(result, 0, "help");
    std::string text(8192, '\0');
    CHECK(_wfopen_s(&file, path.c_str(), L"rb") == 0 && file);
    if (!file) return;
    text.resize(std::fread(text.data(), 1, text.size(), file));
    std::fclose(file);
    CHECK(text.find("agent guide: https://github.com/vietairs/tailremote-login/blob/main/SKILL.md") != std::string::npos);
}

// A link shows the access code only without login.
void testDirectLinks() {
    DirectConfig config;
    config.enabled = true;
    config.port = 7444;
    config.token = kAccessCode;
    const auto count = listDirectInterfaces().size();
    for (const bool on : {false, true}) {
        const auto text = directStatusDoc(config, "", true, on).dump();
        const auto doc = JsonDoc::parse(text);
        SAME(text.find(kAccessCode) == std::string::npos, on, "access code");
        SAME(doc.root().contains("token"), !on, "token");
        SAME(doc["urls"].size(), count, "links");
    }
    CHECK(directStatusDoc(config, "", false, true).dump().find("\"urls\"") == std::string::npos);
}

} // namespace

int main() {
    const OwnSettings ownSettings;
    testSharedFileRows();
    testLoginIsOffUntilAPasswordIsSet();
    testAnUnusableLoginFileRefusesRemoteAccess();
    testMarkerIsRepaired();
    testOthersCannotReadTheFiles();
    testAChangeThatCannotBeSavedIsUndone();
    testRewrittenSettingsKeepLoginOn();
    testSignInSurvivesARestartAndEndsInTime();
    testDamagedOrOldSignInsFile();
    testASignOutThatCannotBeSavedDoesNotComeBack();
    testAFailedSaveIsTriedAgainButNotOnEveryCall();
    testListsAndRemove();
    testPasswordText();
    testCommandsWithoutAHostChangeTheFiles();
    testTheRequestThatSetsAPasswordDoesNotHoldIt();
    testAPasswordThatDidNotReachTheFileIsReported();
    testACommandWithoutAHostWaitsForTheFileLock();
    testAHostThatDoesNotTakeAChangeOverIsReported();
    testPasswordRulesOfTheCommand();
    testRemainingPasskeysAreListedAfterANewPassword();
    testLoginDoesNotStopTheInstaller();
    testTheUpdateCommandSaysWhyItIsRefused();
    testTheHelpNamesOurGuide();
    testDirectLinks();
    settings::setLoginFolder({});
    return finishTests("test_login_store");
}
