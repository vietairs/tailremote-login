#include "CliInternal.h"
#include "DirectNetwork.h"
#include "I18n.h"
#include "Service.h"
#include "SettingsStore.h"
#include <windows.h>
#include <cstdio>
#include <cstring>
#include <ctime>

namespace tv::cli {
namespace {

constexpr char kUsage[] =
    "Usage: tailremote login status | set-password [--stdin] | reset [--stdin] | on | off | code\n"
    "                        sign-out-all | devices | remove <id>";
constexpr char kNoService[] = "Remote Unlock is on, but its service does not answer. Run `tailremote start`, "
                              "or turn Remote Unlock off and on in the TailRemote window.";

LoginCommand::Reply sendToHost(const std::string& body) {
    LoginCommand::Reply reply;
    auto res = localApi(L"POST", L"/api/login", body, 10000);
    if (res.status == 0) {
        if (isHostNotRunningError(res.winHttpError)) reply.kind = LoginCommand::Reply::NotRunning;
        else reply.error = "Could not communicate with TailRemote host (WinHTTP error " + std::to_string(res.winHttpError) + ").";
        return reply;
    }
    reply.body = JsonDoc::parse(res.body);
    if (res.status == 200 && reply.body.isObject()) {
        reply.kind = LoginCommand::Reply::Host;
        return reply;
    }
    reply.error = reply.body.root().str("error", "The running TailRemote did not accept this.");
    return reply;
}

HANDLE openConsole(const wchar_t* name) {
    return CreateFileW(name, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
}

std::optional<std::string> askTerminal(const std::string& prompt) {
    HANDLE in = openConsole(L"CONIN$");
    if (in == INVALID_HANDLE_VALUE && AttachConsole(ATTACH_PARENT_PROCESS)) in = openConsole(L"CONIN$");
    if (in == INVALID_HANDLE_VALUE) return std::nullopt;
    HANDLE screen = openConsole(L"CONOUT$");
    const auto show = [&](const std::wstring& text) {
        DWORD n = 0;
        WriteConsoleW(screen, text.data(), static_cast<DWORD>(text.size()), &n, nullptr);
    };
    std::optional<std::string> typed;
    DWORD mode = 0, n = 0;
    if (GetConsoleMode(in, &mode) && SetConsoleMode(in, ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT)) {
        show(i18n::toWide(prompt));
        wchar_t line[1100]{};
        if (ReadConsoleW(in, line, ARRAYSIZE(line), &n, nullptr)) {
            while (n && (line[n - 1] == L'\n' || line[n - 1] == L'\r')) --n;
            typed = i18n::toUtf8({line, n});
        }
        SecureZeroMemory(line, sizeof(line));
        SetConsoleMode(in, mode);
        show(L"\r\n");
    }
    CloseHandle(in);
    if (screen != INVALID_HANDLE_VALUE) CloseHandle(screen);
    return typed;
}

// The first line of the standard input.
std::string readStandardInput() {
    std::string line;
    char c = 0;
    DWORD n = 0;
    const HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    while (line.size() < 4096 && ReadFile(in, &c, 1, &n, nullptr) && n == 1 && c != '\n') line.push_back(c);
    if (line.ends_with('\r')) line.pop_back();
    if (line.starts_with("\xEF\xBB\xBF")) line.erase(0, 3);
    return line;
}

// The access code that was used before login came on must not work again.
void replaceSavedAccessCode() {
    auto config = loadDirectConfig();
    if (config.token.empty()) return;
    std::string error;
    config.token = generateDirectToken(&error);
    if (config.token.empty() || !saveDirectConfig(config, &error)) fail("Could not replace the access code: " + error);
}

std::string date(int64_t value) {
    const time_t time = static_cast<time_t>(value);
    tm parts{};
    char text[32]{};
    if (localtime_s(&parts, &time) == 0) std::strftime(text, sizeof(text), "%Y-%m-%d %H:%M", &parts);
    return text;
}

std::string bodyFor(const std::string& action, const std::string& id = {}) {
    auto doc = MutJsonDoc::object();
    doc.root().set("action", action);
    if (!id.empty()) doc.root().set("id", id);
    return doc.dump();
}

bool listsId(JsonVal reply, uint64_t id) {
    bool found = false;
    for (const char* key : {"signIns", "passkeys"})
        reply[key].forEachArray([&](JsonVal row) { found |= login_id_parse(row.str("id").c_str()) == id; });
    return found;
}
} // namespace

LoginCommand::LoginCommand()
    : folder(settings::loginFolder()),
      service(serviceManaged() || settings::isServiceLoginFolder(folder)),
      hostIsService([] { return isSystemProcess(listeningProcess(17581), L"TailRemote", L"TailRemote.exe"); }),
      send(sendToHost),
      askPassword(askTerminal),
      readInput(readStandardInput),
      replaceAccessCode(replaceSavedAccessCode),
      out([](const std::string& line) {
          std::fprintf(stdout, "%s\n", line.c_str());
          std::fflush(stdout);
      }),
      failed(fail) {}

int LoginCommand::run(const std::vector<std::string>& args) {
    const std::string action = args.empty() ? "" : args[0];
    const size_t rest = args.empty() ? 0 : args.size() - 1;
    if (action == "set-password" || action == "reset") {
        if (rest > 1 || (rest == 1 && args[1] != "--stdin"))
            return failed("Do not put the password on the command line, because other accounts can see it there. "
                          "Type it when asked, or use --stdin.");
        return setPassword(action, rest == 1);
    }
    const bool plain = rest == 0 && (action == "status" || action == "devices" || action == "on" || action == "off" ||
                                     action == "sign-out-all" || action == "code");
    if (!plain && !(action == "remove" && rest == 1)) {
        out(kUsage);
        return action.empty() || action == "help" || action == "--help" || action == "-h" ? 0 : 2;
    }
    const auto reply = apply(bodyFor(action, rest ? args[1] : ""));
    if (!reply) return failed(error_);
    const auto root = reply->root();
    if (action == "remove") {
        out("Removed " + args[1] + ".");
    } else if (action == "sign-out-all") {
        out("Every device is signed out.");
    } else if (action == "devices") {
        showDevices(root);
    } else if (action == "code") {
        out("Sign-in code: " + root.str("code"));
        out("It works once, for " + std::to_string(root.i64("expiresIn") / 60) + " minutes.");
        root["links"].forEachArray([&](JsonVal link) { out("  - " + link.str()); });
    } else {
        showStatus(root);
    }
    return 0;
}

// ---- Password ----

int LoginCommand::setPassword(const std::string& action, bool fromInput) {
    const auto password = newPassword(fromInput);
    if (!password) return failed(error_);
    uint8_t salt[LOGIN_SALT_LEN], hashed[LOGIN_HASH_LEN], saved[LOGIN_SALT_LEN]{};
    if (!LoginStore::systemRandom(salt, sizeof(salt)) || !LoginStore::passwordHash(*password, salt, LOGIN_ROUNDS, hashed))
        return failed("Could not hash the password.");
    auto body = MutJsonDoc::object();
    body.root().set("action", action).set("salt", base64url(salt, sizeof(salt))).set("rounds", LOGIN_ROUNDS)
        .set("hash", base64url(hashed, sizeof(hashed)));
    const auto reply = apply(body.dump());
    if (!reply) return failed(error_);
    // Only the file on disk proves that the password was saved. The file of the service is closed,
    // so there the proof is that the service itself answered.
    if (service) {
        if (!hostIsService()) return failed(std::string("The password may not be saved. ") + kNoService);
    } else if (!LoginStore::savedSalt(folder, saved) || std::memcmp(saved, salt, sizeof(salt)) != 0) {
        return failed("The password was not saved. " + i18n::toUtf8(LoginStore::loginPath(folder)) + " did not change.");
    }
    out(action == "reset" ? "Login is reset and on. Every device and passkey was removed."
                          : "The password is set and login is on. Every device was signed out.");
    if (const auto passkeys = reply->root()["passkeys"]; passkeys.size()) {
        out("These passkeys still work:");
        passkeys.forEachArray([&](JsonVal row) { showPasskey(row); });
        out("If you do not know one of them, run `tailremote login reset`.");
    }
    out("Run `tailremote login code` to sign in a phone or another computer.");
    return 0;
}

std::optional<std::string> LoginCommand::newPassword(bool fromInput) {
    const std::string least = std::to_string(LOGIN_PASSWORD_MIN) + " characters";
    const auto typed = fromInput ? std::optional(readInput()) : askPassword("New password (at least " + least + "): ");
    if (!typed) {
        error_ = "There is no terminal to type the password. Use --stdin.";
        return std::nullopt;
    }
    int characters = 0;
    for (const char c : *typed) characters += (c & 0xC0) != 0x80;
    if (!typed->empty() && !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, typed->data(), static_cast<int>(typed->size()), nullptr, 0))
        error_ = "The password is not UTF-8 text.";
    else if (characters < LOGIN_PASSWORD_MIN) error_ = "The password needs at least " + least + ".";
    // A sign-in request holds 4096 bytes.
    else if (typed->size() > 1000) error_ = "The password is too long.";
    else if (!fromInput && askPassword("Repeat the password: ") != typed) error_ = "The two passwords are not the same.";
    else return typed;
    return std::nullopt;
}

// ---- Host or files ----

std::optional<JsonDoc> LoginCommand::apply(const std::string& body) {
    if (service && !hostIsService()) {
        error_ = kNoService;
        return std::nullopt;
    }
    auto reply = send(body);
    if (reply.kind == Reply::Host) return std::move(reply.body);
    const auto asked = JsonDoc::parse(body);
    const std::string action = asked.root().str("action");
    error_ = reply.kind == Reply::Failed ? reply.error : action == "code" || service ? kNotRunning : "";
    if (!error_.empty()) return std::nullopt;
    JsonDoc saved;
    {
        settings::LoginFilesLock lock(folder);
        if (!lock) {
            error_ = "Could not open the login files.";
            return std::nullopt;
        }
        LoginStore store;
        store.open(folder);
        const bool wasOn = store.isOn();
        auto done = store.perform(asked.root());
        if (!done.error.empty()) {
            error_ = done.error;
            return std::nullopt;
        }
        if (store.isOn() != wasOn) replaceAccessCode();
        saved = JsonDoc::parse(done.body.dump());
    }
    // A host that began to listen in the meantime may have read the files before the change.
    auto later = send(body);
    if (later.kind == Reply::Host) return std::move(later.body);
    if (later.kind == Reply::NotRunning) return saved;
    // It may have read them after the change, and then has nothing left to remove.
    if (action == "remove") {
        auto devices = send(bodyFor("devices"));
        if (devices.kind == Reply::Host && !listsId(devices.body.root(), login_id_parse(asked.root().str("id").c_str())))
            return std::move(devices.body);
    }
    error_ = "The change was saved, but the running TailRemote did not take it over. Quit and start it. " + later.error;
    return std::nullopt;
}

// ---- Output ----

void LoginCommand::showStatus(JsonVal reply) {
    const std::string login = reply.str("login");
    out("Login:    " + login);
    out(std::string("Password: ") + (reply.boolean("passwordSet") ? "set" : "not set"));
    out("Sign-ins: " + std::to_string(reply["signIns"].size()));
    out("Passkeys: " + std::to_string(reply["passkeys"].size()));
    if (login == "damaged")
        out("The login file is missing or damaged, so remote access is refused. Run `tailremote login reset`.");
}

void LoginCommand::showDevices(JsonVal reply) {
    out(reply["signIns"].size() ? "Sign-ins:" : "Sign-ins: none");
    reply["signIns"].forEachArray([&](JsonVal row) {
        out("  - " + row.str("id") + "  " + row.str("name") + " (" + row.str("listener") + ", " + row.str("method") + ", " +
            row.str("address") + "), last used " + date(row.i64("lastUsedAt")));
    });
    out(reply["passkeys"].size() ? "Passkeys:" : "Passkeys: none");
    reply["passkeys"].forEachArray([&](JsonVal row) { showPasskey(row); });
}

void LoginCommand::showPasskey(JsonVal row) {
    out("  - " + row.str("id") + "  " + row.str("name") + ", saved " + date(row.i64("createdAt")) +
        (row.boolean("currentName", true) ? "" : ", made for another computer name"));
}
} // namespace tv::cli
