#pragma once
#include "Json.h"
#include "LoginStore.h"
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace tv::cli {
constexpr char kNotRunning[] = "TailRemote is not running. Run `tailremote start` first.";

struct HttpResult {
    unsigned long status = 0;
    unsigned long winHttpError = 0;
    std::string body;
};
HttpResult localApi(const wchar_t* method, const wchar_t* path, const std::string& body = {}, int receiveTimeoutMs = 3000);
bool isHostNotRunningError(unsigned long err);

// `tailremote login ...`. A change goes to the running host, or into the files if none runs.
// The password itself never leaves this process.
struct LoginCommand {
    struct Reply {
        enum Kind { Host, NotRunning, Failed } kind = Failed;
        JsonDoc body;
        std::string error;
    };
    LoginCommand();
    int run(const std::vector<std::string>& args);

    std::wstring folder;
    bool service = false; // Remote Unlock is on, so only the host may read or change the files
    std::function<bool()> hostIsService; // whether a system process answers on the port of the host
    std::function<Reply(const std::string& body)> send;
    // Shows the prompt and reads without showing what is typed. Nothing without a terminal.
    std::function<std::optional<std::string>(const std::string& prompt)> askPassword;
    std::function<std::string()> readInput;
    std::function<void()> replaceAccessCode;
    std::function<void(const std::string&)> out;
    std::function<int(const std::string&)> failed;

private:
    std::optional<JsonDoc> apply(const std::string& body);
    std::optional<std::string> newPassword(bool fromInput);
    int setPassword(const std::string& action, bool fromInput);
    void showStatus(JsonVal reply);
    void showDevices(JsonVal reply);
    void showPasskey(JsonVal row);

    std::string error_;
};

int fail(const std::string& msg);
// Why the host did not start the update.
std::string updateRefusal(const std::string& reply);
std::optional<JsonDoc> fetchStatus();
int emitStatus(const JsonDoc& statusDoc, bool includePeers);
int runStatus();
int runStart();
int runStop();
} // namespace tv::cli
