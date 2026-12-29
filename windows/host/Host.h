#pragma once
#include <atomic>
#include <functional>
#include <string>
namespace tv {
struct DirectConfig;
namespace host_detail { struct HostState; }
// Explicit fixture options are honored only by serve(test=true).
struct HostTestOptions {
    int port = 0;
    std::wstring webDirOverride;
    std::wstring transferDirectory;
    std::wstring localKeyPath;
    std::wstring loginDirectory; // without it, login is off and nothing is saved
    std::function<void(int)> listening;
    // With both, a change of Direct Network takes the same way as in a real host.
    std::function<bool(const DirectConfig&)> saveDirect;
    std::function<bool(uint16_t)> syncFirewall;
    std::function<void(host_detail::HostState&)> ready; // before the first answer
};
// Works until `quitting`. False after an error; without a text in `errOut`, the listener broke later.
bool serve(bool test, std::atomic_bool& quitting, void* fixtureWindow = nullptr, const char* testOutput = nullptr,
           const HostTestOptions* options = nullptr, std::string* errOut = nullptr);
}
