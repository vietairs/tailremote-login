#pragma once
#include "LoginStore.h"
#include "SetupError.h"

// The order of the steps when Remote Unlock goes on or off. `Ops` is the service manager of
// Windows, or a stand-in for tests.
namespace tv {

// The login files move first, so the service never starts without them.
template <class Ops>
uint32_t startRemoteUnlock(Ops& ops, std::string& error) {
    uint32_t result = packSetupError(SetupStage::LoginFiles, ERROR_CANNOT_MAKE);
    // If the files are there already, the service may start with a damaged folder. A reset repairs it.
    if (useServiceLoginFolder(error) || settings::serviceLoginFolderUsed()) {
        result = runInstallServiceFlow(ops);
        std::string ignored;
        if (result != 0 && !ops.installed()) (void)leaveServiceLoginFolder([] { return true; }, ignored);
    }
    // An installer has stopped the service that was there before.
    if (result != 0) ops.startAgain();
    return result;
}

// After the service has stopped. It is removed only once its login files are copied.
template <class Ops>
uint32_t endRemoteUnlock(Ops& ops, std::string& error) {
    uint32_t failed = 0;
    if (leaveServiceLoginFolder([&] { return (failed = ops.deleteService()) == 0; }, error)) return 0;
    // The service stays, so it runs again.
    ops.startService();
    return failed ? packSetupError(SetupStage::ServiceRemove, failed) : packSetupError(SetupStage::LoginFiles, ERROR_CANNOT_MAKE);
}

// An uninstall deletes the registry entry that says where the login files are. `endService` moves
// them back first. False if a login would be lost, also if TailRemote.exe is missing.
template <class EndService>
bool mayUninstall(EndService&& endService) {
    endService();
    return !settings::serviceLoginFolderUsed() || !LoginStore::isOnInFiles();
}

} // namespace tv
