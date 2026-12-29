#pragma once
#include <windows.h>
#include <functional>
#include <string>
#include <vector>

namespace tv::updater {

// The folder inside the program folder that holds the new and the old files during an update.
inline constexpr wchar_t kSwapFolder[] = L".tailremote-update";

// Exchanges the files of the program folder, so that the old ones can come back. Everything is on the
// same disk before the first file changes, and then each file changes in one move. So a file is always
// completely old or completely new, and TailRemote.exe is never missing.
class FileSwap {
public:
    FileSwap() = default;
    ~FileSwap() { unlock(); }
    FileSwap(const FileSwap&) = delete;
    FileSwap& operator=(const FileSwap&) = delete;

    // Copies the new files, and the present files with the same names, beside the program. Changes no
    // file of the program. After an error nothing is left of the copies. With `protect` only
    // administrators may change the files, as in Program Files. Nobody but administrators, and the
    // person who runs an update without `protect`, may open the copies. Fails with
    // ERROR_INSTALL_ALREADY_RUNNING while another update of the same folder runs.
    bool prepare(const std::wstring& source, const std::wstring& target, bool protect);
    // Moves the new files into place, TailRemote.exe last. Stops at the first file that does not move.
    bool swapIn();
    // Moves back what swapIn() changed, TailRemote.exe last, and deletes the files that were not there
    // before. A file that cannot be replaced, because a new program hangs, moves out of the way. Goes
    // on after an error, but returns false then and keeps the copies.
    bool putBack();
    // Deletes the copies.
    bool finish();

    struct Steps {
        std::function<void()> stop;     // ends TailRemote, the old or the new one
        std::function<bool()> start;    // starts the new files. False if they cannot work
        std::function<bool()> proven;   // says whether the new version runs. Empty if nobody asks
        std::function<void()> startOld; // starts the old files again
    };
    // The whole exchange after prepare(). True if the new version stays; the caller then calls
    // finish(). False if the old one is back.
    bool exchange(const Steps& steps);

    // Whether putBack() brought every old file back.
    bool isBack() const { return isBack_; }

    // The names of the new files, inside the program folder.
    const std::vector<std::wstring>& files() const { return names_; }
    // The Windows error of the last failure.
    DWORD error() const { return error_; }
    // Whether the failure was one of the protection.
    bool protectionFailed() const { return protectionFailed_; }

    // For tests: called after each move. False stops there.
    std::function<bool()> afterMove;

private:
    struct File {
        std::wstring name;
        bool wasThere = false;
        bool moved = false;
    };
    bool copyAll(const std::wstring& source);
    bool copyFile(const std::wstring& from, const std::wstring& to);
    bool makeFolder(const std::wstring& path);
    bool protectPath(const std::wstring& path, bool folder);
    bool moveCopy(const std::wstring& from, const std::wstring& to, bool goingBack);
    bool moveOver(const std::wstring& from, const std::wstring& to, int tries, bool goingBack);
    bool moveBack(const File& file, int tries);
    bool closeToOthers();
    bool lock();
    void unlock();
    bool removeCopies();
    bool fail(DWORD error);

    std::wstring target_, folder_, new_, old_;
    HANDLE lock_ = INVALID_HANDLE_VALUE; // the open folder of the copies
    std::vector<File> files_; // TailRemote.exe is the last one
    std::vector<std::wstring> names_;
    std::vector<std::wstring> folders_;     // of the new files, inside the program folder
    std::vector<std::wstring> madeFolders_; // that swapIn() has made, with their whole path
    bool protect_ = false;
    std::wstring copyRights_; // who may open the copies. Empty if Windows cannot keep rights there
    bool protectionFailed_ = false;
    bool isBack_ = false;
    DWORD error_ = 0;
};

} // namespace tv::updater
