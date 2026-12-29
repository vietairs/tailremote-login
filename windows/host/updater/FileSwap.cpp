#include "FileSwap.h"
#include "ProtectedFs.h"
#include "WinFs.h"
#include <algorithm>

namespace tv::updater {
namespace {

constexpr int kTries = 12; // for a file that another program holds open for a moment
constexpr DWORD kPauseMs = 250;
constexpr wchar_t kProgram[] = L"TailRemote.exe";

bool isDiskFull(DWORD error) { return error == ERROR_DISK_FULL || error == ERROR_HANDLE_DISK_FULL; }

void clearReadOnly(const std::wstring& path) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY))
        SetFileAttributesW(path.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
}

// Returns once the bytes are on the disk.
bool writeOut(const std::wstring& path) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    const bool ok = FlushFileBuffers(f) != FALSE;
    const DWORD error = GetLastError();
    CloseHandle(f);
    if (!ok) SetLastError(error);
    return ok;
}

bool isInSwapFolder(const std::wstring& name) {
    const size_t n = wcslen(kSwapFolder);
    return _wcsnicmp(name.c_str(), kSwapFolder, n) == 0 && (name.size() == n || fs::isSep(name[n]));
}

// Who may open the copies: administrators and, if the program is not protected, the person who runs the
// update and the one whom the program belongs to.
std::wstring copyRights(const std::wstring& target, bool protect) {
    if (protect) return L"O:BA" + fs::buildProtectedStagingSddl(true, {});
    const auto person = fs::currentUserSidString(), owner = fs::ownerSidString(target);
    auto sddl = fs::buildProtectedStagingSddl(false, person);
    if (!sddl.empty() && owner != person && fs::isValidUserAccountSid(owner)) sddl += L"(A;OICI;FA;;;" + owner + L")";
    return sddl;
}

} // namespace

bool FileSwap::fail(DWORD error) {
    error_ = error ? error : ERROR_GEN_FAILURE;
    return false;
}

bool FileSwap::protectPath(const std::wstring& path, bool folder) {
    DWORD error = 0;
    if (!protect_ || fs::applyProtectedInstallSecurity(path, folder, &error)) return true;
    protectionFailed_ = true;
    return fail(error);
}

bool FileSwap::makeFolder(const std::wstring& path) {
    return (fs::createDirectories(path) || fail(GetLastError())) && protectPath(path, true);
}

bool FileSwap::copyFile(const std::wstring& from, const std::wstring& to) {
    DWORD error = 0;
    for (int i = 0; i < kTries; ++i) {
        if (i) Sleep(kPauseMs);
        if (CopyFileW(from.c_str(), to.c_str(), FALSE)) {
            clearReadOnly(to);
            if (writeOut(to)) return true;
        }
        error = GetLastError();
        if (isDiskFull(error)) break;
    }
    return fail(error);
}

bool FileSwap::copyAll(const std::wstring& source) {
    // The folders and files in the folder of the copies get its rights.
    const auto makeCopyFolder = [&](const std::wstring& path) { return fs::createDirectories(path) || fail(GetLastError()); };
    bool ok = makeCopyFolder(new_) && makeCopyFolder(old_);
    DWORD readError = 0;
    const bool read = ok && fs::forEachRecursive(source, [&](const fs::DirEntry& entry) {
        if (isInSwapFolder(entry.relPath)) return true;
        const auto present = fs::join(target_, entry.relPath);
        const DWORD attrs = GetFileAttributesW(present.c_str());
        const bool isThere = attrs != INVALID_FILE_ATTRIBUTES;
        if (entry.isReparsePoint() || (isThere && (attrs & FILE_ATTRIBUTE_REPARSE_POINT)))
            return ok = fail(ERROR_REPARSE_TAG_INVALID);
        if (isThere && entry.isDirectory() != ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0))
            return ok = fail(ERROR_ALREADY_EXISTS);
        if (entry.isDirectory()) {
            folders_.push_back(entry.relPath);
            return ok = makeCopyFolder(fs::join(new_, entry.relPath)) && makeCopyFolder(fs::join(old_, entry.relPath));
        }
        files_.push_back({entry.relPath, isThere});
        names_.push_back(entry.relPath);
        return ok = copyFile(entry.path, fs::join(new_, entry.relPath)) &&
                    (!isThere || copyFile(present, fs::join(old_, entry.relPath)));
    }, &readError);
    if (!ok) return false;
    if (!read) return fail(readError);
    const auto program = std::find_if(files_.begin(), files_.end(),
                                      [](const File& f) { return _wcsicmp(f.name.c_str(), kProgram) == 0; });
    if (program == files_.end()) return fail(ERROR_FILE_NOT_FOUND);
    std::rotate(program, program + 1, files_.end());
    return true;
}

bool FileSwap::prepare(const std::wstring& source, const std::wstring& target, bool protect) {
    files_.clear();
    names_.clear();
    folders_.clear();
    madeFolders_.clear();
    protect_ = protect;
    protectionFailed_ = false;
    isBack_ = false;
    error_ = 0;
    target_ = fs::stripTrailingSeparators(fs::normalize(target));
    if (fs::isPathOrAncestorReparsePoint(target_) || fs::hasReparsePointInTree(source)) return fail(ERROR_REPARSE_TAG_INVALID);
    folder_ = fs::join(target_, kSwapFolder);
    new_ = fs::join(folder_, L"new");
    old_ = fs::join(folder_, L"old");
    // Not our folder. A link is removed, but not what it leads to.
    if ((!fs::isDirectory(folder_) || fs::isReparsePoint(folder_)) && !fs::removeAll(folder_)) return fail(GetLastError());
    if (!fs::createDirectories(folder_)) return fail(GetLastError());
    if (!lock()) return false;
    // An update that ended in the middle, for example without power, can have left copies.
    if (closeToOthers() && removeCopies() && copyAll(source)) {
        error_ = 0; // a try that failed before the one that worked is no error
        return true;
    }
    const DWORD error = error_;
    finish();
    error_ = error;
    return false;
}

// Another account that opens a copy and does not share it could stop the old version from coming back.
bool FileSwap::closeToOthers() {
    copyRights_ = copyRights(target_, protect_);
    DWORD error = 0;
    if (fs::applySecurity(folder_, true, copyRights_, &error)) return true;
    copyRights_.clear();
    if (!protect_) return true; // for example on a USB stick
    protectionFailed_ = true;
    return fail(error);
}

// Nobody else can open the folder in this way or delete it. Windows closes it when this process ends,
// so a lock is never left.
bool FileSwap::lock() {
    unlock();
    lock_ = CreateFileW(folder_.c_str(), FILE_ADD_FILE, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (lock_ != INVALID_HANDLE_VALUE) return true;
    const DWORD error = GetLastError();
    return fail(error == ERROR_SHARING_VIOLATION ? ERROR_INSTALL_ALREADY_RUNNING : error);
}

void FileSwap::unlock() {
    if (lock_ != INVALID_HANDLE_VALUE) CloseHandle(lock_);
    lock_ = INVALID_HANDLE_VALUE;
}

bool FileSwap::removeCopies() {
    for (int i = 0; i < kTries; ++i) {
        if (i) Sleep(kPauseMs);
        bool ok = true;
        fs::forEachDirEntry(folder_, [&](const fs::DirEntry& entry) {
            if (!fs::removeAll(entry.path)) ok = fail(GetLastError());
        });
        if (ok) return true;
    }
    return false;
}

// Moves a copy into place, with the rights that every file has there. It gets them before the move, so a
// file in place can always be read, also if the power goes out. Between the two, nobody can open it in a
// way that stops the move, because it is already open here to be moved.
bool FileSwap::moveCopy(const std::wstring& from, const std::wstring& to, bool goingBack) {
    if (copyRights_.empty()) return MoveFileExW(from.c_str(), to.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE;
    HANDLE f = CreateFileW(from.c_str(), DELETE | SYNCHRONIZE | READ_CONTROL | WRITE_DAC | (protect_ ? WRITE_OWNER : 0),
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    DWORD error = protect_ ? fs::setSecurity(f, fs::kProtectedInstallFileSddl) : fs::setRightsOfNewFile(f, fs::parentPath(to));
    // On the way back, a file that only some may read is better than none.
    if (error && protect_ && !goingBack) {
        protectionFailed_ = true;
    } else {
        std::vector<ULONGLONG> room((sizeof(FILE_RENAME_INFO) + to.size() * sizeof(wchar_t)) / sizeof(ULONGLONG) + 1);
        auto* move = reinterpret_cast<FILE_RENAME_INFO*>(room.data());
        move->ReplaceIfExists = TRUE;
        move->FileNameLength = static_cast<DWORD>(to.size() * sizeof(wchar_t));
        std::copy(to.begin(), to.end(), move->FileName);
        error = SetFileInformationByHandle(f, FileRenameInfo, move, static_cast<DWORD>(room.size() * sizeof(ULONGLONG))) ? 0 : GetLastError();
    }
    if (error) fs::setSecurity(f, copyRights_); // it waits for the next try
    CloseHandle(f);
    SetLastError(error);
    return error == 0;
}

bool FileSwap::moveOver(const std::wstring& from, const std::wstring& to, int tries, bool goingBack) {
    DWORD error = 0;
    for (int i = 0; i < tries; ++i) {
        if (i) Sleep(kPauseMs);
        clearReadOnly(to);
        if (moveCopy(from, to, goingBack)) return true;
        error = GetLastError();
    }
    return fail(error);
}

bool FileSwap::swapIn() {
    for (const auto& name : folders_) {
        const auto path = fs::join(target_, name);
        const bool isThere = fs::isDirectory(path);
        if (!isThere) madeFolders_.push_back(path);
        if (isThere ? !protectPath(path, true) : !makeFolder(path)) return false;
    }
    for (auto& file : files_) {
        if (!moveOver(fs::join(new_, file.name), fs::join(target_, file.name), kTries, false)) return false;
        file.moved = true;
        if (afterMove && !afterMove()) return false;
    }
    return true;
}

bool FileSwap::moveBack(const File& file, int tries) {
    const auto path = fs::join(target_, file.name), aside = fs::join(new_, file.name);
    if (file.wasThere) {
        const auto old = fs::join(old_, file.name);
        if (moveOver(old, path, tries, true)) return true;
        // Windows does not replace a program that still runs, but it moves it.
        if (!fs::exists(old) || !MoveFileExW(path.c_str(), aside.c_str(), MOVEFILE_WRITE_THROUGH)) return false;
        if (moveOver(old, path, 1, true)) return true;
        const DWORD error = error_;
        moveOver(aside, path, kTries, true);
        return fail(error);
    }
    for (int i = 0; i < tries; ++i) {
        if (i) Sleep(kPauseMs);
        clearReadOnly(path);
        if (DeleteFileW(path.c_str()) || GetLastError() == ERROR_FILE_NOT_FOUND) return true;
        fail(GetLastError());
    }
    return MoveFileExW(path.c_str(), aside.c_str(), MOVEFILE_WRITE_THROUGH) != FALSE;
}

bool FileSwap::putBack() {
    bool ok = true;
    int tries = kTries;
    for (auto& file : files_) {
        if (!file.moved) continue;
        if (moveBack(file, &file == &files_.back() ? kTries : tries)) {
            file.moved = false;
        } else {
            ok = false;
            tries = 1; // many files that cannot move must not keep the old program from starting
        }
        if (afterMove && !afterMove()) return false;
    }
    // A folder with files of somebody else stays.
    for (auto folder = madeFolders_.rbegin(); folder != madeFolders_.rend(); ++folder) RemoveDirectoryW(folder->c_str());
    madeFolders_.clear();
    return isBack_ = ok;
}

bool FileSwap::finish() {
    const bool ok = removeCopies();
    unlock();
    for (int i = 0; ok && i < kTries; ++i) {
        if (i) Sleep(kPauseMs);
        if (RemoveDirectoryW(folder_.c_str())) return true;
        fail(GetLastError());
    }
    return false;
}

bool FileSwap::exchange(const Steps& steps) {
    steps.stop();
    if (swapIn() && steps.start() && (!steps.proven || steps.proven())) return true;
    steps.stop();
    const DWORD error = error_; // of the update, not of the way back
    const bool back = putBack();
    steps.startOld();
    if (back) finish();
    error_ = error;
    return false;
}

} // namespace tv::updater
