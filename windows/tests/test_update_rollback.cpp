// The way back after an update that fails: the exchange of the files in a temporary folder, and the proof
// that the new version runs, with a small server of this program in the place of the host.
#include "login_test.h"
#include "I18n.h"
#include "own_settings.h"
#include "ProcessOwner.h"
#include "ProtectedFs.h"
#include "ScreenUser.h"
#include "Service.h"
#include "SetupError.h"
#include "updater/FileSwap.h"
#include "updater/UpdateProof.h"
#include "updater/Updater.h"
#include <mutex>

namespace {

using updater::FileSwap;
using Files = std::map<std::string, std::string>;

const std::string kProgram = "TailRemote.exe";
const Files kOld = {{kProgram, "old program"}, {"LICENSE", "old licence"}, {"Web/index.html", "old page"}, {"Web/old.js", "only old"}, {"my notes.txt", "of the user"}};
const Files kPackage = {{"LICENSE", "new licence"}, {kProgram, "new program"}, {"Web/index.html", "new page"}, {"Web/parts/new.js", "only new"}, {"tailremote.com", "new command"}};

std::string nameOf(const std::wstring& path) {
    std::string out;
    for (const wchar_t c : path) out += c == L'\\' ? '/' : static_cast<char>(c);
    return out;
}

bool writeFile(const std::wstring& path, const std::string& text) {
    fs::createDirectories(fs::parentPath(path));
    HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    DWORD n = 0;
    const bool ok = f != INVALID_HANDLE_VALUE && WriteFile(f, text.data(), static_cast<DWORD>(text.size()), &n, nullptr) && n == text.size();
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    return ok;
}

std::string readFile(const std::wstring& path) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return "(closed)";
    char part[256];
    DWORD n = 0;
    std::string out;
    while (ReadFile(f, part, sizeof(part), &n, nullptr) && n) out.append(part, n);
    CloseHandle(f);
    return out;
}

Files read(const std::wstring& folder) {
    Files out;
    fs::forEachRecursive(folder, [&](const fs::DirEntry& entry) {
        out[nameOf(entry.relPath) + (entry.isDirectory() ? "/" : "")] = entry.isDirectory() ? "" : readFile(entry.path);
    });
    return out;
}

std::string text(const Files& files) {
    std::string out;
    for (const auto& [name, value] : files) out += name + "=" + value + "; ";
    return out;
}

// The files alone, without folders and without the copies of the update.
Files program(const std::wstring& folder) {
    Files out;
    for (const auto& [name, value] : read(folder))
        if (name.back() != '/' && !name.starts_with(".tailremote-update/")) out[name] = value;
    return out;
}

// The program folder after an update that succeeded.
Files updated() {
    Files out = kOld;
    for (const auto& [name, value] : kPackage) out[name] = value;
    return out;
}

HANDLE holdOpen(const std::wstring& path, DWORD share = FILE_SHARE_READ) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, share, nullptr, OPEN_EXISTING, 0, nullptr);
    CHECK(f != INVALID_HANDLE_VALUE);
    return f;
}

// A present copy of the program, and beside it an unpacked new version.
struct Copy {
    TempFolder folder;
    std::wstring target = folder.file(L"program"), source = folder.file(L"package");
    Copy() {
        for (const auto& [name, value] : kOld) CHECK(writeFile(path(target, name), value));
        for (const auto& [name, value] : kPackage) CHECK(writeFile(path(source, name), value));
    }
    static std::wstring path(const std::wstring& folder, const std::string& name) {
        return fs::normalize(fs::join(folder, std::wstring(name.begin(), name.end())));
    }
    std::wstring present(const std::string& name) const { return path(target, name); }
    bool hasCopies() const { return fs::exists(fs::join(target, updater::kSwapFolder)); }
    void expect(const Files& files, const std::string& what) const { SAME(text(program(target)), text(files), what); }
    // Nothing is left of the update, not even an empty folder.
    void expectUntouched(const std::string& what) const {
        expect(kOld, what);
        SAME(hasCopies(), false, what + ": copies");
        SAME(fs::exists(present("Web/parts")), false, what + ": new folder");
    }
};

void testPrepare() {
    Copy copy;
    CHECK(writeFile(copy.present(".tailremote-update/old/TailRemote.exe"), "left over"));
    CHECK(writeFile(copy.present(".tailremote-update/new/rest.txt"), "left over"));
    FileSwap swap;
    CHECK(swap.prepare(copy.source, copy.target, false));
    copy.expect(kOld, "prepare changes no file of the program");
    Files present = kOld;
    present.erase("Web/old.js");
    present.erase("my notes.txt");
    SAME(text(program(fs::join(copy.target, L".tailremote-update\\new"))), text(kPackage), "all new files are there");
    SAME(text(program(fs::join(copy.target, L".tailremote-update\\old"))), text(present), "all present files with these names are there");
    Files names;
    for (const auto& name : swap.files()) names[nameOf(name)] = kPackage.contains(nameOf(name)) ? kPackage.at(nameOf(name)) : "?";
    SAME(text(names), text(kPackage), "names of the new files");

    CHECK(swap.swapIn());
    copy.expect(updated(), "after the exchange");
    CHECK(swap.finish());
    copy.expect(updated(), "after the end");
    CHECK(!copy.hasCopies());
}

void testFailedPrepare() {
    {
        Copy copy;
        HANDLE f = holdOpen(copy.path(copy.source, "Web/parts/new.js"), 0);
        FileSwap swap;
        CHECK(!swap.prepare(copy.source, copy.target, false));
        SAME(swap.error(), ERROR_SHARING_VIOLATION, "closed new file: error");
        copy.expectUntouched("closed new file");
        CloseHandle(f);
    }
    {
        Copy copy;
        HANDLE f = holdOpen(copy.present("LICENSE"), 0);
        FileSwap swap;
        CHECK(!swap.prepare(copy.source, copy.target, false));
        CHECK(!copy.hasCopies());
        CloseHandle(f);
        copy.expectUntouched("closed present file");
    }
    {
        Copy copy;
        fs::removePath(copy.path(copy.source, kProgram));
        FileSwap swap;
        CHECK(!swap.prepare(copy.source, copy.target, false));
        copy.expectUntouched("package without the program");
    }
    {
        Copy copy;
        CHECK(fs::createDirectories(copy.present("tailremote.com")));
        FileSwap swap;
        CHECK(!swap.prepare(copy.source, copy.target, false));
        copy.expectUntouched("folder in the place of a file");
    }
    {
        // Another folder that pretends to be a part of this one.
        Copy copy;
        fs::removeAll(copy.present("Web"));
        const auto other = copy.folder.file(L"other");
        CHECK(writeFile(fs::join(other, L"index.html"), "of somebody else"));
        const auto command = L"mklink /J \"" + copy.present("Web") + L"\" \"" + other + L"\" >nul";
        CHECK(_wsystem(command.c_str()) == 0);
        FileSwap swap;
        CHECK(!swap.prepare(copy.source, copy.target, false));
        SAME(swap.error(), ERROR_REPARSE_TAG_INVALID, "link: error");
        CHECK(!copy.hasCopies());
        SAME(readFile(fs::join(other, L"index.html")), "of somebody else", "link");
        fs::removePath(copy.present("Web"));
    }
}

// Another program holds one present file open.
void testClosedFile() {
    for (const char* name : {"Web/index.html", "TailRemote.exe"}) {
        Copy copy;
        FileSwap swap;
        CHECK(swap.prepare(copy.source, copy.target, false));
        HANDLE f = holdOpen(copy.present(name));
        CHECK(!swap.swapIn());
        SAME(swap.error() == ERROR_ACCESS_DENIED || swap.error() == ERROR_SHARING_VIOLATION, true, "closed file: error");
        SAME(readFile(copy.present(kProgram)), "old program", "closed file: program");
        CHECK(swap.putBack()); // the file is still open, and still the old one
        CHECK(swap.finish());
        copy.expectUntouched(std::string("closed file ") + name);
        CloseHandle(f);
    }
}

void testReadOnlyFile() {
    Copy copy;
    SetFileAttributesW(copy.present("LICENSE").c_str(), FILE_ATTRIBUTE_READONLY);
    SetFileAttributesW(copy.path(copy.source, "LICENSE").c_str(), FILE_ATTRIBUTE_READONLY);
    FileSwap swap;
    CHECK(swap.prepare(copy.source, copy.target, false) && swap.swapIn());
    copy.expect(updated(), "read-only file");
    CHECK(swap.putBack() && swap.finish());
    copy.expectUntouched("read-only file");
}

// As if the power went out after each move, forward and back.
void testStops() {
    for (size_t in = 0; in <= kPackage.size(); ++in) {
        for (size_t back = 0; back <= in; ++back) {
            Copy copy;
            FileSwap swap;
            CHECK(swap.prepare(copy.source, copy.target, false));
            const std::string what = std::to_string(in) + " moves, " + std::to_string(back) + " back";
            size_t moves = 0, limit = in;
            const auto whole = [&] {
                for (const auto& [name, value] : program(copy.target)) {
                    const bool isOld = kOld.contains(name) && kOld.at(name) == value;
                    const bool isNew = kPackage.contains(name) && kPackage.at(name) == value;
                    SAME(isOld || isNew, true, what + ": " + name + " is whole, not " + value);
                }
                for (const auto& [name, value] : kOld) SAME(fs::exists(copy.present(name)), true, what + ": there is " + name);
            };
            swap.afterMove = [&] {
                whole();
                return ++moves < limit;
            };
            if (in) SAME(swap.swapIn(), false, what + ": stopped");
            whole();
            SAME(readFile(copy.present(kProgram)), in == kPackage.size() ? "new program" : "old program", what + ": program");
            moves = 0;
            limit = back;
            if (back) {
                CHECK(!swap.putBack());
                whole();
                if (in == kPackage.size()) SAME(readFile(copy.present(kProgram)), back == in ? "old program" : "new program", what + ": program after");
            }
            swap.afterMove = nullptr;
            CHECK(swap.putBack() && swap.finish());
            copy.expectUntouched(what);
        }
    }
}

// The order of the steps, and which files are there at each one.
void testExchange() {
    for (const char* failing : {"", "copy", "start", "proof"}) {
        const std::string at = failing;
        Copy copy;
        FileSwap swap;
        CHECK(swap.prepare(copy.source, copy.target, false));
        std::string steps;
        HANDLE closed = INVALID_HANDLE_VALUE;
        const auto note = [&](const std::string& step) {
            steps += step + "=" + readFile(copy.present(kProgram)).substr(0, 3) + (copy.hasCopies() ? "" : " without copies") + " ";
        };
        const bool stays = swap.exchange({
            [&] {
                note("stop");
                if (at == "copy" && closed == INVALID_HANDLE_VALUE) closed = holdOpen(copy.present(kProgram));
            },
            [&] { note("start"); return at != "start"; },
            [&] { note("proof"); return at != "proof"; },
            [&] { note("start-old"); copy.expect(kOld, at + ": files at the start of the old version"); },
        });
        if (closed != INVALID_HANDLE_VALUE) CloseHandle(closed);
        SAME(swap.isBack(), !stays, "back after a failure at: " + at);
        SAME(stays, at.empty(), "exchange with a failure at: " + at);
        SAME(steps, at.empty()    ? "stop=old start=new proof=new "
                    : at == "copy"  ? "stop=old stop=old start-old=old "
                    : at == "start" ? "stop=old start=new stop=new start-old=old "
                                    : "stop=old start=new proof=new stop=new start-old=old ", "steps with a failure at: " + at);
        if (at == "copy") CHECK(swap.error() != 0);
        if (stays) {
            copy.expect(updated(), "new files");
            CHECK(copy.hasCopies()); // the caller has more to do before it gives the old files away
        } else copy.expectUntouched("failure at " + at);
    }
}

// Installs into a folder without the program: after a failure nothing is left.
void testFirstInstall() {
    Copy copy;
    const auto target = copy.folder.file(L"fresh");
    CHECK(fs::createDirectories(target));
    FileSwap swap;
    CHECK(swap.prepare(copy.source, target, false) && swap.swapIn());
    SAME(text(program(target)), text(kPackage), "first installation");
    CHECK(swap.putBack() && swap.finish());
    SAME(text(read(target)), "", "first installation taken back");
}

// The helper of a portable copy says why it stopped, in the way of the installer.
void testPortableHelperSaysWhy() {
    Copy copy;
    const HANDLE f = holdOpen(copy.present("LICENSE"), 0);
    if (f == INVALID_HANDLE_VALUE) return;
    const int code = updater::runApplyUpdate({L"--apply-update", copy.source, copy.target, L"0", L"0", L"2.5.2"});
    CloseHandle(f);
    SAME(code, packSetupError(SetupStage::CopyFiles, ERROR_SHARING_VIOLATION), "portable helper: code");
    copy.expectUntouched("portable helper");
}

// The second update must not take the copies of the first one away.
void testTwoAtOnce() {
    Copy copy;
    FileSwap first, second;
    CHECK(first.prepare(copy.source, copy.target, false));
    SAME(second.prepare(copy.source, copy.target, false), false, "second update during the first");
    SAME(second.error(), ERROR_INSTALL_ALREADY_RUNNING, "second update: error");
    // The setup window starts TailRemote after every other error, but not after this one.
    CHECK(anotherUpdateRuns(packSetupError(SetupStage::CopyFiles, second.error())));
    CHECK(formatSetupError(packSetupError(SetupStage::CopyFiles, second.error())).starts_with(L"Another update"));
    for (const uint32_t other : {packSetupError(SetupStage::CopyFiles, ERROR_SHARING_VIOLATION),
                                 packSetupError(SetupStage::ServiceStart, ERROR_INSTALL_ALREADY_RUNNING),
                                 uint32_t{0}, uint32_t{1}, uint32_t{ERROR_INSTALL_ALREADY_RUNNING}, uint32_t{ERROR_INSTALL_FAILURE}})
        CHECK(!anotherUpdateRuns(other));
    CHECK(first.swapIn());
    copy.expect(updated(), "first update");
    SAME(second.prepare(copy.source, copy.target, false), false, "second update after the exchange");
    CHECK(first.putBack() && first.finish());
    copy.expectUntouched("first update taken back");
    {
        FileSwap ended;
        CHECK(ended.prepare(copy.source, copy.target, false));
    }
    CHECK(second.prepare(copy.source, copy.target, false) && second.swapIn() && second.finish());
    copy.expect(updated(), "second update after the first");
    CHECK(!copy.hasCopies());
}

// Another program, for example one that looks for viruses, still reads what the last update left.
void testBusyLeftOver() {
    Copy copy;
    CHECK(writeFile(copy.present(".tailremote-update/old/LICENSE"), "left over"));
    HANDLE f = holdOpen(copy.present(".tailremote-update/old/LICENSE"), 0);
    std::thread reader([f] {
        Sleep(1000);
        CloseHandle(f);
    });
    FileSwap swap;
    CHECK(swap.prepare(copy.source, copy.target, false));
    SAME(swap.error(), 0, "busy left over: error"); // else a later failure would have this reason
    reader.join();
    CHECK(swap.finish());
    copy.expectUntouched("busy left over");
}

// The new program hangs and nobody can end it, for example in a driver.
void testNewProgramThatStays() {
    Copy copy;
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    CHECK(CopyFileW(self, copy.path(copy.source, kProgram).c_str(), FALSE));
    CHECK(CopyFileW(self, copy.path(copy.source, "tailremote.com").c_str(), FALSE));
    FileSwap swap;
    CHECK(swap.prepare(copy.source, copy.target, false) && swap.swapIn());
    std::vector<HANDLE> running;
    for (const char* name : {"TailRemote.exe", "tailremote.com"}) {
        std::wstring command = L"\"" + copy.present(name) + L"\" --stay";
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        CHECK(CreateProcessW(copy.present(name).c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi));
        if (!pi.hProcess) continue;
        CloseHandle(pi.hThread);
        running.push_back(pi.hProcess);
    }
    CHECK(swap.putBack());
    SAME(readFile(copy.present(kProgram)), "old program", "the new program still runs");
    SAME(fs::exists(copy.present("tailremote.com")), false, "the new command still runs");
    for (HANDLE process : running) {
        SAME(WaitForSingleObject(process, 0), WAIT_TIMEOUT, "still runs");
        TerminateProcess(process, 0);
        WaitForSingleObject(process, 5000);
        CloseHandle(process);
    }
    CHECK(swap.finish());
    copy.expectUntouched("the new program has ended");
}

// One file cannot go back. The old program starts all the same, and the copies stay.
void testNotAllBack() {
    Copy copy;
    FileSwap swap;
    CHECK(swap.prepare(copy.source, copy.target, false));
    HANDLE f = INVALID_HANDLE_VALUE;
    int startedOld = 0;
    CHECK(!swap.exchange({[] {}, [] { return true; }, [&] { f = holdOpen(copy.present("LICENSE")); return false; }, [&] { ++startedOld; }}));
    SAME(startedOld, 1, "not all back: old version started");
    SAME(swap.isBack(), false, "not all back: said");
    SAME(readFile(copy.present(kProgram)), "old program", "not all back: program");
    CHECK(copy.hasCopies());
    CloseHandle(f);
    CHECK(swap.putBack() && swap.isBack() && swap.finish());
    copy.expectUntouched("all back later");
}

// Who may do what with a file or folder, as text.
std::string rights(const std::wstring& path) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    LPWSTR all = nullptr;
    const SECURITY_INFORMATION parts = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    std::string out;
    if (GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, parts, nullptr, nullptr, nullptr, nullptr, &sd) == ERROR_SUCCESS &&
        ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, parts, &all, nullptr)) {
        for (const wchar_t* c = all; *c; ++c) out += static_cast<char>(*c);
        LocalFree(all);
    }
    if (sd) LocalFree(sd);
    const auto list = out.find('(');
    return out.substr(0, 4) + (list == std::string::npos ? "" : out.substr(list));
}

// As in Program Files. Only an administrator can give the files away.
void testProtection() {
    if (!fs::isCurrentProcessElevated()) {
        std::printf("not an administrator, so the protection is not tested\n");
        return;
    }
    Copy copy;
    CHECK(fs::applyProtectedInstallSecurity(copy.target, true));
    const std::string file = "O:BA(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)", folder = "O:BA(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
    FileSwap swap;
    CHECK(swap.prepare(copy.source, copy.target, true));
    SAME(rights(fs::join(copy.target, updater::kSwapFolder)), "O:BA(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", "rights of the copies");
    CHECK(swap.swapIn());
    copy.expect(updated(), "protected files");
    for (const auto& [name, value] : kPackage) SAME(rights(copy.present(name)), file, "rights of the new " + name);
    for (const char* name : {"Web", "Web/parts"}) SAME(rights(copy.present(name)), folder, std::string("rights of ") + name);
    CHECK(swap.putBack() && swap.finish());
    copy.expectUntouched("protected files");
    for (const char* name : {"TailRemote.exe", "LICENSE", "Web/index.html"}) SAME(rights(copy.present(name)), file, std::string("rights of the old ") + name);
}

// Another person who uses this computer: this process without its own account and without the administrators.
class OtherAccount {
public:
    OtherAccount() {
        HANDLE own = nullptr;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE | TOKEN_ASSIGN_PRIMARY, &own));
        BYTE user[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{}, administrators[SECURITY_MAX_SID_SIZE]{};
        DWORD size = 0, sidSize = sizeof(administrators);
        CHECK(GetTokenInformation(own, TokenUser, user, sizeof(user), &size));
        CHECK(CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, administrators, &sidSize));
        SID_AND_ATTRIBUTES without[] = {{reinterpret_cast<TOKEN_USER*>(user)->User.Sid, 0}, {administrators, 0}};
        CHECK(CreateRestrictedToken(own, DISABLE_MAX_PRIVILEGE, 2, without, 0, nullptr, 0, nullptr, &token_));
        if (own) CloseHandle(own);
    }
    ~OtherAccount() {
        if (token_) CloseHandle(token_);
    }
    // Opens a file so that nobody else can move it. After a failure `error` says why.
    HANDLE hold(const std::wstring& path) {
        CHECK(ImpersonateLoggedOnUser(token_));
        HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        error = f == INVALID_HANDLE_VALUE ? GetLastError() : 0;
        CHECK(RevertToSelf());
        return f;
    }
    // Empty if the account can read the file.
    std::string refused(const std::wstring& path) {
        HANDLE f = hold(path);
        if (f == INVALID_HANDLE_VALUE) return "error " + std::to_string(error);
        CloseHandle(f);
        return "";
    }
    DWORD error = 0;

private:
    HANDLE token_ = nullptr;
};

// The new and the old files wait in a folder that others may read. If another account could open them there,
// it could stop the old version from coming back.
void testNobodyElseOpensTheCopies(bool protect) {
    if (protect && !fs::isCurrentProcessElevated()) return void(std::puts("SKIPPED: the copies of a protected program"));
    const std::string what = protect ? "protected: " : "of a person: ", denied = "error " + std::to_string(ERROR_ACCESS_DENIED);
    OtherAccount other;
    for (const bool stays : {true, false}) {
        Copy copy;
        if (protect) CHECK(fs::applyProtectedInstallSecurity(copy.target, true));
        else {
            const std::wstring list = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + fs::currentUserSidString() + L")(A;OICI;0x1200a9;;;BU)";
            PSECURITY_DESCRIPTOR sd = nullptr;
            PACL dacl = nullptr;
            BOOL present = FALSE, defaulted = FALSE;
            CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(list.c_str(), SDDL_REVISION_1, &sd, nullptr) &&
                  GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted));
            CHECK(SetNamedSecurityInfoW(copy.target.data(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                        nullptr, nullptr, dacl, nullptr) == ERROR_SUCCESS);
            LocalFree(sd);
            SAME(other.refused(copy.present("LICENSE")), "", what + "before the update");
        }
        FileSwap swap;
        CHECK(swap.prepare(copy.source, copy.target, protect));
        const auto kept = [&](const std::string& part, const std::string& name) { return copy.present(".tailremote-update/" + part + "/" + name); };
        const auto keepsPrivate = [&](const std::string& when) {
            for (const char* part : {"new", "old"})
                for (const auto& [name, value] : program(kept(part, "")))
                    SAME(other.refused(kept(part, name)), denied, what + when + ": " + part + "/" + name);
        };
        keepsPrivate("copies");
        SAME(other.refused(copy.present(".tailremote-update")).empty(), false, what + "folder of the copies");

        std::vector<HANDLE> held;
        CHECK(swap.exchange({[] {}, [] { return true; }, [&] {
            for (const auto& [name, value] : kPackage) {
                SAME(readFile(copy.present(name)), value, what + "new " + name);
                SAME(other.refused(copy.present(name)), "", what + "others may read the new " + name);
            }
            keepsPrivate("during the proof");
            if (stays) return true;
            for (const char* name : {"LICENSE", "TailRemote.exe", "Web/index.html"})
                if (HANDLE f = other.hold(kept("old", name)); f != INVALID_HANDLE_VALUE) held.push_back(f);
            // One new file stays open for a moment, so its old one must wait. It waits as private as before.
            HANDLE f = holdOpen(copy.present("LICENSE"));
            CHECK(!swap.putBack());
            keepsPrivate("while the old file waits");
            CloseHandle(f);
            return false;
        }, [] {}}) == stays);
        SAME(swap.isBack(), !stays, what + "back");
        for (HANDLE f : held) CloseHandle(f);
        if (stays) CHECK(swap.finish()); // else exchange() has done it
        copy.expect(stays ? updated() : kOld, what + "files at the end");
        CHECK(!copy.hasCopies());
        for (const std::string name : {"TailRemote.exe", "LICENSE", "Web/index.html"}) {
            SAME(other.refused(copy.present(name)), "", what + "others may read " + name + " at the end");
            if (protect) continue;
            // The rights that Windows gives to every new file in this folder.
            const auto beside = copy.present(name) + L".txt";
            CHECK(writeFile(beside, "x"));
            SAME(rights(copy.present(name)), rights(beside), what + "rights of " + name);
        }
    }
}

void testSteadyTime() {
    uint64_t now = 0;
    const auto run = [&](const std::function<DWORD(uint64_t)>& process) {
        now = 1000000; // not zero, so that a start from zero shows
        const uint64_t start = now;
        const bool good = updater::staysGood([&] { return process((now - start) / 1000); }, {}, [&] { return now; }, [&](DWORD ms) { now += ms; });
        return std::string(good ? "runs" : "failed") + " after " + std::to_string((now - start) / 1000);
    };
    SAME(run([](uint64_t) { return 7; }), "runs after 15", "good from the start");
    SAME(run([](uint64_t s) { return s < 20 ? 0 : 7; }), "runs after 35", "good after 20 seconds");
    SAME(run([](uint64_t) { return 0; }), "failed after 91", "never good");
    SAME(run([](uint64_t s) { return s < 5 ? 7 : 0; }), "failed after 91", "ends after 5 seconds");
    SAME(run([](uint64_t s) { return s == 10 ? 0 : 7; }), "runs after 26", "one break");
    SAME(run([](uint64_t s) { return s < 10 ? 7 : 8; }), "runs after 25", "another process");
    SAME(run([](uint64_t s) { return static_cast<DWORD>(1 + s); }), "failed after 91", "starts again and again");
    SAME(run([](uint64_t s) { return s < 75 ? 0 : 7; }), "runs after 90", "just in time");
    SAME(run([](uint64_t s) { return s < 76 ? 0 : 7; }), "failed after 91", "too late");
    // Each further second is one in which everybody may use the computer.
    SAME(run([](uint64_t s) { return s < 3 ? 0 : updater::kLostLogin; }), "failed after 3", "the login is gone");
}

// `quitAt` is the second from which on the last good process has ended because a person quit it.
void testTimeOfAQuit() {
    uint64_t now = 0;
    const auto run = [&](uint64_t quitAt, const std::function<DWORD(uint64_t)>& process) {
        now = 1000000;
        const uint64_t start = now;
        const auto past = [&] { return (now - start) / 1000; };
        const bool good = updater::staysGood([&] { return process(past()); }, {}, [&] { return now; }, [&](DWORD ms) { now += ms; },
                                             [&] { return past() >= quitAt; });
        return std::string(good ? "runs" : "failed") + " after " + std::to_string(past());
    };
    SAME(run(8, [](uint64_t s) { return s < 5 ? 7 : 0; }), "runs after 8", "quit: the program needs a moment to end");
    SAME(run(91, [](uint64_t s) { return s < 80 || s >= 90 ? 0 : 7; }), "runs after 91", "quit after a late start");
    SAME(run(0, [](uint64_t) { return 0; }), "failed after 91", "quit, but it never ran well");
    SAME(run(20, [](uint64_t s) { return s < 4 ? 7 : 0; }), "failed after 91", "quit after a long time without an answer");
    SAME(run(20, [](uint64_t s) { return s < 5 ? 7 : s < 20 ? updater::kBadAnswer : 0; }), "failed after 91", "quit after a way in closed again");
    SAME(run(20, [](uint64_t s) { return s < 20 ? updater::kBadAnswer : 0; }), "failed after 91", "quit before a way in was open");
    SAME(run(5, [](uint64_t s) { return s < 5 ? 7 : updater::kLostLogin; }), "failed after 5", "quit, but the login is gone");
    // A fault before the quit counts, also if the last answer was good again.
    SAME(run(9, [](uint64_t s) { return s == 4 ? updater::kBadAnswer : s < 9 ? 7 : 0; }), "failed after 91", "quit after one bad answer");
    SAME(run(9, [](uint64_t s) { return s == 4 ? 0 : s < 9 ? 7 : 0; }), "failed after 91", "quit after a break");
    SAME(run(9, [](uint64_t s) { return s < 4 ? updater::kBadAnswer : s < 9 ? 7 : 0; }), "runs after 9", "quit after a slow start");
    SAME(run(5, [](uint64_t s) { return s < 5 ? 7 : updater::kEnded; }), "failed after 5", "it crashed: no more waiting");
}

// Answers like the host, on a free port of this computer. It also keeps its connections open as the host does,
// even if a question does not want that: so only a question with a new connection sees that it takes no new ones.
class PretendedHost {
public:
    std::atomic<int> port{0};

    explicit PretendedHost(int wanted = 0) {
        listener_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(static_cast<u_short>(wanted));
        inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
        int n = sizeof(address);
        CHECK(bind(listener_, reinterpret_cast<sockaddr*>(&address), n) == 0 && listen(listener_, 16) == 0 &&
              getsockname(listener_, reinterpret_cast<sockaddr*>(&address), &n) == 0);
        port = ntohs(address.sin_port);
        worker_ = std::thread([this] {
            for (;;) {
                const SOCKET fd = accept(listener_, nullptr, nullptr);
                if (fd == INVALID_SOCKET) return;
                std::lock_guard lock(mutex_);
                ++connections_;
                if (refuses_) {
                    closesocket(fd);
                    continue;
                }
                open_.push_back(fd);
                talks_.emplace_back([this, fd] {
                    while (answer(fd)) {}
                    shutdown(fd, SD_SEND);
                    std::lock_guard lock(mutex_);
                    std::erase(open_, fd);
                    closesocket(fd);
                });
            }
        });
    }
    ~PretendedHost() {
        ends_ = true;
        closesocket(listener_);
        worker_.join();
        {
            std::lock_guard lock(mutex_);
            for (const SOCKET fd : open_) {
                shutdown(fd, SD_BOTH);
                CancelIoEx(reinterpret_cast<HANDLE>(fd), nullptr);
            }
        }
        for (auto& talk : talks_) talk.join();
    }
    // Closes each new connection at once. Those that are open go on.
    void refuseNew(bool refuses) {
        std::lock_guard lock(mutex_);
        refuses_ = refuses;
    }
    // Hangs for so long, and then answers everything that has come in the meantime.
    void hang(DWORD ms) { hangsUntil_ = updater::awakeMs() + ms; }
    // Sends each answer in eight parts, with such a pause between them.
    void sendInParts(DWORD pauseMs) { pauseMs_ = pauseMs; }
    int connections() {
        std::lock_guard lock(mutex_);
        return connections_;
    }
    // `status` empty: the host takes the connection, but gives no answer.
    void say(const std::string& status) {
        std::lock_guard lock(mutex_);
        status_ = status;
        good_ = -1;
        keysSeen_ = 0;
    }
    // Breaks after so many answers.
    void sayOnly(int times, const std::string& status) {
        std::lock_guard lock(mutex_);
        status_ = status;
        good_ = times;
    }
    // How many requests brought the key since the last say().
    int keysSeen() {
        std::lock_guard lock(mutex_);
        return keysSeen_;
    }
    void allow(const std::string& key) {
        std::lock_guard lock(mutex_);
        key_ = key;
    }

private:
    // False if the connection is over.
    bool answer(SOCKET fd) {
        DWORD timeout = 30000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
        std::string request;
        char part[2048];
        while (request.find("\r\n\r\n") == std::string::npos) {
            const int n = recv(fd, part, sizeof(part), 0);
            if (n <= 0) return false;
            request.append(part, static_cast<size_t>(n));
        }
        while (!ends_ && updater::awakeMs() < hangsUntil_) Sleep(10);
        std::unique_lock lock(mutex_);
        if (request.find("X-TailRemote-Local: " + key_) != std::string::npos) ++keysSeen_;
        if (status_.empty() || good_ == 0) return false;
        if (good_ > 0) --good_;
        const bool allowed = request.starts_with("GET /api/status ") && request.find("X-TailRemote-Local: " + key_ + "\r\n") != std::string::npos;
        const std::string body = allowed ? status_ : R"({"error":"Private same-origin connection required"})";
        const std::string all = std::string("HTTP/1.1 ") + (allowed ? "200 OK" : "403 Forbidden") + "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
        lock.unlock();
        const size_t size = pauseMs_ ? all.size() / 8 + 1 : all.size();
        for (size_t at = 0; at < all.size() && !ends_; at += size) {
            if (at) Sleep(pauseMs_);
            const auto next = all.substr(at, size);
            if (send(fd, next.data(), static_cast<int>(next.size()), 0) <= 0) return false;
        }
        return true;
    }

    SOCKET listener_ = INVALID_SOCKET;
    std::thread worker_;
    std::mutex mutex_;
    std::string status_, key_;
    int good_ = -1, keysSeen_ = 0, connections_ = 0;
    bool refuses_ = false;
    std::vector<SOCKET> open_;
    std::vector<std::thread> talks_;
    std::atomic<bool> ends_{false};
    std::atomic<uint64_t> hangsUntil_{0};
    std::atomic<DWORD> pauseMs_{0};
};

std::string status(const std::string& version, const std::string& url, const std::string& direct, bool login = false) {
    return R"({"url":")" + url + R"(","update":{"current":")" + version + R"("},"direct":)" + direct + (login ? R"(,"login":true})" : "}");
}
const std::string kUrl = "https://computer.example.ts.net:7443", kOn = R"({"enabled":true,"port":17580})", kOff = R"({"enabled":false})",
                  kBroken = R"({"enabled":true,"error":"Could not bind Direct Network port 17580"})";

// Every account can start our program and take the port. So the account counts too.
void testOnlyTheRightAccountsMayBeTheHost() {
    const DWORD self = GetCurrentProcessId();
    const std::wstring system = L"S-1-5-18";
    CHECK(!updater::mayBeHost(0, L"") && !updater::mayBeHost(0, updater::accountOf(self)));
    CHECK(updater::mayBeHost(self, L"") && updater::mayBeHost(self, L"S-1-5-21-1-2-3-4"));
    // The task scheduler runs in another account than this test, on every Windows.
    SERVICE_STATUS_PROCESS state{};
    DWORD needed = 0;
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    SC_HANDLE service = manager ? OpenServiceW(manager, L"Schedule", SERVICE_QUERY_STATUS) : nullptr;
    const bool known = service && QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&state), sizeof(state), &needed);
    if (service) CloseServiceHandle(service);
    if (manager) CloseServiceHandle(manager);
    if (!known || !state.dwProcessId || updater::accountOf(state.dwProcessId) != system)
        return void(std::puts("SKIPPED: a process of another account"));
    CHECK(!updater::mayBeHost(state.dwProcessId, L""));
    CHECK(!updater::mayBeHost(state.dwProcessId, L"S-1-5-21-1-2-3-4"));
    CHECK(updater::mayBeHost(state.dwProcessId, system));
}

// This program belongs to a person, not to the system, so it learns nothing about the screen.
void testScreenUser() {
    CHECK(hasScreenUser() == !screenUserSid().empty());
    if (hasScreenUser()) return void(std::puts("SKIPPED: this test runs with the rights of the system"));
    CHECK(!startForScreenUser(L"C:\\Windows\\System32\\cmd.exe", L"/c exit", L"C:\\"));
}

void testProof() {
    TempFolder folder;
    const auto keyFile = folder.file(L"local.key"), wrongFile = folder.file(L"wrong.key");
    const std::string key = settings::generateLocalKey();
    CHECK(writeFile(keyFile, key) && writeFile(wrongFile, settings::generateLocalKey()));
    PretendedHost host;
    host.allow(key);

    host.say(status("2.5.1", kUrl, kOn));
    auto reply = updater::askHost(host.port, keyFile);
    CHECK(reply.reached && reply.answered && reply.tailscale && reply.direct);
    SAME(reply.version, "2.5.1", "version");
    host.say(status("2.5.1", "", kBroken));
    reply = updater::askHost(host.port, keyFile);
    CHECK(reply.answered && !reply.tailscale && !reply.direct);
    host.say(status("2.5.1", "", kOff));
    CHECK(!updater::askHost(host.port, keyFile).direct);
    CHECK(!updater::askHost(host.port, keyFile).login);
    host.say(status("2.5.1", "", kOff, true));
    CHECK(updater::askHost(host.port, keyFile).login);
    for (const auto& file : {wrongFile, folder.file(L"none.key")}) {
        reply = updater::askRunningHost({"", L"", {}, host.port, file});
        CHECK(reply.reached && !reply.answered && !reply.tailscale && !reply.direct);
    }
    host.say("");
    CHECK(!updater::askHost(host.port, keyFile).reached);

    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    updater::ProofQuestion question{"2.5.2", self, {true, true, "2.5.1", false, false}, host.port, keyFile};
    bool lost = false, bad = false;
    const auto good = [&](const std::string& answer, bool tailscale, bool direct) {
        host.say(answer);
        question.before.tailscale = tailscale;
        question.before.direct = direct;
        const DWORD process = updater::goodProcess(question);
        lost = process == updater::kLostLogin;
        bad = process == updater::kBadAnswer;
        CHECK(lost || bad || process == 0 || process == GetCurrentProcessId());
        return process != 0 && !lost && !bad;
    };
    SAME(good(status("2.5.2", kUrl, kOn), true, true), true, "both ways open again");
    SAME(good(status("2.5.2", "", kOff), false, false), true, "both ways were closed before");
    SAME(good(status("2.5.2", "", kOn), true, true), false, "Tailscale is missing");
    SAME(good(status("2.5.2", kUrl, kOff), true, true), false, "Direct Network is missing");
    SAME(good(status("2.5.2", kUrl, kBroken), true, true), false, "Direct Network has an error");
    SAME(bad, true, "Direct Network has an error: an answer, but a bad one");
    SAME(good(status("2.5.2", "", kOn), false, true), true, "Tailscale was closed before");
    SAME(good(status("2.5.2", kUrl, kBroken), true, false), true, "Direct Network was closed before");
    SAME(good(status("2.5.1", kUrl, kOn), true, true), false, "still the old version");
    SAME(bad, true, "still the old version: an answer, but a bad one");
    SAME(good("{}", false, false), false, "no version");
    SAME(good("[]", false, false), false, "no state");
    SAME(good("", false, false), false, "no answer");
    SAME(bad, true, "no answer, but it still has the port");

    question.before.login = true;
    SAME(good(status("2.5.2", kUrl, kOn), true, true), false, "the login is gone");
    SAME(lost, true, "the login is gone: no more waiting");
    good(status("2.5.2", "", kOff), true, true);
    SAME(lost, true, "the login is gone, and the ways in are not open yet");
    good(status("2.5.1", kUrl, kOn), true, true);
    SAME(lost, false, "not the new version");
    good("", true, true);
    SAME(lost, false, "no answer");
    SAME(good(status("2.5.2", kUrl, kOn, true), true, true), true, "the login is still on");
    question.before.login = false;
    SAME(good(status("2.5.2", kUrl, kOn, true), true, true), true, "somebody turned the login on");

    // The old host took the key, so the new one must take it too.
    question.keyFile = wrongFile;
    SAME(good(status("2.5.2", kUrl, kOn), false, false), false, "key refused");
    SAME(bad, true, "key refused: an answer, but a bad one");
    // It did not take the key. Then the program that listens counts.
    question.before.answered = false;
    SAME(good(status("2.5.2", kUrl, kOn), false, false), true, "nobody could ask before");
    SAME(good("", false, false), false, "listens, but gives no answer");
    question.program = folder.file(L"TailRemote.exe");
    SAME(good(status("2.5.2", kUrl, kOn), false, false), false, "another program listens");
    // It must not even see the key: with the key, a program of another account controls TailRemote.
    question.keyFile = keyFile;
    SAME(good(status("2.5.2", kUrl, kOn), false, false), false, "another program with the right answer");
    SAME(host.keysSeen(), 0, "another program: keys seen");
    question.program = self;
    SAME(good(status("2.5.2", kUrl, kOn), false, false), true, "the new host takes the key");
    SAME(host.keysSeen(), 1, "the new host: keys seen");
    SAME(good(status("2.5.1", kUrl, kOn), false, false), false, "the new host has another version");

    const updater::ProofTimes quick{600, 3000, 50};
    host.say(status("2.5.2", kUrl, kOn));
    const uint64_t start = updater::awakeMs();
    CHECK(updater::newVersionRuns(question, quick));
    CHECK(updater::awakeMs() - start >= 600 && updater::awakeMs() - start < 3000);
    host.sayOnly(3, status("2.5.2", kUrl, kOn));
    CHECK(!updater::newVersionRuns(question, quick));
    int closed = 0;
    {
        PretendedHost ended;
        closed = ended.port;
    }
    question.port = closed;
    CHECK(listeningProcess(closed) == 0 && !updater::askRunningHost(question).reached);
    SAME(updater::goodProcess(question), 0, "nothing listens: it can have been quit");
    CHECK(!updater::newVersionRuns(question, quick));
}

// Each question needs a connection of its own, and has 5 seconds for everything together.
void testAQuestionIsANewVisitWithOneLimit() {
    TempFolder folder;
    const auto keyFile = folder.file(L"local.key");
    const std::string key = settings::generateLocalKey();
    CHECK(writeFile(keyFile, key));
    {
        PretendedHost host;
        host.allow(key);
        host.say(status("2.5.2", kUrl, kOn));
        for (int i = 1; i <= 3; ++i) {
            CHECK(updater::askHost(host.port, keyFile).answered);
            SAME(host.connections(), i, "connections");
        }
        host.refuseNew(true);
        for (int i = 0; i < 3; ++i) SAME(updater::askHost(host.port, keyFile).reached, false, "it takes no new connection");
        host.refuseNew(false);
        CHECK(updater::askHost(host.port, keyFile).answered);
    }
    struct Case { DWORD hangsMs, pauseMs; bool good; const char* what; };
    for (const auto& [hangsMs, pauseMs, good, what] : {
             Case{4000, 0, true, "a slow answer"}, Case{0, 500, true, "an answer that takes 3.5 seconds to arrive"},
             Case{6000, 0, false, "an answer after 6 seconds"}, Case{0, 900, false, "an answer that takes 6.3 seconds to arrive"},
             Case{20000, 0, false, "no answer"}}) {
        PretendedHost host;
        host.allow(key);
        host.say(status("2.5.2", kUrl, kOn));
        host.sendInParts(pauseMs);
        host.hang(hangsMs);
        const uint64_t start = updater::awakeMs();
        const auto reply = updater::askHost(host.port, keyFile);
        const auto took = static_cast<int>(updater::awakeMs() - start);
        std::printf("%s: %d ms\n", what, took);
        SAME(reply.reached && reply.answered, good, what);
        SAME(good || took >= 4900, true, std::string(what) + ": it had its 5 seconds");
        SAME(took < 5700, true, std::string(what) + ": nobody waits longer, but it took " + std::to_string(took));
    }
    // Before the update, more patience: else the check would know nothing about a healthy host on a busy computer.
    PretendedHost slow;
    slow.allow(key);
    slow.say(status("2.5.1", kUrl, kOn, true));
    slow.sendInParts(900);
    const auto before = updater::askRunningHost({"", L"", {}, slow.port, keyFile});
    CHECK(before.answered && before.login && before.tailscale && before.direct);
}

HANDLE startSelf(const std::wstring& arguments) {
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring command = L"\"" + std::wstring(self) + L"\" " + arguments;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    CHECK(CreateProcessW(self, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi));
    if (pi.hThread) CloseHandle(pi.hThread);
    return pi.hProcess;
}

// A process of this program that waits until it is ended.
HANDLE waitingProcess() { return startSelf(L"--stay"); }

void end(HANDLE process, DWORD code) {
    CHECK(TerminateProcess(process, code) && WaitForSingleObject(process, 5000) == WAIT_OBJECT_0);
}

void testOnlyTheEndOfTheWatchedRunCounts() {
    SAME(updater::endCode(true, 0), updater::kQuitByPerson, "a person quits");
    SAME(updater::endCode(false, 0), 0, "an update, a sign-out or another program ends it");
    SAME(updater::endCode(true, 1), 1, "a person closes a host that has failed");
    CHECK(!updater::WatchedProgram().wasQuit());
    struct Case { DWORD host, service; bool quit; const char* what; };
    constexpr DWORD person = updater::kQuitByPerson, none = 0xFFFFFFFF;
    for (const auto& [hostCode, serviceCode, quit, what] : {
             Case{person, none, true, "a person quits it"}, Case{0, none, false, "it ends by itself"}, Case{1, none, false, "ended by force"},
             Case{0, person, true, "a person stops the service"}, Case{0, 0, false, "another program stops the service"},
             Case{STATUS_ACCESS_VIOLATION, person, false, "the host of the service crashed"},
             Case{person, 0, false, "the host cannot speak for the service"}}) {
        const HANDLE host = waitingProcess(), service = serviceCode == none ? nullptr : waitingProcess();
        updater::WatchedProgram program;
        program.see(GetProcessId(host), service ? GetProcessId(service) : 0, 1);
        CHECK(!program.wasQuit());
        end(host, hostCode);
        if (service) {
            SAME(program.wasQuit(), false, std::string(what) + ": the service still runs");
            end(service, serviceCode);
        }
        SAME(program.wasQuit(), quit, what);
        // After an end without an error, the next run shows the reason.
        const DWORD last = service ? serviceCode : hostCode;
        SAME(program.hasFailed(), !quit && !(hostCode == 0 && last == 0), std::string(what) + ": a fault");
        program.loseSight();
        CHECK(!program.wasQuit());
        CloseHandle(host);
        if (service) CloseHandle(service);
    }
    CHECK(serviceThatStarted(GetCurrentProcessId(), L"TailRemote", L"TailRemote.exe") == 0);
}

// Whatever comes later: a run that has ended badly is not forgotten.
void testNoRunMakesTheFaultOfAnotherOneGood() {
    constexpr DWORD person = updater::kQuitByPerson, crash = STATUS_ACCESS_VIOLATION, signOut = 0x40010004;
    enum Service { None, Same, Another };
    struct Case { DWORD code; Service before; DWORD serviceCode; Service after; DWORD session; bool fine; const char* what; };
    for (const auto& [code, before, serviceCode, after, session, fine, what] : {
             Case{person, None, 0, None, 1, true, "a person quit it and started it again"},
             Case{crash, None, 0, None, 1, false, "it crashed and was started again"},
             Case{0, None, 0, None, 1, false, "it ended by itself and was started again"},
             Case{1, None, 0, None, 1, false, "it was ended by force and started again"},
             Case{STILL_ACTIVE, None, 0, None, 1, false, "it hangs, and another one has the port"},
             Case{crash, Same, STILL_ACTIVE, Same, 1, false, "its host crashed, and the service started the next one"},
             Case{0, Same, STILL_ACTIVE, Same, 1, false, "its host ended by itself, and the service started the next one"},
             Case{0, Same, STILL_ACTIVE, Same, 2, true, "the service moved it to another session"},
             Case{signOut, Same, STILL_ACTIVE, Same, 2, true, "somebody signed out"},
             Case{crash, Same, STILL_ACTIVE, Same, 2, false, "it crashed when the session changed"},
             Case{0, Same, person, Another, 1, true, "a person stopped the service and started it again"},
             Case{0, Same, 0, Another, 1, false, "another program stopped the service and started it again"},
             Case{0, Same, crash, Another, 1, false, "the service crashed and was started again"},
             Case{0, None, 0, Another, 1, true, "Remote Unlock was turned on"},
             Case{crash, None, 0, Another, 1, false, "it crashed, and Remote Unlock was turned on"},
             Case{0, Same, 0, None, 1, true, "Remote Unlock was turned off"},
             Case{0, Same, crash, None, 1, false, "the service crashed, and Remote Unlock was turned off"}}) {
        const HANDLE first = waitingProcess(), second = waitingProcess();
        const HANDLE old = before == None ? nullptr : waitingProcess(), next = after == Another ? waitingProcess() : nullptr;
        const DWORD later = after == None ? 0 : GetProcessId(after == Same ? old : next);
        updater::WatchedProgram program;
        CHECK(program.see(GetProcessId(first), old ? GetProcessId(old) : 0, 1));
        CHECK(!program.see(GetProcessId(first), old ? GetProcessId(old) : 0, 1) && !program.hasFailed());
        if (code != STILL_ACTIVE) end(first, code);
        if (old && serviceCode != STILL_ACTIVE) end(old, serviceCode);
        CHECK(program.see(GetProcessId(second), later, session));
        SAME(program.hasFailed(), !fine, what);
        // Then a person quits the second one.
        end(second, later ? 0 : person);
        if (later) end(after == Same ? old : next, person);
        SAME(program.wasQuit(), fine, std::string(what) + ", and then a person quit it");
        SAME(program.hasFailed(), !fine, std::string(what) + ": still known at the end");
        for (const HANDLE process : {first, second, old, next}) {
            if (!process) continue;
            TerminateProcess(process, 1);
            CloseHandle(process);
        }
    }
    // The first one that listens began late, so one before it can have crashed before it listened.
    const HANDLE host = waitingProcess();
    updater::WatchedProgram late(updater::fileTimeNow() - 60 * 10000000ULL), inTime;
    late.see(GetProcessId(host), 0, 1);
    inTime.see(GetProcessId(host), 0, 1);
    // Nobody could look at this one, so nobody knows how it ended.
    updater::WatchedProgram blind;
    blind.see(0xFFFFFFF0, 0, 1); // no process has this number
    blind.see(GetProcessId(host), 0, 1);
    end(host, person);
    SAME(inTime.wasQuit(), true, "it began in time");
    SAME(late.wasQuit() || late.hasFailed(), false, "it began late: no quit, but it may go on");
    SAME(blind.wasQuit() || blind.hasFailed(), false, "one before it was not seen: no quit, but it may go on");
    CloseHandle(host);
}

// Runs this program in the place of a new version, and then perhaps a second time on the same port.
// Each letter of a plan is a part of its life: g three good answers, w half a second with a way in that is
// closed, r one that refuses the key, h one with the port but without an answer, n one without a new
// connection, and s 6 seconds in which it hangs. Then it ends with `code`.
struct PlannedRun { const char* plan; DWORD code; };
struct EndingHost {
    TempFolder folder;
    std::vector<HANDLE> processes;
    std::thread starter;
    int port = 0;

    explicit EndingHost(PlannedRun first, PlannedRun second = {}) {
        CHECK(writeFile(folder.file(L"local.key"), settings::generateLocalKey()));
        processes.push_back(start(first));
        for (int i = 0; i < 200 && port == 0; ++i) {
            Sleep(50);
            const auto text = fs::exists(folder.file(L"port")) ? readFile(folder.file(L"port")) : "";
            if (text.ends_with("\n")) port = std::atoi(text.c_str());
        }
        CHECK(port != 0);
        if (second.plan) starter = std::thread([this, second] {
            WaitForSingleObject(processes.front(), 20000);
            processes.push_back(start(second));
        });
    }
    ~EndingHost() {
        if (starter.joinable()) starter.join();
        for (const HANDLE process : processes) {
            TerminateProcess(process, 1);
            WaitForSingleObject(process, 5000);
            CloseHandle(process);
        }
    }
    HANDLE start(PlannedRun run) {
        return startSelf(L"--answer \"" + folder.path + L"\" " + std::to_wstring(port) + L" " + i18n::toWide(run.plan) + L" " + std::to_wstring(run.code));
    }
    static int run(const std::wstring& folder, int port, const char* plan, DWORD code) {
        PretendedHost host(port);
        const std::string key = readFile(fs::join(folder, L"local.key"));
        bool isKnown = port != 0;
        for (; *plan; ++plan) {
            host.allow(*plan == 'r' ? "another key" : key);
            host.refuseNew(*plan == 'n');
            if (*plan == 's') host.hang(6000);
            host.say(*plan == 'h' ? "" : status("2.5.2", *plan == 'w' ? "" : kUrl, kOn));
            if (!isKnown && !writeFile(fs::join(folder, L"port"), std::to_string(host.port) + "\n")) return 1;
            isKnown = true;
            if (*plan != 'g') Sleep(*plan == 's' ? 6000 : 500);
            else for (int i = 0; i < 1000 && host.keysSeen() < 3; ++i) Sleep(20);
        }
        Sleep(100); // the last answer is on its way
        TerminateProcess(GetCurrentProcess(), code);
        return 1;
    }
};

bool runs(const EndingHost& host, HANDLE started = nullptr, uint64_t limitMs = 6000) {
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    const updater::ProofQuestion question{"2.5.2", self, {true, true, "2.5.1", true, true}, host.port, host.folder.file(L"local.key"), L"", started};
    return updater::newVersionRuns(question, {3000, limitMs, 50});
}

// Nothing answers after the end. So without its own exit code, a quit by a person looks like a crash.
void testANewVersionThatAPersonQuitsStays() {
    for (const DWORD code : {updater::kQuitByPerson, DWORD{0}, DWORD{1}, DWORD{STATUS_ACCESS_VIOLATION}}) {
        EndingHost host({"g", code});
        SAME(runs(host), code == updater::kQuitByPerson, "ended with code " + std::to_string(code));
        SAME(WaitForSingleObject(host.processes.front(), 0), WAIT_OBJECT_0, "it has ended");
    }
}

void testAFaultBeforeAQuitIsNotForgotten() {
    constexpr DWORD person = updater::kQuitByPerson;
    const std::vector<std::pair<const char*, bool>> plans = {{"wg", true}, {"rg", true}, {"hg", true}, {"gr", false}, {"gh", false}, {"grg", false}, {"ghg", false}, {"gwg", false},
                                                                {"ng", true}, {"gn", false}, {"gng", false}, {"sg", true}, {"gsg", false}};
    for (const auto& [plan, stays] : plans)
        SAME(runs(EndingHost({plan, person}), nullptr, std::strchr(plan, 's') ? 12000 : 6000), stays, std::string("a person quits it after ") + plan);
    constexpr const char* kLong = "gggggggggggggggggggggggggggggggggggggggggggggggggg"; // longer than the check
    for (const DWORD code : {DWORD{0}, DWORD{1}, DWORD{STATUS_ACCESS_VIOLATION}}) {
        const std::string first = "ended with code " + std::to_string(code) + ", started again, ";
        SAME(runs(EndingHost({"g", code}, {"g", person})), false, first + "and a person quits it");
        SAME(runs(EndingHost({"g", code}, {"r", person})), false, first + "never good again, and a person quits it");
        SAME(runs(EndingHost({"g", code}, {kLong, 0})), false, first + "and it runs on");
        SAME(runs(EndingHost({"h", code}, {"g", person})), false, first + "before its first answer, and a person quits it");
    }
    SAME(runs(EndingHost({"g", person}, {kLong, 0})), true, "a person quits it and starts it again");
}

// A short silence is no fault, but the new version must then run well for the whole time again.
void testASilenceStartsTheTimeAgain() {
    const std::string good(80, 'g');
    struct Case { std::string plan; uint64_t silentMs; const char* what; };
    for (const auto& [plan, silentMs, what] : {
             Case{"gnnnn" + good, 2000, "it took no new connection for 2 seconds"}, Case{"gs" + good, 6000, "it hung for 6 seconds"}}) {
        const EndingHost host({plan.c_str(), 0});
        const uint64_t start = updater::awakeMs();
        SAME(runs(host, nullptr, 20000), true, what);
        const auto took = static_cast<int>(updater::awakeMs() - start);
        SAME(took >= static_cast<int>(silentMs + 3000), true, std::string(what) + ", and the check ended after " + std::to_string(took) + " ms");
    }
    const std::string never = "g" + std::string(40, 'n');
    SAME(runs(EndingHost({never.c_str(), 0})), false, "after three answers, it never took a new connection");
}

// The program that the update started ends before it listens. Then another one runs well.
void testAnEndBeforeTheFirstAnswerCounts() {
    constexpr DWORD person = updater::kQuitByPerson;
    constexpr const char* kLong = "gggggggggggggggggggggggggggggggggggggggggggggggggg"; // longer than the check
    struct Case { DWORD code; bool endsLater, stays; const char* what; };
    for (const auto& [code, endsLater, stays, what] : {
             Case{STATUS_ACCESS_VIOLATION, false, false, "it crashed"}, Case{1, false, false, "it was ended by force"},
             Case{STATUS_DLL_NOT_FOUND, false, false, "a file of it is missing"}, Case{0, false, false, "it ended by itself"},
             Case{0, true, true, "another one ran already, so it ended"}, Case{person, false, true, "a person quit it"},
             Case{updater::kEndOfSession, false, true, "its session ended"}}) {
        for (const bool quit : {false, true}) {
            const HANDLE first = waitingProcess();
            if (!endsLater) end(first, code);
            const EndingHost next({quit ? "g" : kLong, quit ? person : 0});
            if (endsLater) end(first, code);
            SAME(runs(next, first), stays, std::string(what) + (quit ? ", the next one ran well, and a person quit it" : ", and the next one runs on"));
            CloseHandle(first);
        }
    }
    // A slow computer: the program begins and listens long after the start.
    for (const bool isService : {false, true}) {
        const HANDLE host = waitingProcess(), service = isService ? waitingProcess() : nullptr;
        const DWORD serviceId = isService ? GetProcessId(service) : 0;
        updater::WatchedProgram late(updater::fileTimeNow() - 60 * 10000000ULL);
        CHECK(!late.hasFirst());
        late.watchFirst(isService ? serviceId : GetProcessId(host), isService);
        CHECK(late.hasFirst() && !late.hasFailed() && late.see(GetProcessId(host), serviceId, 1));
        end(host, isService ? 0 : person);
        if (service) end(service, person);
        SAME(late.wasQuit() && !late.hasFailed(), true, isService ? "a late service, and a person stopped it" : "a late program, and a person quit it");
        CloseHandle(host);
        if (service) CloseHandle(service);
    }
    // The service itself ends before a host of it listens. After it there is another service, or none.
    struct ServiceCase { DWORD code; bool nextIsService, fine; const char* what; };
    for (const auto& [code, nextIsService, fine, what] : {
             ServiceCase{STATUS_ACCESS_VIOLATION, true, false, "the service crashed"},
             ServiceCase{0, true, false, "another program stopped the service, and it was started again"},
             ServiceCase{0, false, true, "Remote Unlock was turned off"}}) {
        const HANDLE first = waitingProcess();
        updater::WatchedProgram program;
        program.watchFirst(GetProcessId(first), true);
        CHECK(!program.hasFailed());
        end(first, code);
        const HANDLE host = waitingProcess(), service = nextIsService ? waitingProcess() : nullptr;
        program.see(GetProcessId(host), service ? GetProcessId(service) : 0, 1);
        SAME(program.hasFailed(), !fine, what);
        end(host, 1);
        if (service) end(service, 1);
        for (const HANDLE process : {first, host, service}) if (process) CloseHandle(process);
    }
}

// The service starts the next host by itself, so only its mark shows a host that never listened. This program
// takes the part of the service, with a registry in a file of its own.
void testTheServiceTellsTheCheckOfAFault() {
    const HANDLE host = waitingProcess(), other = waitingProcess();
    struct Case { bool hasCode; DWORD code; bool fault; const char* what; };
    for (const auto& [hasCode, code, fault, what] : {
             Case{true, STATUS_ACCESS_VIOLATION, true, "a host crashed"}, Case{true, 0, true, "a host ended by itself"},
             Case{false, 0, true, "nobody knows how a host ended"}, Case{true, updater::kEndOfSession, false, "somebody signed out"},
             Case{true, 0xC0000142, false, "Windows did not load a host"}, Case{true, 0xC000026B, false, "Windows did not load a host at a sign-out"}}) {
        const TempFolder folder;
        HKEY own = nullptr;
        CHECK(RegLoadAppKeyW(folder.file(L"registry").c_str(), &own, KEY_ALL_ACCESS, 0, 0) == ERROR_SUCCESS);
        if (!own) continue;
        {
            const uint64_t now = updater::fileTimeNow();
            updater::WatchedProgram early(now, own), seen(now, own), another(now, own);
            early.watchFirst(GetCurrentProcessId(), true);
            seen.see(GetProcessId(host), GetCurrentProcessId(), 1);
            another.see(GetProcessId(host), GetProcessId(other), 1);
            SAME(serviceWithHostFault(own), 0, "no mark");
            CHECK(!early.hasFailed() && !seen.hasFailed() && !another.hasFailed());
            markHostFault(hasCode, code, own);
            SAME(serviceWithHostFault(own), fault ? updater::lifeOf(GetCurrentProcess()).began : 0, "the mark names the service");
            SAME(early.hasFailed(), fault, std::string(what) + ", and none has listened yet");
            SAME(seen.hasFailed(), fault, std::string(what) + ", and the next one listens");
            SAME(another.hasFailed(), false, std::string(what) + ", but of a service from before the update");
        }
        RegCloseKey(own);
    }
    for (const HANDLE process : {host, other}) {
        end(process, 1);
        CloseHandle(process);
    }
}

// How an update gets hold of the program that it starts itself, or that the setup of the person starts for it.
void testTheStartedProgramIsKnown() {
    const TempFolder folder;
    const DWORD self = GetCurrentProcessId();
    wchar_t path[MAX_PATH]{};
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    SAME(updater::programStartedBy(self, path, 100) == nullptr, true, "nothing is started yet");
    HANDLE started = nullptr;
    CHECK(startForThisUser(path, L"--stay", folder.path, &started) && started);
    const HANDLE found = updater::programStartedBy(self, path, 5000);
    SAME(GetProcessId(found), GetProcessId(started), "the setup has started it");
    SAME(updater::programStartedBy(self, folder.file(L"TailRemote.exe"), 100) == nullptr, true, "another program");
    SAME(updater::programStartedBy(GetProcessId(started), path, 100) == nullptr, true, "started by another process");
    end(started, STATUS_ACCESS_VIOLATION);
    DWORD code = 0;
    CHECK(GetExitCodeProcess(found, &code));
    SAME(code, STATUS_ACCESS_VIOLATION, "its end can be read");
    CloseHandle(found);
    CloseHandle(started);
}

// The part of the service that starts its hosts, with programs of this test as hosts.
void testTheServiceRemembersEachFaultOfItsHosts() {
    enum End { Stays, Hangs, Crashes, EndsByItself, NewSession, HangsInNewSession };
    struct Case { std::vector<End> hosts; bool person, quit; const char* what; };
    for (const auto& one : {
             Case{{Stays}, true, true, "a person stops the service"},
             Case{{Stays}, false, false, "another program stops the service"},
             Case{{Hangs}, true, false, "the host hangs when a person stops the service"},
             Case{{Crashes, Stays}, true, false, "a host crashed before a person stops the service"},
             Case{{EndsByItself, Stays}, true, false, "a host ended by itself before a person stops the service"},
             Case{{Crashes, NewSession, Stays}, true, false, "a host crashed long before"},
             Case{{NewSession, Stays}, true, true, "the screen changed to another session"},
             Case{{HangsInNewSession, Stays}, true, false, "a host hung when the session changed"}}) {
        const std::wstring name = L"Local\\TailRemote-test-stop-" + std::to_wstring(GetCurrentProcessId());
        const HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, nullptr), changed = CreateEventW(nullptr, FALSE, FALSE, nullptr),
                     stopHost = CreateEventW(nullptr, TRUE, FALSE, name.c_str()), byPerson = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        std::vector<HANDLE> hosts;
        std::atomic<size_t> started{0};
        std::atomic<DWORD> session{1};
        std::atomic<int> logged{0};
        bool quit = false;
        std::thread service([&] {
            quit = keepHost({stop, changed, stopHost, nullptr, byPerson, [&] { return session.load(); },
                             [&](DWORD) {
                                 const End how = one.hosts[std::min(hosts.size(), one.hosts.size() - 1)];
                                 const HANDLE host = how == Hangs || how == HangsInNewSession ? waitingProcess() : startSelf(L"--until " + name);
                                 HANDLE copy = nullptr;
                                 DuplicateHandle(GetCurrentProcess(), host, GetCurrentProcess(), &copy, 0, FALSE, DUPLICATE_SAME_ACCESS);
                                 hosts.push_back(copy);
                                 ++started;
                                 return host;
                             },
                             [&](DWORD, DWORD, bool, DWORD, DWORD) { ++logged; }});
        });
        int faults = 0;
        for (size_t i = 0; i < one.hosts.size(); ++i) {
            for (int n = 0; n < 400 && started <= i; ++n) Sleep(50);
            Sleep(300); // it waits for its event now
            const End how = one.hosts[i];
            if (started <= i) CHECK(!"the next host did not start");
            else if (how == NewSession || how == HangsInNewSession) ++session;
            else if (how == Crashes || how == EndsByItself) end(hosts[i], how == Crashes ? STATUS_ACCESS_VIOLATION : 0), ++faults;
        }
        if (one.person) SetEvent(byPerson);
        SetEvent(stop);
        service.join();
        SAME(quit, one.quit, one.what);
        SAME(logged.load(), faults, std::string(one.what) + ": ends in the log");
        for (const HANDLE host : hosts) {
            SAME(WaitForSingleObject(host, 0), WAIT_OBJECT_0, std::string(one.what) + ": no host is left");
            TerminateProcess(host, 1);
            CloseHandle(host);
        }
        for (const HANDLE event : {stop, changed, stopHost, byPerson}) CloseHandle(event);
    }
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 6 && std::strcmp(argv[1], "--answer") == 0) {
        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 2;
        return EndingHost::run(i18n::toWide(argv[2]), std::atoi(argv[3]), argv[4], std::strtoul(argv[5], nullptr, 10));
    }
    if (argc == 3 && std::strcmp(argv[1], "--until") == 0) {
        const HANDLE event = OpenEventW(SYNCHRONIZE, FALSE, i18n::toWide(argv[2]).c_str());
        return event && WaitForSingleObject(event, 60000) == WAIT_OBJECT_0 ? 0 : 1;
    }
    // One test runs this program in the place of TailRemote.
    if (argc == 2 && std::strcmp(argv[1], "--stay") == 0) {
        Sleep(60000);
        return 0;
    }
    const OwnSettings ownSettings;
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 2;
    testPrepare();
    testFailedPrepare();
    testClosedFile();
    testReadOnlyFile();
    testStops();
    testExchange();
    testTwoAtOnce();
    testBusyLeftOver();
    testNewProgramThatStays();
    testNotAllBack();
    testPortableHelperSaysWhy();
    testFirstInstall();
    testProtection();
    testNobodyElseOpensTheCopies(false);
    testNobodyElseOpensTheCopies(true);
    testSteadyTime();
    testTimeOfAQuit();
    testOnlyTheRightAccountsMayBeTheHost();
    testScreenUser();
    testProof();
    testAQuestionIsANewVisitWithOneLimit();
    testOnlyTheEndOfTheWatchedRunCounts();
    testNoRunMakesTheFaultOfAnotherOneGood();
    testANewVersionThatAPersonQuitsStays();
    testAFaultBeforeAQuitIsNotForgotten();
    testASilenceStartsTheTimeAgain();
    testAnEndBeforeTheFirstAnswerCounts();
    testTheServiceTellsTheCheckOfAFault();
    testTheStartedProgramIsKnown();
    testTheServiceRemembersEachFaultOfItsHosts();
    WSACleanup();
    return finishTests("test_update_rollback");
}
