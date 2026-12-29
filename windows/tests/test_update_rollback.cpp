// The way back after an update that fails: the exchange of the files in a temporary folder, and the proof
// that the new version runs, with a small server of this program in the place of the host.
#include "login_test.h"
#include "own_settings.h"
#include "ProcessOwner.h"
#include "ProtectedFs.h"
#include "ScreenUser.h"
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

// Answers like the host, on a free port of this computer.
class PretendedHost {
public:
    std::atomic<int> port{0};

    PretendedHost() {
        listener_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
        int n = sizeof(address);
        CHECK(bind(listener_, reinterpret_cast<sockaddr*>(&address), n) == 0 && listen(listener_, 16) == 0 &&
              getsockname(listener_, reinterpret_cast<sockaddr*>(&address), &n) == 0);
        port = ntohs(address.sin_port);
        worker_ = std::thread([this] {
            for (;;) {
                const SOCKET fd = accept(listener_, nullptr, nullptr);
                if (fd == INVALID_SOCKET) return;
                answer(fd);
                shutdown(fd, SD_SEND);
                closesocket(fd);
            }
        });
    }
    ~PretendedHost() {
        closesocket(listener_);
        worker_.join();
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
    void answer(SOCKET fd) {
        DWORD timeout = 3000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
        std::string request;
        char part[2048];
        while (request.find("\r\n\r\n") == std::string::npos) {
            const int n = recv(fd, part, sizeof(part), 0);
            if (n <= 0) return;
            request.append(part, static_cast<size_t>(n));
        }
        std::lock_guard lock(mutex_);
        if (request.find("X-TailRemote-Local: " + key_) != std::string::npos) ++keysSeen_;
        if (status_.empty() || good_ == 0) return;
        if (good_ > 0) --good_;
        const bool allowed = request.starts_with("GET /api/status ") && request.find("X-TailRemote-Local: " + key_ + "\r\n") != std::string::npos;
        const std::string body = allowed ? status_ : R"({"error":"Private same-origin connection required"})";
        const std::string all = std::string("HTTP/1.1 ") + (allowed ? "200 OK" : "403 Forbidden") + "\r\nConnection: close\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
        send(fd, all.data(), static_cast<int>(all.size()), 0);
    }

    SOCKET listener_ = INVALID_SOCKET;
    std::thread worker_;
    std::mutex mutex_;
    std::string status_, key_;
    int good_ = -1, keysSeen_ = 0;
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
    bool lost = false;
    const auto good = [&](const std::string& answer, bool tailscale, bool direct) {
        host.say(answer);
        question.before.tailscale = tailscale;
        question.before.direct = direct;
        const DWORD process = updater::goodProcess(question);
        lost = process == updater::kLostLogin;
        CHECK(lost || process == 0 || process == GetCurrentProcessId());
        return process != 0 && !lost;
    };
    SAME(good(status("2.5.2", kUrl, kOn), true, true), true, "both ways open again");
    SAME(good(status("2.5.2", "", kOff), false, false), true, "both ways were closed before");
    SAME(good(status("2.5.2", "", kOn), true, true), false, "Tailscale is missing");
    SAME(good(status("2.5.2", kUrl, kOff), true, true), false, "Direct Network is missing");
    SAME(good(status("2.5.2", kUrl, kBroken), true, true), false, "Direct Network has an error");
    SAME(good(status("2.5.2", "", kOn), false, true), true, "Tailscale was closed before");
    SAME(good(status("2.5.2", kUrl, kBroken), true, false), true, "Direct Network was closed before");
    SAME(good(status("2.5.1", kUrl, kOn), true, true), false, "still the old version");
    SAME(good("{}", false, false), false, "no version");
    SAME(good("[]", false, false), false, "no state");
    SAME(good("", false, false), false, "no answer");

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
    CHECK(!updater::newVersionRuns(question, quick));
}

} // namespace

int main(int argc, char** argv) {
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
    testOnlyTheRightAccountsMayBeTheHost();
    testScreenUser();
    testProof();
    WSACleanup();
    return finishTests("test_update_rollback");
}
