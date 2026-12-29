// The folder that the setup unpacks into. test_setup_folder.py starts this program in two ways:
//   --rules   checks the functions that make the folder
//   else      it stands in for TailRemote.exe in a small setup file, and writes down what it found: where
//             the setup put its files, and who may do what there
#include "login_test.h"
#include "ProtectedFs.h"
#include "../installer/SetupFolder.h"

namespace {

std::string narrow(const std::wstring& text) {
    std::string out(static_cast<size_t>(WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr)), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), static_cast<int>(out.size()), nullptr, nullptr);
    return out;
}

// The whole list of rights, as text.
std::wstring rights(const std::wstring& path) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    LPWSTR all = nullptr;
    std::wstring out;
    if (GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, nullptr, nullptr, &sd) == ERROR_SUCCESS &&
        ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &all, nullptr)) {
        out = all;
        LocalFree(all);
    }
    if (sd) LocalFree(sd);
    return out;
}

bool writeText(const std::wstring& path, const std::string& text) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    DWORD n = 0;
    const bool ok = f != INVALID_HANDLE_VALUE && WriteFile(f, text.data(), static_cast<DWORD>(text.size()), &n, nullptr);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    return ok;
}

struct Made {
    wchar_t path[TR_SETUP_FOLDER_CHARS]{};
    HANDLE folder = INVALID_HANDLE_VALUE;
    DWORD error = 0;

    Made() : folder(TrCreateSetupFolder(path)) { note(); }
    Made(const std::wstring& parent, uint64_t number) : folder(TrMakeSetupFolder(parent.c_str(), number, 0, path)) { note(); }
    ~Made() {
        if (folder == INVALID_HANDLE_VALUE) return;
        CloseHandle(folder);
        CHECK(fs::removeAll(path)); // the end of the setup
    }
    Made(const Made&) = delete;
    Made& operator=(const Made&) = delete;

private:
    void note() { error = folder == INVALID_HANDLE_VALUE ? GetLastError() : 0; }
};

void testSameRulesAsTheUpdater() {
    const auto like = fs::createProtectedStagingDir(L"TailRemoteTest", false);
    CHECK(!like.empty());
    const Made first, second;
    SAME(first.error, 0, "first folder");
    SAME(second.error, 0, "second folder");
    CHECK(std::wstring(first.path) != second.path);
    SAME(narrow(rights(first.path)), narrow(rights(like)), "rights");
    SAME(narrow(fs::canonicalPath(fs::parentPath(first.path))), narrow(fs::canonicalPath(fs::parentPath(like))), "place");
    CHECK(fs::removeAll(like));
}

// The folder above can belong to somebody else, who may change everything in it.
void testNobodyExchangesIt() {
    TempFolder top;
    const Made made(top.path, 1);
    SAME(made.error, 0, "folder");
    CHECK(fs::filename(made.path) == L"TailRemote-setup-1");
    const auto who = fs::buildProtectedStagingSddl(false, fs::currentUserSidString()), found = rights(made.path);
    CHECK(found.starts_with(L"D:P"));
    SAME(narrow(found.substr(found.find(L'('))), narrow(who.substr(who.find(L'('))), "rights without administrator rights");
    CHECK(!RemoveDirectoryW(made.path));
    SAME(GetLastError(), ERROR_SHARING_VIOLATION, "deleted while open");
    CHECK(!MoveFileW(made.path, top.file(L"away").c_str()));
    SAME(GetLastError(), ERROR_SHARING_VIOLATION, "moved while open");
    CHECK(writeText(fs::join(made.path, L"file.txt"), "x")); // the setup itself can use it
}

void testNothingThatIsThereIsUsed() {
    TempFolder top;
    const auto other = top.file(L"other"), folder = top.file(L"TailRemote-setup-2"), file = top.file(L"TailRemote-setup-3"),
               link = top.file(L"TailRemote-setup-4"), broken = top.file(L"TailRemote-setup-5");
    CHECK(CreateDirectoryW(other.c_str(), nullptr) && CreateDirectoryW(folder.c_str(), nullptr) && writeText(file, "x"));
    CHECK(_wsystem((L"mklink /J \"" + link + L"\" \"" + other + L"\" >nul").c_str()) == 0);
    CHECK(_wsystem((L"mklink /J \"" + broken + L"\" \"" + top.file(L"nothing") + L"\" >nul").c_str()) == 0);
    const auto before = rights(other);
    for (uint64_t number = 2; number <= 5; ++number) {
        const Made made(top.path, number);
        SAME(made.error, ERROR_ALREADY_EXISTS, "taken name " + std::to_string(number));
    }
    CHECK(rights(other) == before);
    CHECK(fs::exists(folder) && fs::exists(file) && fs::isReparsePoint(link) && fs::isReparsePoint(broken));
    CHECK(!fs::exists(top.file(L"nothing")));
}

// Somebody can change a link later. So the path must not lead through it.
void testLinkOnTheWay() {
    TempFolder top;
    const auto real = top.file(L"real"), link = top.file(L"link");
    CHECK(CreateDirectoryW(real.c_str(), nullptr));
    CHECK(_wsystem((L"mklink /J \"" + link + L"\" \"" + real + L"\" >nul").c_str()) == 0);
    const Made made(link, 6);
    SAME(made.error, 0, "behind a link");
    SAME(narrow(fs::parentPath(made.path)), narrow(fs::canonicalPath(real)), "path without the link");
    CHECK(fs::removePath(link));
}

void testNoRoom() {
    SAME(Made(L"", 7).error, ERROR_BUFFER_OVERFLOW, "no parent");
    SAME(Made(L"C:\\" + std::wstring(TR_SETUP_FOLDER_CHARS, L'x'), 7).error, ERROR_BUFFER_OVERFLOW, "long parent");
    SAME(Made(L"C:\\TailRemote-no-such-folder", 7).error, ERROR_PATH_NOT_FOUND, "missing parent");
}

int writeReport(int argc, wchar_t** argv, const wchar_t* reportPath) {
    std::wstring payload, report;
    for (int i = 1; i < argc; ++i) {
        if (std::wstring_view(argv[i]) == L"--payload-dir" && i + 1 < argc) payload = argv[i + 1];
        report += L"argument=" + std::wstring(argv[i]) + L"\n";
    }
    const auto folder = fs::parentPath(payload); // the packed files are in a folder TailRemote
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    report += L"folder=" + folder + L"\nrights=" + rights(folder) + L"\nprogram=" + rights(self) + L"\nuser=" + fs::currentUserSidString() +
              L"\nelevated=" + (fs::isCurrentProcessElevated() ? L"1" : L"0") + L"\n";
    return writeText(reportPath, narrow(report)) ? 7 : 3; // the setup gives the 7 to its caller
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc == 2 && std::wstring_view(argv[1]) == L"--rules") {
        testSameRulesAsTheUpdater();
        testNobodyExchangesIt();
        testNothingThatIsThereIsUsed();
        testLinkOnTheWay();
        testNoRoom();
        return finishTests("test_setup_folder");
    }
    wchar_t reportPath[MAX_PATH]{};
    return GetEnvironmentVariableW(L"SETUP_FOLDER_REPORT", reportPath, MAX_PATH) ? writeReport(argc, argv, reportPath) : 2;
}
