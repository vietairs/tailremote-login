// What this program takes for an update: its own version, the order of versions, and the signed list.
// A small web server on this computer hands out the lists and a pretended installer: this program itself.
#include "login_test.h"
#include "HttpClient.h"
#include "I18n.h"
#include "ProtectedFs.h"
#include "SetupError.h"
#include "update_vectors.h"
#include "updater/Updater.h"
#include <aclapi.h>
#include <bcrypt.h>
#include <cstdlib>
#include <mutex>
#include <tuple>

namespace {

const std::string kFiles = "http://127.0.0.1:8917/"; // where the addresses in the ready lists begin
const std::string kReleases = "https://github.com/vietairs/tailremote-login/releases/download/";
const std::string kPackage = "http://127.0.0.1:8917/v9.9.9/TailRemote-9.9.9-windows-x64-selfsigned.zip";
const std::string kSha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const std::string kNotSigned = "The update list is not signed for this version of TailRemote.";
const std::string kForeignFile = "The update list names a file outside our releases.";
const std::string kInvalid = "Invalid update manifest";
const std::string kTooSlow = "Download took too long";

// Answers every request with the same text and remembers which paths were asked for.
class ListServer {
public:
    std::string body;
    std::atomic<int> pauseMs{0}; // before each byte of the body

    bool start() {
        listener_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        BOOL alone = TRUE;
        setsockopt(listener_, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&alone), sizeof(alone));
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(8917);
        inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);
        if (bind(listener_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 || listen(listener_, 16) != 0) return false;
        worker_ = std::thread([this] {
            for (;;) {
                const SOCKET fd = accept(listener_, nullptr, nullptr);
                if (fd == INVALID_SOCKET) return;
                answer(fd);
                shutdown(fd, SD_SEND);
                closesocket(fd);
            }
        });
        return true;
    }
    ~ListServer() {
        closesocket(listener_);
        if (worker_.joinable()) worker_.join();
    }
    // The paths since the last call, each with a blank after it.
    std::string takePaths() {
        std::lock_guard lock(mutex_);
        return std::exchange(paths_, {});
    }

private:
    void answer(SOCKET fd) {
        DWORD timeout = 10000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
        std::string request;
        char part[2048];
        while (request.find("\r\n\r\n") == std::string::npos) {
            const int n = recv(fd, part, sizeof(part), 0);
            if (n <= 0) return;
            request.append(part, static_cast<size_t>(n));
        }
        const size_t from = request.find(' ') + 1;
        {
            std::lock_guard lock(mutex_);
            paths_ += request.substr(from, request.find(' ', from) - from) + " ";
        }
        const BOOL now = TRUE;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&now), sizeof(now));
        const std::string all = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
        const size_t head = all.size() - body.size();
        for (size_t sent = 0; sent < all.size();) {
            size_t count = all.size() - sent;
            if (pauseMs) count = sent < head ? head - sent : 1;
            if (pauseMs && sent >= head) Sleep(pauseMs);
            const int n = send(fd, all.data() + sent, static_cast<int>(count), 0);
            if (n <= 0) return;
            sent += static_cast<size_t>(n);
        }
    }

    SOCKET listener_ = INVALID_SOCKET;
    std::thread worker_;
    std::mutex mutex_;
    std::string paths_;
};

// A key that lives only while this program runs, for the lists that the shared test data does not have.
class ThrowawayKey {
public:
    ThrowawayKey() {
        BCryptOpenAlgorithmProvider(&algorithm_, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0);
        BCryptGenerateKeyPair(algorithm_, &key_, 256, 0);
        BCryptFinalizeKeyPair(key_, 0);
        uint8_t blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64]{};
        ULONG n = 0;
        CHECK(BCryptExportKey(key_, nullptr, BCRYPT_ECCPUBLIC_BLOB, blob, sizeof(blob), &n, 0) == 0 && n == sizeof(blob));
        public_ = "3059301306072a8648ce3d020106082a8648ce3d03010703420004" + hex(blob + sizeof(BCRYPT_ECCKEY_BLOB), 64);
    }
    ~ThrowawayKey() {
        BCryptDestroyKey(key_);
        BCryptCloseAlgorithmProvider(algorithm_, 0);
    }
    ThrowawayKey(const ThrowawayKey&) = delete;
    ThrowawayKey& operator=(const ThrowawayKey&) = delete;

    const std::string& publicKey() const { return public_; }
    std::string sign(const std::string& list) const {
        uint8_t hash[32]{}, raw[64]{};
        ULONG n = 0;
        login_sha256(list.data(), list.size(), hash);
        CHECK(BCryptSignHash(key_, nullptr, hash, sizeof(hash), raw, sizeof(raw), &n, 0) == 0 && n == sizeof(raw));
        Bytes der = {0x30, 0};
        for (const auto* number : {raw, raw + 32}) {
            size_t skip = 0;
            while (skip < 31 && number[skip] == 0) ++skip;
            const bool zero = number[skip] & 0x80;
            der.insert(der.end(), {2, static_cast<uint8_t>(32 - skip + zero)});
            if (zero) der.push_back(0);
            der.insert(der.end(), number + skip, number + 32);
        }
        der[1] = static_cast<uint8_t>(der.size() - 2);
        return "tailremote-update-1 " + hex(der.data(), der.size()) + "\n" + list;
    }

private:
    static std::string hex(const uint8_t* bytes, size_t n) {
        std::string out;
        for (size_t i = 0; i < n; ++i) {
            out += "0123456789abcdef"[bytes[i] >> 4];
            out += "0123456789abcdef"[bytes[i] & 15];
        }
        return out;
    }

    BCRYPT_ALG_HANDLE algorithm_ = nullptr;
    BCRYPT_KEY_HANDLE key_ = nullptr;
    std::string public_;
};

updater::CheckResult check(ListServer& server, const std::string& file, const char* const* keys,
                           const std::string& files = kFiles, const std::string& skipped = {}) {
    server.body = file;
    return updater::checkForUpdates("en", skipped.empty(), skipped, L"http://127.0.0.1:8917/update-list.txt", keys, files.c_str());
}

void expectOffer(ListServer& server, const updater::CheckResult& res, const std::string& version, const std::string& what) {
    SAME(res.ok, true, what + ": ok");
    SAME(res.error, "", what + ": error");
    SAME(res.updateAvailable, true, what + ": offered");
    SAME(res.info.version, version, what + ": version");
    SAME(res.info.urls.size(), 1, what + ": number of addresses");
    SAME(res.info.urls.empty() ? "" : res.info.urls[0], kPackage, what + ": address");
    SAME(res.info.sha256, kSha, what + ": SHA-256");
    SAME(server.takePaths(), "/update-list.txt ", what + ": requests");
}

// `error` is empty when the list is good but brings nothing new.
void expectNothing(ListServer& server, const updater::CheckResult& res, const std::string& error, const std::string& what) {
    SAME(res.ok, error.empty(), what + ": ok");
    SAME(res.error, error, what + ": error");
    SAME(res.updateAvailable, false, what + ": offered");
    SAME(res.info.version, "", what + ": version");
    SAME(res.info.urls.size(), 0, what + ": number of addresses");
    SAME(server.takePaths(), "/update-list.txt ", what + ": requests");
}

std::string readyList(const std::string& name) {
    for (const auto& list : UPDATE_HOST_LISTS) {
        if (name == list.name) return list.file;
    }
    SAME(false, true, "the shared test data has no list " + name);
    return {};
}

// `urls` is the text between the brackets.
std::string listOf(const std::string& urls, const std::string& version = "9.9.9") {
    return R"({"version":"9.9.9","platforms":{"windows-x64":{"version":")" + version + R"(","urls":[)" + urls + R"(],"sha256":")" + kSha + "\"}}}";
}

// The version of the build as people read it, and the same text in the properties of the file.
void testOwnVersion(const char* built) {
    char expected[UPDATE_VERSION_SIZE];
    CHECK(update_version_read(built, expected));
    SAME(updater::currentVersion(), expected, "own version");

    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    DWORD unused = 0;
    std::vector<uint8_t> info(GetFileVersionInfoSizeW(self, &unused));
    CHECK(!info.empty() && GetFileVersionInfoW(self, 0, static_cast<DWORD>(info.size()), info.data()));
    const auto text = [&](const wchar_t* name) {
        wchar_t* value = nullptr;
        UINT n = 0;
        if (info.empty() || !VerQueryValueW(info.data(), (std::wstring(L"\\StringFileInfo\\040904b0\\") + name).c_str(), reinterpret_cast<void**>(&value), &n) || !value) return std::string();
        return i18n::toUtf8(value);
    };
    const std::string all = expected;
    SAME(text(L"ProductVersion"), all, "product version of the file");
    SAME(text(L"FileVersion"), all.substr(0, all.find_first_of("-+")), "file version of the file");
}

void testOrder() {
    for (const auto& pair : UPDATE_VERSIONS) {
        SAME(updater::isNewerVersion(pair.offered, pair.installed), pair.newer, std::string(pair.offered) + " over " + pair.installed);
    }
}

void testReadyLists(ListServer& server) {
    expectOffer(server, check(server, readyList("9.9.9, key 1"), UPDATE_KEYS), "9.9.9", "signed with key 1");
    expectOffer(server, check(server, readyList("9.9.9, key 2"), UPDATE_KEYS), "9.9.9", "signed with key 2");
    SAME(check(server, readyList("9.9.9, key 1"), UPDATE_KEYS).info.notes, "Web update test", "notes");
    server.takePaths();

    for (const char* name : {"9.9.9, no signature", "9.9.9, one byte changed", "9.9.9, third key"}) {
        expectNothing(server, check(server, readyList(name), UPDATE_KEYS), kNotSigned, name);
    }
    expectNothing(server, check(server, "", UPDATE_KEYS), kNotSigned, "empty file");
    const char* const none[] = {nullptr};
    expectNothing(server, check(server, readyList("9.9.9, key 1"), none), kNotSigned, "no key");
    expectNothing(server, check(server, readyList("9.9.9, key 1"), UPDATE_KEYS, kReleases), kForeignFile, "file outside our releases");
    expectNothing(server, check(server, readyList("2.3.1, key 1"), UPDATE_KEYS), "", "no entry for Windows");
}

// What the program itself uses when nobody passes keys and a start of the addresses.
void testBuiltIn(ListServer& server) {
    const wchar_t* url = L"http://127.0.0.1:8917/update-list.txt";
    server.body = readyList("9.9.9, key 1");
    const auto ownFiles = updater::checkForUpdates("en", true, "", url, UPDATE_KEYS);
    if (update_files_url() == kFiles) { // a build for the test of the whole update
        expectOffer(server, ownFiles, "9.9.9", "test build");
        return;
    }
    expectNothing(server, ownFiles, kForeignFile, "real start of the addresses");
    expectNothing(server, updater::checkForUpdates("en", true, "", url), kNotSigned, "real keys");
}

void testOwnLists(ListServer& server) {
    const ThrowawayKey key;
    const char* const keys[] = {key.publicKey().c_str(), nullptr};
    const std::string good = "\"" + kPackage + "\"";
    const auto run = [&](const std::string& list, const std::string& skipped = {}) { return check(server, key.sign(list), keys, kFiles, skipped); };

    expectOffer(server, run(listOf(good)), "9.9.9", "own list");
    expectOffer(server, run(listOf(good, " v9.9.10-login.2\\n")), "9.9.10-login.2", "version with blanks and a v");
    expectOffer(server, run(listOf(good, "")), "9.9.9", "version of the whole list");
    expectOffer(server, run(listOf(good), "9.9.8"), "9.9.9", "another version is skipped");
    expectNothing(server, run(listOf(good), "9.9.9"), "", "this version is skipped");
    expectNothing(server, run(listOf(good, "1.0.0")), "", "older version");
    expectNothing(server, run(listOf(good, updater::currentVersion())), "", "same version");
    expectNothing(server, run("[]"), kInvalid, "no object");

    for (const char* version : {"9.9.9/../../x", "9.9.9\\u0000", "9.9.9\\u0000/x", "nine", "9.9.9;x"}) {
        expectNothing(server, run(listOf(good, version)), kInvalid, std::string("version ") + version);
    }
    const std::string start = "\"" + kFiles;
    for (const std::string& urls : {
             start + "a.zip\\u0000\"", start + "a.zip\\u0000/../b.zip\"", "\"\\u0000" + kPackage + "\"", // a C text ends at the zero
             std::string("\"https://example.com/a.zip\""), start + "../a.zip\"", start + "a.zip?b\"", start + "\"",
             good + ",\"https://example.com/a.zip\"", "\"https://example.com/a.zip\"," + good,
             std::string("\"\""), std::string("5"), good + ",null"}) {
        expectNothing(server, run(listOf(urls)), kForeignFile, "addresses " + urls);
    }
    expectNothing(server, run(listOf("")), "Manifest platform entry is incomplete", "no address");
}

// A server that sends a little again and again must not hold the program for ever.
void testSlowServer(ListServer& server) {
    server.pauseMs = 100;
    ULONGLONG start = GetTickCount64();
    expectNothing(server, check(server, readyList("9.9.9, key 1"), UPDATE_KEYS), kTooSlow, "slow list");
    CHECK(GetTickCount64() - start < 25000);

    TempFolder folder;
    const auto file = folder.file(L"package.zip");
    std::string error;
    server.body = std::string(200, 'x');
    start = GetTickCount64();
    CHECK(!http::downloadFile(L"http://127.0.0.1:8917/package.zip", file, error, L"test", 1000, 5000, 5000, nullptr, 1000));
    SAME(error, kTooSlow, "slow package");
    CHECK(GetTickCount64() - start < 10000);
    CHECK(!folder.has(L"package.zip") && !folder.has(L"package.zip.part"));

    server.pauseMs = 0;
    CHECK(http::downloadFile(L"http://127.0.0.1:8917/package.zip", file, error, L"test", 1000, 5000, 5000, nullptr, 10000));
    CHECK(folder.has(L"package.zip"));
    server.takePaths();
}

std::string readAll(const std::wstring& path) {
    std::string out;
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    char part[65536];
    DWORD n = 0;
    while (f != INVALID_HANDLE_VALUE && ReadFile(f, part, sizeof(part), &n, nullptr) && n) out.append(part, n);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    return out;
}

// The folder in which an update with this file name lies now, or nothing.
std::wstring updateFolderWith(const std::wstring& name) {
    std::wstring found;
    for (const auto& root : {fs::tempDirectory(), fs::protectedMachineTempRoot()}) {
        fs::forEachDirEntry(root, [&](const fs::DirEntry& entry) {
            if (entry.name.starts_with(L"TailRemoteUpdate-") && fs::exists(fs::join(entry.path, name))) found = entry.path;
        });
    }
    return found;
}

bool setHoursOld(const std::wstring& folder, int hours) {
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    ULARGE_INTEGER then{{now.dwLowDateTime, now.dwHighDateTime}};
    then.QuadPart -= hours * 3600ULL * 10000000;
    const FILETIME time{then.LowPart, then.HighPart};
    HANDLE f = CreateFileW(folder.c_str(), FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    const bool ok = SetFileTime(f, nullptr, nullptr, &time) != FALSE;
    CloseHandle(f);
    return ok;
}

// Gives the folder to an account that is not the one of this process. Needs administrator rights.
bool giveAway(const std::wstring& folder) {
    fs::enableProcessPrivilege(SE_RESTORE_NAME);
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD size = sizeof(sid);
    std::wstring path = folder;
    return CreateWellKnownSid(WinLocalServiceSid, nullptr, sid, &size) &&
           SetNamedSecurityInfoW(path.data(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, sid, nullptr, nullptr, nullptr) == ERROR_SUCCESS;
}

// Folders beside the one of an update. Only the first one is left from an earlier update.
struct FoldersBeside {
    TempFolder elsewhere;
    std::wstring ended = make(), running = make(), used = make(), foreign = make(), link = make();
    std::wstring named = ended + L"0", notes = fs::join(fs::parentPath(ended), L"TailRemoteUpdate-notes-" + std::to_wstring(GetCurrentProcessId()));
    wchar_t before[MAX_PATH]{};
    bool elevated = fs::isCurrentProcessElevated();

    static std::wstring make() { return fs::createProtectedStagingDir(L"TailRemoteUpdate", false); }
    static bool putFile(const std::wstring& folder) {
        HANDLE f = CreateFileW(fs::join(folder, L"setup.exe").c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, 0, nullptr);
        if (f == INVALID_HANDLE_VALUE) return false;
        CloseHandle(f);
        return true;
    }
    static bool hasFile(const std::wstring& folder) { return fs::exists(fs::join(folder, L"setup.exe")); }

    FoldersBeside() {
        CHECK(CreateDirectoryW(named.c_str(), nullptr) && CreateDirectoryW(notes.c_str(), nullptr));
        for (const auto& folder : {ended, running, used, foreign, named, notes, elsewhere.path}) CHECK(putFile(folder));
        CHECK(RemoveDirectoryW(link.c_str()));
        CHECK(_wsystem((L"mklink /J \"" + link + L"\" \"" + elsewhere.path + L"\" >nul").c_str()) == 0);
        if (elevated) CHECK(giveAway(foreign));
        for (const auto& folder : {ended, used, foreign, named, notes, link}) CHECK(setHoursOld(folder, 2));
        // An installer and the helper of a portable copy work in the folder of their update.
        GetCurrentDirectoryW(MAX_PATH, before);
        CHECK(SetCurrentDirectoryW(used.c_str()));
    }
    void expect() const {
        SAME(fs::exists(ended), false, "folder of an update that ended");
        SAME(hasFile(running), true, "new folder");
        SAME(hasFile(used), true, "old folder in which a program still works");
        if (elevated) SAME(hasFile(foreign), true, "folder of another account");
        SAME(hasFile(named) && hasFile(notes), true, "folder with another name");
        SAME(fs::exists(link) && hasFile(elsewhere.path), true, "link to another folder");
    }
    ~FoldersBeside() {
        SetCurrentDirectoryW(before);
        for (const auto& folder : {ended, running, used, foreign, link, named, notes}) fs::removeAll(folder);
    }
};

void testInstaller(ListServer& server) {
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    updater::UpdateInfo info;
    info.version = "9.9.9-test." + std::to_string(GetCurrentProcessId());
    info.urls = {kFiles + "setup.exe"};
    info.sha256 = updater::computeFileSha256(self);
    info.isSetup = true;
    server.body = readAll(self);
    const auto name = L"TailRemote-" + i18n::toWide(info.version) + L"-setup.exe";

    // After the check of the file, nobody can put another one in its place.
    bool installing = false;
    const auto exchange = [&](updater::ApplyStage stage) {
        if (stage != updater::ApplyStage::Installing) return;
        installing = true;
        const auto folder = updateFolderWith(name);
        CHECK(!folder.empty());
        for (const auto& path : {fs::join(folder, name), folder}) {
            const auto other = path + L".other";
            const bool moved = MoveFileExW(path.c_str(), other.c_str(), 0);
            SAME(moved, false, "moved " + i18n::toUtf8(path));
            if (moved) MoveFileExW(other.c_str(), path.c_str(), 0);
        }
        HANDLE f = CreateFileW(fs::join(folder, name).c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, 0, nullptr);
        SAME(f == INVALID_HANDLE_VALUE, true, "the checked file is closed for changes");
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    };
    // An installer that ends the host leaves the folder of its update there.
    updater::ApplyResult result;
    {
        const FoldersBeside beside;
        result = updater::downloadAndApplyUpdate(info, false, 0, exchange);
        beside.expect();
    }
    SAME(result.error, "", "installer: error");
    CHECK(result.ok && installing);
    CHECK(updateFolderWith(name).empty());

    // The installer says why it stopped.
    const std::string version = info.version;
    for (const auto& [what, code, expected] : {
             std::tuple{"in-use", packSetupError(SetupStage::CopyFiles, ERROR_SHARING_VIOLATION),
                        std::string("A file of TailRemote is in use. Close the program that uses it or restart the computer, then try again.")},
             std::tuple{"another", packSetupError(SetupStage::CopyFiles, ERROR_INSTALL_ALREADY_RUNNING),
                        std::string("Another update of TailRemote is running. Try again when it has ended.")},
             std::tuple{"disk", packSetupError(SetupStage::CopyFiles, ERROR_DISK_FULL), std::string()},
             std::tuple{"service", packSetupError(SetupStage::ServiceStart, ERROR_SHARING_VIOLATION), std::string()}}) {
        info.version = version + ".code." + std::to_string(code);
        result = updater::downloadAndApplyUpdate(info, false, 0);
        CHECK(!result.ok);
        SAME(result.error, expected.empty() ? "Update installer failed or was cancelled (exit code " + std::to_string(code) + ")" : expected,
             std::string("installer that stopped: ") + what);
    }
    info.version = version;

    installing = false;
    server.body.back() ^= 1;
    result = updater::downloadAndApplyUpdate(info, false, 0, exchange);
    SAME(result.error, "SHA-256 verification failed", "changed installer: error");
    CHECK(!result.ok && !installing);
    CHECK(updateFolderWith(name).empty());
    server.takePaths();
}

// Only a build for the test of the whole update asks this server by itself.
void testInstallAfterAFailedCheck(ListServer& server) {
    if (update_files_url() != kFiles) return;
    updater::RemoteManager manager;
    server.body = readyList("9.9.9, third key");
    const auto refused = manager.checkNow("en", true, "");
    SAME(refused.ok, false, "refused list: ok");
    SAME(refused.error, kNotSigned, "refused list: error");
    CHECK(manager.installAvailable(false, 0, "en"));
    for (int i = 0; i < 200 && manager.snapshot().phase != updater::RemotePhase::Error; ++i) Sleep(100);
    SAME(manager.snapshot().error, kNotSigned, "install after a refused list");
    server.takePaths();
}

} // namespace

int main(int argc, char** argv) {
    // The test of the installer runs this program as the installer.
    if (argc == 2 && std::strcmp(argv[1], "/VERYSILENT") == 0) {
        // Its own name says with which code it ends.
        const char* code = std::strstr(argv[0], ".code.");
        return code ? std::atoi(code + 6) : 0;
    }
    WSADATA wsa{};
    if (argc != 2 || WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 2;
    testOwnVersion(argv[1]);
    testOrder();
    {
        ListServer server;
        if (!server.start()) {
            std::fprintf(stderr, "FAIL: port 8917 of this computer is taken\n");
            return 1;
        }
        testReadyLists(server);
        testBuiltIn(server);
        testOwnLists(server);
        TempFolder noLogin; // else a login of this computer would stop the installer
        settings::setLoginFolder(noLogin.path);
        testSlowServer(server);
        testInstaller(server);
        testInstallAfterAFailedCheck(server);
    }
    WSACleanup();
    return finishTests("test_updater");
}
