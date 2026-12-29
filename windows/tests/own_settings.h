#pragma once
// A settings folder of the test itself. The computer that runs the tests can have a real TailRemote.
#include "SettingsStore.h"
#include "WinFs.h"
#include <windows.h>
#include <shlobj.h>
#include <string>

class OwnSettings {
public:
    OwnSettings() {
        wchar_t temp[MAX_PATH]{};
        const DWORD n = GetTempPathW(ARRAYSIZE(temp), temp);
        folder_ = tv::fs::join(std::wstring(temp, n), L"tr-settings-test-" + std::to_wstring(GetCurrentProcessId()));
        before_ = realFile();
        tv::settings::setSettingsFolder(folder_);
    }
    ~OwnSettings() { tv::fs::removeAll(folder_); }
    OwnSettings(const OwnSettings&) = delete;
    OwnSettings& operator=(const OwnSettings&) = delete;

    bool wasUsed() const { return tv::fs::exists(tv::fs::join(folder_, L"settings.json")); }
    bool realFileIsUntouched() const { return realFile() == before_; }

private:
    // The time of the last change, or 0 without a file.
    static unsigned long long realFile() {
        PWSTR data = nullptr;
        std::wstring path;
        if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &data)) && data)
            path = tv::fs::join(tv::fs::join(data, L"TailRemote"), L"settings.json");
        CoTaskMemFree(data);
        WIN32_FILE_ATTRIBUTE_DATA info{};
        if (path.empty() || !GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &info)) return 0;
        return ULARGE_INTEGER{{info.ftLastWriteTime.dwLowDateTime, info.ftLastWriteTime.dwHighDateTime}}.QuadPart;
    }

    std::wstring folder_;
    unsigned long long before_ = 0;
};
