#pragma once
#include <windows.h>
#include <string>

namespace tv {

// The person who is signed in at the screen of this computer. Only the system may ask for that, so for
// every other program there is nobody.
bool hasScreenUser();
// Empty if there is nobody.
std::wstring screenUserSid();
// Starts a program with the rights of that person, and not with those of the system. `process` gets the
// process, which the caller closes, or null if nobody knows it.
bool startForScreenUser(const std::wstring& app, const std::wstring& arguments, const std::wstring& folder,
                        HANDLE* process = nullptr);
// The same with the rights of this process.
bool startForThisUser(const std::wstring& app, const std::wstring& arguments, const std::wstring& folder,
                      HANDLE* process = nullptr);

} // namespace tv
