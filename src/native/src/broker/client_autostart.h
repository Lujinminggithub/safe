#pragma once

#include <windows.h>
#include <string>

struct ClientAutostartSpec {
    std::wstring taskName;
    std::wstring executablePath;
    std::wstring arguments;
    std::wstring userSid;
};

DWORD ResolveActiveConsoleUserSid(std::wstring& userSid);
DWORD RegisterClientAutostart(const ClientAutostartSpec& spec);
DWORD RemoveClientAutostart(const std::wstring& taskName);
DWORD LaunchClientInActiveSession(
    const std::wstring& executablePath, const std::wstring& arguments,
    bool checkExisting = true, DWORD* launchedProcessId = nullptr);
