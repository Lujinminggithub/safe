#pragma once

#include <windows.h>
#include <string>
#include <vector>
struct InteractiveSession { DWORD sessionId; std::wstring userSid; };
DWORD EnumerateInteractiveSessions(std::vector<InteractiveSession>& sessions);
DWORD StopVerifiedSessionProcess(DWORD pid, ULONGLONG createTimeMs, DWORD sessionId, const std::wstring& executablePath);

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
    bool checkExisting = true, DWORD* launchedProcessId = nullptr, DWORD requestedSession = 0xffffffff);
