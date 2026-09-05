#pragma once

#include <windows.h>
#include <string>

struct CleanupRoots {
    std::wstring localAppData;
    std::wstring roamingAppData;
    std::wstring windowsDirectory;
};

DWORD ResolveActiveUserCleanupRoots(CleanupRoots& roots);

