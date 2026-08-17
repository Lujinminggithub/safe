#pragma once

#include <windows.h>

#include <string>

struct UninstallMaintenanceSession {
    DWORD launcherProcessId = 0;
    ULONGLONG launcherCreationTime = 0;
    ULONGLONG expiresAt = 0;
    std::string transactionNonce;
    std::string pendingHandle;
    bool productRepair = false;
    std::string manifestSha256;
};

DWORD ReadUninstallAuthorizationInput(
    const std::wstring& path, const std::string& mode, std::string& input);

DWORD CreateUninstallMaintenanceSession(
    const std::string& pendingHandle, std::wstring& sessionPath, bool productRepair = false);
DWORD CreateUpgradeMaintenanceSession(const std::string& pendingHandle,
    DWORD launcherProcessId, ULONGLONG launcherCreationTime,
    const std::string& manifestSha256, std::wstring& sessionPath);
bool QueryLiveProcessCreationTime(DWORD processId, ULONGLONG& creationTime);
DWORD CreateTrustedUpgradeReceipt(const std::wstring& path, DWORD launcherProcessId,
    ULONGLONG launcherCreationTime, const std::string& manifestSha256);
DWORD ConsumeTrustedUpgradeReceipt(const std::wstring& path, DWORD launcherProcessId,
    const std::string& manifestSha256);

DWORD ConsumeUninstallMaintenanceSession(
    const std::wstring& sessionPath, UninstallMaintenanceSession& session);

bool UninstallMaintenanceLauncherIdentityContractKnownAnswer();

void ClearUninstallMaintenanceSession(UninstallMaintenanceSession& session);
