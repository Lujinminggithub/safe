#include <windows.h>
#include <fltuser.h>
#include <tlhelp32.h>
#include <bcrypt.h>
#include <sddl.h>

#include <array>
#include <cstdio>
#include <string>
#include <vector>

#include "../dlp/ps_shared.h"

namespace {

constexpr wchar_t kServiceName[] = L"PersonalSaferBroker";
constexpr wchar_t kMaintenanceServiceName[] = L"PersonalSaferMaintenance";
constexpr wchar_t kDriverServiceName[] = L"PersonalSafer";
constexpr wchar_t kBrokerPipePath[] = L"\\\\.\\pipe\\PersonalSafer\\Control";
constexpr DWORD kBrokerStartupTimeoutMs = 30'000;
constexpr size_t kBrokerAuthTokenBytes = 32;
constexpr size_t kBrokerAuthNonceBytes = 16;
SERVICE_STATUS_HANDLE g_statusHandle = nullptr;
SERVICE_STATUS g_status = {};
HANDLE g_stopEvent = nullptr;
HANDLE g_childProcess = nullptr;
HANDLE g_brokerJob = nullptr;
DWORD g_childProcessId = 0;
DWORD g_statusCheckpoint = 0;
std::wstring g_maintenanceInstallDirectory;
std::wstring g_brokerAuthTokenPath;
std::array<UCHAR, kBrokerAuthTokenBytes> g_brokerAuthToken = {};
bool g_brokerAuthTokenLoaded = false;

void ReportStatus(DWORD state, DWORD win32ExitCode = NO_ERROR, DWORD waitHint = 0);
DWORD WINAPI ServiceControlHandler(DWORD control, DWORD eventType, void* eventData, void* context);

class ScopedEnvironmentOverride {
public:
    ScopedEnvironmentOverride(const wchar_t* name, const std::wstring& value) : name_(name) {
        const DWORD length = GetEnvironmentVariableW(name, nullptr, 0);
        existed_ = length > 0;
        if (existed_) {
            std::vector<wchar_t> buffer(length, L'\0');
            GetEnvironmentVariableW(name, buffer.data(), length);
            previous_.assign(buffer.data());
        }
        SetEnvironmentVariableW(name, value.c_str());
    }

    ~ScopedEnvironmentOverride() {
        SetEnvironmentVariableW(name_.c_str(), existed_ ? previous_.c_str() : nullptr);
    }

private:
    std::wstring name_;
    std::wstring previous_;
    bool existed_ = false;
};

std::wstring ProgramDataRoot() {
    std::vector<wchar_t> programData(32768, L'\0');
    const DWORD length = GetEnvironmentVariableW(
        L"ProgramData", programData.data(), static_cast<DWORD>(programData.size()));
    return length > 0 && length < programData.size()
        ? std::wstring(programData.data(), length)
        : L"C:\\ProgramData";
}

std::wstring BrokerAuthTokenPath() {
    return ProgramDataRoot() + L"\\PersonalSafer\\broker\\internal-auth.bin";
}

bool ApplyBrokerAuthAcl(const std::wstring& path) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    constexpr wchar_t kBrokerAuthSddl[] = L"D:P(A;;FA;;;SY)(A;;FR;;;BA)";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            kBrokerAuthSddl, SDDL_REVISION_1, &descriptor, nullptr)) {
        return false;
    }
    const bool applied = SetFileSecurityW(
        path.c_str(),
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        descriptor) != FALSE;
    LocalFree(descriptor);
    return applied;
}

bool EnsureBrokerAuthDirectory(std::wstring& directory, DWORD& errorCode) {
    const std::wstring productDirectory = ProgramDataRoot() + L"\\PersonalSafer";
    directory = productDirectory + L"\\broker";
    if (!CreateDirectoryW(productDirectory.c_str(), nullptr) &&
        GetLastError() != ERROR_ALREADY_EXISTS) {
        errorCode = GetLastError();
        return false;
    }

    PSECURITY_DESCRIPTOR descriptor = nullptr;
    constexpr wchar_t kBrokerAuthSddl[] = L"D:P(A;;FA;;;SY)(A;;FR;;;BA)";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            kBrokerAuthSddl, SDDL_REVISION_1, &descriptor, nullptr)) {
        errorCode = GetLastError();
        return false;
    }
    SECURITY_ATTRIBUTES attributes = {};
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = descriptor;
    const BOOL created = CreateDirectoryW(directory.c_str(), &attributes);
    const DWORD createError = created ? ERROR_SUCCESS : GetLastError();
    LocalFree(descriptor);
    if (!created && createError != ERROR_ALREADY_EXISTS) {
        errorCode = createError;
        return false;
    }
    if (!ApplyBrokerAuthAcl(directory)) {
        errorCode = GetLastError();
        return false;
    }
    errorCode = ERROR_SUCCESS;
    return true;
}

bool ProvisionBrokerAuthToken(DWORD& errorCode) {
    g_brokerAuthTokenLoaded = false;
    g_brokerAuthTokenPath.clear();
    SecureZeroMemory(g_brokerAuthToken.data(), g_brokerAuthToken.size());
    std::array<UCHAR, kBrokerAuthTokenBytes> token = {};
    if (BCryptGenRandom(
            nullptr, token.data(), static_cast<ULONG>(token.size()),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
        errorCode = ERROR_GEN_FAILURE;
        return false;
    }
    std::wstring directory;
    if (!EnsureBrokerAuthDirectory(directory, errorCode)) return false;

    const std::wstring finalPath = directory + L"\\internal-auth.bin";
    const std::wstring temporaryPath = finalPath + L"."
        + std::to_wstring(GetCurrentProcessId()) + L"."
        + std::to_wstring(GetTickCount64()) + L".tmp";
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    constexpr wchar_t kBrokerAuthSddl[] = L"D:P(A;;FA;;;SY)(A;;FR;;;BA)";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            kBrokerAuthSddl, SDDL_REVISION_1, &descriptor, nullptr)) {
        errorCode = GetLastError();
        return false;
    }
    SECURITY_ATTRIBUTES attributes = {};
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = descriptor;
    HANDLE file = CreateFileW(
        temporaryPath.c_str(), GENERIC_WRITE, 0, &attributes, CREATE_NEW,
        FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_WRITE_THROUGH, nullptr);
    LocalFree(descriptor);
    if (file == INVALID_HANDLE_VALUE) {
        errorCode = GetLastError();
        return false;
    }
    DWORD written = 0;
    bool success = WriteFile(
        file, token.data(), static_cast<DWORD>(token.size()), &written, nullptr) != FALSE &&
        written == token.size() && FlushFileBuffers(file) != FALSE;
    if (!success) errorCode = GetLastError();
    CloseHandle(file);
    if (success) {
        success = MoveFileExW(
            temporaryPath.c_str(), finalPath.c_str(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE;
        if (!success) errorCode = GetLastError();
    }
    if (success && !ApplyBrokerAuthAcl(finalPath)) {
        success = false;
        errorCode = GetLastError();
    }
    if (!success) {
        DeleteFileW(temporaryPath.c_str());
        return false;
    }
    g_brokerAuthToken = token;
    g_brokerAuthTokenPath = finalPath;
    g_brokerAuthTokenLoaded = true;
    errorCode = ERROR_SUCCESS;
    return true;
}

bool LoadBrokerAuthToken() {
    const std::wstring path = BrokerAuthTokenPath();
    HANDLE file = CreateFileW(
        path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size = {};
    DWORD read = 0;
    std::array<UCHAR, kBrokerAuthTokenBytes> token = {};
    const bool success = GetFileSizeEx(file, &size) && size.QuadPart == token.size() &&
        ReadFile(file, token.data(), static_cast<DWORD>(token.size()), &read, nullptr) &&
        read == token.size();
    CloseHandle(file);
    if (!success) return false;
    g_brokerAuthToken = token;
    g_brokerAuthTokenPath = path;
    g_brokerAuthTokenLoaded = true;
    return true;
}

bool BCryptDigest(
    const wchar_t* algorithm, ULONG flags, const UCHAR* secret, ULONG secretLength,
    const UCHAR* input, ULONG inputLength, std::array<UCHAR, 32>& output) {
    BCRYPT_ALG_HANDLE provider = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD objectLength = 0;
    DWORD resultLength = 0;
    bool success = BCryptOpenAlgorithmProvider(
        &provider, algorithm, nullptr, flags) >= 0;
    if (success) {
        success = BCryptGetProperty(
            provider, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectLength),
            sizeof(objectLength), &resultLength, 0) >= 0;
    }
    std::vector<UCHAR> object(objectLength);
    if (success) {
        success = BCryptCreateHash(
            provider, &hash, object.data(), objectLength,
            const_cast<PUCHAR>(secret), secretLength, 0) >= 0;
    }
    if (success) success = BCryptHashData(
        hash, const_cast<PUCHAR>(input), inputLength, 0) >= 0;
    if (success) success = BCryptFinishHash(
        hash, output.data(), static_cast<ULONG>(output.size()), 0) >= 0;
    if (hash != nullptr) BCryptDestroyHash(hash);
    if (provider != nullptr) BCryptCloseAlgorithmProvider(provider, 0);
    return success;
}

std::string HexLower(const UCHAR* value, size_t length) {
    constexpr char hex[] = "0123456789abcdef";
    std::string result(length * 2, '\0');
    for (size_t index = 0; index < length; ++index) {
        result[index * 2] = hex[value[index] >> 4];
        result[index * 2 + 1] = hex[value[index] & 0x0f];
    }
    return result;
}

ULONGLONG UnixTimeMilliseconds() {
    FILETIME fileTime = {};
    GetSystemTimeAsFileTime(&fileTime);
    ULARGE_INTEGER value = {};
    value.LowPart = fileTime.dwLowDateTime;
    value.HighPart = fileTime.dwHighDateTime;
    constexpr ULONGLONG kWindowsToUnixEpoch100ns = 116444736000000000ULL;
    return (value.QuadPart - kWindowsToUnixEpoch100ns) / 10'000ULL;
}

bool ComputeBrokerAuthSignature(
    const std::array<UCHAR, kBrokerAuthTokenBytes>& token,
    const std::string& id, const std::string& method, const std::string& paramsJson,
    ULONGLONG timestampMs, const std::string& nonce, std::array<UCHAR, 32>& digest) {
    std::array<UCHAR, 32> paramsDigest = {};
    if (!BCryptDigest(
            BCRYPT_SHA256_ALGORITHM, 0, nullptr, 0,
            reinterpret_cast<const UCHAR*>(paramsJson.data()),
            static_cast<ULONG>(paramsJson.size()), paramsDigest)) return false;
    const std::string payload = std::string("broker-auth-v1\n1\n")
        + std::to_string(id.size()) + ":" + id + "\n"
        + std::to_string(method.size()) + ":" + method + "\n"
        + "service_internal\n" + std::to_string(timestampMs) + "\n" + nonce + "\n"
        + HexLower(paramsDigest.data(), paramsDigest.size());
    return BCryptDigest(
        BCRYPT_SHA256_ALGORITHM, BCRYPT_ALG_HANDLE_HMAC_FLAG,
        token.data(), static_cast<ULONG>(token.size()),
        reinterpret_cast<const UCHAR*>(payload.data()),
        static_cast<ULONG>(payload.size()), digest);
}

bool BrokerAuthContractKnownAnswer() {
    std::array<UCHAR, kBrokerAuthTokenBytes> token = {};
    for (size_t index = 0; index < token.size(); ++index) {
        token[index] = static_cast<UCHAR>(index);
    }
    std::array<UCHAR, 32> digest = {};
    if (!ComputeBrokerAuthSignature(
            token, "native-contract", "protection.unlock", "{\"ttlSeconds\":120}",
            1'780'000'000'000ULL, "00112233445566778899aabbccddeeff", digest)) {
        return false;
    }
    return HexLower(digest.data(), digest.size()) ==
        "de5a16570f24cbcaf064f91a960aaeaa0176522e71f78b4a302a31f534e0e174";
}

enum class BrokerPipeReadiness {
    Retry,
    Ready,
    ChildExited,
};

BrokerPipeReadiness EvaluateBrokerPipeReadiness(
    DWORD expectedProcessId, DWORD serverProcessId,
    bool pipeIdentityAvailable, bool childExited) {
    if (childExited) return BrokerPipeReadiness::ChildExited;
    if (!pipeIdentityAvailable || expectedProcessId == 0 ||
        serverProcessId != expectedProcessId) return BrokerPipeReadiness::Retry;
    return BrokerPipeReadiness::Ready;
}

DWORD ResolveServiceExitCode(
    DWORD waitResult, DWORD childExitCode, DWORD waitError) {
    if (waitResult == WAIT_OBJECT_0) return NO_ERROR;
    if (waitResult == WAIT_OBJECT_0 + 1) {
        // A broker that exits on its own is always a service failure, even when
        // its process exit code is zero. Keep the child code for diagnostics.
        (void)childExitCode;
        return ERROR_PROCESS_ABORTED;
    }
    return waitError != NO_ERROR ? waitError : ERROR_PROCESS_ABORTED;
}

bool BrokerLifecycleContractKnownAnswer() {
    return EvaluateBrokerPipeReadiness(100, 99, true, false) == BrokerPipeReadiness::Retry &&
        EvaluateBrokerPipeReadiness(100, 100, true, false) == BrokerPipeReadiness::Ready &&
        EvaluateBrokerPipeReadiness(100, 100, true, true) == BrokerPipeReadiness::ChildExited &&
        EvaluateBrokerPipeReadiness(100, 100, false, false) == BrokerPipeReadiness::Retry &&
        ResolveServiceExitCode(WAIT_OBJECT_0, STILL_ACTIVE, NO_ERROR) == NO_ERROR &&
        ResolveServiceExitCode(WAIT_OBJECT_0 + 1, 0, NO_ERROR) == ERROR_PROCESS_ABORTED &&
        ResolveServiceExitCode(WAIT_OBJECT_0 + 1, 23, NO_ERROR) == ERROR_PROCESS_ABORTED;
}

std::string BuildAuthenticatedBrokerRequest(
    const std::string& id, const std::string& method,
    const std::string& paramsJson = "null") {
    if (!g_brokerAuthTokenLoaded && !LoadBrokerAuthToken()) return {};
    std::array<UCHAR, kBrokerAuthNonceBytes> nonceBytes = {};
    if (BCryptGenRandom(
            nullptr, nonceBytes.data(), static_cast<ULONG>(nonceBytes.size()),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) return {};
    const std::string nonce = HexLower(nonceBytes.data(), nonceBytes.size());
    const ULONGLONG timestampMs = UnixTimeMilliseconds();
    const std::string role = "service_internal";
    std::array<UCHAR, 32> digest = {};
    if (!ComputeBrokerAuthSignature(
            g_brokerAuthToken, id, method, paramsJson, timestampMs, nonce, digest)) return {};
    std::string request = "{\"version\":1,\"id\":\"" + id
        + "\",\"method\":\"" + method + "\"";
    if (paramsJson != "null") request += ",\"params\":" + paramsJson;
    request += ",\"auth\":{\"role\":\"" + role
        + "\",\"timestampMs\":" + std::to_string(timestampMs)
        + ",\"nonce\":\"" + nonce + "\",\"signature\":\""
        + HexLower(digest.data(), digest.size()) + "\"}}\n";
    return request;
}

std::wstring ServiceLogPath() {
    std::vector<wchar_t> programData(32768, L'\0');
    DWORD length = GetEnvironmentVariableW(
        L"ProgramData", programData.data(), static_cast<DWORD>(programData.size()));
    std::wstring root = length > 0 && length < programData.size()
        ? std::wstring(programData.data(), length)
        : L"C:\\ProgramData";
    const std::wstring productDirectory = root + L"\\PersonalSafer";
    const std::wstring logDirectory = productDirectory + L"\\log";
    CreateDirectoryW(productDirectory.c_str(), nullptr);
    CreateDirectoryW(logDirectory.c_str(), nullptr);
    return logDirectory + L"\\broker-service.log";
}

void LogServiceMessage(const std::wstring& message) {
    HANDLE file = CreateFileW(
        ServiceLogPath().c_str(), FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;

    SYSTEMTIME now = {};
    GetLocalTime(&now);
    wchar_t prefix[64] = {};
    swprintf_s(prefix, L"[%04u-%02u-%02u %02u:%02u:%02u] ",
        now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond);
    const std::wstring line = std::wstring(prefix) + message + L"\r\n";
    const int bytesRequired = WideCharToMultiByte(
        CP_UTF8, 0, line.c_str(), static_cast<int>(line.size()), nullptr, 0, nullptr, nullptr);
    if (bytesRequired > 0) {
        std::vector<char> utf8(static_cast<size_t>(bytesRequired));
        WideCharToMultiByte(
            CP_UTF8, 0, line.c_str(), static_cast<int>(line.size()),
            utf8.data(), bytesRequired, nullptr, nullptr);
        DWORD written = 0;
        WriteFile(file, utf8.data(), static_cast<DWORD>(utf8.size()), &written, nullptr);
    }
    CloseHandle(file);
}

bool EnablePrivilege(const wchar_t* privilegeName) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(
            GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return false;
    }
    LUID luid = {};
    bool enabled = false;
    if (LookupPrivilegeValueW(nullptr, privilegeName, &luid)) {
        TOKEN_PRIVILEGES privileges = {};
        privileges.PrivilegeCount = 1;
        privileges.Privileges[0].Luid = luid;
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        SetLastError(ERROR_SUCCESS);
        AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges), nullptr, nullptr);
        enabled = GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(token);
    return enabled;
}

bool IsElevated() {
    BOOL isMember = FALSE;
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    PSID administrators = nullptr;
    if (AllocateAndInitializeSid(
            &authority, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
            0, 0, 0, 0, 0, 0, &administrators)) {
        CheckTokenMembership(nullptr, administrators, &isMember);
        FreeSid(administrators);
    }
    return isMember != FALSE;
}

bool IsRunningAsLocalSystem() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DWORD required = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &required);
    std::vector<BYTE> buffer(required);
    bool isSystem = false;
    if (required > 0 && GetTokenInformation(
            token, TokenUser, buffer.data(), required, &required)) {
        BYTE systemSidBuffer[SECURITY_MAX_SID_SIZE] = {};
        DWORD systemSidSize = sizeof(systemSidBuffer);
        if (CreateWellKnownSid(
                WinLocalSystemSid, nullptr, systemSidBuffer, &systemSidSize)) {
            const auto* tokenUser = reinterpret_cast<const TOKEN_USER*>(buffer.data());
            isSystem = EqualSid(tokenUser->User.Sid, systemSidBuffer) != FALSE;
        }
    }
    CloseHandle(token);
    return isSystem;
}

bool IsFilterLoaded() {
    HANDLE findHandle = nullptr;
    std::vector<BYTE> buffer(64 * 1024);
    ULONG bytesReturned = 0;
    HRESULT result = FilterFindFirst(
        FilterFullInformation, buffer.data(), static_cast<DWORD>(buffer.size()),
        &bytesReturned, &findHandle);
    while (SUCCEEDED(result)) {
        const auto* info = reinterpret_cast<const FILTER_FULL_INFORMATION*>(buffer.data());
        const std::wstring name(
            info->FilterNameBuffer, info->FilterNameLength / sizeof(wchar_t));
        if (_wcsicmp(name.c_str(), kDriverServiceName) == 0) {
            FilterFindClose(findHandle);
            return true;
        }
        result = FilterFindNext(
            findHandle, FilterFullInformation, buffer.data(),
            static_cast<DWORD>(buffer.size()), &bytesReturned);
    }
    if (findHandle != nullptr) FilterFindClose(findHandle);
    return false;
}

static const UCHAR kProtectControlToken[PS_PROTECT_CONTROL_TOKEN_LEN] = {
    0x50,0x53,0x2D,0x42,0x4F,0x4F,0x54,0x2D,0x32,0x30,0x32,0x36,0x2D,0x56,0x31,0x2D,
    0x71,0x37,0x4B,0x39,0x6D,0x32,0x52,0x34,0x78,0x38,0x54,0x33,0x63,0x35,0x4E,0x21
};

std::wstring ToKernelDevicePath(const std::wstring& input) {
    if (input.empty() || _wcsnicmp(input.c_str(), L"\\Device\\", 8) == 0) return input;
    std::wstring normalized = input;
    while (normalized.size() > 3 &&
           (normalized.back() == L'\\' || normalized.back() == L'/')) {
        normalized.pop_back();
    }
    if (_wcsnicmp(normalized.c_str(), L"\\\\?\\", 4) == 0 ||
        _wcsnicmp(normalized.c_str(), L"\\??\\", 4) == 0) {
        normalized = normalized.substr(4);
    }
    if (normalized.size() >= 3 && normalized[1] == L':' && normalized[2] == L'\\') {
        wchar_t drive[] = { normalized[0], L':', L'\0' };
        std::vector<wchar_t> target(32768, L'\0');
        if (QueryDosDeviceW(drive, target.data(), static_cast<DWORD>(target.size())) != 0) {
            return std::wstring(target.data()) + normalized.substr(2);
        }
    }
    return normalized;
}

bool CopyProtectPath(WCHAR* target, size_t targetChars, const std::wstring& value) {
    const std::wstring kernelPath = ToKernelDevicePath(value);
    if (kernelPath.empty() || kernelPath.size() >= targetChars || kernelPath[0] != L'\\') {
        return false;
    }
    wmemcpy(target, kernelPath.c_str(), kernelPath.size());
    target[kernelPath.size()] = L'\0';
    return true;
}

enum class DirectUnlockResult {
    Succeeded,
    Failed,
    DeviceUnavailable
};

DirectUnlockResult SendDirectMaintenanceUnlock(const std::wstring& installDirectory) {
    if (installDirectory.empty()) return DirectUnlockResult::Failed;
    HANDLE device = CreateFileW(
        L"\\\\.\\PersonalSafer", GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (device == INVALID_HANDLE_VALUE) {
        const DWORD openError = GetLastError();
        LogServiceMessage(
            L"Direct maintenance device open failed. win32=" + std::to_wstring(openError));
        return openError == ERROR_NO_SUCH_DEVICE || openError == ERROR_FILE_NOT_FOUND
            ? DirectUnlockResult::DeviceUnavailable
            : DirectUnlockResult::Failed;
    }

    std::vector<wchar_t> windowsDirectory(32768, L'\0');
    const UINT windowsLength = GetWindowsDirectoryW(
        windowsDirectory.data(), static_cast<UINT>(windowsDirectory.size()));
    std::wstring normalizedInstall = installDirectory;
    while (normalizedInstall.size() > 3 &&
           (normalizedInstall.back() == L'\\' || normalizedInstall.back() == L'/')) {
        normalizedInstall.pop_back();
    }
    const std::wstring clientPath = normalizedInstall + L"\\PersonalSafer.exe";
    const std::wstring driverPath = windowsLength > 0 && windowsLength < windowsDirectory.size()
        ? std::wstring(windowsDirectory.data(), windowsLength)
            + L"\\System32\\drivers\\PersonalSafer.sys"
        : std::wstring();

    PS_PROTECT_CONTROL control = {};
    control.Version = PS_PROTECT_VERSION;
    control.Action = PS_PROTECT_CONTROL_INITIALIZE;
    control.ProcessId = GetCurrentProcessId();
    memcpy(control.Token, kProtectControlToken, sizeof(control.Token));
    bool initialized = CopyProtectPath(
        control.InstallDirectory, _countof(control.InstallDirectory), normalizedInstall) &&
        CopyProtectPath(control.ProcessImage, _countof(control.ProcessImage), clientPath) &&
        CopyProtectPath(control.DriverPath, _countof(control.DriverPath), driverPath);
    DWORD bytesReturned = 0;
    if (initialized) {
        initialized = DeviceIoControl(
            device, IOCTL_PS_PROTECT_CONTROL, &control, sizeof(control),
            nullptr, 0, &bytesReturned, nullptr) != FALSE;
    }
    if (!initialized) {
        LogServiceMessage(
            L"Direct maintenance PID registration failed. win32="
            + std::to_wstring(GetLastError()));
        SecureZeroMemory(&control, sizeof(control));
        CloseHandle(device);
        return DirectUnlockResult::Failed;
    }

    SecureZeroMemory(&control, sizeof(control));
    control.Version = PS_PROTECT_VERSION;
    control.Action = PS_PROTECT_CONTROL_UNLOCK;
    control.ProcessId = GetCurrentProcessId();
    memcpy(control.Token, kProtectControlToken, sizeof(control.Token));
    const bool unlocked = DeviceIoControl(
        device, IOCTL_PS_PROTECT_CONTROL, &control, sizeof(control),
        nullptr, 0, &bytesReturned, nullptr) != FALSE;
    const DWORD unlockError = unlocked ? ERROR_SUCCESS : GetLastError();
    SecureZeroMemory(&control, sizeof(control));
    CloseHandle(device);
    LogServiceMessage(unlocked
        ? L"Direct LocalSystem maintenance unlock succeeded."
        : L"Direct LocalSystem maintenance unlock failed. win32="
            + std::to_wstring(unlockError));
    return unlocked ? DirectUnlockResult::Succeeded : DirectUnlockResult::Failed;
}

bool AppendPendingDeleteOperation(const std::wstring& driverPath) {
    constexpr wchar_t kSessionManagerKey[] =
        L"SYSTEM\\CurrentControlSet\\Control\\Session Manager";
    constexpr wchar_t kPendingOperationsValue[] = L"PendingFileRenameOperations";
    HKEY key = nullptr;
    LONG result = RegOpenKeyExW(
        HKEY_LOCAL_MACHINE, kSessionManagerKey, 0,
        KEY_QUERY_VALUE | KEY_SET_VALUE, &key);
    if (result != ERROR_SUCCESS) {
        LogServiceMessage(
            L"Unable to open Session Manager recovery state. win32="
            + std::to_wstring(result));
        return false;
    }

    DWORD type = 0;
    DWORD existingBytes = 0;
    result = RegQueryValueExW(
        key, kPendingOperationsValue, nullptr, &type, nullptr, &existingBytes);
    if (result != ERROR_SUCCESS && result != ERROR_FILE_NOT_FOUND) {
        RegCloseKey(key);
        LogServiceMessage(
            L"Unable to query pending reboot operations. win32="
            + std::to_wstring(result));
        return false;
    }
    if (result == ERROR_SUCCESS && type != REG_MULTI_SZ) {
        RegCloseKey(key);
        LogServiceMessage(L"Pending reboot operations have an unexpected registry type.");
        return false;
    }

    std::vector<wchar_t> operations;
    if (result == ERROR_SUCCESS && existingBytes >= sizeof(wchar_t)) {
        operations.resize(existingBytes / sizeof(wchar_t));
        DWORD bytesRead = existingBytes;
        result = RegQueryValueExW(
            key, kPendingOperationsValue, nullptr, &type,
            reinterpret_cast<LPBYTE>(operations.data()), &bytesRead);
        if (result != ERROR_SUCCESS) {
            RegCloseKey(key);
            LogServiceMessage(
                L"Unable to read pending reboot operations. win32="
                + std::to_wstring(result));
            return false;
        }
        operations.resize(bytesRead / sizeof(wchar_t));
        if (operations.empty() || operations.back() != L'\0') {
            RegCloseKey(key);
            LogServiceMessage(L"Pending reboot operations are not properly terminated.");
            return false;
        }
        // Remove only the final list terminator. Other trailing NULs may be the
        // empty destination of an existing delete operation and must be kept.
        operations.pop_back();
    }

    const std::wstring nativeDriverPath = L"\\??\\" + driverPath;
    operations.insert(operations.end(), nativeDriverPath.begin(), nativeDriverPath.end());
    operations.push_back(L'\0'); // Source path terminator.
    operations.push_back(L'\0'); // Empty destination means delete at reboot.
    operations.push_back(L'\0'); // REG_MULTI_SZ list terminator.

    result = RegSetValueExW(
        key, kPendingOperationsValue, 0, REG_MULTI_SZ,
        reinterpret_cast<const BYTE*>(operations.data()),
        static_cast<DWORD>(operations.size() * sizeof(wchar_t)));
    RegCloseKey(key);
    if (result != ERROR_SUCCESS) {
        LogServiceMessage(
            L"Unable to register boot-time driver removal. win32="
            + std::to_wstring(result));
        return false;
    }
    LogServiceMessage(
        L"Driver removal registered directly with Session Manager: " + driverPath);
    return true;
}

bool ScheduleDriverRemovalAtReboot() {
    std::vector<wchar_t> systemDirectory(32768, L'\0');
    const UINT length = GetSystemDirectoryW(
        systemDirectory.data(), static_cast<UINT>(systemDirectory.size()));
    if (length == 0 || length >= systemDirectory.size()) {
        LogServiceMessage(L"Unable to resolve the system driver directory for reboot recovery.");
        return false;
    }
    const std::wstring driverPath = std::wstring(systemDirectory.data(), length)
        + L"\\drivers\\PersonalSafer.sys";
    if (MoveFileExW(driverPath.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
        LogServiceMessage(L"Driver removal scheduled for the next reboot: " + driverPath);
        return true;
    }
    const DWORD error = GetLastError();
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
        LogServiceMessage(L"Driver file is already absent; reboot is still required to clear the loaded filter.");
        return true;
    }
    LogServiceMessage(
        L"MoveFileEx reboot scheduling was blocked. win32=" + std::to_wstring(error)
        + L"; using direct Session Manager registration.");
    return AppendPendingDeleteOperation(driverPath);
}

bool RequestMaintenanceUnlock() {
    if (!WaitNamedPipeW(kBrokerPipePath, 5'000)) return false;
    HANDLE pipe = CreateFileW(
        kBrokerPipePath, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
        OPEN_EXISTING, 0, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) return false;

    const std::string request = BuildAuthenticatedBrokerRequest(
        "native-maintenance", "protection.unlock", "{\"ttlSeconds\":120}");
    if (request.empty()) {
        CloseHandle(pipe);
        return false;
    }
    DWORD written = 0;
    bool success = WriteFile(
        pipe, request.data(), static_cast<DWORD>(request.size()), &written, nullptr) != FALSE;
    std::string response;
    const ULONGLONG deadline = GetTickCount64() + 5'000;
    while (success && GetTickCount64() < deadline) {
        DWORD available = 0;
        if (!PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr)) {
            success = false;
            break;
        }
        if (available > 0) {
            std::vector<char> buffer(static_cast<size_t>(available) + 1, '\0');
            DWORD read = 0;
            success = ReadFile(pipe, buffer.data(), available, &read, nullptr) != FALSE;
            if (success) response.append(buffer.data(), read);
            if (response.find('\n') != std::string::npos) break;
        }
        Sleep(25);
    }
    CloseHandle(pipe);
    const bool unlocked = success &&
        response.find("\"id\":\"native-maintenance\"") != std::string::npos &&
        response.find("\"success\":true") != std::string::npos;
    LogServiceMessage(unlocked
        ? L"Maintenance protection unlock accepted by broker."
        : L"Maintenance protection unlock through broker was unavailable.");
    return unlocked;
}

bool RunInstalledMaintenanceUnlock(const std::wstring& installDirectory) {
    if (installDirectory.empty()) return false;
    const std::wstring executable = installDirectory + L"\\PersonalSafer.exe";
    if (GetFileAttributesW(executable.c_str()) == INVALID_FILE_ATTRIBUTES) return false;
    const std::wstring outputDirectory = ServiceLogPath() + L".maintenance";
    std::wstring commandLine = L"\"" + executable
        + L"\" --ps-maintenance-action=unlock --ps-maintenance-out=\""
        + outputDirectory + L"\"";
    std::vector<wchar_t> mutableCommand(commandLine.begin(), commandLine.end());
    mutableCommand.push_back(L'\0');
    STARTUPINFOW startup = {};
    PROCESS_INFORMATION process = {};
    startup.cb = sizeof(startup);
    if (!CreateProcessW(
            executable.c_str(), mutableCommand.data(), nullptr, nullptr, FALSE,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT, nullptr,
            installDirectory.c_str(), &startup, &process)) {
        return false;
    }
    CloseHandle(process.hThread);
    const DWORD waitResult = WaitForSingleObject(process.hProcess, 15'000);
    DWORD exitCode = ERROR_TIMEOUT;
    if (waitResult == WAIT_OBJECT_0) GetExitCodeProcess(process.hProcess, &exitCode);
    else TerminateProcess(process.hProcess, ERROR_TIMEOUT);
    CloseHandle(process.hProcess);
    LogServiceMessage(
        L"Installed maintenance unlock exit=" + std::to_wstring(exitCode));
    return waitResult == WAIT_OBJECT_0 && exitCode == 0;
}

bool StopInteractiveClients() {
    EnablePrivilege(L"SeDebugPrivilege");
    const ULONGLONG deadline = GetTickCount64() + 15'000;
    while (GetTickCount64() < deadline) {
        bool found = false;
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot == INVALID_HANDLE_VALUE) return false;
        PROCESSENTRY32W entry = {};
        entry.dwSize = sizeof(entry);
        if (Process32FirstW(snapshot, &entry)) {
            do {
                if (_wcsicmp(entry.szExeFile, L"PersonalSafer.exe") != 0) continue;
                DWORD sessionId = 0;
                if (!ProcessIdToSessionId(entry.th32ProcessID, &sessionId) || sessionId == 0) {
                    continue;
                }
                found = true;
                HANDLE process = OpenProcess(
                    PROCESS_TERMINATE | SYNCHRONIZE, FALSE, entry.th32ProcessID);
                if (process != nullptr) {
                    LogServiceMessage(
                        L"Stopping interactive client. pid="
                        + std::to_wstring(entry.th32ProcessID));
                    TerminateProcess(process, ERROR_PROCESS_ABORTED);
                    WaitForSingleObject(process, 5'000);
                    CloseHandle(process);
                }
            } while (Process32NextW(snapshot, &entry));
        }
        CloseHandle(snapshot);
        if (!found) return true;
        Sleep(100);
    }
    return false;
}

bool StopServiceNative(const wchar_t* serviceName, bool removeService) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm == nullptr) return false;
    SC_HANDLE service = OpenServiceW(
        scm, serviceName,
        SERVICE_QUERY_STATUS | SERVICE_STOP | SERVICE_CHANGE_CONFIG | DELETE);
    if (service == nullptr) {
        const DWORD error = GetLastError();
        CloseServiceHandle(scm);
        return error == ERROR_SERVICE_DOES_NOT_EXIST;
    }

    ChangeServiceConfigW(
        service, SERVICE_NO_CHANGE, SERVICE_DISABLED, SERVICE_NO_CHANGE,
        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
    if (_wcsicmp(serviceName, kServiceName) == 0) {
        SERVICE_FAILURE_ACTIONSW failureActions = {};
        ChangeServiceConfig2W(service, SERVICE_CONFIG_FAILURE_ACTIONS, &failureActions);
    }

    SERVICE_STATUS_PROCESS status = {};
    DWORD bytesNeeded = 0;
    if (QueryServiceStatusEx(
            service, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status),
            sizeof(status), &bytesNeeded) && status.dwCurrentState != SERVICE_STOPPED) {
        SERVICE_STATUS controlStatus = {};
        ControlService(service, SERVICE_CONTROL_STOP, &controlStatus);
        const ULONGLONG deadline = GetTickCount64() + 20'000;
        do {
            Sleep(100);
            QueryServiceStatusEx(
                service, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status),
                sizeof(status), &bytesNeeded);
        } while (status.dwCurrentState != SERVICE_STOPPED && GetTickCount64() < deadline);
    }
    const bool stopped = status.dwCurrentState == SERVICE_STOPPED;
    const bool removed = !removeService || (stopped && DeleteService(service) != FALSE) ||
        GetLastError() == ERROR_SERVICE_MARKED_FOR_DELETE;
    CloseServiceHandle(service);
    CloseServiceHandle(scm);
    return stopped && removed;
}

int RunMaintenanceStopAsSystem(const std::wstring& installDirectory) {
    LogServiceMessage(L"LocalSystem maintenance stop requested.");
    if (!IsRunningAsLocalSystem()) {
        LogServiceMessage(L"Maintenance worker is not running as LocalSystem.");
        return ERROR_ELEVATION_REQUIRED;
    }

    const bool filterLoaded = IsFilterLoaded();
    if (filterLoaded) {
        const DirectUnlockResult directUnlock = SendDirectMaintenanceUnlock(installDirectory);
        if (directUnlock == DirectUnlockResult::DeviceUnavailable) {
            LogServiceMessage(
                L"The minifilter is loaded but its control device is missing; reboot recovery is required.");
            return ScheduleDriverRemovalAtReboot() ? ERROR_SUCCESS_REBOOT_REQUIRED : ERROR_ACCESS_DENIED;
        }
        if (directUnlock != DirectUnlockResult::Succeeded &&
            !RunInstalledMaintenanceUnlock(installDirectory) &&
            !RequestMaintenanceUnlock()) {
            LogServiceMessage(L"Unable to unlock driver protection before stopping the client.");
            return ERROR_ACCESS_DENIED;
        }
    }
    if (!StopInteractiveClients()) {
        LogServiceMessage(L"Interactive PersonalSafer client processes did not stop.");
        return ERROR_PROCESS_ABORTED;
    }
    if (!StopServiceNative(kServiceName, true)) {
        LogServiceMessage(L"Broker service did not stop cleanly.");
        return ERROR_SERVICE_REQUEST_TIMEOUT;
    }

    if (filterLoaded) {
        EnablePrivilege(L"SeLoadDriverPrivilege");
        const HRESULT unloadResult = FilterUnload(kDriverServiceName);
        const ULONGLONG deadline = GetTickCount64() + 20'000;
        while (IsFilterLoaded() && GetTickCount64() < deadline) Sleep(100);
        if (IsFilterLoaded()) {
            wchar_t message[128] = {};
            swprintf_s(message, L"FilterUnload failed. hresult=0x%08lX", unloadResult);
            LogServiceMessage(message);
            return ERROR_SERVICE_REQUEST_TIMEOUT;
        }
    }
    if (!StopServiceNative(kDriverServiceName, false)) {
        LogServiceMessage(L"Driver service did not reach the stopped state.");
        return ERROR_SERVICE_REQUEST_TIMEOUT;
    }
    LogServiceMessage(L"Native maintenance stop completed.");
    return 0;
}

void WINAPI MaintenanceServiceMain(DWORD, wchar_t**) {
    g_statusHandle = RegisterServiceCtrlHandlerExW(
        kMaintenanceServiceName, ServiceControlHandler, nullptr);
    if (g_statusHandle == nullptr) return;
    ReportStatus(SERVICE_START_PENDING, NO_ERROR, 60'000);
    const DWORD result = static_cast<DWORD>(
        RunMaintenanceStopAsSystem(g_maintenanceInstallDirectory));
    ReportStatus(SERVICE_STOPPED, result);
}

int RunMaintenanceThroughScm(const std::wstring& installDirectory) {
    LogServiceMessage(L"Native maintenance launcher requested.");
    if (!IsElevated()) {
        LogServiceMessage(L"Native maintenance launcher requires elevation.");
        return ERROR_ELEVATION_REQUIRED;
    }

    std::vector<wchar_t> modulePath(32768, L'\0');
    const DWORD moduleLength = GetModuleFileNameW(
        nullptr, modulePath.data(), static_cast<DWORD>(modulePath.size()));
    if (moduleLength == 0 || moduleLength >= modulePath.size()) return GetLastError();

    std::vector<wchar_t> programData(32768, L'\0');
    const DWORD programDataLength = GetEnvironmentVariableW(
        L"ProgramData", programData.data(), static_cast<DWORD>(programData.size()));
    const std::wstring programDataRoot =
        programDataLength > 0 && programDataLength < programData.size()
        ? std::wstring(programData.data(), programDataLength)
        : L"C:\\ProgramData";
    const std::wstring productDirectory = programDataRoot + L"\\PersonalSafer";
    const std::wstring maintenanceDirectory = productDirectory + L"\\maintenance";
    CreateDirectoryW(productDirectory.c_str(), nullptr);
    CreateDirectoryW(maintenanceDirectory.c_str(), nullptr);
    const std::wstring workerPath = maintenanceDirectory
        + L"\\PersonalSaferMaintenance-" + std::to_wstring(GetCurrentProcessId()) + L".exe";
    if (!CopyFileW(modulePath.data(), workerPath.c_str(), FALSE)) {
        const DWORD error = GetLastError();
        LogServiceMessage(L"Unable to stage maintenance worker. win32=" + std::to_wstring(error));
        return static_cast<int>(error);
    }
    const std::wstring binaryPath = L"\"" + workerPath
        + L"\" --maintenance-service --install-dir=\"" + installDirectory + L"\"";

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (scm == nullptr) {
        const DWORD error = GetLastError();
        DeleteFileW(workerPath.c_str());
        return static_cast<int>(error);
    }
    SC_HANDLE stale = OpenServiceW(
        scm, kMaintenanceServiceName, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (stale != nullptr) {
        SERVICE_STATUS ignored = {};
        ControlService(stale, SERVICE_CONTROL_STOP, &ignored);
        DeleteService(stale);
        CloseServiceHandle(stale);
        Sleep(250);
    }

    SC_HANDLE service = nullptr;
    const ULONGLONG createDeadline = GetTickCount64() + 10'000;
    do {
        service = CreateServiceW(
            scm, kMaintenanceServiceName, L"PersonalSafer maintenance worker",
            SERVICE_START | SERVICE_QUERY_STATUS | DELETE,
            SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
            binaryPath.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
        if (service != nullptr || GetLastError() != ERROR_SERVICE_MARKED_FOR_DELETE) break;
        Sleep(100);
    } while (GetTickCount64() < createDeadline);
    if (service == nullptr) {
        const DWORD error = GetLastError();
        CloseServiceHandle(scm);
        DeleteFileW(workerPath.c_str());
        LogServiceMessage(L"Unable to create maintenance service. win32=" + std::to_wstring(error));
        return static_cast<int>(error);
    }

    if (!StartServiceW(service, 0, nullptr)) {
        const DWORD error = GetLastError();
        DeleteService(service);
        CloseServiceHandle(service);
        CloseServiceHandle(scm);
        DeleteFileW(workerPath.c_str());
        LogServiceMessage(L"Unable to start maintenance service. win32=" + std::to_wstring(error));
        return static_cast<int>(error);
    }

    SERVICE_STATUS_PROCESS status = {};
    DWORD bytesNeeded = 0;
    const ULONGLONG deadline = GetTickCount64() + 75'000;
    do {
        QueryServiceStatusEx(
            service, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status),
            sizeof(status), &bytesNeeded);
        if (status.dwCurrentState == SERVICE_STOPPED) break;
        Sleep(100);
    } while (GetTickCount64() < deadline);

    int result = status.dwCurrentState == SERVICE_STOPPED
        ? static_cast<int>(status.dwWin32ExitCode)
        : static_cast<int>(ERROR_SERVICE_REQUEST_TIMEOUT);
    DeleteService(service);
    CloseServiceHandle(service);
    CloseServiceHandle(scm);
    const ULONGLONG deleteDeadline = GetTickCount64() + 5'000;
    while (!DeleteFileW(workerPath.c_str()) && GetTickCount64() < deleteDeadline) Sleep(50);
    LogServiceMessage(L"Native maintenance service completed. win32=" + std::to_wstring(result));
    return result;
}

void ReportStatus(DWORD state, DWORD win32ExitCode, DWORD waitHint) {
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    g_status.dwWin32ExitCode = win32ExitCode;
    g_status.dwWaitHint = waitHint;
    g_status.dwCheckPoint = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING
        ? ++g_statusCheckpoint
        : 0;
    g_status.dwControlsAccepted = state == SERVICE_RUNNING
        ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        : 0;
    SetServiceStatus(g_statusHandle, &g_status);
}

std::wstring ModuleDirectory() {
    std::vector<wchar_t> path(32768, L'\0');
    DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (length == 0 || length >= path.size()) return {};
    std::wstring value(path.data(), length);
    const size_t separator = value.find_last_of(L"\\/");
    return separator == std::wstring::npos ? std::wstring() : value.substr(0, separator);
}

std::wstring ParentDirectory(const std::wstring& path) {
    const size_t separator = path.find_last_of(L"\\/");
    return separator == std::wstring::npos ? std::wstring() : path.substr(0, separator);
}

void CloseBrokerJob() {
    if (g_brokerJob == nullptr) return;
    CloseHandle(g_brokerJob);
    g_brokerJob = nullptr;
}

bool CreateBrokerJob(DWORD& errorCode) {
    CloseBrokerJob();
    g_brokerJob = CreateJobObjectW(nullptr, nullptr);
    if (g_brokerJob == nullptr) {
        errorCode = GetLastError();
        return false;
    }
    if (!SetHandleInformation(g_brokerJob, HANDLE_FLAG_INHERIT, 0)) {
        errorCode = GetLastError();
        CloseBrokerJob();
        return false;
    }
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(
            g_brokerJob, JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
        errorCode = GetLastError();
        CloseBrokerJob();
        return false;
    }
    errorCode = ERROR_SUCCESS;
    return true;
}

bool StartBrokerChild(DWORD& errorCode) {
    const std::wstring brokerDirectory = ModuleDirectory();
    const std::wstring installDirectory = ParentDirectory(ParentDirectory(brokerDirectory));
    const std::wstring executable = installDirectory + L"\\PersonalSafer.exe";
    const std::wstring resourcesDirectory = installDirectory + L"\\resources";
    const std::wstring brokerEntry =
        resourcesDirectory + L"\\broker-runtime\\broker_entry.js";
    std::wstring commandLine = L"\"" + executable + L"\" \"" + brokerEntry + L"\"";
    std::vector<wchar_t> mutableCommand(commandLine.begin(), commandLine.end());
    mutableCommand.push_back(L'\0');

    ScopedEnvironmentOverride runAsNode(L"ELECTRON_RUN_AS_NODE", L"1");
    ScopedEnvironmentOverride brokerMode(L"PS_SYSTEM_BROKER", L"1");
    ScopedEnvironmentOverride packagedMode(L"PS_SYSTEM_BROKER_PACKAGED", L"1");
    ScopedEnvironmentOverride resourcesPath(L"PS_RESOURCES_PATH", resourcesDirectory);
    ScopedEnvironmentOverride executablePath(L"PS_EXECUTABLE_PATH", executable);
    ScopedEnvironmentOverride userDataPath(
        L"PS_USER_DATA_PATH", ParentDirectory(ParentDirectory(ServiceLogPath())));
    ScopedEnvironmentOverride brokerAuthTokenPath(
        L"PS_BROKER_AUTH_TOKEN_PATH", g_brokerAuthTokenPath);

    STARTUPINFOW startup = {};
    PROCESS_INFORMATION process = {};
    startup.cb = sizeof(startup);
    if (!CreateBrokerJob(errorCode)) {
        LogServiceMessage(
            L"Broker child job initialization failed. win32="
            + std::to_wstring(errorCode));
        return false;
    }
    const BOOL created = CreateProcessW(
        executable.c_str(), mutableCommand.data(), nullptr, nullptr, FALSE,
        CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED, nullptr,
        installDirectory.c_str(), &startup, &process);
    if (!created) {
        errorCode = GetLastError();
        LogServiceMessage(
            L"CreateProcess failed. executable=" + executable
            + L" entry=" + brokerEntry
            + L" win32=" + std::to_wstring(errorCode));
        CloseBrokerJob();
        return false;
    }
    if (!AssignProcessToJobObject(g_brokerJob, process.hProcess)) {
        errorCode = GetLastError();
        TerminateProcess(process.hProcess, ERROR_PROCESS_ABORTED);
        WaitForSingleObject(process.hProcess, 5'000);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        CloseBrokerJob();
        LogServiceMessage(
            L"Broker child job assignment failed. win32="
            + std::to_wstring(errorCode));
        return false;
    }
    if (ResumeThread(process.hThread) == static_cast<DWORD>(-1)) {
        errorCode = GetLastError();
        TerminateProcess(process.hProcess, ERROR_PROCESS_ABORTED);
        WaitForSingleObject(process.hProcess, 5'000);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        CloseBrokerJob();
        LogServiceMessage(
            L"Broker child resume failed. win32=" + std::to_wstring(errorCode));
        return false;
    }
    CloseHandle(process.hThread);
    g_childProcess = process.hProcess;
    g_childProcessId = process.dwProcessId;
    errorCode = NO_ERROR;
    LogServiceMessage(
        L"Broker child started. pid=" + std::to_wstring(process.dwProcessId)
        + L" executable=" + executable + L" entry=" + brokerEntry
        + L" runtime=node");
    return true;
}

bool WaitForBrokerReady(DWORD& errorCode) {
    const ULONGLONG deadline = GetTickCount64() + kBrokerStartupTimeoutMs;
    ULONGLONG nextStatusUpdate = GetTickCount64();
    DWORD lastUnexpectedServerProcessId = 0;
    while (GetTickCount64() < deadline) {
        if (g_stopEvent != nullptr && WaitForSingleObject(g_stopEvent, 0) == WAIT_OBJECT_0) {
            errorCode = ERROR_CANCELLED;
            LogServiceMessage(L"Broker startup cancelled by service stop request.");
            return false;
        }
        if (g_childProcess != nullptr && WaitForSingleObject(g_childProcess, 0) == WAIT_OBJECT_0) {
            DWORD childExitCode = ERROR_PROCESS_ABORTED;
            GetExitCodeProcess(g_childProcess, &childExitCode);
            errorCode = ERROR_PROCESS_ABORTED;
            LogServiceMessage(
                L"Broker child exited before pipe readiness. childExit="
                + std::to_wstring(childExitCode));
            return false;
        }
        if (WaitNamedPipeW(kBrokerPipePath, 250)) {
            HANDLE pipe = CreateFileW(
                kBrokerPipePath, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                OPEN_EXISTING, 0, nullptr);
            DWORD serverProcessId = 0;
            const bool pipeIdentityAvailable = pipe != INVALID_HANDLE_VALUE &&
                GetNamedPipeServerProcessId(pipe, &serverProcessId) != FALSE;
            if (pipe != INVALID_HANDLE_VALUE) CloseHandle(pipe);
            const bool childExited = g_childProcess == nullptr ||
                WaitForSingleObject(g_childProcess, 0) == WAIT_OBJECT_0;
            const BrokerPipeReadiness readiness = EvaluateBrokerPipeReadiness(
                g_childProcessId, serverProcessId, pipeIdentityAvailable, childExited);
            if (readiness == BrokerPipeReadiness::ChildExited) {
                DWORD childExitCode = ERROR_PROCESS_ABORTED;
                if (g_childProcess != nullptr) {
                    GetExitCodeProcess(g_childProcess, &childExitCode);
                }
                errorCode = ERROR_PROCESS_ABORTED;
                LogServiceMessage(
                    L"Broker child exited during pipe identity validation. childExit="
                    + std::to_wstring(childExitCode));
                return false;
            }
            if (readiness == BrokerPipeReadiness::Ready) {
                errorCode = NO_ERROR;
                LogServiceMessage(
                    L"Broker control pipe is ready for child pid="
                    + std::to_wstring(g_childProcessId) + L".");
                return true;
            }
            if (pipeIdentityAvailable && serverProcessId != g_childProcessId &&
                serverProcessId != lastUnexpectedServerProcessId) {
                lastUnexpectedServerProcessId = serverProcessId;
                LogServiceMessage(
                    L"Ignoring broker pipe owned by unexpected pid="
                    + std::to_wstring(serverProcessId)
                    + L" expectedPid=" + std::to_wstring(g_childProcessId));
            }
        }
        WaitForSingleObject(g_childProcess, 200);
        if (GetTickCount64() >= nextStatusUpdate) {
            ReportStatus(SERVICE_START_PENDING, NO_ERROR, kBrokerStartupTimeoutMs + 5'000);
            nextStatusUpdate = GetTickCount64() + 2'000;
        }
    }
    errorCode = ERROR_TIMEOUT;
    LogServiceMessage(
        L"Timed out waiting for broker control pipe. win32="
        + std::to_wstring(GetLastError()));
    return false;
}

void RequestBrokerShutdown() {
    if (!WaitNamedPipeW(kBrokerPipePath, 1'000)) return;
    HANDLE pipe = CreateFileW(
        kBrokerPipePath,
        GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr);
    if (pipe == INVALID_HANDLE_VALUE) return;
    const std::string request = BuildAuthenticatedBrokerRequest(
        "service-stop", "service.shutdown");
    if (request.empty()) {
        CloseHandle(pipe);
        return;
    }
    DWORD written = 0;
    WriteFile(pipe, request.data(), static_cast<DWORD>(request.size()), &written, nullptr);
    FlushFileBuffers(pipe);
    CloseHandle(pipe);
}

void StopBrokerChild() {
    if (g_childProcess != nullptr) {
        if (WaitForSingleObject(g_childProcess, 0) == WAIT_TIMEOUT) {
            RequestBrokerShutdown();
        }
        if (WaitForSingleObject(g_childProcess, 5'000) == WAIT_TIMEOUT) {
            TerminateProcess(g_childProcess, ERROR_PROCESS_ABORTED);
            WaitForSingleObject(g_childProcess, 5'000);
        }
        CloseHandle(g_childProcess);
        g_childProcess = nullptr;
    }
    g_childProcessId = 0;
    CloseBrokerJob();
}

DWORD WINAPI ServiceControlHandler(DWORD control, DWORD, void*, void*) {
    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        ReportStatus(SERVICE_STOP_PENDING, NO_ERROR, 10'000);
        if (g_stopEvent != nullptr) SetEvent(g_stopEvent);
    }
    return NO_ERROR;
}

void WINAPI ServiceMain(DWORD, wchar_t**) {
    g_statusHandle = RegisterServiceCtrlHandlerExW(kServiceName, ServiceControlHandler, nullptr);
    if (g_statusHandle == nullptr) return;
    ReportStatus(SERVICE_START_PENDING, NO_ERROR, 15'000);
    LogServiceMessage(L"Service start requested.");
    g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    DWORD startupError = g_stopEvent == nullptr ? GetLastError() : NO_ERROR;
    if (g_stopEvent != nullptr && !ProvisionBrokerAuthToken(startupError)) {
        LogServiceMessage(
            L"Broker internal authentication initialization failed. win32="
            + std::to_wstring(startupError));
    }
    if (g_stopEvent == nullptr || !g_brokerAuthTokenLoaded || !StartBrokerChild(startupError)) {
        ReportStatus(SERVICE_STOPPED, startupError);
        if (g_stopEvent != nullptr) CloseHandle(g_stopEvent);
        g_stopEvent = nullptr;
        return;
    }

    if (!WaitForBrokerReady(startupError)) {
        StopBrokerChild();
        CloseHandle(g_stopEvent);
        g_stopEvent = nullptr;
        ReportStatus(SERVICE_STOPPED, startupError);
        return;
    }

    ReportStatus(SERVICE_RUNNING);
    LogServiceMessage(L"Service is running and broker pipe is ready.");
    HANDLE handles[] = { g_stopEvent, g_childProcess };
    const DWORD waitResult = WaitForMultipleObjects(2, handles, FALSE, INFINITE);
    const DWORD waitError = waitResult == WAIT_FAILED ? GetLastError() : NO_ERROR;
    DWORD childExitCode = STILL_ACTIVE;
    if (waitResult == WAIT_OBJECT_0 + 1) {
        GetExitCodeProcess(g_childProcess, &childExitCode);
        LogServiceMessage(
            L"Broker child exited unexpectedly. childExit="
            + std::to_wstring(childExitCode));
    } else if (waitResult != WAIT_OBJECT_0) {
        LogServiceMessage(
            L"Service wait failed. waitResult=" + std::to_wstring(waitResult)
            + L" win32=" + std::to_wstring(waitError));
    }
    const DWORD serviceExitCode = ResolveServiceExitCode(
        waitResult, childExitCode, waitError);
    StopBrokerChild();
    CloseHandle(g_stopEvent);
    g_stopEvent = nullptr;
    LogServiceMessage(
        L"Service stopped. win32=" + std::to_wstring(serviceExitCode));
    ReportStatus(SERVICE_STOPPED, serviceExitCode);
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    std::wstring installDirectory;
    constexpr wchar_t prefix[] = L"--install-dir=";
    for (int index = 1; index < argc; ++index) {
        if (_wcsnicmp(argv[index], prefix, _countof(prefix) - 1) == 0) {
            installDirectory = argv[index] + _countof(prefix) - 1;
        }
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--broker-auth-contract-test") == 0) {
        return BrokerAuthContractKnownAnswer() && BrokerLifecycleContractKnownAnswer()
            ? 0
            : static_cast<int>(ERROR_INVALID_DATA);
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--maintenance-stop") == 0) {
        return RunMaintenanceThroughScm(installDirectory);
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--maintenance-service") == 0) {
        g_maintenanceInstallDirectory = installDirectory;
        SERVICE_TABLE_ENTRYW maintenanceTable[] = {
            { const_cast<wchar_t*>(kMaintenanceServiceName), MaintenanceServiceMain },
            { nullptr, nullptr },
        };
        if (StartServiceCtrlDispatcherW(maintenanceTable)) return 0;
        return static_cast<int>(GetLastError());
    }
    LogServiceMessage(L"Service host process entry.");
    SERVICE_TABLE_ENTRYW serviceTable[] = {
        { const_cast<wchar_t*>(kServiceName), ServiceMain },
        { nullptr, nullptr },
    };
    if (StartServiceCtrlDispatcherW(serviceTable)) return 0;
    const DWORD errorCode = GetLastError();
    LogServiceMessage(
        L"StartServiceCtrlDispatcher failed. win32=" + std::to_wstring(errorCode));
    return static_cast<int>(errorCode);
}
