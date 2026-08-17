#include "uninstall_authorization.h"

#include <bcrypt.h>
#include <sddl.h>

#include <array>
#include <vector>

namespace {

constexpr DWORD kSessionMagic = 0x41555350; // PSUA
constexpr DWORD kSessionVersion = 1;
constexpr ULONGLONG kSessionTtl100ns = 2ULL * 60ULL * 10'000'000ULL;
constexpr size_t kMaximumInputBytes = 64 * 1024;
constexpr size_t kNonceBytes = 32;
constexpr size_t kMaximumHandleBytes = 128;

#pragma pack(push, 1)
struct StoredSession {
    DWORD magic;
    DWORD version;
    DWORD launcherProcessId;
    ULONGLONG launcherCreationTime;
    ULONGLONG expiresAt;
    UCHAR transactionNonce[kNonceBytes];
    DWORD pendingHandleLength;
    char pendingHandle[kMaximumHandleBytes];
    DWORD scope;
    char manifestSha256[64];
};
struct StoredUpgradeReceipt {
    DWORD magic;
    DWORD version;
    DWORD launcherProcessId;
    ULONGLONG launcherCreationTime;
    ULONGLONG expiresAt;
    char manifestSha256[64];
};
#pragma pack(pop)

ULONGLONG FileTimeValue(const FILETIME& value) {
    ULARGE_INTEGER converted = {};
    converted.LowPart = value.dwLowDateTime;
    converted.HighPart = value.dwHighDateTime;
    return converted.QuadPart;
}

ULONGLONG CurrentFileTime() {
    FILETIME value = {};
    GetSystemTimeAsFileTime(&value);
    return FileTimeValue(value);
}

std::wstring ProgramDataRoot() {
    std::vector<wchar_t> value(32768, L'\0');
    const DWORD length = GetEnvironmentVariableW(
        L"ProgramData", value.data(), static_cast<DWORD>(value.size()));
    return length > 0 && length < value.size()
        ? std::wstring(value.data(), length)
        : L"C:\\ProgramData";
}

bool ApplySystemOnlyAcl(const std::wstring& path) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    constexpr wchar_t kSystemOnlySddl[] = L"D:P(A;;FA;;;SY)";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            kSystemOnlySddl, SDDL_REVISION_1, &descriptor, nullptr)) return false;
    const bool applied = SetFileSecurityW(
        path.c_str(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        descriptor) != FALSE;
    LocalFree(descriptor);
    return applied;
}

bool ApplySessionDirectoryAcl(const std::wstring& path) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    // Administrators may create a new entry, but cannot list, read, rewrite or
    // delete a published SYSTEM-only session file.
    constexpr wchar_t kSessionDirectorySddl[] =
        L"D:P(A;;FA;;;SY)(A;;0x00000006;;;BA)";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            kSessionDirectorySddl, SDDL_REVISION_1, &descriptor, nullptr)) return false;
    const bool applied = SetFileSecurityW(
        path.c_str(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        descriptor) != FALSE;
    LocalFree(descriptor);
    return applied;
}

bool EnsureSessionDirectory(std::wstring& path, DWORD& error) {
    const std::wstring product = ProgramDataRoot() + L"\\PersonalSafer";
    const std::wstring maintenance = product + L"\\maintenance";
    const std::wstring sessions = maintenance + L"\\uninstall-sessions";
    for (const auto& directory : { product, maintenance, sessions }) {
        if (!CreateDirectoryW(directory.c_str(), nullptr) &&
            GetLastError() != ERROR_ALREADY_EXISTS) {
            error = GetLastError();
            return false;
        }
    }
    if (!ApplySessionDirectoryAcl(sessions)) {
        error = GetLastError();
        return false;
    }
    path = sessions;
    error = ERROR_SUCCESS;
    return true;
}

std::string HexLower(const UCHAR* input, size_t length) {
    constexpr char hex[] = "0123456789abcdef";
    std::string output(length * 2, '\0');
    for (size_t index = 0; index < length; ++index) {
        output[index * 2] = hex[input[index] >> 4];
        output[index * 2 + 1] = hex[input[index] & 0x0f];
    }
    return output;
}

std::wstring WidenAscii(const std::string& value) {
    return std::wstring(value.begin(), value.end());
}

bool QueryProcessCreationTime(DWORD processId, ULONGLONG& creationTime) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, processId);
    if (process == nullptr) return false;
    FILETIME creation = {}, exit = {}, kernel = {}, user = {};
    const bool valid = GetProcessTimes(process, &creation, &exit, &kernel, &user) != FALSE &&
        WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
    CloseHandle(process);
    if (valid) creationTime = FileTimeValue(creation);
    return valid;
}

bool MatchesLiveProcessIdentity(DWORD processId, ULONGLONG expectedCreationTime) {
    ULONGLONG currentLauncherCreationTime = 0;
    return processId != 0 && expectedCreationTime != 0 &&
        QueryProcessCreationTime(processId, currentLauncherCreationTime) &&
        currentLauncherCreationTime == expectedCreationTime;
}

bool BuildLauncherReceiptSddl(DWORD processId, std::wstring& sddl) {
    sddl.clear();
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
    if (process == nullptr) return false;
    HANDLE token = nullptr;
    const bool opened = OpenProcessToken(process, TOKEN_QUERY, &token) != FALSE;
    CloseHandle(process);
    if (!opened) return false;
    DWORD required = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &required);
    std::vector<BYTE> buffer(required);
    const bool queried = required > 0 && GetTokenInformation(
        token, TokenUser, buffer.data(), required, &required) != FALSE;
    CloseHandle(token);
    if (!queried) return false;
    LPWSTR sid = nullptr;
    const auto* user = reinterpret_cast<const TOKEN_USER*>(buffer.data());
    if (!ConvertSidToStringSidW(user->User.Sid, &sid)) return false;
    sddl = L"D:P(A;;FA;;;SY)(A;;FRSD;;;" + std::wstring(sid) + L")";
    LocalFree(sid);
    return true;
}

bool IsExpectedSessionPath(const std::wstring& path) {
    std::wstring directory;
    DWORD ignored = ERROR_SUCCESS;
    if (!EnsureSessionDirectory(directory, ignored)) return false;
    const std::wstring prefix = directory + L"\\session-";
    if (path.size() <= prefix.size() + 5 ||
        _wcsnicmp(path.c_str(), prefix.c_str(), prefix.size()) != 0) return false;
    return _wcsicmp(path.c_str() + path.size() - 5, L".psus") == 0 &&
        path.find_first_of(L"/", prefix.size()) == std::wstring::npos &&
        path.find(L"\\", prefix.size()) == std::wstring::npos;
}

bool ValidHandle(const std::string& value) {
    if (value.size() != 43) return false;
    for (const unsigned char character : value) {
        if (!(character >= 'A' && character <= 'Z') &&
            !(character >= 'a' && character <= 'z') &&
            !(character >= '0' && character <= '9') &&
            character != '-' && character != '_') return false;
    }
    return true;
}

} // namespace

bool QueryLiveProcessCreationTime(DWORD processId, ULONGLONG& creationTime) {
    return QueryProcessCreationTime(processId, creationTime);
}

DWORD CreateTrustedUpgradeReceipt(const std::wstring& path, DWORD launcherProcessId,
    ULONGLONG launcherCreationTime, const std::string& manifestSha256) {
    if (manifestSha256.size() != 64 ||
        !MatchesLiveProcessIdentity(launcherProcessId, launcherCreationTime)) return ERROR_ACCESS_DENIED;
    std::wstring ignored; DWORD error = ERROR_SUCCESS;
    if (!EnsureSessionDirectory(ignored, error)) return error;
    StoredUpgradeReceipt receipt = { kSessionMagic, kSessionVersion, launcherProcessId,
        launcherCreationTime, CurrentFileTime() + kSessionTtl100ns, {} };
    memcpy(receipt.manifestSha256, manifestSha256.data(), manifestSha256.size());
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    std::wstring receiptSddl;
    if (!BuildLauncherReceiptSddl(launcherProcessId, receiptSddl)) return ERROR_ACCESS_DENIED;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            receiptSddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) return GetLastError();
    SECURITY_ATTRIBUTES attributes = { sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE };
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, &attributes, CREATE_ALWAYS,
        FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_WRITE_THROUGH, nullptr);
    LocalFree(descriptor);
    if (file == INVALID_HANDLE_VALUE) return GetLastError();
    DWORD written = 0;
    const bool success = WriteFile(file, &receipt, sizeof(receipt), &written, nullptr) &&
        written == sizeof(receipt) && FlushFileBuffers(file);
    error = success ? ERROR_SUCCESS : GetLastError(); CloseHandle(file);
    SecureZeroMemory(&receipt, sizeof(receipt)); return error;
}

DWORD ConsumeTrustedUpgradeReceipt(const std::wstring& path, DWORD launcherProcessId,
    const std::string& manifestSha256) {
    if (manifestSha256.size() != 64) return ERROR_INVALID_DATA;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ | DELETE,
        0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    if (file == INVALID_HANDLE_VALUE) return GetLastError();
    StoredUpgradeReceipt receipt = {}; DWORD read = 0;
    const bool loaded = ReadFile(file, &receipt, sizeof(receipt), &read, nullptr) && read == sizeof(receipt);
    CloseHandle(file);
    const bool valid = loaded && receipt.magic == kSessionMagic && receipt.version == kSessionVersion &&
        receipt.expiresAt > CurrentFileTime() && receipt.launcherProcessId == launcherProcessId &&
        MatchesLiveProcessIdentity(launcherProcessId, receipt.launcherCreationTime) &&
        memcmp(receipt.manifestSha256, manifestSha256.data(), 64) == 0;
    SecureZeroMemory(&receipt, sizeof(receipt));
    return valid ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
}

DWORD ReadUninstallAuthorizationInput(
    const std::wstring& path, const std::string& mode, std::string& input) {
    input.clear();
    if (path.empty() || (mode != "online" && mode != "offline")) {
        return ERROR_INVALID_PARAMETER;
    }
    HANDLE file = CreateFileW(
        path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) return GetLastError();
    LARGE_INTEGER size = {};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 ||
        size.QuadPart > static_cast<LONGLONG>(kMaximumInputBytes)) {
        const DWORD error = GetLastError() == ERROR_SUCCESS ? ERROR_FILE_TOO_LARGE : GetLastError();
        CloseHandle(file);
        return error;
    }
    std::vector<char> value(static_cast<size_t>(size.QuadPart));
    DWORD read = 0;
    const bool success = ReadFile(
        file, value.data(), static_cast<DWORD>(value.size()), &read, nullptr) != FALSE &&
        read == value.size();
    const DWORD error = success ? ERROR_SUCCESS : GetLastError();
    CloseHandle(file);
    if (!success) {
        SecureZeroMemory(value.data(), value.size());
        return error;
    }
    input.assign(value.data(), value.size());
    SecureZeroMemory(value.data(), value.size());
    if (mode == "online") {
        if (input.size() != 8) return ERROR_INVALID_DATA;
        for (const char character : input) {
            if (character < '0' || character > '9') return ERROR_INVALID_DATA;
        }
    }
    return ERROR_SUCCESS;
}

DWORD CreateUninstallMaintenanceSession(
    const std::string& pendingHandle, std::wstring& sessionPath, bool productRepair) {
    sessionPath.clear();
    if (!ValidHandle(pendingHandle)) return ERROR_INVALID_DATA;
    StoredSession stored = {};
    stored.magic = kSessionMagic;
    stored.version = kSessionVersion;
    stored.launcherProcessId = GetCurrentProcessId();
    if (!QueryProcessCreationTime(stored.launcherProcessId, stored.launcherCreationTime)) {
        return GetLastError();
    }
    stored.expiresAt = CurrentFileTime() + kSessionTtl100ns;
    if (BCryptGenRandom(
            nullptr, stored.transactionNonce, static_cast<ULONG>(sizeof(stored.transactionNonce)),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) return ERROR_GEN_FAILURE;
    stored.pendingHandleLength = static_cast<DWORD>(pendingHandle.size());
    memcpy(stored.pendingHandle, pendingHandle.data(), pendingHandle.size());
    stored.scope = productRepair ? 2 : 1;

    std::wstring directory;
    DWORD error = ERROR_SUCCESS;
    if (!EnsureSessionDirectory(directory, error)) {
        SecureZeroMemory(&stored, sizeof(stored));
        return error;
    }
    const std::string transactionNonce = HexLower(
        stored.transactionNonce, sizeof(stored.transactionNonce));
    const std::wstring finalPath = directory + L"\\session-" + WidenAscii(transactionNonce) + L".psus";
    const std::wstring temporaryPath = finalPath + L".tmp";
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    constexpr wchar_t kSystemOnlySddl[] = L"D:P(A;;FA;;;SY)";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            kSystemOnlySddl, SDDL_REVISION_1, &descriptor, nullptr)) {
        SecureZeroMemory(&stored, sizeof(stored));
        return GetLastError();
    }
    SECURITY_ATTRIBUTES attributes = {};
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = descriptor;
    HANDLE file = CreateFileW(
        temporaryPath.c_str(), GENERIC_WRITE, 0, &attributes, CREATE_NEW,
        FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_WRITE_THROUGH, nullptr);
    LocalFree(descriptor);
    if (file == INVALID_HANDLE_VALUE) {
        SecureZeroMemory(&stored, sizeof(stored));
        return GetLastError();
    }
    DWORD written = 0;
    bool success = WriteFile(file, &stored, sizeof(stored), &written, nullptr) != FALSE &&
        written == sizeof(stored) && FlushFileBuffers(file) != FALSE;
    if (!success) error = GetLastError();
    CloseHandle(file);
    if (success) {
        success = MoveFileExW(
            temporaryPath.c_str(), finalPath.c_str(), MOVEFILE_WRITE_THROUGH) != FALSE;
        if (!success) error = GetLastError();
    }
    SecureZeroMemory(&stored, sizeof(stored));
    if (!success) {
        DeleteFileW(temporaryPath.c_str());
        return error;
    }
    sessionPath = finalPath;
    return ERROR_SUCCESS;
}

DWORD CreateUpgradeMaintenanceSession(const std::string& pendingHandle,
    DWORD launcherProcessId, ULONGLONG launcherCreationTime,
    const std::string& manifestSha256, std::wstring& sessionPath) {
    sessionPath.clear();
    if (!ValidHandle(pendingHandle) || manifestSha256.size() != 64 ||
        !MatchesLiveProcessIdentity(launcherProcessId, launcherCreationTime)) return ERROR_ACCESS_DENIED;
    StoredSession stored = {};
    stored.magic = kSessionMagic; stored.version = kSessionVersion;
    stored.launcherProcessId = launcherProcessId;
    stored.launcherCreationTime = launcherCreationTime;
    stored.expiresAt = CurrentFileTime() + kSessionTtl100ns;
    stored.scope = 2;
    stored.pendingHandleLength = static_cast<DWORD>(pendingHandle.size());
    memcpy(stored.pendingHandle, pendingHandle.data(), pendingHandle.size());
    memcpy(stored.manifestSha256, manifestSha256.data(), manifestSha256.size());
    if (BCryptGenRandom(nullptr, stored.transactionNonce,
            static_cast<ULONG>(sizeof(stored.transactionNonce)),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) return ERROR_GEN_FAILURE;
    std::wstring directory; DWORD error = ERROR_SUCCESS;
    if (!EnsureSessionDirectory(directory, error)) return error;
    const std::string nonce = HexLower(stored.transactionNonce, sizeof(stored.transactionNonce));
    const std::wstring finalPath = directory + L"\\session-" + WidenAscii(nonce) + L".psus";
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;FA;;;SY)", SDDL_REVISION_1, &descriptor, nullptr)) return GetLastError();
    SECURITY_ATTRIBUTES attributes = { sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE };
    HANDLE file = CreateFileW(finalPath.c_str(), GENERIC_WRITE, 0, &attributes, CREATE_NEW,
        FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_WRITE_THROUGH, nullptr);
    LocalFree(descriptor);
    if (file == INVALID_HANDLE_VALUE) return GetLastError();
    DWORD written = 0;
    const bool success = WriteFile(file, &stored, sizeof(stored), &written, nullptr) &&
        written == sizeof(stored) && FlushFileBuffers(file);
    error = success ? ERROR_SUCCESS : GetLastError(); CloseHandle(file);
    SecureZeroMemory(&stored, sizeof(stored));
    if (!success) { DeleteFileW(finalPath.c_str()); return error; }
    sessionPath = finalPath; return ERROR_SUCCESS;
}

DWORD ConsumeUninstallMaintenanceSession(
    const std::wstring& sessionPath, UninstallMaintenanceSession& session) {
    ClearUninstallMaintenanceSession(session);
    if (!IsExpectedSessionPath(sessionPath)) return ERROR_ACCESS_DENIED;
    HANDLE file = CreateFileW(
        sessionPath.c_str(), GENERIC_READ | DELETE, 0, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) return GetLastError();
    StoredSession stored = {};
    DWORD read = 0;
    const bool loaded = ReadFile(file, &stored, sizeof(stored), &read, nullptr) != FALSE &&
        read == sizeof(stored);
    const DWORD readError = loaded ? ERROR_SUCCESS : GetLastError();
    CloseHandle(file); // FILE_FLAG_DELETE_ON_CLOSE makes consumption one-shot.
    if (!loaded) {
        SecureZeroMemory(&stored, sizeof(stored));
        return readError;
    }
    const std::string storedNonce = HexLower(
        stored.transactionNonce, sizeof(stored.transactionNonce));
    const std::wstring expectedSuffix = L"session-" + WidenAscii(storedNonce) + L".psus";
    const size_t separator = sessionPath.find_last_of(L"\\/");
    const std::wstring fileName = separator == std::wstring::npos
        ? sessionPath : sessionPath.substr(separator + 1);
    const bool valid = stored.magic == kSessionMagic && stored.version == kSessionVersion &&
        stored.expiresAt > CurrentFileTime() &&
        stored.pendingHandleLength <= kMaximumHandleBytes &&
        (stored.scope == 1 || stored.scope == 2) &&
        MatchesLiveProcessIdentity(stored.launcherProcessId, stored.launcherCreationTime) &&
        _wcsicmp(fileName.c_str(), expectedSuffix.c_str()) == 0;
    if (!valid) {
        SecureZeroMemory(&stored, sizeof(stored));
        return ERROR_ACCESS_DENIED;
    }
    session.launcherProcessId = stored.launcherProcessId;
    session.launcherCreationTime = stored.launcherCreationTime;
    session.expiresAt = stored.expiresAt;
    session.transactionNonce = storedNonce;
    session.pendingHandle.assign(stored.pendingHandle, stored.pendingHandleLength);
    session.productRepair = stored.scope == 2;
    session.manifestSha256.assign(stored.manifestSha256, sizeof(stored.manifestSha256));
    const bool handleValid = ValidHandle(session.pendingHandle);
    SecureZeroMemory(&stored, sizeof(stored));
    if (!handleValid) {
        ClearUninstallMaintenanceSession(session);
        return ERROR_INVALID_DATA;
    }
    return ERROR_SUCCESS;
}

bool UninstallMaintenanceLauncherIdentityContractKnownAnswer() {
    const DWORD processId = GetCurrentProcessId();
    ULONGLONG creationTime = 0;
    if (!QueryProcessCreationTime(processId, creationTime)) return false;
    return MatchesLiveProcessIdentity(processId, creationTime) &&
        !MatchesLiveProcessIdentity(processId, creationTime + 1) &&
        !MatchesLiveProcessIdentity(0xffffffff, creationTime);
}

void ClearUninstallMaintenanceSession(UninstallMaintenanceSession& session) {
    if (!session.pendingHandle.empty()) {
        SecureZeroMemory(session.pendingHandle.data(), session.pendingHandle.size());
        session.pendingHandle.clear();
    }
    if (!session.transactionNonce.empty()) {
        SecureZeroMemory(session.transactionNonce.data(), session.transactionNonce.size());
        session.transactionNonce.clear();
    }
    session.launcherProcessId = 0;
    session.launcherCreationTime = 0;
    session.expiresAt = 0;
    session.productRepair = false;
    session.manifestSha256.clear();
}
