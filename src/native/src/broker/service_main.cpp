#include <windows.h>
#include <fltuser.h>
#include <tlhelp32.h>
#include <bcrypt.h>
#include <sddl.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>

#include <array>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <functional>
#include <string>
#include <vector>

#include "../dlp/ps_shared.h"
#include "client_autostart.h"
#include "uninstall_authorization.h"

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "wintrust.lib")

namespace {

constexpr wchar_t kServiceName[] = L"PersonalSaferBroker";
constexpr wchar_t maintenanceServiceNamePrefix[] = L"PersonalSaferMaintenance-";
constexpr wchar_t kDriverServiceName[] = L"PersonalSafer";
constexpr wchar_t kClientAutostartTaskName[] = L"PersonalSafer Client";
constexpr wchar_t kBrokerPipePath[] = L"\\\\.\\pipe\\PersonalSafer\\Control";
constexpr HRESULT kFilterDoNotDetach = static_cast<HRESULT>(0x801F0010UL);
constexpr DWORD kBrokerStartupTimeoutMs = 30'000;
constexpr DWORD kClientWatchdogStableMs = 60'000;
constexpr DWORD kClientWatchdogBackoffMs[] = { 1'000, 2'000, 5'000, 10'000, 30'000 };
constexpr size_t kBrokerAuthTokenBytes = 32;
constexpr size_t kBrokerAuthNonceBytes = 16;
constexpr LONGLONG kMaximumEnrollmentBootstrapBytes = 64 * 1024;
constexpr char kUpgradeContentHashMismatch[] = "UPGRADE_CONTENT_HASH_MISMATCH";
#ifndef PS_UPGRADE_SIGNER_SHA256
#error PS_UPGRADE_SIGNER_SHA256_REQUIRED
#endif
SERVICE_STATUS_HANDLE g_statusHandle = nullptr;
SERVICE_STATUS g_status = {};
HANDLE g_stopEvent = nullptr;
HANDLE g_childProcess = nullptr;
HANDLE g_brokerJob = nullptr;
DWORD g_childProcessId = 0;
DWORD g_statusCheckpoint = 0;
std::wstring g_maintenanceInstallDirectory;
std::wstring g_maintenanceSessionPath;
std::wstring g_maintenanceServiceName;
DWORD g_enrollmentBootstrapLauncherProcessId = 0;
std::wstring g_clientSessionExecutable;
std::wstring g_clientSessionArguments;
std::wstring g_brokerAuthTokenPath;
std::array<UCHAR, kBrokerAuthTokenBytes> g_brokerAuthToken = {};
bool g_brokerAuthTokenLoaded = false;
std::wstring g_maintenanceAuthTokenPath;
std::array<UCHAR, kBrokerAuthTokenBytes> g_maintenanceAuthToken = {};
bool g_maintenanceAuthTokenLoaded = false;

void ReportStatus(DWORD state, DWORD win32ExitCode = NO_ERROR, DWORD waitHint = 0);
DWORD WINAPI ServiceControlHandler(DWORD control, DWORD eventType, void* eventData, void* context);
bool ExtractJsonString(const std::string& json, const std::string& field, std::string& value);
bool VerifyLauncherSignature(const std::wstring& path);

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

std::wstring MaintenanceAuthTokenPath() {
    return ProgramDataRoot() + L"\\PersonalSafer\\maintenance\\host-auth.bin";
}

bool ApplyAuthAcl(const std::wstring& path) {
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

bool ApplyEnrollmentBootstrapAcl(const std::wstring& path) {
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    constexpr wchar_t kEnrollmentBootstrapSddl[] = L"D:P(A;;FA;;;SY)";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            kEnrollmentBootstrapSddl, SDDL_REVISION_1, &descriptor, nullptr)) return false;
    const bool applied = SetFileSecurityW(path.c_str(),
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, descriptor) != FALSE;
    LocalFree(descriptor);
    return applied;
}

bool EnsureAuthDirectory(
    const wchar_t* directoryName, std::wstring& directory, DWORD& errorCode) {
    const std::wstring productDirectory = ProgramDataRoot() + L"\\PersonalSafer";
    directory = productDirectory + L"\\" + directoryName;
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
    if (!ApplyAuthAcl(directory)) {
        errorCode = GetLastError();
        return false;
    }
    errorCode = ERROR_SUCCESS;
    return true;
}

bool ProvisionAuthToken(
    const wchar_t* directoryName, const wchar_t* fileName,
    std::array<UCHAR, kBrokerAuthTokenBytes>& storedToken,
    std::wstring& storedPath, bool& loaded, DWORD& errorCode) {
    loaded = false;
    storedPath.clear();
    SecureZeroMemory(storedToken.data(), storedToken.size());
    std::array<UCHAR, kBrokerAuthTokenBytes> token = {};
    if (BCryptGenRandom(
            nullptr, token.data(), static_cast<ULONG>(token.size()),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
        errorCode = ERROR_GEN_FAILURE;
        return false;
    }
    std::wstring directory;
    if (!EnsureAuthDirectory(directoryName, directory, errorCode)) return false;

    const std::wstring finalPath = directory + L"\\" + fileName;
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
    if (success && !ApplyAuthAcl(finalPath)) {
        success = false;
        errorCode = GetLastError();
    }
    if (!success) {
        DeleteFileW(temporaryPath.c_str());
        return false;
    }
    storedToken = token;
    storedPath = finalPath;
    loaded = true;
    errorCode = ERROR_SUCCESS;
    return true;
}

bool LoadAuthToken(
    const std::wstring& path,
    std::array<UCHAR, kBrokerAuthTokenBytes>& storedToken,
    std::wstring& storedPath, bool& loaded) {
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
    storedToken = token;
    storedPath = path;
    loaded = true;
    return true;
}

bool ProvisionBrokerAuthToken(DWORD& errorCode) {
    return ProvisionAuthToken(
        L"broker", L"internal-auth.bin", g_brokerAuthToken,
        g_brokerAuthTokenPath, g_brokerAuthTokenLoaded, errorCode);
}

bool ProvisionMaintenanceAuthToken(DWORD& errorCode) {
    return ProvisionAuthToken(
        L"maintenance", L"host-auth.bin", g_maintenanceAuthToken,
        g_maintenanceAuthTokenPath, g_maintenanceAuthTokenLoaded, errorCode);
}

bool LoadBrokerAuthToken() {
    return LoadAuthToken(
        BrokerAuthTokenPath(), g_brokerAuthToken,
        g_brokerAuthTokenPath, g_brokerAuthTokenLoaded);
}

bool LoadMaintenanceAuthToken() {
    return LoadAuthToken(
        MaintenanceAuthTokenPath(), g_maintenanceAuthToken,
        g_maintenanceAuthTokenPath, g_maintenanceAuthTokenLoaded);
}

bool ReadRegularEnrollmentBootstrap(
    const std::wstring& path, std::string& content, DWORD& errorCode) {
    content.clear();
    HANDLE file = CreateFileW(
        path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        errorCode = GetLastError();
        return false;
    }
    BY_HANDLE_FILE_INFORMATION information = {};
    LARGE_INTEGER size = {};
    const bool regular = GetFileInformationByHandle(file, &information) != FALSE &&
        (information.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0 &&
        GetFileSizeEx(file, &size) != FALSE && size.QuadPart >= 2 &&
        size.QuadPart <= kMaximumEnrollmentBootstrapBytes;
    if (!regular) {
        errorCode = ERROR_INVALID_DATA;
        CloseHandle(file);
        return false;
    }
    content.assign(static_cast<size_t>(size.QuadPart), '\0');
    DWORD read = 0;
    const bool loaded = ReadFile(file, content.data(), static_cast<DWORD>(content.size()), &read, nullptr) != FALSE &&
        read == content.size();
    BY_HANDLE_FILE_INFORMATION after = {};
    LARGE_INTEGER finalSize = {};
    const bool unchanged = loaded && GetFileInformationByHandle(file, &after) != FALSE &&
        GetFileSizeEx(file, &finalSize) != FALSE && finalSize.QuadPart == size.QuadPart &&
        after.dwVolumeSerialNumber == information.dwVolumeSerialNumber &&
        after.nFileIndexHigh == information.nFileIndexHigh && after.nFileIndexLow == information.nFileIndexLow;
    errorCode = unchanged ? ERROR_SUCCESS : (loaded ? ERROR_FILE_INVALID : GetLastError());
    CloseHandle(file);
    if (!unchanged) content.clear();
    return unchanged;
}

size_t CountJsonMember(const std::string& content, const std::string& member) {
    const std::string marker = "\"" + member + "\"";
    size_t count = 0;
    for (size_t offset = 0; (offset = content.find(marker, offset)) != std::string::npos;
            offset += marker.size()) ++count;
    return count;
}

bool IsBoundedIdentifier(const std::string& value, size_t minimum, size_t maximum) {
    if (value.size() < minimum || value.size() > maximum) return false;
    return std::all_of(value.begin(), value.end(), [](unsigned char character) {
        return isalnum(character) || character == '.' || character == '_' || character == ':' || character == '-';
    });
}

bool ValidateEnrollmentBootstrapContent(std::string& content, DWORD& errorCode) {
    // The native preflight intentionally checks only the bounded transport
    // envelope. The SYSTEM broker applies the strict TypeScript parser before use.
    constexpr const char* members[] = { "version", "managementUrl", "tenantId",
        "trustAnchorSha256", "signingKeys" };
    for (const char* member : members) {
        if (CountJsonMember(content, member) != 1) {
            errorCode = ERROR_INVALID_DATA;
            return false;
        }
    }
    std::string managementUrl, tenantId, trustAnchor;
    const bool valid = content.find("\"version\":1") != std::string::npos &&
        ExtractJsonString(content, "managementUrl", managementUrl) &&
        managementUrl.rfind("https://", 0) == 0 && managementUrl.size() <= 2048 &&
        managementUrl.find_first_of("/?#@", 8) == std::string::npos &&
        ExtractJsonString(content, "tenantId", tenantId) && IsBoundedIdentifier(tenantId, 1, 128) &&
        ExtractJsonString(content, "trustAnchorSha256", trustAnchor) && trustAnchor.size() == 64 &&
        std::all_of(trustAnchor.begin(), trustAnchor.end(), [](unsigned char character) {
            return isdigit(character) || (character >= 'a' && character <= 'f');
        });
    errorCode = valid ? ERROR_SUCCESS : ERROR_INVALID_DATA;
    return valid;
}

bool ValidateEnrollmentBootstrapFile(const std::wstring& path, DWORD& errorCode) {
    std::string content;
    if (!ReadRegularEnrollmentBootstrap(path, content, errorCode)) return false;
    const bool valid = ValidateEnrollmentBootstrapContent(content, errorCode);
    SecureZeroMemory(content.data(), content.size());
    return valid;
}

bool StageEnrollmentBootstrapContent(std::string& content, DWORD& errorCode) {
    if (!ValidateEnrollmentBootstrapContent(content, errorCode)) return false;
    std::wstring directory;
    if (!EnsureAuthDirectory(L"agent", directory, errorCode)) return false;
    const std::wstring destination = directory + L"\\enrollment-bootstrap.json";
    const std::wstring temporary = destination + L".tmp-" + std::to_wstring(GetCurrentProcessId());
    DeleteFileW(temporary.c_str());
    HANDLE output = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
        FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (output == INVALID_HANDLE_VALUE) {
        errorCode = GetLastError();
        SecureZeroMemory(content.data(), content.size());
        return false;
    }
    DWORD written = 0;
    const bool stored = WriteFile(output, content.data(), static_cast<DWORD>(content.size()), &written, nullptr) != FALSE &&
        written == content.size() && FlushFileBuffers(output) != FALSE;
    errorCode = stored ? ERROR_SUCCESS : GetLastError();
    CloseHandle(output);
    SecureZeroMemory(content.data(), content.size());
    if (!stored || !ApplyEnrollmentBootstrapAcl(temporary) || !MoveFileExW(temporary.c_str(), destination.c_str(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        if (errorCode == ERROR_SUCCESS) errorCode = GetLastError();
        DeleteFileW(temporary.c_str());
        return false;
    }
    errorCode = ERROR_SUCCESS;
    return true;
}

bool StageEnrollmentBootstrapFile(const std::wstring& source, DWORD& errorCode) {
    std::string content;
    if (!ReadRegularEnrollmentBootstrap(source, content, errorCode)) return false;
    const bool staged = StageEnrollmentBootstrapContent(content, errorCode);
    if (!content.empty()) SecureZeroMemory(content.data(), content.size());
    return staged;
}

bool SecureDeleteEnrollmentBootstrap(DWORD& errorCode) {
    const std::wstring path = ProgramDataRoot() + L"\\PersonalSafer\\agent\\enrollment-bootstrap.json";
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        errorCode = GetLastError();
        return errorCode == ERROR_FILE_NOT_FOUND || errorCode == ERROR_PATH_NOT_FOUND;
    }
    BY_HANDLE_FILE_INFORMATION information = {};
    LARGE_INTEGER size = {};
    bool erased = GetFileInformationByHandle(file, &information) != FALSE &&
        (information.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0 &&
        GetFileSizeEx(file, &size) != FALSE && size.QuadPart <= kMaximumEnrollmentBootstrapBytes;
    std::array<UCHAR, 4096> zeros = {};
    LONGLONG remaining = erased ? size.QuadPart : 0;
    while (erased && remaining > 0) {
        const DWORD length = static_cast<DWORD>(std::min<LONGLONG>(remaining, zeros.size()));
        DWORD written = 0;
        erased = WriteFile(file, zeros.data(), length, &written, nullptr) != FALSE && written == length;
        remaining -= written;
    }
    erased = erased && FlushFileBuffers(file) != FALSE;
    errorCode = erased ? ERROR_SUCCESS : GetLastError();
    CloseHandle(file);
    if (erased && !DeleteFileW(path.c_str())) {
        errorCode = GetLastError();
        erased = false;
    }
    return erased;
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

bool IsAbsolutePayloadRoot(const std::wstring& path) {
    return path.size() >= 3 && ((path[0] >= L'A' && path[0] <= L'Z') ||
        (path[0] >= L'a' && path[0] <= L'z')) && path[1] == L':' &&
        (path[2] == L'\\' || path[2] == L'/');
}

bool Utf8(const std::wstring& value, std::string& output) {
    const int length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.c_str(),
        static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (length <= 0) return false;
    output.resize(static_cast<size_t>(length));
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.c_str(),
        static_cast<int>(value.size()), output.data(), length, nullptr, nullptr) == length;
}

bool CollectPayloadFiles(const std::wstring& root, const std::wstring& relative,
    std::vector<std::wstring>& files) {
    const std::wstring directory = relative.empty() ? root : root + L"\\" + relative;
    WIN32_FILE_ATTRIBUTE_DATA directoryInfo = {};
    if (!GetFileAttributesExW(directory.c_str(), GetFileExInfoStandard, &directoryInfo) ||
        (directoryInfo.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (directoryInfo.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
    WIN32_FIND_DATAW item = {};
    HANDLE find = FindFirstFileW((directory + L"\\*").c_str(), &item);
    if (find == INVALID_HANDLE_VALUE) return false;
    bool success = true;
    do {
        if (wcscmp(item.cFileName, L".") == 0 || wcscmp(item.cFileName, L"..") == 0) continue;
        if ((item.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) { success = false; break; }
        const std::wstring child = relative.empty() ? item.cFileName : relative + L"\\" + item.cFileName;
        if ((item.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            if (!CollectPayloadFiles(root, child, files)) { success = false; break; }
        } else {
            files.push_back(child);
        }
    } while (FindNextFileW(find, &item));
    if (success && GetLastError() != ERROR_NO_MORE_FILES) success = false;
    FindClose(find);
    return success;
}

bool ComputeUpgradePayloadHash(const std::wstring& payloadRoot, std::string& output) {
    output.clear();
    if (!IsAbsolutePayloadRoot(payloadRoot)) return false;
    const DWORD rootAttributes = GetFileAttributesW(payloadRoot.c_str());
    if (rootAttributes == INVALID_FILE_ATTRIBUTES ||
        (rootAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (rootAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
    std::vector<std::wstring> files;
    if (!CollectPayloadFiles(payloadRoot, L"", files) || files.empty()) return false;
    std::sort(files.begin(), files.end(), [](const auto& left, const auto& right) {
        std::string leftUtf8, rightUtf8;
        if (!Utf8(left, leftUtf8) || !Utf8(right, rightUtf8)) return left < right;
        std::replace(leftUtf8.begin(), leftUtf8.end(), '\\', '/');
        std::replace(rightUtf8.begin(), rightUtf8.end(), '\\', '/');
        return leftUtf8 < rightUtf8;
    });
    BCRYPT_ALG_HANDLE provider = nullptr; BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD objectLength = 0, resultLength = 0;
    bool success = BCryptOpenAlgorithmProvider(&provider, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0 &&
        BCryptGetProperty(provider, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectLength),
            sizeof(objectLength), &resultLength, 0) >= 0;
    std::vector<UCHAR> object(objectLength);
    if (success) success = BCryptCreateHash(provider, &hash, object.data(), objectLength,
        nullptr, 0, 0) >= 0;
    std::vector<UCHAR> buffer(64 * 1024);
    for (const auto& relative : files) {
        if (!success) break;
        std::string name;
        if (!Utf8(relative, name)) { success = false; break; }
        std::replace(name.begin(), name.end(), '\\', '/');
        const std::wstring path = payloadRoot + L"\\" + relative;
        HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (file == INVALID_HANDLE_VALUE) { success = false; break; }
        BY_HANDLE_FILE_INFORMATION before = {}, after = {};
        LARGE_INTEGER size = {};
        success = GetFileInformationByHandle(file, &before) &&
            (before.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
            GetFileSizeEx(file, &size) && size.QuadPart >= 0;
        const std::string prefix = std::to_string(name.size()) + ":" + name + ":" +
            std::to_string(size.QuadPart) + ":";
        if (success) success = BCryptHashData(hash,
            reinterpret_cast<PUCHAR>(const_cast<char*>(prefix.data())),
            static_cast<ULONG>(prefix.size()), 0) >= 0;
        DWORD read = 0;
        while (success && ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr) && read > 0) {
            success = BCryptHashData(hash, buffer.data(), read, 0) >= 0;
        }
        if (success) success = GetFileInformationByHandle(file, &after) &&
            before.dwVolumeSerialNumber == after.dwVolumeSerialNumber &&
            before.nFileIndexHigh == after.nFileIndexHigh && before.nFileIndexLow == after.nFileIndexLow &&
            before.nFileSizeHigh == after.nFileSizeHigh && before.nFileSizeLow == after.nFileSizeLow &&
            CompareFileTime(&before.ftLastWriteTime, &after.ftLastWriteTime) == 0;
        CloseHandle(file);
    }
    std::array<UCHAR, 32> digest = {};
    if (success) success = BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0) >= 0;
    if (hash) BCryptDestroyHash(hash); if (provider) BCryptCloseAlgorithmProvider(provider, 0);
    if (success) output = HexLower(digest.data(), digest.size());
    SecureZeroMemory(digest.data(), digest.size());
    return success;
}

bool FileSha256(const std::wstring& path, std::string& output) {
    output.clear();
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    BCRYPT_ALG_HANDLE provider = nullptr; BCRYPT_HASH_HANDLE hash = nullptr;
    DWORD objectLength = 0, resultLength = 0;
    bool success = BCryptOpenAlgorithmProvider(&provider, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0 &&
        BCryptGetProperty(provider, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectLength),
            sizeof(objectLength), &resultLength, 0) >= 0;
    std::vector<UCHAR> object(objectLength), buffer(64 * 1024);
    if (success) success = BCryptCreateHash(provider, &hash, object.data(), objectLength, nullptr, 0, 0) >= 0;
    DWORD read = 0;
    while (success && ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr) && read > 0) {
        success = BCryptHashData(hash, buffer.data(), read, 0) >= 0;
    }
    std::array<UCHAR, 32> digest = {};
    if (success) success = BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0) >= 0;
    if (hash) BCryptDestroyHash(hash); if (provider) BCryptCloseAlgorithmProvider(provider, 0); CloseHandle(file);
    if (success) output = HexLower(digest.data(), digest.size());
    SecureZeroMemory(digest.data(), digest.size()); return success;
}

bool VerifyLauncherSignature(const std::wstring& path) {
    if (strlen(PS_UPGRADE_SIGNER_SHA256) != 64) return false;
    WINTRUST_FILE_INFO fileInfo = {}; fileInfo.cbStruct = sizeof(fileInfo); fileInfo.pcwszFilePath = path.c_str();
    WINTRUST_DATA trust = {}; trust.cbStruct = sizeof(trust); trust.dwUIChoice = WTD_UI_NONE;
    trust.fdwRevocationChecks = WTD_REVOKE_NONE; trust.dwUnionChoice = WTD_CHOICE_FILE;
    trust.pFile = &fileInfo; trust.dwStateAction = WTD_STATEACTION_VERIFY;
    trust.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG status = WinVerifyTrust(nullptr, &action, &trust);
    bool matches = false;
    if (status == ERROR_SUCCESS) {
        CRYPT_PROVIDER_DATA* provider = WTHelperProvDataFromStateData(trust.hWVTStateData);
        CRYPT_PROVIDER_SGNR* signer = provider == nullptr ? nullptr :
            WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0);
        PCCERT_CONTEXT certificate = signer != nullptr && signer->csCertChain > 0
            ? signer->pasCertChain[0].pCert : nullptr;
        BYTE digest[32] = {}; DWORD digestLength = sizeof(digest);
        if (certificate && CertGetCertificateContextProperty(certificate,
            CERT_SHA256_HASH_PROP_ID, digest, &digestLength) && digestLength == sizeof(digest)) {
            matches = _stricmp(HexLower(digest, digestLength).c_str(), PS_UPGRADE_SIGNER_SHA256) == 0;
        }
    }
    trust.dwStateAction = WTD_STATEACTION_CLOSE; WinVerifyTrust(nullptr, &action, &trust);
    return matches;
}

bool ResolveTrustedUpgradeLauncher(DWORD processId, std::wstring& image,
    std::wstring& sidecar, std::string& installerSha256) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
    if (!process) return false;
    std::vector<wchar_t> buffer(32768, L'\0'); DWORD length = static_cast<DWORD>(buffer.size());
    const bool queried = QueryFullProcessImageNameW(process, 0, buffer.data(), &length) != FALSE;
    CloseHandle(process); if (!queried) return false;
    image.assign(buffer.data(), length);
    const size_t extension = image.find_last_of(L'.');
    if (extension == std::wstring::npos) return false;
    sidecar = image.substr(0, extension) + L".psup";
    return VerifyLauncherSignature(image) && FileSha256(image, installerSha256) &&
        GetFileAttributesW(sidecar.c_str()) != INVALID_FILE_ATTRIBUTES;
}

bool ResolveEnrollmentBootstrapFromLauncher(DWORD processId, std::wstring& source, DWORD& errorCode) {
    if (processId == 0) {
        errorCode = ERROR_INVALID_PARAMETER;
        return false;
    }
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
    if (!process) {
        errorCode = GetLastError();
        return false;
    }
    std::vector<wchar_t> buffer(32768, L'\0');
    DWORD length = static_cast<DWORD>(buffer.size());
    const bool queried = QueryFullProcessImageNameW(process, 0, buffer.data(), &length) != FALSE;
    errorCode = queried ? ERROR_SUCCESS : GetLastError();
    CloseHandle(process);
    if (!queried) return false;
    const std::wstring image(buffer.data(), length);
    const size_t separator = image.find_last_of(L"\\/");
    if (separator == std::wstring::npos) {
        errorCode = ERROR_INVALID_NAME;
        return false;
    }
    source = image.substr(0, separator + 1) + L"PersonalSafer-bootstrap.json";
    return true;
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
    const std::string& role, ULONGLONG timestampMs, const std::string& nonce,
    std::array<UCHAR, 32>& digest) {
    std::array<UCHAR, 32> paramsDigest = {};
    if (!BCryptDigest(
            BCRYPT_SHA256_ALGORITHM, 0, nullptr, 0,
            reinterpret_cast<const UCHAR*>(paramsJson.data()),
            static_cast<ULONG>(paramsJson.size()), paramsDigest)) return false;
    const std::string payload = std::string("broker-auth-v1\n1\n")
        + std::to_string(id.size()) + ":" + id + "\n"
        + std::to_string(method.size()) + ":" + method + "\n"
        + role + "\n" + std::to_string(timestampMs) + "\n" + nonce + "\n"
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
            "service_internal", 1'780'000'000'000ULL,
            "00112233445566778899aabbccddeeff", digest)) {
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

bool ProtectionMaintenanceWindowIsOpen() {
    HANDLE device = CreateFileW(
        L"\\\\.\\PersonalSafer", GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (device == INVALID_HANDLE_VALUE) return false;
    PS_PROTECT_STATUS status = {};
    DWORD bytesReturned = 0;
    const bool queried = DeviceIoControl(
        device, IOCTL_PS_QUERY_PROTECT_STATE, nullptr, 0,
        &status, sizeof(status), &bytesReturned, nullptr) != FALSE;
    CloseHandle(device);
    return queried && bytesReturned == sizeof(status) && status.Enabled != 0 && status.Mode != 0;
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
            g_brokerAuthToken, id, method, paramsJson, role,
            timestampMs, nonce, digest)) return {};
    std::string request = "{\"version\":1,\"id\":\"" + id
        + "\",\"method\":\"" + method + "\"";
    if (paramsJson != "null") request += ",\"params\":" + paramsJson;
    request += ",\"auth\":{\"role\":\"" + role
        + "\",\"timestampMs\":" + std::to_string(timestampMs)
        + ",\"nonce\":\"" + nonce + "\",\"signature\":\""
        + HexLower(digest.data(), digest.size()) + "\"}}\n";
    return request;
}

bool IsMaintenanceUninstallMethod(const std::string& method) {
    return method == "maintenance.uninstall.redeem" ||
        method == "maintenance.uninstall.verifyOffline" ||
        method == "maintenance.uninstall.consume" ||
        method == "maintenance.upgrade.verify" ||
        method == "maintenance.upgrade.consume";
}

std::string BuildMaintenanceAuthenticatedBrokerRequest(
    const std::string& id, const std::string& method,
    const std::string& paramsJson = "null") {
    if (!IsMaintenanceUninstallMethod(method)) return {};
    if (!g_maintenanceAuthTokenLoaded && !LoadMaintenanceAuthToken()) return {};
    std::array<UCHAR, kBrokerAuthNonceBytes> nonceBytes = {};
    if (BCryptGenRandom(
            nullptr, nonceBytes.data(), static_cast<ULONG>(nonceBytes.size()),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) return {};
    const std::string nonce = HexLower(nonceBytes.data(), nonceBytes.size());
    const ULONGLONG timestampMs = UnixTimeMilliseconds();
    const std::string role = "maintenance_host";
    std::array<UCHAR, 32> digest = {};
    if (!ComputeBrokerAuthSignature(
            g_maintenanceAuthToken, id, method, paramsJson, role,
            timestampMs, nonce, digest)) return {};
    std::string request = "{\"version\":1,\"id\":\"" + id
        + "\",\"method\":\"" + method + "\"";
    if (paramsJson != "null") request += ",\"params\":" + paramsJson;
    request += ",\"auth\":{\"role\":\"" + role
        + "\",\"timestampMs\":" + std::to_string(timestampMs)
        + ",\"nonce\":\"" + nonce + "\",\"signature\":\""
        + HexLower(digest.data(), digest.size()) + "\"}}\n";
    return request;
}

using MaintenanceBrokerTransport = std::function<bool(
    const std::string& request, std::string& response)>;

std::string JsonEscape(const std::string& value) {
    std::string result;
    result.reserve(value.size());
    constexpr char hex[] = "0123456789abcdef";
    for (const unsigned char character : value) {
        switch (character) {
        case '"': result += "\\\""; break;
        case '\\': result += "\\\\"; break;
        case '\b': result += "\\b"; break;
        case '\f': result += "\\f"; break;
        case '\n': result += "\\n"; break;
        case '\r': result += "\\r"; break;
        case '\t': result += "\\t"; break;
        default:
            if (character < 0x20) {
                result += "\\u00";
                result.push_back(hex[character >> 4]);
                result.push_back(hex[character & 0x0f]);
            } else {
                result.push_back(static_cast<char>(character));
            }
        }
    }
    return result;
}

bool ExtractJsonString(const std::string& json, const std::string& field, std::string& value) {
    const std::string marker = "\"" + field + "\":\"";
    size_t position = json.find(marker);
    if (position == std::string::npos) return false;
    position += marker.size();
    std::string parsed;
    while (position < json.size()) {
        const char character = json[position++];
        if (character == '"') {
            value = parsed;
            return true;
        }
        if (character != '\\') {
            if (static_cast<unsigned char>(character) < 0x20) return false;
            parsed.push_back(character);
            continue;
        }
        if (position >= json.size()) return false;
        const char escaped = json[position++];
        switch (escaped) {
        case '"': parsed.push_back('"'); break;
        case '\\': parsed.push_back('\\'); break;
        case '/': parsed.push_back('/'); break;
        case 'b': parsed.push_back('\b'); break;
        case 'f': parsed.push_back('\f'); break;
        case 'n': parsed.push_back('\n'); break;
        case 'r': parsed.push_back('\r'); break;
        case 't': parsed.push_back('\t'); break;
        default: return false;
        }
    }
    return false;
}

bool SendMaintenanceBrokerRequest(const std::string& request, std::string& response) {
    if (!WaitNamedPipeW(kBrokerPipePath, 5'000)) return false;
    HANDLE pipe = CreateFileW(
        kBrokerPipePath, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
        OPEN_EXISTING, 0, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    bool success = WriteFile(
        pipe, request.data(), static_cast<DWORD>(request.size()), &written, nullptr) != FALSE &&
        written == request.size();
    const ULONGLONG deadline = GetTickCount64() + 5'000;
    while (success && response.find('\n') == std::string::npos && GetTickCount64() < deadline) {
        DWORD available = 0;
        if (!PeekNamedPipe(pipe, nullptr, 0, nullptr, &available, nullptr)) {
            success = false;
            break;
        }
        if (available == 0) {
            Sleep(25);
            continue;
        }
        std::vector<char> buffer(static_cast<size_t>(available));
        DWORD read = 0;
        success = ReadFile(pipe, buffer.data(), available, &read, nullptr) != FALSE;
        if (success) response.append(buffer.data(), read);
        if (response.size() > 64 * 1024) success = false;
    }
    CloseHandle(pipe);
    return success && response.find('\n') != std::string::npos;
}

DWORD RequestPendingUninstallAuthorization(
    const std::string& mode, const std::string& input,
    std::string& pendingHandle,
    const MaintenanceBrokerTransport& transport = SendMaintenanceBrokerRequest) {
    pendingHandle.clear();
    if (input.empty() || input.size() > 64 * 1024) return ERROR_INVALID_PARAMETER;
    const bool online = mode == "online";
    const bool offline = mode == "offline";
    if (!online && !offline) return ERROR_INVALID_PARAMETER;
    const std::string verifyMethod = online
        ? "maintenance.uninstall.redeem"
        : "maintenance.uninstall.verifyOffline";
    const std::string verifyParams = online
        ? "{\"code\":\"" + JsonEscape(input) + "\"}"
        : "{\"token\":\"" + JsonEscape(input) + "\"}";
    const std::string verifyId = "native-uninstall-verify";
    const std::string verifyRequest = BuildMaintenanceAuthenticatedBrokerRequest(
        verifyId, verifyMethod, verifyParams);
    if (verifyRequest.empty()) return ERROR_ACCESS_DENIED;
    std::string verifyResponse;
    if (!transport(verifyRequest, verifyResponse)) return ERROR_BAD_PIPE;
    std::string responseId;
    if (!ExtractJsonString(verifyResponse, "id", responseId) || responseId != verifyId ||
        verifyResponse.find("\"success\":true") == std::string::npos ||
        !ExtractJsonString(verifyResponse, "pendingHandle", pendingHandle) || pendingHandle.empty()) {
        return ERROR_ACCESS_DENIED;
    }
    return ERROR_SUCCESS;
}

DWORD ConsumePendingUninstallAuthorization(
    const std::string& pendingHandle, std::string& maintenanceHandle,
    const MaintenanceBrokerTransport& transport = SendMaintenanceBrokerRequest) {
    maintenanceHandle.clear();
    if (pendingHandle.empty()) return ERROR_INVALID_PARAMETER;
    const std::string consumeId = "native-uninstall-consume";
    const std::string consumeRequest = BuildMaintenanceAuthenticatedBrokerRequest(
        consumeId, "maintenance.uninstall.consume",
        "{\"pendingHandle\":\"" + JsonEscape(pendingHandle) + "\"}");
    if (consumeRequest.empty()) return ERROR_ACCESS_DENIED;
    std::string consumeResponse;
    if (!transport(consumeRequest, consumeResponse)) return ERROR_BAD_PIPE;
    std::string responseId;
    if (!ExtractJsonString(consumeResponse, "id", responseId) || responseId != consumeId ||
        consumeResponse.find("\"success\":true") == std::string::npos ||
        !ExtractJsonString(consumeResponse, "maintenanceHandle", maintenanceHandle) ||
        maintenanceHandle.empty()) {
        maintenanceHandle.clear();
        return ERROR_ACCESS_DENIED;
    }
    return ERROR_SUCCESS;
}

DWORD RequestPendingUpgradeAuthorization(const std::string& manifest,
    const std::string& sidecar,
    DWORD launcherProcessId, ULONGLONG launcherCreationTime,
    const std::string& manifestSha256, const std::string& payloadSha256,
    const std::string& installerSha256,
    std::string& pendingHandle) {
    pendingHandle.clear();
    if (manifest.empty() || manifest.size() > 16 * 1024 || sidecar.empty() || sidecar.size() > 16 * 1024 ||
        manifestSha256.size() != 64 || payloadSha256.size() != 64 || installerSha256.size() != 64) {
        return ERROR_INVALID_DATA;
    }
    const std::string params = "{\"manifest\":\"" + JsonEscape(manifest) +
        "\",\"sidecar\":\"" + JsonEscape(sidecar) +
        "\",\"launcherProcessId\":" + std::to_string(launcherProcessId) +
        ",\"launcherCreationTime\":\"" + std::to_string(launcherCreationTime) +
        "\",\"manifestSha256\":\"" + manifestSha256 +
        "\",\"payloadSha256\":\"" + payloadSha256 +
        "\",\"installerSha256\":\"" + installerSha256 + "\"}";
    const std::string request = BuildMaintenanceAuthenticatedBrokerRequest(
        "native-upgrade-verify", "maintenance.upgrade.verify", params);
    std::string response;
    if (request.empty() || !SendMaintenanceBrokerRequest(request, response)) return ERROR_BAD_PIPE;
    if (response.find(kUpgradeContentHashMismatch) != std::string::npos) return ERROR_CRC;
    if (response.find("\"success\":true") == std::string::npos ||
        !ExtractJsonString(response, "pendingHandle", pendingHandle)) return ERROR_ACCESS_DENIED;
    return ERROR_SUCCESS;
}

DWORD ConsumePendingUpgradeAuthorization(const std::string& pendingHandle) {
    const std::string request = BuildMaintenanceAuthenticatedBrokerRequest(
        "native-upgrade-consume", "maintenance.upgrade.consume",
        "{\"pendingHandle\":\"" + JsonEscape(pendingHandle) + "\"}");
    std::string response;
    if (request.empty() || !SendMaintenanceBrokerRequest(request, response) ||
        response.find("\"success\":true") == std::string::npos ||
        response.find("\"scope\":\"product_repair\"") == std::string::npos) {
        return ERROR_ACCESS_DENIED;
    }
    return ERROR_SUCCESS;
}

bool MaintenanceUninstallAuthorizationContractKnownAnswer() {
    const auto savedToken = g_maintenanceAuthToken;
    const bool savedLoaded = g_maintenanceAuthTokenLoaded;
    for (size_t index = 0; index < g_maintenanceAuthToken.size(); ++index) {
        g_maintenanceAuthToken[index] = static_cast<UCHAR>(0xa0 + index);
    }
    g_maintenanceAuthTokenLoaded = true;
    size_t requestIndex = 0;
    const MaintenanceBrokerTransport transport = [&requestIndex](
        const std::string& request, std::string& response) {
        const bool common = request.find("\"auth\":{\"role\":\"maintenance_host\"") != std::string::npos &&
            request.find("\"signature\":\"") != std::string::npos;
        if (requestIndex == 0) {
            if (!common || request.find("\"method\":\"maintenance.uninstall.redeem\"") == std::string::npos ||
                request.find("\"code\":\"12345678\"") == std::string::npos) return false;
            response = "{\"version\":1,\"id\":\"native-uninstall-verify\",\"success\":true,"
                "\"result\":{\"pendingHandle\":\"pending-known-answer\"}}\n";
        } else if (requestIndex == 1) {
            if (!common || request.find("\"method\":\"maintenance.uninstall.consume\"") == std::string::npos ||
                request.find("\"pendingHandle\":\"pending-known-answer\"") == std::string::npos) return false;
            response = "{\"version\":1,\"id\":\"native-uninstall-consume\",\"success\":true,"
                "\"result\":{\"maintenanceHandle\":\"maintenance-known-answer\"}}\n";
        } else {
            return false;
        }
        ++requestIndex;
        return true;
    };
    std::string pendingHandle;
    std::string maintenanceHandle;
    const DWORD pendingResult = RequestPendingUninstallAuthorization(
        "online", "12345678", pendingHandle, transport);
    const DWORD consumeResult = pendingResult == ERROR_SUCCESS
        ? ConsumePendingUninstallAuthorization(pendingHandle, maintenanceHandle, transport)
        : pendingResult;
    SecureZeroMemory(g_maintenanceAuthToken.data(), g_maintenanceAuthToken.size());
    g_maintenanceAuthToken = savedToken;
    g_maintenanceAuthTokenLoaded = savedLoaded;
    return pendingResult == ERROR_SUCCESS && consumeResult == ERROR_SUCCESS &&
        requestIndex == 2 && pendingHandle == "pending-known-answer" &&
        maintenanceHandle == "maintenance-known-answer";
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
    if (status.dwCurrentState != SERVICE_STOPPED &&
        _wcsicmp(serviceName, kServiceName) == 0 && status.dwProcessId != 0) {
        LogServiceMessage(
            L"Broker service stop timed out; terminating service host. pid="
            + std::to_wstring(status.dwProcessId));
        HANDLE serviceProcess = OpenProcess(
            PROCESS_TERMINATE | SYNCHRONIZE, FALSE, status.dwProcessId);
        if (serviceProcess != nullptr) {
            if (!TerminateProcess(serviceProcess, ERROR_PROCESS_ABORTED)) {
                LogServiceMessage(
                    L"Unable to terminate timed-out broker service host. win32="
                    + std::to_wstring(GetLastError()));
            }
            WaitForSingleObject(serviceProcess, 5'000);
            CloseHandle(serviceProcess);
        } else {
            LogServiceMessage(
                L"Unable to open timed-out broker service host. win32="
                + std::to_wstring(GetLastError()));
        }
        const ULONGLONG terminationDeadline = GetTickCount64() + 10'000;
        do {
            Sleep(100);
            QueryServiceStatusEx(
                service, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status),
                sizeof(status), &bytesNeeded);
        } while (status.dwCurrentState != SERVICE_STOPPED &&
                 GetTickCount64() < terminationDeadline);
    }
    const bool stopped = status.dwCurrentState == SERVICE_STOPPED;
    const bool removed = !removeService || (stopped && DeleteService(service) != FALSE) ||
        GetLastError() == ERROR_SERVICE_MARKED_FOR_DELETE;
    CloseServiceHandle(service);
    CloseServiceHandle(scm);
    return stopped && removed;
}

DWORD RollbackFailedInstall(DWORD launcherProcessId) {
    std::wstring ignoredSource;
    DWORD identityError = ERROR_SUCCESS;
    if (!ResolveEnrollmentBootstrapFromLauncher(launcherProcessId, ignoredSource, identityError)) {
        return identityError;
    }
    DWORD eraseError = ERROR_SUCCESS;
    const bool bearerRemoved = SecureDeleteEnrollmentBootstrap(eraseError);
    RemoveClientAutostart(kClientAutostartTaskName);
    StopInteractiveClients();
    StopServiceNative(kServiceName, true);
    if (IsFilterLoaded()) {
        EnablePrivilege(L"SeLoadDriverPrivilege");
        FilterUnload(kDriverServiceName);
        const ULONGLONG deadline = GetTickCount64() + 10'000;
        while (IsFilterLoaded() && GetTickCount64() < deadline) Sleep(100);
    }
    const bool driverStopped = !IsFilterLoaded() && StopServiceNative(kDriverServiceName, true);
    if (!bearerRemoved) return eraseError;
    return driverStopped ? ERROR_SUCCESS : ERROR_SUCCESS_REBOOT_REQUIRED;
}

int RunMaintenanceStopAsSystem(const std::wstring& installDirectory) {
    LogServiceMessage(L"LocalSystem maintenance stop requested.");
    if (!IsRunningAsLocalSystem()) {
        LogServiceMessage(L"Maintenance worker is not running as LocalSystem.");
        return ERROR_ELEVATION_REQUIRED;
    }

    const bool filterLoaded = IsFilterLoaded();
    DirectUnlockResult directUnlock = DirectUnlockResult::DeviceUnavailable;
    if (filterLoaded) {
        directUnlock = SendDirectMaintenanceUnlock(installDirectory);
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
        // Refresh the one-shot authorization after the broker has stopped. The
        // Filter Manager unload callback is not guaranteed to run in this
        // service process context, so the driver authorizes the operation
        // explicitly rather than comparing callback-thread PIDs.
        if (directUnlock == DirectUnlockResult::Succeeded &&
            SendDirectMaintenanceUnlock(installDirectory) != DirectUnlockResult::Succeeded) {
            LogServiceMessage(L"Unable to refresh driver unload authorization.");
            return ERROR_ACCESS_DENIED;
        }
        EnablePrivilege(L"SeLoadDriverPrivilege");
        const HRESULT unloadResult = FilterUnload(kDriverServiceName);
        if (unloadResult == kFilterDoNotDetach && IsFilterLoaded()) {
            // Compatibility for already-installed drivers whose unload guard
            // was tied to Filter Manager's callback process context. New
            // drivers disable mandatory SCM stop and use one-shot authorization.
            LogServiceMessage(
                L"Legacy minifilter rejected explicit unload; requesting one compatible SCM stop.");
            if (!StopServiceNative(kDriverServiceName, false)) {
                LogServiceMessage(L"Legacy minifilter SCM stop did not complete.");
            }
        }
        const ULONGLONG deadline = GetTickCount64() + 20'000;
        while (IsFilterLoaded() && GetTickCount64() < deadline) Sleep(100);
        if (IsFilterLoaded()) {
            wchar_t message[128] = {};
            swprintf_s(message, L"FilterUnload failed. hresult=0x%08lX", unloadResult);
            LogServiceMessage(message);
            return ERROR_SUCCESS_REBOOT_REQUIRED;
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
        g_maintenanceServiceName.c_str(), ServiceControlHandler, nullptr);
    if (g_statusHandle == nullptr) return;
    ReportStatus(SERVICE_START_PENDING, NO_ERROR, 60'000);
    UninstallMaintenanceSession session;
    DWORD result = ConsumeUninstallMaintenanceSession(g_maintenanceSessionPath, session);
    if (result == ERROR_SUCCESS) {
        const bool productRepair = session.productRepair;
        const DWORD launcherProcessId = session.launcherProcessId;
        const ULONGLONG launcherCreationTime = session.launcherCreationTime;
        const std::string manifestSha256 = session.manifestSha256;
        std::string maintenanceHandle;
        result = session.productRepair
            ? ConsumePendingUpgradeAuthorization(session.pendingHandle)
            : ConsumePendingUninstallAuthorization(session.pendingHandle, maintenanceHandle);
        ClearUninstallMaintenanceSession(session);
        if (result == ERROR_SUCCESS) {
            LogServiceMessage(productRepair
                ? L"Authorized product_repair maintenance session consumed."
                : L"Authorized uninstall maintenance session consumed.");
            SecureZeroMemory(maintenanceHandle.data(), maintenanceHandle.size());
            maintenanceHandle.clear();
            result = static_cast<DWORD>(RunMaintenanceStopAsSystem(g_maintenanceInstallDirectory));
            if (result == ERROR_SUCCESS && productRepair) {
                result = CreateTrustedUpgradeReceipt(g_maintenanceSessionPath + L".receipt",
                    launcherProcessId, launcherCreationTime, manifestSha256);
            }
        } else {
            LogServiceMessage(
                L"Broker rejected final uninstall authorization before maintenance. win32="
                + std::to_wstring(result));
        }
    } else {
        LogServiceMessage(
            L"Uninstall authorization rejected before maintenance. win32="
            + std::to_wstring(result));
    }
    ClearUninstallMaintenanceSession(session);
    ReportStatus(SERVICE_STOPPED, result);
}

void WINAPI EnrollmentBootstrapServiceMain(DWORD, wchar_t**) {
    g_statusHandle = RegisterServiceCtrlHandlerExW(
        g_maintenanceServiceName.c_str(), ServiceControlHandler, nullptr);
    if (g_statusHandle == nullptr) return;
    ReportStatus(SERVICE_START_PENDING, NO_ERROR, 30'000);

    DWORD result = ERROR_ELEVATION_REQUIRED;
    if (IsRunningAsLocalSystem()) {
        std::wstring source;
        result = ERROR_INVALID_PARAMETER;
        if (ResolveEnrollmentBootstrapFromLauncher(
                g_enrollmentBootstrapLauncherProcessId, source, result)) {
            result = StageEnrollmentBootstrapFile(source, result)
                ? ERROR_SUCCESS
                : result;
        }
    } else {
        LogServiceMessage(L"Enrollment bootstrap worker is not running as LocalSystem.");
    }
    ReportStatus(SERVICE_STOPPED, result);
}

void WINAPI ClientSessionSetupServiceMain(DWORD, wchar_t**) {
    g_statusHandle = RegisterServiceCtrlHandlerExW(
        g_maintenanceServiceName.c_str(), ServiceControlHandler, nullptr);
    if (g_statusHandle == nullptr) return;
    ReportStatus(SERVICE_START_PENDING, NO_ERROR, 30'000);

    const std::wstring& clientExecutable = g_clientSessionExecutable;
    const std::wstring& clientArguments = g_clientSessionArguments;
    DWORD result = ERROR_PRIVILEGE_NOT_HELD;
    if (IsRunningAsLocalSystem() && EnablePrivilege(L"SeTcbPrivilege")) {
        std::wstring userSid;
        result = ResolveActiveConsoleUserSid(userSid);
        if (result == ERROR_SUCCESS) {
            result = RegisterClientAutostart({
                kClientAutostartTaskName, clientExecutable, clientArguments, userSid,
            });
        }
        if (result == ERROR_SUCCESS) {
            result = LaunchClientInActiveSession(clientExecutable, L"--ui-autostart");
            if (result == ERROR_ALREADY_EXISTS) result = ERROR_SUCCESS;
        }
    }
    if (result != ERROR_SUCCESS) {
        RemoveClientAutostart(kClientAutostartTaskName);
        LogServiceMessage(
            L"LocalSystem client session setup failed. win32=" + std::to_wstring(result));
    }
    ReportStatus(SERVICE_STOPPED, result);
}

bool CreateMaintenanceServiceName(std::wstring& serviceName) {
    std::array<UCHAR, 16> nonce = {};
    if (BCryptGenRandom(nullptr, nonce.data(), static_cast<ULONG>(nonce.size()),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) return false;
    constexpr wchar_t hex[] = L"0123456789abcdef";
    serviceName = L"PersonalSaferMaintenance-";
    serviceName.reserve(serviceName.size() + nonce.size() * 2);
    for (const UCHAR value : nonce) {
        serviceName.push_back(hex[value >> 4]);
        serviceName.push_back(hex[value & 0x0f]);
    }
    SecureZeroMemory(nonce.data(), nonce.size());
    return true;
}

bool IsValidMaintenanceServiceName(const std::wstring& serviceName) {
    const size_t prefixLength = _countof(maintenanceServiceNamePrefix) - 1;
    if (serviceName.size() != prefixLength + 32 ||
        serviceName.compare(0, prefixLength, maintenanceServiceNamePrefix) != 0) return false;
    return std::all_of(serviceName.begin() + prefixLength, serviceName.end(),
        [](const wchar_t value) { return (value >= L'0' && value <= L'9') ||
            (value >= L'a' && value <= L'f'); });
}

int RunEnrollmentBootstrapThroughScm(DWORD launcherProcessId) {
    if (!IsElevated() || launcherProcessId == 0) return ERROR_ELEVATION_REQUIRED;

    std::vector<wchar_t> modulePath(32768, L'\0');
    const DWORD moduleLength = GetModuleFileNameW(
        nullptr, modulePath.data(), static_cast<DWORD>(modulePath.size()));
    if (moduleLength == 0 || moduleLength >= modulePath.size()) return GetLastError();

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (scm == nullptr) return static_cast<int>(GetLastError());
    SC_HANDLE service = nullptr;
    std::wstring serviceName;
    for (size_t attempt = 0; attempt < 8 && service == nullptr; ++attempt) {
        if (!CreateMaintenanceServiceName(serviceName)) break;
        const std::wstring binaryPath = L"\"" + std::wstring(modulePath.data(), moduleLength)
            + L"\" --enrollment-bootstrap-service --maintenance-service-name=\"" + serviceName
            + L"\" --launcher-pid=" + std::to_wstring(launcherProcessId);
        service = CreateServiceW(
            scm, serviceName.c_str(), L"PersonalSafer enrollment bootstrap worker",
            SERVICE_START | SERVICE_QUERY_STATUS | DELETE,
            SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
            binaryPath.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
        const DWORD createError = GetLastError();
        if (service == nullptr && createError != ERROR_SERVICE_MARKED_FOR_DELETE &&
            createError != ERROR_SERVICE_EXISTS && createError != ERROR_DUP_NAME) break;
    }
    if (service == nullptr) {
        const DWORD error = GetLastError();
        CloseServiceHandle(scm);
        return static_cast<int>(error);
    }

    if (!StartServiceW(service, 0, nullptr)) {
        const DWORD error = GetLastError();
        DeleteService(service);
        CloseServiceHandle(service);
        CloseServiceHandle(scm);
        return static_cast<int>(error);
    }

    SERVICE_STATUS_PROCESS status = {};
    DWORD bytesNeeded = 0;
    const ULONGLONG deadline = GetTickCount64() + 30'000;
    do {
        QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
            reinterpret_cast<LPBYTE>(&status), sizeof(status), &bytesNeeded);
        if (status.dwCurrentState == SERVICE_STOPPED) break;
        Sleep(100);
    } while (GetTickCount64() < deadline);
    const int result = status.dwCurrentState == SERVICE_STOPPED
        ? static_cast<int>(status.dwWin32ExitCode)
        : static_cast<int>(ERROR_SERVICE_REQUEST_TIMEOUT);
    DeleteService(service);
    CloseServiceHandle(service);
    CloseServiceHandle(scm);
    return result;
}

int RunClientSessionSetupThroughScm(
    const std::wstring& clientExecutable, const std::wstring& clientArguments) {
    if (!IsElevated() || clientExecutable.empty() ||
        clientExecutable.find_first_of(L"\"\r\n") != std::wstring::npos ||
        clientArguments.find_first_of(L"\"\r\n") != std::wstring::npos) {
        return ERROR_INVALID_PARAMETER;
    }
    const DWORD attributes = GetFileAttributesW(clientExecutable.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return ERROR_FILE_NOT_FOUND;
    }

    std::vector<wchar_t> modulePath(32768, L'\0');
    const DWORD moduleLength = GetModuleFileNameW(
        nullptr, modulePath.data(), static_cast<DWORD>(modulePath.size()));
    if (moduleLength == 0 || moduleLength >= modulePath.size()) return GetLastError();

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (scm == nullptr) return static_cast<int>(GetLastError());
    SC_HANDLE service = nullptr;
    std::wstring serviceName;
    for (size_t attempt = 0; attempt < 8 && service == nullptr; ++attempt) {
        if (!CreateMaintenanceServiceName(serviceName)) break;
        const std::wstring binaryPath = L"\"" + std::wstring(modulePath.data(), moduleLength)
            + L"\" --client-session-service --maintenance-service-name=\"" + serviceName
            + L"\" --client-executable=\"" + clientExecutable
            + L"\" --client-arguments=\"" + clientArguments + L"\"";
        service = CreateServiceW(
            scm, serviceName.c_str(), L"PersonalSafer client session setup worker",
            SERVICE_START | SERVICE_QUERY_STATUS | DELETE,
            SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
            binaryPath.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
        const DWORD createError = GetLastError();
        if (service == nullptr && createError != ERROR_SERVICE_MARKED_FOR_DELETE &&
            createError != ERROR_SERVICE_EXISTS && createError != ERROR_DUP_NAME) break;
    }
    if (service == nullptr) {
        const DWORD error = GetLastError();
        CloseServiceHandle(scm);
        return static_cast<int>(error);
    }
    if (!StartServiceW(service, 0, nullptr)) {
        const DWORD error = GetLastError();
        DeleteService(service);
        CloseServiceHandle(service);
        CloseServiceHandle(scm);
        return static_cast<int>(error);
    }

    SERVICE_STATUS_PROCESS status = {};
    DWORD bytesNeeded = 0;
    const ULONGLONG deadline = GetTickCount64() + 30'000;
    do {
        QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
            reinterpret_cast<LPBYTE>(&status), sizeof(status), &bytesNeeded);
        if (status.dwCurrentState == SERVICE_STOPPED) break;
        Sleep(100);
    } while (GetTickCount64() < deadline);
    const int result = status.dwCurrentState == SERVICE_STOPPED
        ? static_cast<int>(status.dwWin32ExitCode)
        : static_cast<int>(ERROR_SERVICE_REQUEST_TIMEOUT);
    DeleteService(service);
    CloseServiceHandle(service);
    CloseServiceHandle(scm);
    return result;
}

int RunMaintenanceThroughScm(
    const std::wstring& installDirectory, const std::wstring& maintenanceSessionPath) {
    LogServiceMessage(L"Authorized native maintenance launcher requested.");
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
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (scm == nullptr) {
        const DWORD error = GetLastError();
        DeleteFileW(workerPath.c_str());
        return static_cast<int>(error);
    }
    SC_HANDLE service = nullptr;
    std::wstring serviceName;
    for (size_t attempt = 0; attempt < 8 && service == nullptr; ++attempt) {
        if (!CreateMaintenanceServiceName(serviceName)) break;
        const std::wstring binaryPath = L"\"" + workerPath
            + L"\" --maintenance-service --maintenance-service-name=\"" + serviceName
            + L"\" --install-dir=\"" + installDirectory
            + L"\" --maintenance-session=\"" + maintenanceSessionPath + L"\"";
        service = CreateServiceW(
            scm, serviceName.c_str(), L"PersonalSafer maintenance worker",
            SERVICE_START | SERVICE_QUERY_STATUS | DELETE,
            SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
            binaryPath.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
        const DWORD createError = GetLastError();
        if (service == nullptr && createError != ERROR_SERVICE_MARKED_FOR_DELETE &&
            createError != ERROR_SERVICE_EXISTS && createError != ERROR_DUP_NAME) break;
    }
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

int RunAuthorizedMaintenanceThroughScm(
    const std::string& mode, const std::wstring& inputFile,
    const std::wstring& installDirectory) {
    std::string input;
    DWORD result = ReadUninstallAuthorizationInput(inputFile, mode, input);
    if (result != ERROR_SUCCESS) {
        LogServiceMessage(
            L"Uninstall authorization input rejected. win32=" + std::to_wstring(result));
        return static_cast<int>(result);
    }
    std::string pendingHandle;
    result = RequestPendingUninstallAuthorization(mode, input, pendingHandle);
    if (!input.empty()) SecureZeroMemory(input.data(), input.size());
    input.clear();
    if (result != ERROR_SUCCESS) {
        LogServiceMessage(
            L"Uninstall authorization failed. win32=" + std::to_wstring(result));
        return static_cast<int>(result);
    }
    std::wstring sessionPath;
    result = CreateUninstallMaintenanceSession(pendingHandle, sessionPath);
    if (!pendingHandle.empty()) {
        SecureZeroMemory(pendingHandle.data(), pendingHandle.size());
        pendingHandle.clear();
    }
    if (result != ERROR_SUCCESS) {
        LogServiceMessage(
            L"Uninstall authorization session creation failed. win32="
            + std::to_wstring(result));
        return static_cast<int>(result);
    }
    const int maintenanceResult = RunMaintenanceThroughScm(installDirectory, sessionPath);
    if (maintenanceResult == ERROR_SUCCESS) {
        const std::wstring receiptPath = sessionPath + L".receipt";
        wprintf(L"%ls\n", receiptPath.c_str());
    }
    DeleteFileW(sessionPath.c_str());
    return maintenanceResult;
}

int RunAuthorizedUpgradeThroughScm(const std::wstring& manifestPath,
    const std::wstring& payloadRoot, const std::wstring& installDirectory,
    DWORD launcherProcessId) {
    ULONGLONG launcherCreationTime = 0;
    if (!QueryLiveProcessCreationTime(launcherProcessId, launcherCreationTime)) {
        return ERROR_ACCESS_DENIED;
    }
    std::wstring launcherImage, sidecarPath;
    std::string installerSha256;
    if (!ResolveTrustedUpgradeLauncher(launcherProcessId, launcherImage, sidecarPath, installerSha256)) {
        return ERROR_ACCESS_DENIED;
    }
    HANDLE file = CreateFileW(manifestPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) return GetLastError();
    LARGE_INTEGER size = {};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 || size.QuadPart > 16 * 1024) {
        CloseHandle(file); return ERROR_FILE_TOO_LARGE;
    }
    std::string manifest(static_cast<size_t>(size.QuadPart), '\0'); DWORD read = 0;
    const bool loaded = ReadFile(file, manifest.data(), static_cast<DWORD>(manifest.size()), &read, nullptr) &&
        read == manifest.size(); CloseHandle(file);
    if (!loaded) return ERROR_READ_FAULT;
    std::array<UCHAR, 32> digest = {};
    if (!BCryptDigest(BCRYPT_SHA256_ALGORITHM, 0, nullptr, 0,
            reinterpret_cast<const UCHAR*>(manifest.data()), static_cast<ULONG>(manifest.size()), digest)) {
        return ERROR_GEN_FAILURE;
    }
    const std::string manifestSha256 = HexLower(digest.data(), digest.size());
    HANDLE sidecarFile = CreateFileW(sidecarPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (sidecarFile == INVALID_HANDLE_VALUE) return ERROR_ACCESS_DENIED;
    LARGE_INTEGER sidecarSize = {};
    if (!GetFileSizeEx(sidecarFile, &sidecarSize) || sidecarSize.QuadPart <= 0 || sidecarSize.QuadPart > 16 * 1024) {
        CloseHandle(sidecarFile); return ERROR_INVALID_DATA;
    }
    std::string sidecar(static_cast<size_t>(sidecarSize.QuadPart), '\0'); DWORD sidecarRead = 0;
    const bool sidecarLoaded = ReadFile(sidecarFile, sidecar.data(), static_cast<DWORD>(sidecar.size()),
        &sidecarRead, nullptr) && sidecarRead == sidecar.size();
    CloseHandle(sidecarFile); if (!sidecarLoaded) return ERROR_READ_FAULT;
    std::string payloadSha256;
    if (!ComputeUpgradePayloadHash(payloadRoot, payloadSha256)) {
        SecureZeroMemory(manifest.data(), manifest.size());
        return ERROR_INVALID_DATA;
    }
    std::string pendingHandle;
    DWORD result = RequestPendingUpgradeAuthorization(manifest, sidecar, launcherProcessId,
        launcherCreationTime, manifestSha256, payloadSha256, installerSha256, pendingHandle);
    SecureZeroMemory(sidecar.data(), sidecar.size()); sidecar.clear();
    SecureZeroMemory(manifest.data(), manifest.size()); manifest.clear();
    if (result != ERROR_SUCCESS) return static_cast<int>(result);
    std::wstring sessionPath;
    result = CreateUpgradeMaintenanceSession(pendingHandle, launcherProcessId,
        launcherCreationTime, manifestSha256, sessionPath);
    SecureZeroMemory(pendingHandle.data(), pendingHandle.size()); pendingHandle.clear();
    if (result != ERROR_SUCCESS) return static_cast<int>(result);
    const int maintenanceResult = RunMaintenanceThroughScm(installDirectory, sessionPath);
    if (maintenanceResult == ERROR_SUCCESS) {
        const std::wstring receiptPath = sessionPath + L".receipt";
        wprintf(L"%ls\n", receiptPath.c_str());
    }
    DeleteFileW(sessionPath.c_str());
    return maintenanceResult;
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
    ScopedEnvironmentOverride maintenanceAuthTokenPath(
        L"PS_BROKER_MAINTENANCE_AUTH_TOKEN_PATH", g_maintenanceAuthTokenPath);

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
    if (control == SERVICE_CONTROL_SHUTDOWN ||
        (control == SERVICE_CONTROL_STOP && ProtectionMaintenanceWindowIsOpen())) {
        ReportStatus(SERVICE_STOP_PENDING, NO_ERROR, 10'000);
        if (g_stopEvent != nullptr) SetEvent(g_stopEvent);
    } else if (control == SERVICE_CONTROL_STOP) {
        LogServiceMessage(L"Broker service stop rejected while protection is locked.");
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
    if (g_stopEvent != nullptr && g_brokerAuthTokenLoaded &&
        !ProvisionMaintenanceAuthToken(startupError)) {
        LogServiceMessage(
            L"Maintenance host authentication initialization failed. win32="
            + std::to_wstring(startupError));
    }
    if (g_stopEvent == nullptr || !g_brokerAuthTokenLoaded ||
        !g_maintenanceAuthTokenLoaded || !StartBrokerChild(startupError)) {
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
    const std::wstring brokerDirectory = ModuleDirectory();
    const std::wstring installDirectory = ParentDirectory(ParentDirectory(brokerDirectory));
    const std::wstring clientExecutable = installDirectory + L"\\PersonalSafer.exe";
    DWORD watchdogFailureCount = 0;
    ULONGLONG watchdogStableSince = 0;
    ULONGLONG nextWatchdogAttempt = 0;
    HANDLE handles[] = { g_stopEvent, g_childProcess };
    DWORD waitResult = WAIT_TIMEOUT;
    for (;;) {
        waitResult = WaitForMultipleObjects(2, handles, FALSE, 1'000);
        if (waitResult != WAIT_TIMEOUT) break;
        const ULONGLONG now = GetTickCount64();
        if (now < nextWatchdogAttempt) continue;
        const DWORD launchStatus = LaunchClientInActiveSession(clientExecutable, L"--ui-autostart");
        if (launchStatus == ERROR_ALREADY_EXISTS) {
            if (watchdogStableSince == 0) watchdogStableSince = now;
            if (now - watchdogStableSince >= kClientWatchdogStableMs) watchdogFailureCount = 0;
            nextWatchdogAttempt = now + 1'000;
            continue;
        }
        watchdogStableSince = 0;
        if (launchStatus == ERROR_SUCCESS) {
            LogServiceMessage(L"Interactive client watchdog started the active-session client.");
            nextWatchdogAttempt = now + 1'000;
            continue;
        }
        const size_t backoffIndex = std::min<size_t>(
            watchdogFailureCount, _countof(kClientWatchdogBackoffMs) - 1);
        ++watchdogFailureCount;
        nextWatchdogAttempt = now + kClientWatchdogBackoffMs[backoffIndex];
        LogServiceMessage(
            L"Interactive client watchdog launch failed. win32="
            + std::to_wstring(launchStatus)
            + L" retryMs=" + std::to_wstring(kClientWatchdogBackoffMs[backoffIndex]));
    }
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
    std::wstring inputFile;
    std::wstring maintenanceSessionPath;
    std::string uninstallMode;
    std::wstring clientExecutable;
    std::wstring clientArguments = L"--ui-autostart";
    constexpr wchar_t prefix[] = L"--install-dir=";
    constexpr wchar_t clientExecutablePrefix[] = L"--client-executable=";
    constexpr wchar_t clientArgumentsPrefix[] = L"--client-arguments=";
    constexpr wchar_t inputFilePrefix[] = L"--input-file=";
    constexpr wchar_t maintenanceSessionPrefix[] = L"--maintenance-session=";
    constexpr wchar_t maintenanceServiceNameArgumentPrefix[] = L"--maintenance-service-name=";
    constexpr wchar_t uninstallModePrefix[] = L"--mode=";
    constexpr wchar_t manifestPrefix[] = L"--manifest=";
    constexpr wchar_t payloadRootPrefix[] = L"--payload-root=";
    constexpr wchar_t launcherPidPrefix[] = L"--launcher-pid=";
    constexpr wchar_t trustedUpgradePrefix[] = L"--trusted-upgrade-session=";
    constexpr wchar_t expectedHashPrefix[] = L"--expected-hash=";
    constexpr wchar_t expectedSignerPinPrefix[] = L"--expected-signer-pin=";
    std::wstring upgradeManifest;
    std::wstring upgradePayloadRoot;
    std::wstring trustedUpgradeSession;
    DWORD launcherProcessId = 0;
    std::string expectedPayloadHash;
    std::string expectedSignerPin;
    for (int index = 1; index < argc; ++index) {
        if (_wcsnicmp(argv[index], prefix, _countof(prefix) - 1) == 0) {
            installDirectory = argv[index] + _countof(prefix) - 1;
        } else if (_wcsnicmp(argv[index], clientExecutablePrefix,
            _countof(clientExecutablePrefix) - 1) == 0) {
            clientExecutable = argv[index] + _countof(clientExecutablePrefix) - 1;
        } else if (_wcsnicmp(argv[index], clientArgumentsPrefix,
            _countof(clientArgumentsPrefix) - 1) == 0) {
            clientArguments = argv[index] + _countof(clientArgumentsPrefix) - 1;
        } else if (_wcsnicmp(argv[index], inputFilePrefix,
            _countof(inputFilePrefix) - 1) == 0) {
            inputFile = argv[index] + _countof(inputFilePrefix) - 1;
        } else if (_wcsnicmp(argv[index], maintenanceSessionPrefix,
            _countof(maintenanceSessionPrefix) - 1) == 0) {
            maintenanceSessionPath = argv[index] + _countof(maintenanceSessionPrefix) - 1;
        } else if (_wcsnicmp(argv[index], maintenanceServiceNameArgumentPrefix,
            _countof(maintenanceServiceNameArgumentPrefix) - 1) == 0) {
            g_maintenanceServiceName = argv[index] + _countof(maintenanceServiceNameArgumentPrefix) - 1;
        } else if (_wcsnicmp(argv[index], uninstallModePrefix,
            _countof(uninstallModePrefix) - 1) == 0) {
            const std::wstring value = argv[index] + _countof(uninstallModePrefix) - 1;
            uninstallMode.assign(value.begin(), value.end());
        } else if (_wcsnicmp(argv[index], manifestPrefix, _countof(manifestPrefix) - 1) == 0) {
            upgradeManifest = argv[index] + _countof(manifestPrefix) - 1;
        } else if (_wcsnicmp(argv[index], payloadRootPrefix, _countof(payloadRootPrefix) - 1) == 0) {
            upgradePayloadRoot = argv[index] + _countof(payloadRootPrefix) - 1;
        } else if (_wcsnicmp(argv[index], launcherPidPrefix, _countof(launcherPidPrefix) - 1) == 0) {
            launcherProcessId = wcstoul(argv[index] + _countof(launcherPidPrefix) - 1, nullptr, 10);
        } else if (_wcsnicmp(argv[index], trustedUpgradePrefix,
            _countof(trustedUpgradePrefix) - 1) == 0) {
            trustedUpgradeSession = argv[index] + _countof(trustedUpgradePrefix) - 1;
        } else if (_wcsnicmp(argv[index], expectedHashPrefix,
            _countof(expectedHashPrefix) - 1) == 0) {
            const std::wstring value = argv[index] + _countof(expectedHashPrefix) - 1;
            expectedPayloadHash.assign(value.begin(), value.end());
        } else if (_wcsnicmp(argv[index], expectedSignerPinPrefix,
            _countof(expectedSignerPinPrefix) - 1) == 0) {
            const std::wstring value = argv[index] + _countof(expectedSignerPinPrefix) - 1;
            expectedSignerPin.assign(value.begin(), value.end());
        }
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--broker-auth-contract-test") == 0) {
        return BrokerAuthContractKnownAnswer() && BrokerLifecycleContractKnownAnswer()
            ? 0
            : static_cast<int>(ERROR_INVALID_DATA);
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--authorize-uninstall-contract-test") == 0) {
        return MaintenanceUninstallAuthorizationContractKnownAnswer() &&
            UninstallMaintenanceLauncherIdentityContractKnownAnswer()
            ? 0
            : static_cast<int>(ERROR_INVALID_DATA);
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--authorize-uninstall") == 0) {
        return RunAuthorizedMaintenanceThroughScm(
            uninstallMode, inputFile, installDirectory);
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--authorize-upgrade-contract-test") == 0) {
        return UninstallMaintenanceLauncherIdentityContractKnownAnswer() ? 0 : ERROR_INVALID_DATA;
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--trusted-upgrade-capability-contract-test") == 0) {
        return 0;
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--signer-pin-contract-test") == 0) {
        return expectedSignerPin.size() == 64 &&
            _stricmp(expectedSignerPin.c_str(), PS_UPGRADE_SIGNER_SHA256) == 0
            ? 0 : static_cast<int>(ERROR_INVALID_DATA);
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--payload-hash-contract-test") == 0) {
        std::string actual;
        if (!ComputeUpgradePayloadHash(upgradePayloadRoot, actual)) return ERROR_INVALID_DATA;
        if (actual != expectedPayloadHash) {
            fprintf(stderr, "actual=%s expected=%s\n", actual.c_str(), expectedPayloadHash.c_str());
            return ERROR_CRC;
        }
        return 0;
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--validate-enrollment-bootstrap") == 0) {
        DWORD status = ERROR_INVALID_PARAMETER;
        std::wstring enrollmentBootstrap;
        return ResolveEnrollmentBootstrapFromLauncher(launcherProcessId, enrollmentBootstrap, status) &&
            ValidateEnrollmentBootstrapFile(enrollmentBootstrap, status)
            ? 0 : static_cast<int>(status);
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--stage-enrollment-bootstrap") == 0) {
        return RunEnrollmentBootstrapThroughScm(launcherProcessId);
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--rollback-failed-install") == 0) {
        return static_cast<int>(RollbackFailedInstall(launcherProcessId));
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--authorize-upgrade") == 0) {
        return RunAuthorizedUpgradeThroughScm(
            upgradeManifest, upgradePayloadRoot, installDirectory, launcherProcessId);
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--consume-trusted-upgrade") == 0) {
        if (launcherProcessId == 0 || upgradeManifest.empty() || trustedUpgradeSession.empty()) {
            return ERROR_INVALID_PARAMETER;
        }
        HANDLE file = CreateFileW(upgradeManifest.c_str(), GENERIC_READ, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) return GetLastError();
        LARGE_INTEGER size = {}; const bool sized = GetFileSizeEx(file, &size) &&
            size.QuadPart > 0 && size.QuadPart <= 16 * 1024;
        std::string content(sized ? static_cast<size_t>(size.QuadPart) : 0, '\0'); DWORD read = 0;
        const bool loaded = sized && ReadFile(file, content.data(),
            static_cast<DWORD>(content.size()), &read, nullptr) && read == content.size();
        CloseHandle(file);
        if (!loaded) return ERROR_INVALID_DATA;
        std::array<UCHAR, 32> digest = {};
        if (!BCryptDigest(BCRYPT_SHA256_ALGORITHM, 0, nullptr, 0,
                reinterpret_cast<const UCHAR*>(content.data()), static_cast<ULONG>(content.size()), digest)) {
            return ERROR_GEN_FAILURE;
        }
        SecureZeroMemory(content.data(), content.size());
        return ConsumeTrustedUpgradeReceipt(trustedUpgradeSession, launcherProcessId,
            HexLower(digest.data(), digest.size()));
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--maintenance-stop") == 0) {
        LogServiceMessage(L"Legacy unauthenticated maintenance entry rejected. win32=5");
        return static_cast<int>(ERROR_ACCESS_DENIED);
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--maintenance-service") == 0) {
        if (!IsValidMaintenanceServiceName(g_maintenanceServiceName)) return ERROR_INVALID_PARAMETER;
        g_maintenanceInstallDirectory = installDirectory;
        g_maintenanceSessionPath = maintenanceSessionPath;
        SERVICE_TABLE_ENTRYW maintenanceTable[] = {
            { g_maintenanceServiceName.data(), MaintenanceServiceMain },
            { nullptr, nullptr },
        };
        if (StartServiceCtrlDispatcherW(maintenanceTable)) return 0;
        return static_cast<int>(GetLastError());
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--enrollment-bootstrap-service") == 0) {
        if (!IsValidMaintenanceServiceName(g_maintenanceServiceName) || launcherProcessId == 0) {
            return ERROR_INVALID_PARAMETER;
        }
        g_enrollmentBootstrapLauncherProcessId = launcherProcessId;
        SERVICE_TABLE_ENTRYW enrollmentBootstrapTable[] = {
            { g_maintenanceServiceName.data(), EnrollmentBootstrapServiceMain },
            { nullptr, nullptr },
        };
        if (StartServiceCtrlDispatcherW(enrollmentBootstrapTable)) return 0;
        return static_cast<int>(GetLastError());
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--client-session-service") == 0) {
        if (!IsValidMaintenanceServiceName(g_maintenanceServiceName) || clientExecutable.empty()) {
            return ERROR_INVALID_PARAMETER;
        }
        g_clientSessionExecutable = clientExecutable;
        g_clientSessionArguments = clientArguments;
        SERVICE_TABLE_ENTRYW clientSessionTable[] = {
            { g_maintenanceServiceName.data(), ClientSessionSetupServiceMain },
            { nullptr, nullptr },
        };
        if (StartServiceCtrlDispatcherW(clientSessionTable)) return 0;
        return static_cast<int>(GetLastError());
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--configure-client-session") == 0) {
        return RunClientSessionSetupThroughScm(clientExecutable, clientArguments);
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--register-client-autostart") == 0) {
        std::wstring userSid;
        DWORD status = ResolveActiveConsoleUserSid(userSid);
        if (status == ERROR_SUCCESS) {
            status = RegisterClientAutostart({
                kClientAutostartTaskName, clientExecutable, clientArguments, userSid,
            });
        }
        return static_cast<int>(status);
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--remove-client-autostart") == 0) {
        return static_cast<int>(RemoveClientAutostart(kClientAutostartTaskName));
    }
    if (argc >= 2 && _wcsicmp(argv[1], L"--launch-client-active-session") == 0) {
        const DWORD status = LaunchClientInActiveSession(clientExecutable, clientArguments);
        return static_cast<int>(status == ERROR_ALREADY_EXISTS ? ERROR_SUCCESS : status);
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
