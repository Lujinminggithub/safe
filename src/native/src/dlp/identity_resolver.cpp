#include "identity_resolver.h"

#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <sddl.h>

#include <array>
#include <string>
#include <vector>

namespace {

Napi::String WideString(Napi::Env env, const std::wstring& value) {
    return Napi::String::New(env,
        reinterpret_cast<const char16_t*>(value.data()), value.size());
}

std::wstring SidString(PSID sid) {
    LPWSTR value = nullptr;
    if (!sid || !ConvertSidToStringSidW(sid, &value)) return L"";
    std::wstring result(value);
    LocalFree(value);
    return result;
}

std::wstring QueryImagePath(HANDLE process) {
    std::vector<wchar_t> buffer(32768);
    DWORD length = static_cast<DWORD>(buffer.size());
    if (!QueryFullProcessImageNameW(process, 0, buffer.data(), &length)) return L"";
    return std::wstring(buffer.data(), length);
}

std::string ProcessArchitecture(HANDLE process) {
    using IsWow64Process2Fn = BOOL(WINAPI*)(HANDLE, USHORT*, USHORT*);
    const HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
    const auto query = kernel ? reinterpret_cast<IsWow64Process2Fn>(GetProcAddress(kernel, "IsWow64Process2")) : nullptr;
    if (query) {
        USHORT processMachine = IMAGE_FILE_MACHINE_UNKNOWN;
        USHORT nativeMachine = IMAGE_FILE_MACHINE_UNKNOWN;
        if (query(process, &processMachine, &nativeMachine)) {
            const USHORT machine = processMachine == IMAGE_FILE_MACHINE_UNKNOWN ? nativeMachine : processMachine;
            if (machine == IMAGE_FILE_MACHINE_I386) return "x86";
            if (machine == IMAGE_FILE_MACHINE_AMD64) return "x64";
            if (machine == IMAGE_FILE_MACHINE_ARM64) return "arm64";
        }
    }
    BOOL wow64 = FALSE;
    return IsWow64Process(process, &wow64) && wow64 ? "x86" : "x64";
}

double ProcessCreateTimeMs(HANDLE process) {
    FILETIME createTime = {}, exitTime = {}, kernelTime = {}, userTime = {};
    if (!GetProcessTimes(process, &createTime, &exitTime, &kernelTime, &userTime)) return 0;
    ULARGE_INTEGER ticks = {};
    ticks.LowPart = createTime.dwLowDateTime;
    ticks.HighPart = createTime.dwHighDateTime;
    constexpr ULONGLONG kWindowsToUnixEpoch = 116444736000000000ULL;
    if (ticks.QuadPart <= kWindowsToUnixEpoch) return 0;
    return static_cast<double>((ticks.QuadPart - kWindowsToUnixEpoch) / 10000ULL);
}

template <typename T>
bool QueryTokenBuffer(HANDLE token, TOKEN_INFORMATION_CLASS infoClass,
                      std::vector<BYTE>* storage, T** output) {
    DWORD required = 0;
    GetTokenInformation(token, infoClass, nullptr, 0, &required);
    if (required == 0 || GetLastError() != ERROR_INSUFFICIENT_BUFFER) return false;
    storage->resize(required);
    if (!GetTokenInformation(token, infoClass, storage->data(), required, &required)) return false;
    *output = reinterpret_cast<T*>(storage->data());
    return true;
}

std::wstring IntegrityLevel(HANDLE token) {
    std::vector<BYTE> storage;
    TOKEN_MANDATORY_LABEL* label = nullptr;
    if (!QueryTokenBuffer(token, TokenIntegrityLevel, &storage, &label)) return L"unknown";
    const DWORD count = *GetSidSubAuthorityCount(label->Label.Sid);
    const DWORD rid = *GetSidSubAuthority(label->Label.Sid, count - 1);
    if (rid < SECURITY_MANDATORY_MEDIUM_RID) return L"low";
    if (rid < SECURITY_MANDATORY_HIGH_RID) return L"medium";
    if (rid < SECURITY_MANDATORY_SYSTEM_RID) return L"high";
    if (rid < SECURITY_MANDATORY_PROTECTED_PROCESS_RID) return L"system";
    return L"protected";
}

std::string Sha256File(const std::wstring& path) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) return "";

    HCRYPTPROV provider = 0;
    HCRYPTHASH hash = 0;
    std::string result;
    bool ok = CryptAcquireContextW(&provider, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) &&
        CryptCreateHash(provider, CALG_SHA_256, 0, 0, &hash);
    std::array<BYTE, 64 * 1024> buffer{};
    while (ok) {
        DWORD read = 0;
        if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr)) {
            ok = false;
            break;
        }
        if (read == 0) break;
        ok = CryptHashData(hash, buffer.data(), read, 0) == TRUE;
    }
    BYTE digest[32] = {};
    DWORD digestLength = sizeof(digest);
    if (ok && CryptGetHashParam(hash, HP_HASHVAL, digest, &digestLength, 0)) {
        static const char hex[] = "0123456789abcdef";
        result.resize(digestLength * 2);
        for (DWORD i = 0; i < digestLength; ++i) {
            result[i * 2] = hex[digest[i] >> 4];
            result[i * 2 + 1] = hex[digest[i] & 0x0f];
        }
    }
    if (hash) CryptDestroyHash(hash);
    if (provider) CryptReleaseContext(provider, 0);
    CloseHandle(file);
    return result;
}

bool VerifySignature(const std::wstring& path) {
    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = path.c_str();
    WINTRUST_DATA trustData{};
    trustData.cbStruct = sizeof(trustData);
    trustData.dwUIChoice = WTD_UI_NONE;
    trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
    trustData.dwUnionChoice = WTD_CHOICE_FILE;
    trustData.pFile = &fileInfo;
    trustData.dwStateAction = WTD_STATEACTION_VERIFY;
    trustData.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG status = WinVerifyTrust(nullptr, &policy, &trustData);
    trustData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &trustData);
    return status == ERROR_SUCCESS;
}

std::wstring SignaturePublisher(const std::wstring& path) {
    HCERTSTORE store = nullptr;
    HCRYPTMSG message = nullptr;
    DWORD encoding = 0, contentType = 0, formatType = 0;
    if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, path.c_str(),
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_FORMAT_FLAG_BINARY, 0, &encoding, &contentType, &formatType,
        &store, &message, nullptr)) return L"";

    DWORD signerSize = 0;
    std::wstring result;
    if (CryptMsgGetParam(message, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signerSize)) {
        std::vector<BYTE> signerStorage(signerSize);
        if (CryptMsgGetParam(message, CMSG_SIGNER_INFO_PARAM, 0,
            signerStorage.data(), &signerSize)) {
            const auto* signer = reinterpret_cast<CMSG_SIGNER_INFO*>(signerStorage.data());
            CERT_INFO certificateInfo{};
            certificateInfo.Issuer = signer->Issuer;
            certificateInfo.SerialNumber = signer->SerialNumber;
            PCCERT_CONTEXT certificate = CertFindCertificateInStore(store,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
                CERT_FIND_SUBJECT_CERT, &certificateInfo, nullptr);
            if (certificate) {
                const DWORD length = CertGetNameStringW(certificate,
                    CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nullptr, 0);
                if (length > 1) {
                    std::vector<wchar_t> name(length);
                    CertGetNameStringW(certificate, CERT_NAME_SIMPLE_DISPLAY_TYPE,
                        0, nullptr, name.data(), length);
                    result.assign(name.data(), length - 1);
                }
                CertFreeCertificateContext(certificate);
            }
        }
    }
    if (message) CryptMsgClose(message);
    if (store) CertCloseStore(store, 0);
    return result;
}

Napi::Value ResolveProcessIdentity(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    Napi::Object output = Napi::Object::New(env);
    if (info.Length() < 1 || !info[0].IsNumber()) {
        Napi::TypeError::New(env, "process id is required").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    const DWORD processId = info[0].As<Napi::Number>().Uint32Value();
    const double expectedCreateTimeMs = info.Length() > 1 && info[1].IsNumber()
        ? info[1].As<Napi::Number>().DoubleValue() : 0;
    output.Set("processId", processId);
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
    if (!process) {
        output.Set("available", false);
        output.Set("stage", "open-process");
        output.Set("errorCode", GetLastError());
        return output;
    }
    const std::wstring imagePath = QueryImagePath(process);
    if (imagePath.empty()) {
        output.Set("available", false);
        output.Set("stage", "query-image");
        output.Set("errorCode", GetLastError());
        CloseHandle(process);
        return output;
    }

    const double createTimeMs = ProcessCreateTimeMs(process);
    output.Set("createTimeMs", Napi::Number::New(env, createTimeMs));
    if (createTimeMs <= 0 || (expectedCreateTimeMs > 0 && createTimeMs != expectedCreateTimeMs)) {
        output.Set("available", false);
        output.Set("stage", "process-reused");
        output.Set("errorCode", ERROR_NOT_FOUND);
        CloseHandle(process);
        return output;
    }

    output.Set("available", true);
    output.Set("imagePath", WideString(env, imagePath));
    output.Set("architecture", Napi::String::New(env, ProcessArchitecture(process)));
    DWORD sessionId = 0;
    if (ProcessIdToSessionId(processId, &sessionId)) output.Set("sessionId", sessionId);

    HANDLE token = nullptr;
    if (OpenProcessToken(process, TOKEN_QUERY, &token)) {
        std::vector<BYTE> userStorage;
        TOKEN_USER* user = nullptr;
        if (QueryTokenBuffer(token, TokenUser, &userStorage, &user)) {
            output.Set("userSid", WideString(env, SidString(user->User.Sid)));
        }
        std::vector<BYTE> groupStorage;
        TOKEN_GROUPS* groups = nullptr;
        Napi::Array groupSids = Napi::Array::New(env);
        if (QueryTokenBuffer(token, TokenGroups, &groupStorage, &groups)) {
            uint32_t index = 0;
            for (DWORD i = 0; i < groups->GroupCount && index < 256; ++i) {
                if ((groups->Groups[i].Attributes & SE_GROUP_USE_FOR_DENY_ONLY) != 0) continue;
                const std::wstring sid = SidString(groups->Groups[i].Sid);
                if (!sid.empty()) groupSids.Set(index++, WideString(env, sid));
            }
        }
        output.Set("groupSids", groupSids);
        output.Set("integrityLevel", WideString(env, IntegrityLevel(token)));
        CloseHandle(token);
    } else {
        output.Set("identityErrorCode", GetLastError());
    }

    output.Set("signatureTrusted", VerifySignature(imagePath));
    output.Set("publisher", WideString(env, SignaturePublisher(imagePath)));
    output.Set("sha256", Napi::String::New(env, Sha256File(imagePath)));
    CloseHandle(process);
    return output;
}

Napi::Value ResolveFileIdentity(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    Napi::Object output = Napi::Object::New(env);
    if (info.Length() < 1 || !info[0].IsString()) {
        Napi::TypeError::New(env, "file path is required").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    const std::u16string input = info[0].As<Napi::String>().Utf16Value();
    const std::wstring path(reinterpret_cast<const wchar_t*>(input.data()), input.size());
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        output.Set("available", false);
        output.Set("errorCode", GetLastError());
        return output;
    }
    const bool trusted = VerifySignature(path);
    output.Set("available", true);
    output.Set("path", WideString(env, path));
    output.Set("signatureTrusted", trusted);
    output.Set("publisher", WideString(env, SignaturePublisher(path)));
    output.Set("sha256", Napi::String::New(env, Sha256File(path)));
    return output;
}

Napi::Value ResolveSidName(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    Napi::Object output = Napi::Object::New(env);
    if (info.Length() < 1 || !info[0].IsString()) {
        Napi::TypeError::New(env, "SID string is required").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    const std::u16string input = info[0].As<Napi::String>().Utf16Value();
    const std::wstring sidText(reinterpret_cast<const wchar_t*>(input.data()), input.size());
    PSID sid = nullptr;
    if (!ConvertStringSidToSidW(sidText.c_str(), &sid)) {
        output.Set("available", false);
        output.Set("errorCode", GetLastError());
        return output;
    }
    DWORD nameLength = 0;
    DWORD domainLength = 0;
    SID_NAME_USE use = SidTypeUnknown;
    LookupAccountSidW(nullptr, sid, nullptr, &nameLength, nullptr, &domainLength, &use);
    const DWORD sizingError = GetLastError();
    if (sizingError != ERROR_INSUFFICIENT_BUFFER || nameLength == 0) {
        LocalFree(sid);
        output.Set("available", false);
        output.Set("errorCode", sizingError);
        return output;
    }
    std::vector<wchar_t> name(nameLength);
    std::vector<wchar_t> domain(domainLength ? domainLength : 1);
    if (!LookupAccountSidW(nullptr, sid, name.data(), &nameLength,
        domain.data(), &domainLength, &use)) {
        const DWORD error = GetLastError();
        LocalFree(sid);
        output.Set("available", false);
        output.Set("errorCode", error);
        return output;
    }
    LocalFree(sid);
    const std::wstring accountName(name.data(), nameLength);
    const std::wstring domainName(domain.data(), domainLength);
    output.Set("available", true);
    output.Set("accountName", WideString(env, accountName));
    output.Set("domain", WideString(env, domainName));
    output.Set("name", WideString(env,
        domainName.empty() ? accountName : domainName + L"\\" + accountName));
    output.Set("sidType", static_cast<uint32_t>(use));
    return output;
}

} // namespace

Napi::Object InitIdentityResolverAddon(Napi::Env env, Napi::Object exports) {
    exports.Set("resolveProcess", Napi::Function::New(env, ResolveProcessIdentity));
    exports.Set("resolveFile", Napi::Function::New(env, ResolveFileIdentity));
    exports.Set("resolveSidName", Napi::Function::New(env, ResolveSidName));
    return exports;
}
