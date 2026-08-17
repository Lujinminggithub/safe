#include "device_identity.h"

#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <wincrypt.h>
#include <string>
#include <vector>

namespace {

constexpr DWORD DEVICE_KEY_BITS = 3072;

std::wstring WideString(const Napi::Value& value) {
    const std::u16string text = value.As<Napi::String>().Utf16Value();
    return std::wstring(text.begin(), text.end());
}

void ThrowStatus(Napi::Env env, const char* code, SECURITY_STATUS status) {
    Napi::Error error = Napi::Error::New(env, code);
    error.Value().Set("win32Error", Napi::Number::New(env, static_cast<uint32_t>(status)));
    error.ThrowAsJavaScriptException();
}

SECURITY_STATUS OpenMachineKey(const std::wstring& name, bool create, NCRYPT_KEY_HANDLE* key) {
    NCRYPT_PROV_HANDLE provider = 0;
    SECURITY_STATUS status = NCryptOpenStorageProvider(&provider, MS_KEY_STORAGE_PROVIDER, 0);
    if (status != ERROR_SUCCESS) return status;
    status = NCryptOpenKey(provider, key, name.c_str(), 0, NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG);
    if (status == NTE_BAD_KEYSET && create) {
        status = NCryptCreatePersistedKey(provider, key, NCRYPT_RSA_ALGORITHM, name.c_str(), 0,
            NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG);
        if (status == ERROR_SUCCESS) {
            DWORD bits = DEVICE_KEY_BITS;
            status = NCryptSetProperty(*key, NCRYPT_LENGTH_PROPERTY,
                reinterpret_cast<PBYTE>(&bits), sizeof(bits), NCRYPT_PERSIST_FLAG);
        }
        if (status == ERROR_SUCCESS) {
            DWORD exportPolicy = 0;
            status = NCryptSetProperty(*key, NCRYPT_EXPORT_POLICY_PROPERTY,
                reinterpret_cast<PBYTE>(&exportPolicy), sizeof(exportPolicy), NCRYPT_PERSIST_FLAG);
        }
        if (status == ERROR_SUCCESS) status = NCryptFinalizeKey(*key, NCRYPT_SILENT_FLAG);
        if (status != ERROR_SUCCESS && *key != 0) { NCryptFreeObject(*key); *key = 0; }
    }
    NCryptFreeObject(provider);
    return status;
}

SECURITY_STATUS ExportSubjectPublicKeyInfo(NCRYPT_KEY_HANDLE key, std::vector<BYTE>& encoded) {
    DWORD infoBytes = 0;
    if (!CryptExportPublicKeyInfoEx(key, CERT_NCRYPT_KEY_SPEC, X509_ASN_ENCODING,
            const_cast<LPSTR>(szOID_RSA_RSA), 0, nullptr, nullptr, &infoBytes)) return GetLastError();
    std::vector<BYTE> infoBuffer(infoBytes);
    auto* info = reinterpret_cast<PCERT_PUBLIC_KEY_INFO>(infoBuffer.data());
    if (!CryptExportPublicKeyInfoEx(key, CERT_NCRYPT_KEY_SPEC, X509_ASN_ENCODING,
            const_cast<LPSTR>(szOID_RSA_RSA), 0, nullptr, info, &infoBytes)) return GetLastError();
    DWORD encodedBytes = 0;
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, info,
            CRYPT_ENCODE_ALLOC_FLAG, nullptr, nullptr, &encodedBytes)) return GetLastError();
    BYTE* allocated = nullptr;
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, info,
            CRYPT_ENCODE_ALLOC_FLAG, nullptr, &allocated, &encodedBytes)) return GetLastError();
    encoded.assign(allocated, allocated + encodedBytes);
    LocalFree(allocated);
    return ERROR_SUCCESS;
}

Napi::Value EnsureKey(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() != 1 || !info[0].IsString()) {
        Napi::TypeError::New(env, "DEVICE_KEY_NAME_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    const std::wstring name = WideString(info[0]);
    if (name.empty() || name.size() > 128) {
        Napi::TypeError::New(env, "DEVICE_KEY_NAME_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    NCRYPT_KEY_HANDLE key = 0;
    SECURITY_STATUS status = OpenMachineKey(name, true, &key);
    std::vector<BYTE> publicKey;
    if (status == ERROR_SUCCESS) status = ExportSubjectPublicKeyInfo(key, publicKey);
    DWORD exportPolicy = 0;
    DWORD resultBytes = 0;
    if (status == ERROR_SUCCESS) status = NCryptGetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY,
        reinterpret_cast<PBYTE>(&exportPolicy), sizeof(exportPolicy), &resultBytes, 0);
    if (key != 0) NCryptFreeObject(key);
    if (status != ERROR_SUCCESS) { ThrowStatus(env, "DEVICE_KEY_ENSURE_FAILED", status); return env.Undefined(); }
    Napi::Object result = Napi::Object::New(env);
    result.Set("keyId", Napi::String::New(env, std::u16string(name.begin(), name.end())));
    result.Set("publicKeySpki", Napi::Buffer<BYTE>::Copy(env, publicKey.data(), publicKey.size()));
    result.Set("nonExportable", Napi::Boolean::New(env, exportPolicy == 0));
    return result;
}

Napi::Value SignDigest(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() != 2 || !info[0].IsString() || !info[1].IsBuffer()) {
        Napi::TypeError::New(env, "DEVICE_SIGN_INPUT_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    auto digest = info[1].As<Napi::Buffer<BYTE>>();
    if (digest.Length() != 32) {
        Napi::TypeError::New(env, "DEVICE_SIGN_DIGEST_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    NCRYPT_KEY_HANDLE key = 0;
    SECURITY_STATUS status = OpenMachineKey(WideString(info[0]), false, &key);
    BCRYPT_PKCS1_PADDING_INFO padding{ BCRYPT_SHA256_ALGORITHM };
    DWORD signatureBytes = 0;
    if (status == ERROR_SUCCESS) status = NCryptSignHash(key, &padding, digest.Data(),
        static_cast<DWORD>(digest.Length()), nullptr, 0, &signatureBytes, NCRYPT_PAD_PKCS1_FLAG);
    std::vector<BYTE> signature(signatureBytes);
    if (status == ERROR_SUCCESS) status = NCryptSignHash(key, &padding, digest.Data(),
        static_cast<DWORD>(digest.Length()), signature.data(), signatureBytes, &signatureBytes, NCRYPT_PAD_PKCS1_FLAG);
    if (key != 0) NCryptFreeObject(key);
    if (status != ERROR_SUCCESS) { ThrowStatus(env, "DEVICE_SIGN_FAILED", status); return env.Undefined(); }
    return Napi::Buffer<BYTE>::Copy(env, signature.data(), signatureBytes);
}

Napi::Value InstallCertificate(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() != 2 || !info[0].IsString() || !info[1].IsString()) {
        Napi::TypeError::New(env, "DEVICE_CERTIFICATE_INPUT_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    const std::wstring keyName = WideString(info[0]);
    const std::string pem = info[1].As<Napi::String>().Utf8Value();
    DWORD derBytes = 0;
    if (!CryptStringToBinaryA(pem.c_str(), static_cast<DWORD>(pem.size()), CRYPT_STRING_BASE64HEADER,
            nullptr, &derBytes, nullptr, nullptr)) {
        ThrowStatus(env, "DEVICE_CERTIFICATE_INVALID", GetLastError()); return env.Undefined();
    }
    std::vector<BYTE> der(derBytes);
    if (!CryptStringToBinaryA(pem.c_str(), static_cast<DWORD>(pem.size()), CRYPT_STRING_BASE64HEADER,
            der.data(), &derBytes, nullptr, nullptr)) {
        ThrowStatus(env, "DEVICE_CERTIFICATE_INVALID", GetLastError()); return env.Undefined();
    }
    PCCERT_CONTEXT certificate = CertCreateCertificateContext(X509_ASN_ENCODING, der.data(), derBytes);
    if (certificate == nullptr) { ThrowStatus(env, "DEVICE_CERTIFICATE_INVALID", GetLastError()); return env.Undefined(); }
    CRYPT_KEY_PROV_INFO providerInfo{};
    providerInfo.pwszContainerName = const_cast<LPWSTR>(keyName.c_str());
    providerInfo.pwszProvName = const_cast<LPWSTR>(MS_KEY_STORAGE_PROVIDER);
    providerInfo.dwProvType = 0;
    providerInfo.dwFlags = NCRYPT_MACHINE_KEY_FLAG;
    providerInfo.dwKeySpec = CERT_NCRYPT_KEY_SPEC;
    bool success = CertSetCertificateContextProperty(certificate, CERT_KEY_PROV_INFO_PROP_ID, 0, &providerInfo) == TRUE;
    HCERTSTORE store = nullptr;
    if (success) store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
        CERT_SYSTEM_STORE_LOCAL_MACHINE, L"MY");
    if (success && store == nullptr) success = false;
    if (success) success = CertAddCertificateContextToStore(store, certificate,
        CERT_STORE_ADD_REPLACE_EXISTING, nullptr) == TRUE;
    const DWORD error = success ? ERROR_SUCCESS : GetLastError();
    if (store != nullptr) CertCloseStore(store, 0);
    CertFreeCertificateContext(certificate);
    if (!success) { ThrowStatus(env, "DEVICE_CERTIFICATE_INSTALL_FAILED", error); return env.Undefined(); }
    return Napi::Boolean::New(env, true);
}

} // namespace

Napi::Object InitDeviceIdentityAddon(Napi::Env env, Napi::Object exports) {
    exports.Set("ensureKey", Napi::Function::New(env, EnsureKey));
    exports.Set("signDigest", Napi::Function::New(env, SignDigest));
    exports.Set("installCertificate", Napi::Function::New(env, InstallCertificate));
    return exports;
}
