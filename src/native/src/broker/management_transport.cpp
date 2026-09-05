#include "management_transport.h"

#include <windows.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <bcrypt.h>

#include <algorithm>
#include <cctype>
#include <memory>
#include <string>
#include <vector>

namespace {

struct HttpHandleCloser { void operator()(std::remove_pointer_t<HINTERNET>* value) const {
    if (value) WinHttpCloseHandle(reinterpret_cast<HINTERNET>(value));
} };
using HttpHandle = std::unique_ptr<std::remove_pointer_t<HINTERNET>, HttpHandleCloser>;
struct CertStoreCloser { void operator()(std::remove_pointer_t<HCERTSTORE>* value) const {
    if (value) CertCloseStore(reinterpret_cast<HCERTSTORE>(value), 0);
} };
using CertStore = std::unique_ptr<std::remove_pointer_t<HCERTSTORE>, CertStoreCloser>;
struct CertContextCloser { void operator()(const CERT_CONTEXT* value) const { if (value) CertFreeCertificateContext(value); } };
using CertContext = std::unique_ptr<const CERT_CONTEXT, CertContextCloser>;

std::wstring Wide(const std::string& input) {
    if (input.empty()) return {};
    const int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input.data(), static_cast<int>(input.size()), nullptr, 0);
    if (count <= 0) return {};
    std::wstring result(static_cast<size_t>(count), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input.data(), static_cast<int>(input.size()), result.data(), count);
    return result;
}

std::string Hex(const BYTE* value, DWORD size) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string result(static_cast<size_t>(size) * 2, '0');
    for (DWORD index = 0; index < size; ++index) {
        result[index * 2] = digits[value[index] >> 4];
        result[index * 2 + 1] = digits[value[index] & 0x0f];
    }
    return result;
}

CertContext FindMachineCertificate(const std::string& fingerprint) {
    CertStore store(CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
        CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, L"MY"));
    if (!store) return {};
    PCCERT_CONTEXT current = nullptr;
    while ((current = CertEnumCertificatesInStore(store.get(), current)) != nullptr) {
        BYTE digest[32]{};
        DWORD digestSize = sizeof(digest);
        if (CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, nullptr, current->pbCertEncoded,
                current->cbCertEncoded, digest, &digestSize) && Hex(digest, digestSize) == fingerprint) {
            return CertContext(CertDuplicateCertificateContext(current));
        }
    }
    return {};
}

bool VerifyServerTrustAnchor(HINTERNET request, const std::string& fingerprint) {
    PCCERT_CONTEXT serverRaw = nullptr;
    DWORD serverSize = sizeof(serverRaw);
    if (!WinHttpQueryOption(request, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &serverRaw, &serverSize) || !serverRaw) return false;
    CertContext server(serverRaw);
    CERT_CHAIN_PARA parameters{};
    parameters.cbSize = sizeof(parameters);
    PCCERT_CHAIN_CONTEXT chainRaw = nullptr;
    if (!CertGetCertificateChain(nullptr, server.get(), nullptr, server->hCertStore, &parameters,
            CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT, nullptr, &chainRaw) || !chainRaw) return false;
    std::unique_ptr<const CERT_CHAIN_CONTEXT, decltype(&CertFreeCertificateChain)> chain(chainRaw, CertFreeCertificateChain);
    for (DWORD chainIndex = 0; chainIndex < chain->cChain; ++chainIndex) {
        const PCERT_SIMPLE_CHAIN simple = chain->rgpChain[chainIndex];
        for (DWORD elementIndex = 0; elementIndex < simple->cElement; ++elementIndex) {
            const PCCERT_CONTEXT certificate = simple->rgpElement[elementIndex]->pCertContext;
            BYTE digest[32]{};
            DWORD digestSize = sizeof(digest);
            if (CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, nullptr, certificate->pbCertEncoded,
                    certificate->cbCertEncoded, digest, &digestSize) && Hex(digest, digestSize) == fingerprint) return true;
        }
    }
    return false;
}

void CALLBACK SecurityStatus(HINTERNET, DWORD_PTR, DWORD status, LPVOID info, DWORD infoLength) {
    if (status != WINHTTP_CALLBACK_STATUS_SECURE_FAILURE || !info || infoLength != sizeof(DWORD)) return;
    const DWORD flags = *static_cast<const DWORD*>(info);
    std::wstring line = L"[PS][management] TLS secure failure flags=" + std::to_wstring(flags) + L"\n";
    OutputDebugStringW(line.c_str());
}

class ManagementRequestWorker final : public Napi::AsyncWorker {
public:
    ManagementRequestWorker(Napi::Env env, std::string url, std::string method,
        std::vector<std::pair<std::string, std::string>> headers, std::vector<BYTE> body,
        std::string fingerprint, std::string serverTrustAnchor, DWORD timeoutMs)
        : Napi::AsyncWorker(env), deferred_(Napi::Promise::Deferred::New(env)), url_(std::move(url)),
          method_(std::move(method)), headers_(std::move(headers)), body_(std::move(body)),
          fingerprint_(std::move(fingerprint)), serverTrustAnchor_(std::move(serverTrustAnchor)), timeoutMs_(timeoutMs) {}

    Napi::Promise Promise() const { return deferred_.Promise(); }

    void Execute() override {
        const std::wstring url = Wide(url_);
        URL_COMPONENTS parts{};
        parts.dwStructSize = sizeof(parts);
        parts.dwSchemeLength = static_cast<DWORD>(-1);
        parts.dwHostNameLength = static_cast<DWORD>(-1);
        parts.dwUrlPathLength = static_cast<DWORD>(-1);
        parts.dwExtraInfoLength = static_cast<DWORD>(-1);
        if (url.empty() || !WinHttpCrackUrl(url.c_str(), static_cast<DWORD>(url.size()), 0, &parts) ||
            parts.nScheme != INTERNET_SCHEME_HTTPS) {
            SetError("MANAGEMENT_HTTPS_REQUIRED");
            return;
        }

        HttpHandle session(WinHttpOpen(L"PersonalSafer-Agent/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
        if (!session) return Fail("MANAGEMENT_WINHTTP_OPEN_FAILED");
        WinHttpSetStatusCallback(session.get(), SecurityStatus, WINHTTP_CALLBACK_FLAG_SECURE_FAILURE, 0);
        if (!WinHttpSetTimeouts(session.get(), timeoutMs_, timeoutMs_, timeoutMs_, timeoutMs_))
            return Fail("MANAGEMENT_WINHTTP_TIMEOUT_FAILED");

        HttpHandle connection(WinHttpConnect(session.get(),
            std::wstring(parts.lpszHostName, parts.dwHostNameLength).c_str(), parts.nPort, 0));
        if (!connection) return Fail("MANAGEMENT_WINHTTP_CONNECT_FAILED");
        std::wstring resource(parts.lpszUrlPath, parts.dwUrlPathLength);
        if (parts.dwExtraInfoLength) resource.append(parts.lpszExtraInfo, parts.dwExtraInfoLength);
        HttpHandle request(WinHttpOpenRequest(connection.get(), Wide(method_).c_str(), resource.c_str(), nullptr,
            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE));
        if (!request) return Fail("MANAGEMENT_WINHTTP_REQUEST_FAILED");

        // The management CA is private and pinned below. Permit only the
        // unknown-root condition; WinHTTP must still reject hostname, expiry,
        // usage, and revocation failures before the pinned chain is accepted.
        DWORD strictSecurityFlags = SECURITY_FLAG_IGNORE_UNKNOWN_CA;
        if (!WinHttpSetOption(request.get(), WINHTTP_OPTION_SECURITY_FLAGS,
                &strictSecurityFlags, sizeof(strictSecurityFlags)))
            return Fail("MANAGEMENT_TLS_STRICT_MODE_FAILED");
        auto certificate = FindMachineCertificate(fingerprint_);
        if (!certificate) {
            SetError("MANAGEMENT_CLIENT_CERTIFICATE_NOT_FOUND");
            return;
        }
        if (!WinHttpSetOption(request.get(), WINHTTP_OPTION_CLIENT_CERT_CONTEXT,
                const_cast<CERT_CONTEXT*>(certificate.get()), sizeof(CERT_CONTEXT)))
            return Fail("MANAGEMENT_CLIENT_CERTIFICATE_BIND_FAILED");

        std::wstring headerBlock;
        for (const auto& [name, value] : headers_) {
            headerBlock += Wide(name) + L": " + Wide(value) + L"\r\n";
        }
        if (!WinHttpSendRequest(request.get(), headerBlock.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : headerBlock.c_str(),
                headerBlock.empty() ? 0 : static_cast<DWORD>(headerBlock.size()),
                body_.empty() ? WINHTTP_NO_REQUEST_DATA : body_.data(), static_cast<DWORD>(body_.size()),
                static_cast<DWORD>(body_.size()), 0) || !WinHttpReceiveResponse(request.get(), nullptr))
            return Fail("MANAGEMENT_REQUEST_FAILED");
        if (!VerifyServerTrustAnchor(request.get(), serverTrustAnchor_)) {
            SetError("MANAGEMENT_SERVER_TRUST_ANCHOR_MISMATCH");
            return;
        }

        DWORD statusSize = sizeof(statusCode_);
        if (!WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                WINHTTP_HEADER_NAME_BY_INDEX, &statusCode_, &statusSize, WINHTTP_NO_HEADER_INDEX))
            return Fail("MANAGEMENT_STATUS_READ_FAILED");
        ReadHeader(request.get(), WINHTTP_QUERY_ETAG, "etag");

        constexpr size_t maximumBody = 4u * 1024u * 1024u;
        for (;;) {
            DWORD available = 0;
            if (!WinHttpQueryDataAvailable(request.get(), &available)) return Fail("MANAGEMENT_BODY_QUERY_FAILED");
            if (available == 0) break;
            if (bodyResult_.size() + available > maximumBody) {
                SetError("MANAGEMENT_RESPONSE_TOO_LARGE");
                return;
            }
            const size_t offset = bodyResult_.size();
            bodyResult_.resize(offset + available);
            DWORD read = 0;
            if (!WinHttpReadData(request.get(), bodyResult_.data() + offset, available, &read))
                return Fail("MANAGEMENT_BODY_READ_FAILED");
            bodyResult_.resize(offset + read);
        }
    }

    void OnOK() override {
        Napi::Object result = Napi::Object::New(Env());
        result.Set("statusCode", Napi::Number::New(Env(), statusCode_));
        Napi::Object headers = Napi::Object::New(Env());
        for (const auto& [name, value] : responseHeaders_) headers.Set(name, value);
        result.Set("headers", headers);
        result.Set("body", Napi::Buffer<BYTE>::Copy(Env(), bodyResult_.data(), bodyResult_.size()));
        deferred_.Resolve(result);
    }
    void OnError(const Napi::Error& error) override { deferred_.Reject(error.Value()); }

private:
    void Fail(const char* prefix) { SetError(std::string(prefix) + ":" + std::to_string(GetLastError())); }
    void ReadHeader(HINTERNET request, DWORD query, const std::string& name) {
        DWORD size = 0;
        WinHttpQueryHeaders(request, query, WINHTTP_HEADER_NAME_BY_INDEX, nullptr, &size, WINHTTP_NO_HEADER_INDEX);
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size < sizeof(wchar_t) || size > 65536) return;
        std::vector<wchar_t> value(size / sizeof(wchar_t));
        if (!WinHttpQueryHeaders(request, query, WINHTTP_HEADER_NAME_BY_INDEX, value.data(), &size, WINHTTP_NO_HEADER_INDEX)) return;
        const int count = WideCharToMultiByte(CP_UTF8, 0, value.data(), -1, nullptr, 0, nullptr, nullptr);
        if (count <= 1) return;
        std::string utf8(static_cast<size_t>(count), '\0');
        WideCharToMultiByte(CP_UTF8, 0, value.data(), -1, utf8.data(), count, nullptr, nullptr);
        utf8.pop_back();
        responseHeaders_.emplace_back(name, std::move(utf8));
    }

    Napi::Promise::Deferred deferred_;
    std::string url_, method_, fingerprint_, serverTrustAnchor_;
    std::vector<std::pair<std::string, std::string>> headers_, responseHeaders_;
    std::vector<BYTE> body_, bodyResult_;
    DWORD timeoutMs_ = 15000;
    DWORD statusCode_ = 0;
};

Napi::Value Request(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() != 1 || !info[0].IsObject()) {
        Napi::TypeError::New(env, "MANAGEMENT_REQUEST_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    Napi::Object input = info[0].As<Napi::Object>();
    auto requiredString = [&](const char* name) -> std::string {
        const Napi::Value value = input.Get(name);
        return value.IsString() ? value.As<Napi::String>().Utf8Value() : std::string();
    };
    const std::string url = requiredString("url");
    const std::string method = requiredString("method");
    std::string fingerprint = requiredString("certificateFingerprintSha256");
    std::string serverTrustAnchor = requiredString("serverTrustAnchorSha256");
    std::transform(fingerprint.begin(), fingerprint.end(), fingerprint.begin(),
        [](unsigned char value) { return static_cast<char>(std::tolower(value)); });
    std::transform(serverTrustAnchor.begin(), serverTrustAnchor.end(), serverTrustAnchor.begin(),
        [](unsigned char value) { return static_cast<char>(std::tolower(value)); });
    if (url.size() > 4096 || (method != "GET" && method != "POST") ||
        fingerprint.size() != 64 || serverTrustAnchor.size() != 64 ||
        !input.Get("headers").IsObject() || !input.Get("body").IsBuffer()) {
        Napi::TypeError::New(env, "MANAGEMENT_REQUEST_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    std::vector<std::pair<std::string, std::string>> headers;
    const Napi::Object inputHeaders = input.Get("headers").As<Napi::Object>();
    const Napi::Array propertyNames = inputHeaders.GetPropertyNames();
    for (uint32_t index = 0; index < propertyNames.Length(); ++index) {
        const Napi::Value keyValue = propertyNames.Get(index);
        const std::string key = keyValue.As<Napi::String>().Utf8Value();
        const Napi::Value valueValue = inputHeaders.Get(keyValue);
        if (!valueValue.IsString()) continue;
        const std::string value = valueValue.As<Napi::String>().Utf8Value();
        if (key.size() > 128 || value.size() > 8192 || key.find_first_of("\r\n:") != std::string::npos ||
            value.find_first_of("\r\n") != std::string::npos) {
            Napi::TypeError::New(env, "MANAGEMENT_HEADER_INVALID").ThrowAsJavaScriptException();
            return env.Undefined();
        }
        headers.emplace_back(key, value);
    }
    const auto bodyBuffer = input.Get("body").As<Napi::Buffer<BYTE>>();
    if (bodyBuffer.Length() > 4u * 1024u * 1024u) {
        Napi::TypeError::New(env, "MANAGEMENT_BODY_TOO_LARGE").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    const DWORD timeout = input.Get("timeoutMs").IsNumber()
        ? std::clamp(input.Get("timeoutMs").As<Napi::Number>().Uint32Value(), 1000u, 60000u) : 15000u;
    std::vector<BYTE> body(bodyBuffer.Data(), bodyBuffer.Data() + bodyBuffer.Length());
    auto* worker = new ManagementRequestWorker(env, url, method, std::move(headers), std::move(body),
        fingerprint, serverTrustAnchor, timeout);
    Napi::Promise promise = worker->Promise();
    worker->Queue();
    return promise;
}

} // namespace

Napi::Object InitManagementTransportAddon(Napi::Env env, Napi::Object exports) {
    exports.Set("request", Napi::Function::New(env, Request));
    return exports;
}
