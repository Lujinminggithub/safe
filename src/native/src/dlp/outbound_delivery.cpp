#include "outbound_delivery.h"

#include <windows.h>
#include <wtsapi32.h>
#include <string>
#include <vector>

namespace {

std::wstring FromJsString(const Napi::Value& value) {
    const std::u16string input = value.As<Napi::String>().Utf16Value();
    return std::wstring(reinterpret_cast<const wchar_t*>(input.data()), input.size());
}

std::wstring FullPath(const std::wstring& input) {
    DWORD size = GetFullPathNameW(input.c_str(), 0, nullptr, nullptr);
    if (size == 0) return L"";
    std::vector<wchar_t> buffer(size + 1, L'\0');
    if (GetFullPathNameW(input.c_str(), static_cast<DWORD>(buffer.size()), buffer.data(), nullptr) == 0) {
        return L"";
    }
    return buffer.data();
}

bool IsManagedStagingPath(const std::wstring& source) {
    std::vector<wchar_t> programData(32768, L'\0');
    DWORD length = GetEnvironmentVariableW(
        L"ProgramData", programData.data(), static_cast<DWORD>(programData.size()));
    if (length == 0 || length >= programData.size()) return false;
    std::wstring root = FullPath(std::wstring(programData.data(), length) +
        L"\\PersonalSafer\\Quarantine\\OutboundStaging");
    std::wstring candidate = FullPath(source);
    if (root.empty() || candidate.size() <= root.size()) return false;
    return _wcsnicmp(root.c_str(), candidate.c_str(), root.size()) == 0 &&
        candidate[root.size()] == L'\\';
}

class OutboundDeliveryWorker final : public Napi::AsyncWorker {
public:
    OutboundDeliveryWorker(Napi::Env env, std::wstring source, std::wstring target,
        ULONG processId, bool impersonate)
        : Napi::AsyncWorker(env), deferred_(Napi::Promise::Deferred::New(env)),
          source_(std::move(source)), target_(std::move(target)), processId_(processId),
          impersonate_(impersonate), error_(ERROR_SUCCESS) {}

    Napi::Promise Promise() { return deferred_.Promise(); }

    void Execute() override {
        HANDLE source = INVALID_HANDLE_VALUE;
        HANDLE target = INVALID_HANDLE_VALUE;
        HANDLE token = nullptr;
        bool impersonating = false;
        std::vector<unsigned char> buffer(1024 * 1024);
        DWORD sessionId = 0;
        DWORD read = 0;
        DWORD written = 0;
        wchar_t suffix[96] = {};

        if (!IsManagedStagingPath(source_)) {
            Fail(ERROR_ACCESS_DENIED, "STAGING_SOURCE_OUTSIDE_MANAGED_ROOT");
            return;
        }
        if (target_.empty() || _wcsicmp(FullPath(source_).c_str(), FullPath(target_).c_str()) == 0) {
            Fail(ERROR_INVALID_PARAMETER, "INVALID_OUTBOUND_TARGET");
            return;
        }

        source = CreateFileW(source_.c_str(), GENERIC_READ, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (source == INVALID_HANDLE_VALUE) {
            Fail(GetLastError(), "STAGING_OPEN_FAILED");
            return;
        }

        if (impersonate_) {
            if (!ProcessIdToSessionId(processId_, &sessionId)) {
                sessionId = WTSGetActiveConsoleSessionId();
            }
            if (sessionId == 0xffffffff || !WTSQueryUserToken(sessionId, &token) ||
                !ImpersonateLoggedOnUser(token)) {
                Fail(GetLastError(), "USER_IMPERSONATION_FAILED");
                if (token != nullptr) CloseHandle(token);
                CloseHandle(source);
                return;
            }
            impersonating = true;
        }

        swprintf_s(suffix, L".ps-tmp-%lu-%llu", GetCurrentProcessId(), GetTickCount64());
        temporary_ = target_ + suffix;
        target = CreateFileW(temporary_.c_str(), GENERIC_WRITE, 0, nullptr,
            CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_SEQUENTIAL_SCAN |
            FILE_FLAG_WRITE_THROUGH, nullptr);
        if (target == INVALID_HANDLE_VALUE) {
            Fail(GetLastError(), "DELIVERY_TARGET_OPEN_FAILED");
            Cleanup(source, target, token, impersonating, false);
            return;
        }

        for (;;) {
            if (!ReadFile(source, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr)) {
                Fail(GetLastError(), "STAGING_READ_FAILED");
                Cleanup(source, target, token, impersonating, true);
                return;
            }
            if (read == 0) break;
            DWORD offset = 0;
            while (offset < read) {
                if (!WriteFile(target, buffer.data() + offset, read - offset, &written, nullptr) || written == 0) {
                    Fail(GetLastError(), "DELIVERY_WRITE_FAILED");
                    Cleanup(source, target, token, impersonating, true);
                    return;
                }
                offset += written;
            }
        }
        if (!FlushFileBuffers(target)) {
            Fail(GetLastError(), "DELIVERY_FLUSH_FAILED");
            Cleanup(source, target, token, impersonating, true);
            return;
        }
        CloseHandle(target);
        target = INVALID_HANDLE_VALUE;
        if (!MoveFileExW(temporary_.c_str(), target_.c_str(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            Fail(GetLastError(), "DELIVERY_COMMIT_FAILED");
            Cleanup(source, target, token, impersonating, true);
            return;
        }
        Cleanup(source, target, token, impersonating, false);
    }

    void OnOK() override {
        Napi::Object result = Napi::Object::New(Env());
        result.Set("success", Napi::Boolean::New(Env(), error_ == ERROR_SUCCESS));
        result.Set("errorCode", Napi::Number::New(Env(), error_));
        result.Set("error", Napi::String::New(Env(), message_));
        deferred_.Resolve(result);
    }

    void OnError(const Napi::Error& error) override {
        deferred_.Reject(error.Value());
    }

private:
    void Fail(DWORD error, const char* message) {
        error_ = error == ERROR_SUCCESS ? ERROR_GEN_FAILURE : error;
        message_ = message;
    }

    void Cleanup(HANDLE source, HANDLE target, HANDLE token, bool impersonating,
        bool removeTemporary) {
        if (target != INVALID_HANDLE_VALUE) CloseHandle(target);
        if (source != INVALID_HANDLE_VALUE) CloseHandle(source);
        if (removeTemporary && !temporary_.empty()) DeleteFileW(temporary_.c_str());
        if (impersonating) RevertToSelf();
        if (token != nullptr) CloseHandle(token);
    }

    Napi::Promise::Deferred deferred_;
    std::wstring source_;
    std::wstring target_;
    std::wstring temporary_;
    ULONG processId_;
    bool impersonate_;
    DWORD error_;
    std::string message_;
};

} // namespace

Napi::Value DeliverOutboundFile(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() < 1 || !info[0].IsObject()) {
        Napi::TypeError::New(env, "delivery options are required").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    Napi::Object options = info[0].As<Napi::Object>();
    if (!options.Has("source") || !options.Get("source").IsString() ||
        !options.Has("target") || !options.Get("target").IsString()) {
        Napi::TypeError::New(env, "source and target are required").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    std::wstring source = FromJsString(options.Get("source"));
    std::wstring target = FromJsString(options.Get("target"));
    ULONG processId = options.Has("processId") && options.Get("processId").IsNumber()
        ? options.Get("processId").As<Napi::Number>().Uint32Value() : 0;
    bool impersonate = options.Has("impersonate") &&
        options.Get("impersonate").ToBoolean().Value();
    auto* worker = new OutboundDeliveryWorker(
        env, std::move(source), std::move(target), processId, impersonate);
    Napi::Promise promise = worker->Promise();
    worker->Queue();
    return promise;
}
