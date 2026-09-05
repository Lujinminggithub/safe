#include "response_executor.h"

#include <windows.h>
#include <tlhelp32.h>
#include <wincrypt.h>

#include <algorithm>
#include <cmath>
#include <cwctype>
#include <string>
#include <vector>

namespace {

constexpr size_t kMaxTargets = 256;
constexpr DWORD kMaxDeadlineMs = 10000;
constexpr DWORD kRecoveryMagic = 0x42525350;

struct Target {
    DWORD pid = 0;
    ULONGLONG createTimeMs = 0;
};

struct Result {
    DWORD pid = 0;
    bool matched = false;
    DWORD win32Error = ERROR_SUCCESS;
};

ULONGLONG FileTimeToUnixMilliseconds(const FILETIME& value) {
    ULARGE_INTEGER ticks = {};
    ticks.LowPart = value.dwLowDateTime;
    ticks.HighPart = value.dwHighDateTime;
    constexpr ULONGLONG kWindowsToUnixEpoch = 116444736000000000ULL;
    return ticks.QuadPart > kWindowsToUnixEpoch ? (ticks.QuadPart - kWindowsToUnixEpoch) / 10000ULL : 0;
}

bool IsProtectedImage(HANDLE process) {
    std::vector<wchar_t> path(32768);
    DWORD length = static_cast<DWORD>(path.size());
    if (!QueryFullProcessImageNameW(process, 0, path.data(), &length)) return true;
    std::wstring image(path.data(), length);
    std::transform(image.begin(), image.end(), image.begin(), [](wchar_t value) { return std::towlower(value); });
    const size_t slash = image.find_last_of(L"\\/");
    const std::wstring name = slash == std::wstring::npos ? image : image.substr(slash + 1);
    return name == L"personalsafer.exe" || name == L"personalsaferbroker.exe";
}

bool ValidateInstance(HANDLE process, const Target& target, DWORD& error) {
    FILETIME created = {}, exited = {}, kernel = {}, user = {};
    if (!GetProcessTimes(process, &created, &exited, &kernel, &user)) {
        error = GetLastError();
        return false;
    }
    const ULONGLONG actual = FileTimeToUnixMilliseconds(created);
    const ULONGLONG delta = actual > target.createTimeMs ? actual - target.createTimeMs : target.createTimeMs - actual;
    if (actual == 0 || delta > 1) {
        error = ERROR_INVALID_TIME;
        return false;
    }
    if (IsProtectedImage(process)) {
        error = ERROR_ACCESS_DENIED;
        return false;
    }
    return true;
}

DWORD SuspendOrResumeThreads(DWORD pid, bool suspend) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return GetLastError();
    std::vector<HANDLE> changed;
    THREADENTRY32 entry = {};
    entry.dwSize = sizeof(entry);
    DWORD error = ERROR_SUCCESS;
    if (Thread32First(snapshot, &entry)) {
        do {
            if (entry.th32OwnerProcessID != pid) continue;
            HANDLE thread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ThreadID);
            if (!thread) { error = GetLastError(); break; }
            const DWORD previous = suspend ? SuspendThread(thread) : ResumeThread(thread);
            if (previous == static_cast<DWORD>(-1)) {
                error = GetLastError();
                CloseHandle(thread);
                break;
            }
            changed.push_back(thread);
        } while (Thread32Next(snapshot, &entry));
    } else {
        error = GetLastError();
    }
    CloseHandle(snapshot);
    if (error != ERROR_SUCCESS && suspend) {
        for (HANDLE thread : changed) ResumeThread(thread);
    }
    for (HANDLE thread : changed) CloseHandle(thread);
    return error;
}

bool ReadU32(const std::vector<BYTE>& value, size_t& offset, DWORD& output) {
    if (offset + sizeof(DWORD) > value.size()) return false;
    memcpy(&output, value.data() + offset, sizeof(DWORD));
    offset += sizeof(DWORD);
    return true;
}

bool ReadField(const std::vector<BYTE>& value, size_t& offset, std::vector<BYTE>& output, DWORD maximum) {
    DWORD bytes = 0;
    if (!ReadU32(value, offset, bytes) || bytes > maximum || offset + bytes > value.size()) return false;
    output.assign(value.begin() + offset, value.begin() + offset + bytes);
    offset += bytes;
    return true;
}

bool AllowedPersistencePath(const std::wstring& input) {
    std::wstring path = input;
    std::transform(path.begin(), path.end(), path.begin(), [](wchar_t value) { return std::towlower(value); });
    const wchar_t* prefixes[] = {
        L"system\\currentcontrolset\\services\\",
        L"software\\microsoft\\windows\\currentversion\\run",
        L"software\\classes\\clsid\\",
        L"software\\wow6432node\\classes\\clsid\\",
        L"software\\microsoft\\office\\",
        L"software\\policies\\google\\chrome\\",
        L"software\\policies\\microsoft\\edge\\",
        L"software\\policies\\mozilla\\firefox\\",
        L"system\\currentcontrolset\\services\\sharedaccess\\parameters\\firewallpolicy\\firewallrules",
    };
    for (const wchar_t* prefix : prefixes) if (path.rfind(prefix, 0) == 0) return true;
    return false;
}

std::string Sha256Hex(const std::vector<BYTE>& value) {
    HCRYPTPROV provider = 0; HCRYPTHASH hash = 0; BYTE digest[32] = {}; DWORD bytes = sizeof(digest);
    if (!CryptAcquireContextW(&provider, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) ||
        !CryptCreateHash(provider, CALG_SHA_256, 0, 0, &hash) ||
        (!value.empty() && !CryptHashData(hash, value.data(), static_cast<DWORD>(value.size()), 0)) ||
        !CryptGetHashParam(hash, HP_HASHVAL, digest, &bytes, 0)) {
        if (hash) CryptDestroyHash(hash); if (provider) CryptReleaseContext(provider, 0); return {};
    }
    CryptDestroyHash(hash); CryptReleaseContext(provider, 0);
    static constexpr char hex[] = "0123456789abcdef";
    std::string output; output.reserve(64);
    for (BYTE byte : digest) { output.push_back(hex[byte >> 4]); output.push_back(hex[byte & 0xf]); }
    return output;
}

class PersistenceRollbackWorker final : public Napi::AsyncWorker {
public:
    PersistenceRollbackWorker(Napi::Env env, std::vector<BYTE> encrypted)
        : Napi::AsyncWorker(env), deferred_(Napi::Promise::Deferred::New(env)), encrypted_(std::move(encrypted)) {}
    Napi::Promise Promise() const { return deferred_.Promise(); }
    void Execute() override {
        DATA_BLOB input{static_cast<DWORD>(encrypted_.size()), encrypted_.data()}, output{};
        if (!CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output)) {
            SetError("EDR_PERSISTENCE_BLOB_INVALID"); return;
        }
        clear_.assign(output.pbData, output.pbData + output.cbData);
        SecureZeroMemory(output.pbData, output.cbData); LocalFree(output.pbData);
        size_t offset = 0; DWORD magic = 0, version = 0, count = 0;
        std::vector<BYTE> pathBytes;
        if (!ReadU32(clear_, offset, magic) || !ReadU32(clear_, offset, version) ||
            magic != kRecoveryMagic || version != 1 ||
            !ReadField(clear_, offset, pathBytes, 64 * 1024) || pathBytes.size() % sizeof(wchar_t) ||
            !ReadU32(clear_, offset, count) || count == 0 || count > 16) {
            SetError("EDR_PERSISTENCE_BLOB_INVALID"); return;
        }
        const std::wstring path(reinterpret_cast<const wchar_t*>(pathBytes.data()), pathBytes.size() / sizeof(wchar_t));
        if (!AllowedPersistencePath(path)) { SetError("EDR_PERSISTENCE_TARGET_INVALID"); return; }
        struct Entry { std::wstring name; DWORD type; std::vector<BYTE> data; };
        std::vector<Entry> entries;
        for (DWORD index = 0; index < count; ++index) {
            std::vector<BYTE> nameBytes, data; DWORD type = 0;
            if (!ReadField(clear_, offset, nameBytes, 4096) || nameBytes.size() % sizeof(wchar_t) ||
                !ReadU32(clear_, offset, type) || !ReadField(clear_, offset, data, 64 * 1024)) {
                SetError("EDR_PERSISTENCE_BLOB_INVALID"); return;
            }
            entries.push_back({std::wstring(reinterpret_cast<const wchar_t*>(nameBytes.data()),
                nameBytes.size() / sizeof(wchar_t)), type, std::move(data)});
        }
        std::vector<BYTE> security;
        if (!ReadField(clear_, offset, security, 128 * 1024) || offset != clear_.size()) {
            SetError("EDR_PERSISTENCE_BLOB_INVALID"); return;
        }
        HKEY key = nullptr;
        LSTATUS status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0,
            KEY_SET_VALUE | KEY_QUERY_VALUE | READ_CONTROL | WRITE_DAC | WRITE_OWNER, &key);
        if (status != ERROR_SUCCESS) { win32Error_ = status; SetError("EDR_PERSISTENCE_OPEN_FAILED"); return; }
        for (const Entry& entry : entries) {
            const wchar_t* name = entry.name.empty() ? nullptr : entry.name.c_str();
            status = entry.type == MAXDWORD
                ? RegDeleteValueW(key, name)
                : RegSetValueExW(key, name, 0, entry.type, entry.data.data(), static_cast<DWORD>(entry.data.size()));
            if (entry.type == MAXDWORD && status == ERROR_FILE_NOT_FOUND) status = ERROR_SUCCESS;
            if (status != ERROR_SUCCESS) break;
        }
        if (status == ERROR_SUCCESS && !security.empty()) {
            status = RegSetKeySecurity(key, OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                reinterpret_cast<PSECURITY_DESCRIPTOR>(security.data()));
        }
        if (status == ERROR_SUCCESS) {
            for (const Entry& entry : entries) {
                const wchar_t* name = entry.name.empty() ? nullptr : entry.name.c_str();
                DWORD actualType = 0, actualBytes = 0;
                LSTATUS query = RegQueryValueExW(key, name, nullptr, &actualType, nullptr, &actualBytes);
                if (entry.type == MAXDWORD) {
                    if (query != ERROR_FILE_NOT_FOUND) status = ERROR_INVALID_DATA;
                    continue;
                }
                if (query != ERROR_SUCCESS || actualType != entry.type || actualBytes != entry.data.size()) {
                    status = ERROR_INVALID_DATA; break;
                }
                std::vector<BYTE> actual(actualBytes);
                if ((actualBytes && RegQueryValueExW(key, name, nullptr, &actualType, actual.data(), &actualBytes) != ERROR_SUCCESS) ||
                    actual != entry.data) {
                    status = ERROR_INVALID_DATA; break;
                }
            }
        }
        if (status == ERROR_SUCCESS && !security.empty()) {
            DWORD actualBytes = 0;
            const SECURITY_INFORMATION information = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
            RegGetKeySecurity(key, information, nullptr, &actualBytes);
            std::vector<BYTE> actual(actualBytes);
            if (!actualBytes || RegGetKeySecurity(key, information,
                    reinterpret_cast<PSECURITY_DESCRIPTOR>(actual.data()), &actualBytes) != ERROR_SUCCESS ||
                actual != security) status = ERROR_INVALID_SECURITY_DESCR;
        }
        RegFlushKey(key); RegCloseKey(key);
        win32Error_ = status;
        if (status != ERROR_SUCCESS) { SetError("EDR_PERSISTENCE_POST_VERIFY_FAILED"); return; }
        digest_ = Sha256Hex(clear_);
        SecureZeroMemory(clear_.data(), clear_.size());
    }
    void OnOK() override {
        Napi::Object result = Napi::Object::New(Env());
        result.Set("success", true); result.Set("digest", digest_); result.Set("win32Error", win32Error_);
        deferred_.Resolve(result);
    }
    void OnError(const Napi::Error& error) override { deferred_.Reject(error.Value()); }
private:
    Napi::Promise::Deferred deferred_;
    std::vector<BYTE> encrypted_, clear_;
    std::string digest_;
    DWORD win32Error_ = ERROR_SUCCESS;
};

Napi::Value RollbackPersistence(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() != 1 || !info[0].IsObject()) {
        Napi::TypeError::New(env, "EDR_PERSISTENCE_INPUT_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    Napi::Object input = info[0].As<Napi::Object>();
    Napi::Value blobValue = input.Get("encryptedBlob");
    if (!blobValue.IsBuffer()) {
        Napi::TypeError::New(env, "EDR_PERSISTENCE_BLOB_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    auto blob = blobValue.As<Napi::Buffer<BYTE>>();
    if (!blob.Length() || blob.Length() > 256 * 1024) {
        Napi::RangeError::New(env, "EDR_PERSISTENCE_BLOB_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    auto* worker = new PersistenceRollbackWorker(env, std::vector<BYTE>(blob.Data(), blob.Data() + blob.Length()));
    Napi::Promise promise = worker->Promise(); worker->Queue(); return promise;
}

class ProcessActionWorker final : public Napi::AsyncWorker {
public:
    ProcessActionWorker(Napi::Env env, std::string action, std::vector<Target> targets, DWORD deadlineMs)
        : Napi::AsyncWorker(env), deferred_(Napi::Promise::Deferred::New(env)), action_(std::move(action)),
          targets_(std::move(targets)), deadlineMs_(deadlineMs) {}

    Napi::Promise Promise() const { return deferred_.Promise(); }

    void Execute() override {
        const ULONGLONG started = GetTickCount64();
        for (const Target& target : targets_) {
            Result result = {};
            result.pid = target.pid;
            if (GetTickCount64() - started >= deadlineMs_) {
                result.win32Error = ERROR_TIMEOUT;
                results_.push_back(result);
                continue;
            }
            if (target.pid == 0 || target.pid == 4 || target.pid == GetCurrentProcessId()) {
                result.win32Error = ERROR_ACCESS_DENIED;
                results_.push_back(result);
                continue;
            }
            DWORD access = PROCESS_QUERY_LIMITED_INFORMATION;
            if (action_ == "terminate") access |= PROCESS_TERMINATE;
            HANDLE process = OpenProcess(access, FALSE, target.pid);
            if (!process) {
                result.win32Error = GetLastError();
                results_.push_back(result);
                continue;
            }
            if (!ValidateInstance(process, target, result.win32Error)) {
                CloseHandle(process);
                results_.push_back(result);
                continue;
            }
            result.matched = true;
            if (action_ == "terminate") {
                if (!TerminateProcess(process, ERROR_PROCESS_ABORTED)) result.win32Error = GetLastError();
            } else {
                result.win32Error = SuspendOrResumeThreads(target.pid, action_ == "suspend");
            }
            CloseHandle(process);
            results_.push_back(result);
        }
    }

    void OnOK() override {
        Napi::Env env = Env();
        Napi::Object output = Napi::Object::New(env);
        bool success = !results_.empty();
        Napi::Array results = Napi::Array::New(env, results_.size());
        for (size_t index = 0; index < results_.size(); ++index) {
            const Result& native = results_[index];
            Napi::Object item = Napi::Object::New(env);
            item.Set("pid", native.pid);
            item.Set("matched", native.matched);
            item.Set("win32Error", native.win32Error);
            results.Set(index, item);
            success = success && native.matched && native.win32Error == ERROR_SUCCESS;
        }
        output.Set("success", success);
        output.Set("results", results);
        deferred_.Resolve(output);
    }

    void OnError(const Napi::Error& error) override { deferred_.Reject(error.Value()); }

private:
    Napi::Promise::Deferred deferred_;
    std::string action_;
    std::vector<Target> targets_;
    DWORD deadlineMs_;
    std::vector<Result> results_;
};

Napi::Value ExecuteProcessAction(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() != 1 || !info[0].IsObject()) {
        Napi::TypeError::New(env, "EDR_RESPONSE_INPUT_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    Napi::Object input = info[0].As<Napi::Object>();
    if (!input.Has("action") || !input.Get("action").IsString() || !input.Has("targets") || !input.Get("targets").IsArray()) {
        Napi::TypeError::New(env, "EDR_RESPONSE_INPUT_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    const std::string action = input.Get("action").As<Napi::String>().Utf8Value();
    if (action != "suspend" && action != "resume" && action != "terminate") {
        Napi::TypeError::New(env, "EDR_RESPONSE_ACTION_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    Napi::Array values = input.Get("targets").As<Napi::Array>();
    if (values.Length() == 0 || values.Length() > kMaxTargets) {
        Napi::RangeError::New(env, "EDR_RESPONSE_TARGET_COUNT_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    std::vector<Target> targets;
    targets.reserve(values.Length());
    for (uint32_t index = 0; index < values.Length(); ++index) {
        if (!values.Get(index).IsObject()) {
            Napi::TypeError::New(env, "EDR_RESPONSE_TARGET_INVALID").ThrowAsJavaScriptException();
            return env.Undefined();
        }
        Napi::Object value = values.Get(index).As<Napi::Object>();
        const double pid = value.Get("pid").ToNumber().DoubleValue();
        const double created = value.Get("createTimeMs").ToNumber().DoubleValue();
        if (!std::isfinite(pid) || !std::isfinite(created) || pid <= 0 || pid > MAXDWORD || created <= 0) {
            Napi::RangeError::New(env, "EDR_RESPONSE_TARGET_INVALID").ThrowAsJavaScriptException();
            return env.Undefined();
        }
        targets.push_back({ static_cast<DWORD>(pid), static_cast<ULONGLONG>(created) });
    }
    DWORD deadlineMs = kMaxDeadlineMs;
    if (input.Has("deadlineMs")) {
        const double value = input.Get("deadlineMs").ToNumber().DoubleValue();
        if (!std::isfinite(value) || value <= 0) {
            Napi::RangeError::New(env, "EDR_RESPONSE_DEADLINE_INVALID").ThrowAsJavaScriptException();
            return env.Undefined();
        }
        deadlineMs = static_cast<DWORD>(std::min<double>(value, kMaxDeadlineMs));
    }
    auto* worker = new ProcessActionWorker(env, action, std::move(targets), deadlineMs);
    Napi::Promise promise = worker->Promise();
    worker->Queue();
    return promise;
}

} // namespace

Napi::Object InitEdrResponseExecutorAddon(Napi::Env env, Napi::Object exports) {
    exports.Set("executeProcessAction", Napi::Function::New(env, ExecuteProcessAction));
    exports.Set("rollbackPersistence", Napi::Function::New(env, RollbackPersistence));
    return exports;
}
