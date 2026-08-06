#include "response_executor.h"

#include <windows.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cmath>
#include <cwctype>
#include <string>
#include <vector>

namespace {

constexpr size_t kMaxTargets = 256;
constexpr DWORD kMaxDeadlineMs = 10000;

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
    return exports;
}
