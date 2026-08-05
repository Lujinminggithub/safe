#include <napi.h>
#include <windows.h>
#include <tlhelp32.h>

#include <string>
#include <vector>

static std::string EdrNarrow(const std::wstring& value) {
    if (value.empty()) return {};
    const int size = WideCharToMultiByte(
        CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
        nullptr, 0, nullptr, nullptr);
    if (size <= 0) return {};
    std::string output(static_cast<size_t>(size), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
        output.data(), size, nullptr, nullptr);
    return output;
}

static double FileTimeToUnixMilliseconds(const FILETIME& value) {
    ULARGE_INTEGER ticks = {};
    ticks.LowPart = value.dwLowDateTime;
    ticks.HighPart = value.dwHighDateTime;
    constexpr ULONGLONG kWindowsToUnixEpoch = 116444736000000000ULL;
    if (ticks.QuadPart <= kWindowsToUnixEpoch) return 0;
    return static_cast<double>((ticks.QuadPart - kWindowsToUnixEpoch) / 10000ULL);
}

static Napi::Value EnumerateProcesses(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    Napi::Array output = Napi::Array::New(env);
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        Napi::Error::New(env, "CreateToolhelp32Snapshot failed: " + std::to_string(GetLastError()))
            .ThrowAsJavaScriptException();
        return env.Undefined();
    }

    PROCESSENTRY32W entry = {};
    entry.dwSize = sizeof(entry);
    DWORD outputIndex = 0;
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (entry.th32ProcessID == 0) continue;
            Napi::Object item = Napi::Object::New(env);
            item.Set("pid", Napi::Number::New(env, entry.th32ProcessID));
            item.Set("parentPid", Napi::Number::New(env, entry.th32ParentProcessID));
            item.Set("processName", EdrNarrow(entry.szExeFile));

            DWORD errorCode = ERROR_SUCCESS;
            bool available = false;
            double createTimeMs = 0;
            std::wstring imagePath;
            HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID);
            if (process != nullptr) {
                std::vector<wchar_t> path(32768);
                DWORD pathLength = static_cast<DWORD>(path.size());
                if (QueryFullProcessImageNameW(process, 0, path.data(), &pathLength)) {
                    imagePath.assign(path.data(), pathLength);
                } else {
                    errorCode = GetLastError();
                }
                FILETIME createTime = {}, exitTime = {}, kernelTime = {}, userTime = {};
                if (GetProcessTimes(process, &createTime, &exitTime, &kernelTime, &userTime)) {
                    createTimeMs = FileTimeToUnixMilliseconds(createTime);
                    available = createTimeMs > 0;
                } else if (errorCode == ERROR_SUCCESS) {
                    errorCode = GetLastError();
                }
                CloseHandle(process);
            } else {
                errorCode = GetLastError();
            }

            item.Set("createTimeMs", Napi::Number::New(env, createTimeMs));
            item.Set("imagePath", EdrNarrow(imagePath));
            item.Set("available", Napi::Boolean::New(env, available));
            item.Set("errorCode", Napi::Number::New(env, errorCode));
            output.Set(outputIndex++, item);
        } while (outputIndex < 65536 && Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return output;
}

Napi::Object InitEdrProcessSensorAddon(Napi::Env env, Napi::Object exports) {
    exports.Set("enumerateProcesses", Napi::Function::New(env, EnumerateProcesses));
    return exports;
}
