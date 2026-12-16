#include "im_hook_host.h"
#include "im_hook_protocol.h"

#include <windows.h>
#include <sddl.h>

#include <array>
#include <map>
#include <memory>
#include <string>

namespace {

struct HookState {
    std::string id;
    DWORD processId = 0;
    uint64_t processCreateTimeMs = 0;
    DWORD uiThreadId = 0;
    HMODULE module = nullptr;
    HHOOK hook = nullptr;
    HHOOK observationHook = nullptr;
    HANDLE process = nullptr;
    HANDLE helperProcess = nullptr;
    HANDLE helperStop = nullptr;
    HANDLE mapping = nullptr;
    PS_IM_HOOK_CONTEXT* context = nullptr;
    std::wstring mappingName;

    ~HookState() {
        if (helperStop) SetEvent(helperStop);
        if (helperProcess) {
            if (WaitForSingleObject(helperProcess, 2000) != WAIT_OBJECT_0) TerminateProcess(helperProcess, ERROR_TIMEOUT);
            CloseHandle(helperProcess);
        }
        if (helperStop) CloseHandle(helperStop);
        if (hook) UnhookWindowsHookEx(hook);
        if (observationHook) UnhookWindowsHookEx(observationHook);
        if (context) UnmapViewOfFile(context);
        if (mapping) CloseHandle(mapping);
        if (module) FreeLibrary(module);
        if (process) CloseHandle(process);
    }
};

std::map<std::string, std::unique_ptr<HookState>> gHooks;
uint64_t gNextHookId = 0;

std::wstring Wide(const Napi::Value& value) {
    const auto input = value.As<Napi::String>().Utf16Value();
    return std::wstring(reinterpret_cast<const wchar_t*>(input.data()), input.size());
}

bool ReadU32(const Napi::Object& input, const char* name, uint32_t& output, bool allowZero = false) {
    const auto value = input.Get(name);
    if (!value.IsNumber()) return false;
    const double number = value.As<Napi::Number>().DoubleValue();
    if (number < (allowZero ? 0 : 1) || number > UINT32_MAX || number != static_cast<uint32_t>(number)) return false;
    output = static_cast<uint32_t>(number);
    return true;
}

bool ReadU64(const Napi::Object& input, const char* name, uint64_t& output, bool allowZero = false) {
    const auto value = input.Get(name);
    if (!value.IsNumber()) return false;
    const double number = value.As<Napi::Number>().DoubleValue();
    if (number < (allowZero ? 0 : 1) || number > 9007199254740991.0 || number != static_cast<uint64_t>(number)) return false;
    output = static_cast<uint64_t>(number);
    return true;
}

bool ReadHandle(const Napi::Object& input, const char* name, uint64_t& output) {
    const auto value = input.Get(name);
    if (!value.IsString()) return false;
    const std::string text = value.As<Napi::String>().Utf8Value();
    if (text.size() < 3 || text.size() > 18 || text.rfind("0x", 0) != 0) return false;
    char* end = nullptr;
    output = _strtoui64(text.c_str() + 2, &end, 16);
    return output != 0 && end && *end == '\0';
}

bool DecodeHex(const std::string& text, uint8_t* output, size_t bytes) {
    if (text.size() != bytes * 2) return false;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    for (size_t i = 0; i < bytes; ++i) {
        const int high = nibble(text[i * 2]);
        const int low = nibble(text[i * 2 + 1]);
        if (high < 0 || low < 0) return false;
        output[i] = static_cast<uint8_t>((high << 4) | low);
    }
    return true;
}

template <size_t N>
bool CopyWide(const std::wstring& value, wchar_t (&output)[N]) {
    if (value.empty() || value.size() >= N) return false;
    ZeroMemory(output, sizeof(output));
    memcpy(output, value.data(), value.size() * sizeof(wchar_t));
    return true;
}

uint64_t FileTimeToUnixMs(const FILETIME& value) {
    ULARGE_INTEGER ticks{};
    ticks.LowPart = value.dwLowDateTime;
    ticks.HighPart = value.dwHighDateTime;
    constexpr uint64_t epochDelta = 116444736000000000ULL;
    return ticks.QuadPart >= epochDelta ? (ticks.QuadPart - epochDelta) / 10000ULL : 0;
}

bool ValidateTarget(DWORD processId, uint64_t expectedCreateTime, DWORD threadId,
                    HWND top, HWND editor, HWND send, DWORD& error) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, processId);
    if (!process) { error = GetLastError(); return false; }
    FILETIME created{}, exited{}, kernel{}, user{};
    const bool timeOk = GetProcessTimes(process, &created, &exited, &kernel, &user) != FALSE;
    const DWORD timeError = timeOk ? ERROR_SUCCESS : GetLastError();
    CloseHandle(process);
    if (!timeOk) { error = timeError; return false; }
    if (FileTimeToUnixMs(created) != expectedCreateTime) { error = ERROR_INVALID_DATA; return false; }
    for (HWND window : {top, editor, send}) {
        DWORD owner = 0;
        const DWORD ownerThread = GetWindowThreadProcessId(window, &owner);
        if (!ownerThread || owner != processId || ownerThread != threadId) { error = ERROR_INVALID_WINDOW_HANDLE; return false; }
    }
    error = ERROR_SUCCESS;
    return true;
}

bool BuildMappingSecurity(SECURITY_ATTRIBUTES& attributes, PSECURITY_DESCRIPTOR& descriptor, bool eventAccess = false) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DWORD bytes = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &bytes);
    std::unique_ptr<uint8_t[]> storage(new uint8_t[bytes]);
    if (!GetTokenInformation(token, TokenUser, storage.get(), bytes, &bytes)) { CloseHandle(token); return false; }
    CloseHandle(token);
    LPWSTR sid = nullptr;
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(storage.get())->User.Sid, &sid)) return false;
    const std::wstring sddl = std::wstring(L"D:P(A;;GA;;;SY)(A;;") + (eventAccess ? L"GA" : L"GRGW") + L";;;" + std::wstring(sid) + L")";
    LocalFree(sid);
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr)) return false;
    attributes = {sizeof(attributes), descriptor, FALSE};
    return true;
}

Napi::Object Result(Napi::Env env, bool success, DWORD error) {
    auto result = Napi::Object::New(env);
    result.Set("success", success);
    result.Set("win32Error", error);
    return result;
}

DWORD StartX86Helper(HookState& state, const std::wstring& dllPath) {
    std::wstring executable = dllPath.substr(0, dllPath.find_last_of(L"\\/") + 1) + L"PersonalSaferImHookHost.exe";
    SECURITY_ATTRIBUTES security{}; PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!BuildMappingSecurity(security, descriptor, true)) return GetLastError();
    const std::wstring prefix = state.mappingName + L"-" + std::to_wstring(GetCurrentProcessId());
    state.helperStop = CreateEventW(&security, TRUE, FALSE, (prefix + L"-stop").c_str());
    const bool existingStop = GetLastError() == ERROR_ALREADY_EXISTS;
    HANDLE ready = CreateEventW(&security, TRUE, FALSE, (prefix + L"-ready").c_str());
    const bool existingReady = GetLastError() == ERROR_ALREADY_EXISTS;
    LocalFree(descriptor);
    if (!state.helperStop || !ready || existingStop || existingReady) { if (ready) CloseHandle(ready); return ERROR_ALREADY_EXISTS; }
    std::wstring command = L"\"" + executable + L"\" " + std::to_wstring(state.processId) + L" " +
        std::to_wstring(state.uiThreadId) + L" " + std::to_wstring(GetCurrentProcessId());
    STARTUPINFOW startup{}; startup.cb = sizeof(startup); startup.dwFlags = STARTF_USESHOWWINDOW; startup.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION child{};
    if (!CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
        nullptr, nullptr, &startup, &child)) { const DWORD error = GetLastError(); CloseHandle(ready); return error; }
    state.helperProcess = child.hProcess; CloseHandle(child.hThread);
    HANDLE waits[] = {ready, state.helperProcess};
    const DWORD wait = WaitForMultipleObjects(2, waits, FALSE, 3000);
    DWORD result = ERROR_DLL_INIT_FAILED;
    if (wait == WAIT_OBJECT_0) result = ERROR_SUCCESS;
    else if (wait == WAIT_OBJECT_0 + 1) GetExitCodeProcess(state.helperProcess, &result);
    CloseHandle(ready); return result;
}

Napi::Value Install(const Napi::CallbackInfo& info) {
    const auto env = info.Env();
    if (info.Length() != 1 || !info[0].IsObject()) {
        Napi::TypeError::New(env, "IM_HOOK_INSTALL_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    const auto input = info[0].As<Napi::Object>();
    uint32_t sessionId = 0, processId = 0, uiThreadId = 0, generation = 0, sendCommandId = 0;
    uint32_t sendGesture = PsImSendEnter, failureMode = PsImFailureAudit;
    uint64_t createTime = 0, topValue = 0, editorValue = 0, sendValue = 0;
    if (!ReadU32(input, "sessionId", sessionId) || !ReadU32(input, "processId", processId) ||
        !ReadU32(input, "uiThreadId", uiThreadId) || !ReadU32(input, "policyGeneration", generation) ||
        !ReadU32(input, "sendCommandId", sendCommandId) || !ReadU64(input, "processCreateTimeMs", createTime) ||
        !ReadHandle(input, "topLevelWindow", topValue) || !ReadHandle(input, "editorWindow", editorValue) ||
        !ReadHandle(input, "sendWindow", sendValue) || !input.Get("hookDllPath").IsString() ||
        !input.Get("mappingName").IsString() || !input.Get("nonce").IsString() ||
        !input.Get("editorRuntimeId").IsString()) {
        Napi::TypeError::New(env, "IM_HOOK_INSTALL_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    if (input.Has("sendGesture")) {
        if (!input.Get("sendGesture").IsString()) return Result(env, false, ERROR_INVALID_PARAMETER);
        const auto value = input.Get("sendGesture").As<Napi::String>().Utf8Value();
        sendGesture = value == "enter" ? PsImSendEnter : value == "ctrl-enter" ? PsImSendCtrlEnter : 0;
        if (!sendGesture) return Result(env, false, ERROR_INVALID_PARAMETER);
    }
    if (input.Has("failureMode")) {
        if (!input.Get("failureMode").IsString()) return Result(env, false, ERROR_INVALID_PARAMETER);
        const auto value = input.Get("failureMode").As<Napi::String>().Utf8Value();
        failureMode = value == "audit" ? PsImFailureAudit : value == "block" ? PsImFailureBlock : 0;
        if (!failureMode) return Result(env, false, ERROR_INVALID_PARAMETER);
    }
    if (gHooks.size() >= 64) return Result(env, false, ERROR_TOO_MANY_OPEN_FILES);
    for (const auto& entry : gHooks) if (entry.second->processId == processId) return Result(env, false, ERROR_ALREADY_EXISTS);

    DWORD error = ERROR_SUCCESS;
    const HWND top = reinterpret_cast<HWND>(static_cast<uintptr_t>(topValue));
    const HWND editor = reinterpret_cast<HWND>(static_cast<uintptr_t>(editorValue));
    const HWND send = reinterpret_cast<HWND>(static_cast<uintptr_t>(sendValue));
    if (!ValidateTarget(processId, createTime, uiThreadId, top, editor, send, error)) return Result(env, false, error);

    const std::wstring verdictMapping = Wide(input.Get("mappingName"));
    const std::wstring runtimeId = Wide(input.Get("editorRuntimeId"));
    const std::wstring topText = Wide(input.Get("topLevelWindow"));
    std::array<uint8_t, PS_IM_NONCE_BYTES> nonce{};
    if (!DecodeHex(input.Get("nonce").As<Napi::String>().Utf8Value(), nonce.data(), nonce.size()) ||
        verdictMapping.empty() || verdictMapping.size() >= PS_IM_MAPPING_NAME_CHARS ||
        runtimeId.empty() || runtimeId.size() >= PS_IM_EDITOR_RUNTIME_ID_CHARS ||
        topText.size() >= PS_IM_TOP_LEVEL_WINDOW_CHARS) {
        Napi::TypeError::New(env, "IM_HOOK_INSTALL_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }

    HANDLE verdictHandle = OpenFileMappingW(FILE_MAP_READ, FALSE, verdictMapping.c_str());
    if (!verdictHandle) return Result(env, false, GetLastError());
    auto verdictHeader = static_cast<PS_IM_CACHE_HEADER*>(MapViewOfFile(verdictHandle, FILE_MAP_READ, 0, 0, sizeof(PS_IM_CACHE_HEADER)));
    if (!verdictHeader) { error = GetLastError(); CloseHandle(verdictHandle); return Result(env, false, error); }
    const bool validVerdict = verdictHeader->magic == PS_IM_CACHE_MAGIC && verdictHeader->version == PS_IM_CACHE_VERSION &&
        verdictHeader->sessionId == sessionId && memcmp(verdictHeader->nonce, nonce.data(), nonce.size()) == 0;
    UnmapViewOfFile(verdictHeader); CloseHandle(verdictHandle);
    if (!validVerdict) return Result(env, false, ERROR_INVALID_DATA);

    auto state = std::make_unique<HookState>();
    state->id = "im-hook-" + std::to_string(GetCurrentProcessId()) + "-" + std::to_string(++gNextHookId);
    state->processId = processId; state->processCreateTimeMs = createTime; state->uiThreadId = uiThreadId;
    state->process = OpenProcess(SYNCHRONIZE, FALSE, processId);
    if (!state->process) return Result(env, false, GetLastError());
    state->mappingName = L"Local\\PersonalSafer-ImHook-" + std::to_wstring(processId);
    SECURITY_ATTRIBUTES security{}; PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!BuildMappingSecurity(security, descriptor)) return Result(env, false, GetLastError());
    state->mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, &security, PAGE_READWRITE, 0,
        sizeof(PS_IM_HOOK_CONTEXT), state->mappingName.c_str());
    const DWORD createError = GetLastError();
    LocalFree(descriptor);
    if (!state->mapping) return Result(env, false, createError);
    if (createError == ERROR_ALREADY_EXISTS) return Result(env, false, ERROR_ALREADY_EXISTS);
    state->context = static_cast<PS_IM_HOOK_CONTEXT*>(MapViewOfFile(state->mapping, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(PS_IM_HOOK_CONTEXT)));
    if (!state->context) return Result(env, false, GetLastError());
    ZeroMemory(state->context, sizeof(*state->context));
    auto& context = *state->context;
    context.magic = PS_IM_HOOK_MAGIC; context.version = PS_IM_HOOK_VERSION; context.structSize = sizeof(context);
    context.sessionId = sessionId; context.processId = processId; context.uiThreadId = uiThreadId;
    context.policyGeneration = generation; context.processCreateTimeMs = createTime;
    context.topLevelWindow = topValue; context.editorWindow = editorValue; context.sendWindow = sendValue;
    context.sendCommandId = sendCommandId;
    context.sendGesture = sendGesture; context.failureMode = failureMode;
    CopyWide(verdictMapping, context.verdictMappingName); CopyWide(topText, context.topLevelWindowText);
    CopyWide(runtimeId, context.editorRuntimeId); memcpy(context.nonce, nonce.data(), nonce.size());

    const std::wstring dllPath = Wide(input.Get("hookDllPath"));
    state->module = LoadLibraryW(dllPath.c_str());
    if (!state->module) {
        const DWORD loadError = GetLastError();
#ifdef _WIN64
        if (loadError == ERROR_BAD_EXE_FORMAT) {
            BOOL targetWow64 = FALSE;
            HANDLE target = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
            const bool x86 = target && IsWow64Process(target, &targetWow64) && targetWow64;
            if (target) CloseHandle(target);
            if (x86) {
                const DWORD helperError = StartX86Helper(*state, dllPath);
                if (helperError != ERROR_SUCCESS) return Result(env, false, helperError);
                const std::string id = state->id; gHooks.emplace(id, std::move(state));
                auto result = Result(env, true, ERROR_SUCCESS); result.Set("hookId", id); return result;
            }
        }
#endif
        return Result(env, false, loadError);
    }
    const auto callback = reinterpret_cast<HOOKPROC>(GetProcAddress(state->module, "GetMsgProc"));
    if (!callback) return Result(env, false, ERROR_PROC_NOT_FOUND);
    state->hook = SetWindowsHookExW(WH_GETMESSAGE, callback, state->module, uiThreadId);
    if (!state->hook) return Result(env, false, GetLastError());
    const auto observer = reinterpret_cast<HOOKPROC>(GetProcAddress(state->module, "CallWndProc"));
    if (!observer) return Result(env, false, ERROR_PROC_NOT_FOUND);
    state->observationHook = SetWindowsHookExW(WH_CALLWNDPROC, observer, state->module, uiThreadId);
    if (!state->observationHook) return Result(env, false, GetLastError());
    const std::string id = state->id;
    gHooks.emplace(id, std::move(state));
    auto result = Result(env, true, ERROR_SUCCESS);
    result.Set("hookId", id);
    return result;
}

Napi::Value SetContext(const Napi::CallbackInfo& info) {
    const auto env = info.Env();
    if (info.Length() != 2 || !info[0].IsString() || !info[1].IsObject()) return Napi::Boolean::New(env, false);
    const auto found = gHooks.find(info[0].As<Napi::String>().Utf8Value());
    if (found == gHooks.end()) return Napi::Boolean::New(env, false);
    auto input = info[1].As<Napi::Object>(); uint64_t revision = 0; uint32_t policyGeneration = 0, failureMode = 0, sendGesture = 0;
    std::array<uint8_t, PS_IM_CONTENT_SHA256_BYTES> digest{};
    if (!ReadU64(input, "contentRevision", revision, true) || !input.Get("contentSha256").IsString() ||
        !DecodeHex(input.Get("contentSha256").As<Napi::String>().Utf8Value(), digest.data(), digest.size()) ||
        (input.Has("policyGeneration") && !ReadU32(input, "policyGeneration", policyGeneration))) return Napi::Boolean::New(env, false);
    if (input.Has("failureMode")) {
        if (!input.Get("failureMode").IsString()) return Napi::Boolean::New(env, false);
        const auto value = input.Get("failureMode").As<Napi::String>().Utf8Value();
        failureMode = value == "audit" ? PsImFailureAudit : value == "block" ? PsImFailureBlock : 0;
        if (!failureMode) return Napi::Boolean::New(env, false);
    }
    if (input.Has("sendGesture")) {
        if (!input.Get("sendGesture").IsString()) return Napi::Boolean::New(env, false);
        const auto value = input.Get("sendGesture").As<Napi::String>().Utf8Value();
        sendGesture = value == "enter" ? PsImSendEnter : value == "ctrl-enter" ? PsImSendCtrlEnter : 0;
        if (!sendGesture) return Napi::Boolean::New(env, false);
    }
    auto context = found->second->context;
    LONG64 expectedEpoch = InterlockedCompareExchange64(&context->mutationEpoch, 0, 0);
    if (input.Has("expectedEpoch")) {
        uint64_t supplied = 0;
        if (!ReadU64(input, "expectedEpoch", supplied, true) || static_cast<LONG64>(supplied) != expectedEpoch)
            return Napi::Boolean::New(env, false);
        expectedEpoch = static_cast<LONG64>(supplied);
    }
    InterlockedIncrement64(&context->contentSequence);
    context->contentRevision = revision;
    context->boundEpoch = expectedEpoch;
    if (policyGeneration) context->policyGeneration = policyGeneration;
    if (failureMode) context->failureMode = failureMode;
    if (sendGesture) context->sendGesture = sendGesture;
    memcpy(context->contentSha256, digest.data(), digest.size());
    MemoryBarrier();
    InterlockedIncrement64(&context->contentSequence);
    return Napi::Boolean::New(env, true);
}

Napi::Value ContentEpoch(const Napi::CallbackInfo& info) {
    if (info.Length() != 1 || !info[0].IsString()) return info.Env().Null();
    const auto found = gHooks.find(info[0].As<Napi::String>().Utf8Value());
    if (found == gHooks.end()) return info.Env().Null();
    return Napi::Number::New(info.Env(), static_cast<double>(InterlockedCompareExchange64(&found->second->context->mutationEpoch, 0, 0)));
}

Napi::Value Remove(const Napi::CallbackInfo& info) {
    const auto env = info.Env();
    if (info.Length() != 1 || !info[0].IsString()) return Result(env, false, ERROR_INVALID_PARAMETER);
    const auto found = gHooks.find(info[0].As<Napi::String>().Utf8Value());
    if (found == gHooks.end()) return Result(env, false, ERROR_NOT_FOUND);
    const BOOL removed = found->second->hook ? UnhookWindowsHookEx(found->second->hook) : TRUE;
    const DWORD error = removed ? ERROR_SUCCESS : GetLastError();
    found->second->hook = nullptr;
    gHooks.erase(found);
    return Result(env, removed != FALSE, error);
}

Napi::Value Status(const Napi::CallbackInfo& info) {
    const auto env = info.Env();
    for (auto iterator = gHooks.begin(); iterator != gHooks.end();) {
        const bool exited = WaitForSingleObject(iterator->second->process, 0) == WAIT_OBJECT_0;
        if (exited) iterator = gHooks.erase(iterator); else ++iterator;
    }
    auto result = Napi::Array::New(env, gHooks.size());
    uint32_t index = 0;
    for (const auto& entry : gHooks) {
        auto item = Napi::Object::New(env);
        item.Set("hookId", entry.first); item.Set("processId", entry.second->processId);
        item.Set("processCreateTimeMs", Napi::Number::New(env, static_cast<double>(entry.second->processCreateTimeMs)));
        item.Set("uiThreadId", entry.second->uiThreadId); item.Set("active", true);
        item.Set("blockedInputs", Napi::Number::New(env, static_cast<double>(entry.second->context->blockedInputs)));
        item.Set("allowedInputs", Napi::Number::New(env, static_cast<double>(entry.second->context->allowedInputs)));
        result.Set(index++, item);
    }
    return result;
}

}

Napi::Object InitImTextHookAddon(Napi::Env env, Napi::Object exports) {
    exports.Set("install", Napi::Function::New(env, Install));
    exports.Set("setContext", Napi::Function::New(env, SetContext));
    exports.Set("contentEpoch", Napi::Function::New(env, ContentEpoch));
    exports.Set("remove", Napi::Function::New(env, Remove));
    exports.Set("status", Napi::Function::New(env, Status));
    return exports;
}
