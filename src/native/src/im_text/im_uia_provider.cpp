#include "im_uia_provider.h"

#include <windows.h>
#include <UIAutomation.h>

#include <atomic>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace {

constexpr DWORD kTextTimeoutMs = 50;
constexpr size_t kMaxTextChars = 32768;

struct ComRelease {
    template <typename T> void operator()(T* value) const { if (value) value->Release(); }
};
template <typename T> using ComPtr = std::unique_ptr<T, ComRelease>;

struct WatchState {
    std::string id;
    DWORD processId = 0;
    HWND editor = nullptr;
    HWINEVENTHOOK hook = nullptr;
    HANDLE thread = nullptr;
    HANDLE stopEvent = nullptr;
    HANDLE readyEvent = nullptr;
    Napi::ThreadSafeFunction callback;

    ~WatchState() {
        if (thread) CloseHandle(thread);
        if (stopEvent) CloseHandle(stopEvent);
        if (readyEvent) CloseHandle(readyEvent);
    }
};

std::mutex gWatchMutex;
std::map<std::string, std::unique_ptr<WatchState>> gWatches;
std::atomic<uint64_t> gNextWatch{0};

std::wstring Wide(const Napi::Value& value) {
    const auto input = value.As<Napi::String>().Utf16Value();
    return std::wstring(reinterpret_cast<const wchar_t*>(input.data()), input.size());
}

bool ReadU32(const Napi::Object& input, const char* name, uint32_t& output) {
    const auto value = input.Get(name); if (!value.IsNumber()) return false;
    const double number = value.As<Napi::Number>().DoubleValue();
    if (number < 1 || number > UINT32_MAX || number != static_cast<uint32_t>(number)) return false;
    output = static_cast<uint32_t>(number); return true;
}

bool ReadU64(const Napi::Object& input, const char* name, uint64_t& output) {
    const auto value = input.Get(name); if (!value.IsNumber()) return false;
    const double number = value.As<Napi::Number>().DoubleValue();
    if (number < 1 || number > 9007199254740991.0 || number != static_cast<uint64_t>(number)) return false;
    output = static_cast<uint64_t>(number); return true;
}

bool ReadHandle(const Napi::Object& input, const char* name, HWND& output) {
    const auto value = input.Get(name); if (!value.IsString()) return false;
    const std::string text = value.As<Napi::String>().Utf8Value();
    if (text.size() < 3 || text.size() > 18 || text.rfind("0x", 0) != 0) return false;
    char* end = nullptr; const uint64_t parsed = _strtoui64(text.c_str() + 2, &end, 16);
    if (!parsed || !end || *end != '\0') return false;
    output = reinterpret_cast<HWND>(static_cast<uintptr_t>(parsed)); return true;
}

std::string HandleText(HWND window) {
    char buffer[32]{}; sprintf_s(buffer, "0x%llx", static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(window)));
    return buffer;
}

uint64_t FileTimeToUnixMs(const FILETIME& value) {
    ULARGE_INTEGER ticks{}; ticks.LowPart = value.dwLowDateTime; ticks.HighPart = value.dwHighDateTime;
    constexpr uint64_t delta = 116444736000000000ULL;
    return ticks.QuadPart >= delta ? (ticks.QuadPart - delta) / 10000ULL : 0;
}

bool ValidateProcess(DWORD processId, uint64_t createTimeMs) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
    if (!process) return false;
    FILETIME created{}, exited{}, kernel{}, user{};
    const bool valid = GetProcessTimes(process, &created, &exited, &kernel, &user) != FALSE &&
        FileTimeToUnixMs(created) == createTimeMs;
    CloseHandle(process); return valid;
}

bool ValidateWindow(HWND window, DWORD processId) {
    DWORD owner = 0;
    return IsWindow(window) && GetWindowThreadProcessId(window, &owner) != 0 && owner == processId;
}

Napi::Object Unsupported(Napi::Env env, const char* errorCode) {
    auto result = Napi::Object::New(env); result.Set("state", "unsupported"); result.Set("errorCode", errorCode); return result;
}

struct WindowCandidate {
    DWORD processId = 0;
    DWORD threadId = 0;
    HWND top = nullptr;
    HWND editor = nullptr;
    HWND send = nullptr;
    int sendCommandId = 0;
    std::wstring className;
    std::wstring title;
};

BOOL CALLBACK FindCandidateChild(HWND window, LPARAM parameter) {
    auto candidate = reinterpret_cast<WindowCandidate*>(parameter);
    wchar_t className[64]{};
    if (!GetClassNameW(window, className, static_cast<int>(sizeof(className) / sizeof(className[0])))) return TRUE;
    if (!candidate->editor && _wcsicmp(className, L"Edit") == 0) candidate->editor = window;
    if (!candidate->send && _wcsicmp(className, L"Button") == 0) {
        candidate->send = window;
        candidate->sendCommandId = GetDlgCtrlID(window);
    }
    return candidate->editor && candidate->send ? FALSE : TRUE;
}

BOOL CALLBACK FindCandidates(HWND window, LPARAM parameter) {
    auto candidates = reinterpret_cast<std::vector<WindowCandidate>*>(parameter);
    if (!IsWindowVisible(window) || GetWindow(window, GW_OWNER) != nullptr || candidates->size() >= 512) return TRUE;
    WindowCandidate candidate{};
    candidate.threadId = GetWindowThreadProcessId(window, &candidate.processId);
    if (!candidate.processId || !candidate.threadId) return TRUE;
    candidate.top = window;
    EnumChildWindows(window, FindCandidateChild, reinterpret_cast<LPARAM>(&candidate));
    if (!candidate.editor || !candidate.send || candidate.sendCommandId <= 0) return TRUE;
    wchar_t className[256]{};
    wchar_t title[512]{};
    GetClassNameW(window, className, static_cast<int>(sizeof(className) / sizeof(className[0])));
    GetWindowTextW(window, title, static_cast<int>(sizeof(title) / sizeof(title[0])));
    candidate.className = className;
    candidate.title = title;
    candidates->push_back(std::move(candidate));
    return TRUE;
}

Napi::Value EnumerateCandidates(const Napi::CallbackInfo& info) {
    const auto env = info.Env();
    std::vector<WindowCandidate> candidates;
    EnumWindows(FindCandidates, reinterpret_cast<LPARAM>(&candidates));
    auto result = Napi::Array::New(env, candidates.size());
    for (uint32_t index = 0; index < candidates.size(); ++index) {
        const auto& candidate = candidates[index];
        auto item = Napi::Object::New(env);
        item.Set("processId", candidate.processId);
        item.Set("uiThreadId", candidate.threadId);
        item.Set("topLevelWindow", HandleText(candidate.top));
        item.Set("editorWindow", HandleText(candidate.editor));
        item.Set("sendWindow", HandleText(candidate.send));
        item.Set("sendCommandId", candidate.sendCommandId);
        item.Set("className", Napi::String::New(env,
            reinterpret_cast<const char16_t*>(candidate.className.data()), candidate.className.size()));
        item.Set("title", Napi::String::New(env,
            reinterpret_cast<const char16_t*>(candidate.title.data()), candidate.title.size()));
        result.Set(index, item);
    }
    return result;
}

bool InspectEditor(HWND editor, bool& isPassword, bool& hasValuePattern) {
    isPassword = false; hasValuePattern = false;
    const HRESULT initialized = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(initialized) && initialized != RPC_E_CHANGED_MODE) return false;
    bool inspected = false;
    {
        IUIAutomation* rawAutomation = nullptr;
        if (SUCCEEDED(CoCreateInstance(CLSID_CUIAutomation, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&rawAutomation))) && rawAutomation) {
            ComPtr<IUIAutomation> automation(rawAutomation);
            IUIAutomationElement* rawElement = nullptr;
            if (SUCCEEDED(automation->ElementFromHandle(editor, &rawElement)) && rawElement) {
                ComPtr<IUIAutomationElement> element(rawElement); BOOL password = FALSE;
                if (SUCCEEDED(element->get_CurrentIsPassword(&password))) isPassword = password != FALSE;
                IUIAutomationValuePattern* rawValue = nullptr;
                if (SUCCEEDED(element->GetCurrentPatternAs(UIA_ValuePatternId, IID_PPV_ARGS(&rawValue))) && rawValue) {
                    hasValuePattern = true; rawValue->Release();
                }
                inspected = true;
            }
        }
    }
    if (SUCCEEDED(initialized)) CoUninitialize();
    return inspected;
}

bool IsStandardEdit(HWND editor, bool& isPassword) {
    wchar_t className[64]{};
    if (!GetClassNameW(editor, className, static_cast<int>(sizeof(className) / sizeof(className[0]))) ||
        _wcsicmp(className, L"Edit") != 0) return false;
    isPassword = (GetWindowLongPtrW(editor, GWL_STYLE) & ES_PASSWORD) != 0;
    return true;
}

Napi::Value Discover(const Napi::CallbackInfo& info) {
    const auto env = info.Env();
    if (info.Length() != 1 || !info[0].IsObject()) return Unsupported(env, "INVALID_INPUT");
    const auto input = info[0].As<Napi::Object>(); uint32_t processId = 0; uint64_t createTime = 0;
    if (!ReadU32(input, "processId", processId) || !ReadU64(input, "processCreateTimeMs", createTime) ||
        !input.Get("descriptor").IsObject()) return Unsupported(env, "INVALID_INPUT");
    auto descriptor = input.Get("descriptor").As<Napi::Object>(); HWND top = nullptr, editor = nullptr, send = nullptr;
    if (!ReadHandle(descriptor, "topLevelWindow", top) || !ReadHandle(descriptor, "editorWindow", editor) ||
        !ReadHandle(descriptor, "sendWindow", send)) return Unsupported(env, "INVALID_DESCRIPTOR");
    if (!ValidateProcess(processId, createTime)) return Unsupported(env, "PROCESS_IDENTITY_MISMATCH");
    if (!ValidateWindow(top, processId) || !ValidateWindow(editor, processId) || !ValidateWindow(send, processId))
        return Unsupported(env, "WINDOW_OWNERSHIP_MISMATCH");

    bool standardPassword = false, uiaPassword = false, hasValuePattern = false;
    const bool standardEdit = IsStandardEdit(editor, standardPassword);
    const bool uiaAvailable = InspectEditor(editor, uiaPassword, hasValuePattern);
    const bool isPassword = standardPassword || uiaPassword;
    if (isPassword) return Unsupported(env, "PASSWORD_EDITOR");
    if (!standardEdit && (!uiaAvailable || !hasValuePattern)) return Unsupported(env, "TEXT_PATTERN_UNAVAILABLE");

    auto result = Napi::Object::New(env); result.Set("state", "active");
    auto editorResult = Napi::Object::New(env);
    editorResult.Set("processId", processId); editorResult.Set("processCreateTimeMs", Napi::Number::New(env, static_cast<double>(createTime)));
    editorResult.Set("topLevelWindow", HandleText(top)); editorResult.Set("editorWindow", HandleText(editor));
    editorResult.Set("runtimeId", "hwnd:" + HandleText(editor).substr(2));
    editorResult.Set("isPassword", false); editorResult.Set("pattern", standardEdit ? "StandardEdit" : "ValuePattern");
    result.Set("editor", editorResult); return result;
}

bool ParseEditor(const Napi::Object& input, uint32_t& processId, uint64_t& createTime, HWND& editor) {
    return ReadU32(input, "processId", processId) && ReadU64(input, "processCreateTimeMs", createTime) &&
        ReadHandle(input, "editorWindow", editor) && input.Get("runtimeId").IsString() && input.Get("pattern").IsString();
}

Napi::Value Snapshot(const Napi::CallbackInfo& info) {
    const auto env = info.Env();
    if (info.Length() != 1 || !info[0].IsObject()) return Unsupported(env, "INVALID_INPUT");
    auto input = info[0].As<Napi::Object>(); uint32_t processId = 0; uint64_t createTime = 0; HWND editor = nullptr;
    if (!ParseEditor(input, processId, createTime, editor)) return Unsupported(env, "INVALID_INPUT");
    if (!ValidateProcess(processId, createTime) || !ValidateWindow(editor, processId)) return Unsupported(env, "EDITOR_IDENTITY_MISMATCH");
    bool password = false;
    if (!IsStandardEdit(editor, password)) return Unsupported(env, "STANDARD_EDIT_REQUIRED");
    if (password) return Unsupported(env, "PASSWORD_EDITOR");
    DWORD_PTR length = 0;
    if (!SendMessageTimeoutW(editor, WM_GETTEXTLENGTH, 0, 0, SMTO_ABORTIFHUNG | SMTO_BLOCK, kTextTimeoutMs, &length))
        return Unsupported(env, "TEXT_READ_TIMEOUT");
    if (length > kMaxTextChars) return Unsupported(env, "TEXT_TOO_LARGE");
    std::wstring text(static_cast<size_t>(length) + 1, L'\0'); DWORD_PTR copied = 0;
    if (!SendMessageTimeoutW(editor, WM_GETTEXT, text.size(), reinterpret_cast<LPARAM>(text.data()),
        SMTO_ABORTIFHUNG | SMTO_BLOCK, kTextTimeoutMs, &copied)) return Unsupported(env, "TEXT_READ_TIMEOUT");
    if (copied > kMaxTextChars || !ValidateProcess(processId, createTime) || !ValidateWindow(editor, processId))
        return Unsupported(env, "EDITOR_IDENTITY_MISMATCH");
    text.resize(static_cast<size_t>(copied));
    auto result = Napi::Object::New(env); result.Set("state", "active");
    result.Set("text", Napi::String::New(env, reinterpret_cast<const char16_t*>(text.data()), text.size()));
    result.Set("runtimeId", input.Get("runtimeId")); return result;
}

void CALLBACK WinEventProc(HWINEVENTHOOK hook, DWORD event, HWND window, LONG objectId, LONG, DWORD, DWORD) {
    if (event != EVENT_OBJECT_VALUECHANGE || objectId != OBJID_CLIENT || !window) return;
    std::lock_guard<std::mutex> lock(gWatchMutex);
    for (const auto& entry : gWatches) {
        const auto& watch = *entry.second;
        if (watch.hook != hook || watch.editor != window) continue;
        watch.callback.NonBlockingCall([](Napi::Env env, Napi::Function callback) {
            auto eventObject = Napi::Object::New(env); eventObject.Set("event", "valueChanged"); callback.Call({eventObject});
        });
    }
}

DWORD WINAPI WatchThread(void* parameter) {
    auto state = static_cast<WatchState*>(parameter);
    const HRESULT initialized = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    state->hook = SetWinEventHook(EVENT_OBJECT_VALUECHANGE, EVENT_OBJECT_VALUECHANGE, nullptr, WinEventProc,
        state->processId, 0, WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS);
    SetEvent(state->readyEvent);
    if (state->hook) {
        for (;;) {
            const DWORD wait = MsgWaitForMultipleObjects(1, &state->stopEvent, FALSE, INFINITE, QS_ALLINPUT);
            if (wait == WAIT_OBJECT_0) break;
            if (wait != WAIT_OBJECT_0 + 1) break;
            MSG message{};
            while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
                TranslateMessage(&message); DispatchMessageW(&message);
            }
        }
        UnhookWinEvent(state->hook); state->hook = nullptr;
    }
    if (SUCCEEDED(initialized)) CoUninitialize();
    return 0;
}

Napi::Value Watch(const Napi::CallbackInfo& info) {
    const auto env = info.Env();
    if (info.Length() != 2 || !info[0].IsObject() || !info[1].IsFunction()) return env.Null();
    auto input = info[0].As<Napi::Object>(); uint32_t processId = 0; uint64_t createTime = 0; HWND editor = nullptr;
    if (!ParseEditor(input, processId, createTime, editor) || !ValidateProcess(processId, createTime) || !ValidateWindow(editor, processId)) return env.Null();
    auto state = std::make_unique<WatchState>();
    state->id = "im-uia-watch-" + std::to_string(GetCurrentProcessId()) + "-" + std::to_string(++gNextWatch);
    state->processId = processId; state->editor = editor;
    state->callback = Napi::ThreadSafeFunction::New(env, info[1].As<Napi::Function>(), "IM text UIA watch", 8, 1);
    state->stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    state->readyEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!state->stopEvent || !state->readyEvent) { state->callback.Release(); return env.Null(); }
    const std::string id = state->id;
    WatchState* raw = state.get();
    { std::lock_guard<std::mutex> lock(gWatchMutex); gWatches.emplace(id, std::move(state)); }
    raw->thread = CreateThread(nullptr, 0, WatchThread, raw, 0, nullptr);
    if (!raw->thread || WaitForSingleObject(raw->readyEvent, 2000) != WAIT_OBJECT_0 || !raw->hook) {
        std::unique_ptr<WatchState> failed;
        { std::lock_guard<std::mutex> lock(gWatchMutex); failed = std::move(gWatches[id]); gWatches.erase(id); }
        if (failed->stopEvent) SetEvent(failed->stopEvent);
        if (failed->thread) WaitForSingleObject(failed->thread, 2000);
        failed->callback.Release(); return env.Null();
    }
    return Napi::String::New(env, id);
}

Napi::Value Unwatch(const Napi::CallbackInfo& info) {
    const auto env = info.Env();
    if (info.Length() != 1 || !info[0].IsString()) return Napi::Boolean::New(env, false);
    std::unique_ptr<WatchState> removed;
    {
        std::lock_guard<std::mutex> lock(gWatchMutex);
        auto found = gWatches.find(info[0].As<Napi::String>().Utf8Value());
        if (found == gWatches.end()) return Napi::Boolean::New(env, false);
        removed = std::move(found->second); gWatches.erase(found);
    }
    SetEvent(removed->stopEvent);
    const bool success = WaitForSingleObject(removed->thread, 2000) == WAIT_OBJECT_0;
    removed->callback.Release();
    return Napi::Boolean::New(env, success);
}

}

Napi::Object InitImTextUiaAddon(Napi::Env env, Napi::Object exports) {
    exports.Set("enumerateCandidates", Napi::Function::New(env, EnumerateCandidates));
    exports.Set("discover", Napi::Function::New(env, Discover));
    exports.Set("snapshot", Napi::Function::New(env, Snapshot));
    exports.Set("watch", Napi::Function::New(env, Watch));
    exports.Set("unwatch", Napi::Function::New(env, Unwatch));
    return exports;
}
