#include "im_uia_provider.h"

#include <windows.h>
#include <UIAutomation.h>

#include <atomic>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>
#include <algorithm>

namespace {

constexpr DWORD kTextTimeoutMs = 50;
constexpr size_t kMaxTextChars = 32768;
std::atomic<unsigned> gActiveUiaReads{0};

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
    std::wstring editorRuntimeId;
    std::wstring editorPattern;
    RECT sendRectangle{};
    bool accessible = false;
    unsigned editorCount = 0, sendCount = 0, childCount = 0;
};

std::wstring RuntimeIdText(IUIAutomationElement* element) {
    SAFEARRAY* values = nullptr;
    if (!element || FAILED(element->GetRuntimeId(&values)) || !values) return L"";
    LONG lower = 0, upper = -1;
    if (FAILED(SafeArrayGetLBound(values, 1, &lower)) || FAILED(SafeArrayGetUBound(values, 1, &upper)) || upper < lower) {
        SafeArrayDestroy(values); return L"";
    }
    std::wstring result = L"uia";
    for (LONG index = lower; index <= upper; ++index) {
        int value = 0;
        if (FAILED(SafeArrayGetElement(values, &index, &value))) { result.clear(); break; }
        result += L":" + std::to_wstring(value);
    }
    SafeArrayDestroy(values); return result;
}

IUIAutomationElement* FindElementByRuntimeId(IUIAutomation* automation, HWND rootWindow, const std::wstring& runtimeId) {
    IUIAutomationElement* rawRoot = nullptr;
    if (runtimeId.empty() || FAILED(automation->ElementFromHandle(rootWindow, &rawRoot)) || !rawRoot) return nullptr;
    ComPtr<IUIAutomationElement> root(rawRoot); IUIAutomationCondition* rawTrue = nullptr;
    if (FAILED(automation->CreateTrueCondition(&rawTrue)) || !rawTrue) return nullptr;
    ComPtr<IUIAutomationCondition> condition(rawTrue); IUIAutomationElementArray* rawElements = nullptr;
    if (FAILED(root->FindAll(TreeScope_Descendants, condition.get(), &rawElements)) || !rawElements) return nullptr;
    ComPtr<IUIAutomationElementArray> elements(rawElements); int length = 0; elements->get_Length(&length);
    for (int index = 0; index < length && index < 2048; ++index) {
        IUIAutomationElement* element = nullptr;
        if (SUCCEEDED(elements->GetElement(index, &element)) && element) {
            if (RuntimeIdText(element) == runtimeId) return element;
            element->Release();
        }
    }
    return nullptr;
}

HWND ElementHostWindow(IUIAutomation* automation, IUIAutomationElement* element) {
    UIA_HWND handle = 0;
    if (SUCCEEDED(element->get_CurrentNativeWindowHandle(&handle)) && handle) return reinterpret_cast<HWND>(handle);
    IUIAutomationTreeWalker* rawWalker = nullptr;
    if (FAILED(automation->get_ControlViewWalker(&rawWalker)) || !rawWalker) return nullptr;
    ComPtr<IUIAutomationTreeWalker> walker(rawWalker);
    IUIAutomationElement* current = element; current->AddRef();
    for (int depth = 0; current && depth < 32; ++depth) {
        ComPtr<IUIAutomationElement> scoped(current); handle = 0;
        if (SUCCEEDED(current->get_CurrentNativeWindowHandle(&handle)) && handle) return reinterpret_cast<HWND>(handle);
        IUIAutomationElement* parent = nullptr;
        if (FAILED(walker->GetParentElement(current, &parent)) || !parent) break;
        current = parent;
    }
    return nullptr;
}

bool FindAccessiblePair(WindowCandidate& candidate) {
    const HRESULT initialized = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(initialized) && initialized != RPC_E_CHANGED_MODE) return false;
    bool found = false;
    IUIAutomation* rawAutomation = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_CUIAutomation, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&rawAutomation))) && rawAutomation) {
        ComPtr<IUIAutomation> automation(rawAutomation); IUIAutomationElement* rawRoot = nullptr;
        if (SUCCEEDED(automation->ElementFromHandle(candidate.top, &rawRoot)) && rawRoot) {
            ComPtr<IUIAutomationElement> root(rawRoot); IUIAutomationCondition* rawTrue = nullptr;
            if (SUCCEEDED(automation->CreateTrueCondition(&rawTrue)) && rawTrue) {
                ComPtr<IUIAutomationCondition> condition(rawTrue); IUIAutomationElementArray* rawElements = nullptr;
                if (SUCCEEDED(root->FindAll(TreeScope_Descendants, condition.get(), &rawElements)) && rawElements) {
                    ComPtr<IUIAutomationElementArray> elements(rawElements); int length = 0; elements->get_Length(&length);
                    IUIAutomationElement* editor = nullptr; IUIAutomationElement* send = nullptr;
                    std::wstring pattern;
                    for (int index = 0; index < length && index < 2048; ++index) {
                        IUIAutomationElement* raw = nullptr; if (FAILED(elements->GetElement(index, &raw)) || !raw) continue;
                        ComPtr<IUIAutomationElement> element(raw); CONTROLTYPEID type = 0; BOOL password = FALSE;
                        element->get_CurrentControlType(&type); element->get_CurrentIsPassword(&password);
                        if (!password && (type == UIA_EditControlTypeId || type == UIA_DocumentControlTypeId)) {
                            IUnknown* available = nullptr;
                            const bool value = SUCCEEDED(element->GetCurrentPatternAs(UIA_ValuePatternId, IID_IUnknown, reinterpret_cast<void**>(&available))) && available;
                            if (available) available->Release(); available = nullptr;
                            const bool text = SUCCEEDED(element->GetCurrentPatternAs(UIA_TextPatternId, IID_IUnknown, reinterpret_cast<void**>(&available))) && available;
                            if (available) available->Release();
                            if (value || text) { if (editor) { editor->Release(); editor = nullptr; break; }
                                editor = raw; editor->AddRef(); pattern = value ? L"ValuePattern" : L"TextPattern"; }
                        } else if (type == UIA_ButtonControlTypeId) {
                            IUnknown* invoke = nullptr;
                            if (SUCCEEDED(element->GetCurrentPatternAs(UIA_InvokePatternId, IID_IUnknown, reinterpret_cast<void**>(&invoke))) && invoke) {
                                invoke->Release(); if (send) { send->Release(); send = nullptr; break; } send = raw; send->AddRef();
                            }
                        }
                    }
                    if (editor && send) {
                        const HWND editorHost = ElementHostWindow(automation.get(), editor);
                        const HWND sendHost = ElementHostWindow(automation.get(), send);
                        DWORD editorPid = 0, sendPid = 0;
                        const DWORD editorThread = GetWindowThreadProcessId(editorHost, &editorPid);
                        const DWORD sendThread = GetWindowThreadProcessId(sendHost, &sendPid);
                        RECT rectangle{};
                        if (editorHost && sendHost && editorPid == candidate.processId && sendPid == candidate.processId &&
                            editorThread == candidate.threadId && sendThread == candidate.threadId &&
                            SUCCEEDED(send->get_CurrentBoundingRectangle(&rectangle))) {
                            candidate.editor = editorHost; candidate.send = sendHost;
                            candidate.editorRuntimeId = RuntimeIdText(editor); candidate.editorPattern = pattern;
                            candidate.sendRectangle = { static_cast<LONG>(rectangle.left), static_cast<LONG>(rectangle.top),
                                rectangle.right, rectangle.bottom };
                            candidate.accessible = !candidate.editorRuntimeId.empty(); found = candidate.accessible;
                        }
                    }
                    if (editor) editor->Release(); if (send) send->Release();
                }
            }
        }
    }
    if (SUCCEEDED(initialized)) CoUninitialize(); return found;
}

BOOL CALLBACK FindCandidateChild(HWND window, LPARAM parameter) {
    auto candidate = reinterpret_cast<WindowCandidate*>(parameter);
    if (++candidate->childCount > 2048) return FALSE;
    if (!IsWindowVisible(window)) return TRUE;
    wchar_t className[64]{};
    if (!GetClassNameW(window, className, static_cast<int>(sizeof(className) / sizeof(className[0])))) return TRUE;
    if (_wcsicmp(className, L"Edit") == 0 && !(GetWindowLongPtrW(window, GWL_STYLE) & ES_PASSWORD)) {
        ++candidate->editorCount; candidate->editor = window;
    }
    wchar_t caption[64]{};
    if (_wcsicmp(className, L"Button") == 0) GetWindowTextW(window, caption, 64);
    if (_wcsicmp(className, L"Button") == 0 && (_wcsicmp(caption, L"Send") == 0 || wcscmp(caption, L"发送") == 0)) {
        ++candidate->sendCount;
        candidate->send = window;
        candidate->sendCommandId = GetDlgCtrlID(window);
    }
    return TRUE;
}

struct CandidateEnumeration { std::vector<WindowCandidate> candidates; std::vector<DWORD> processIds; bool filter = false; };
struct AccessibleCandidateRead {
    volatile LONG references = 2;
    HANDLE completed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    WindowCandidate candidate;
    bool success = false;
    ~AccessibleCandidateRead() { if (completed) CloseHandle(completed); }
};
DWORD WINAPI AccessibleCandidateThread(void* value) {
    auto state = static_cast<AccessibleCandidateRead*>(value);
    state->success = FindAccessiblePair(state->candidate);
    SetEvent(state->completed);
    if (InterlockedDecrement(&state->references) == 0) delete state;
    --gActiveUiaReads; return 0;
}
bool BoundedAccessiblePair(WindowCandidate& candidate) {
    if (gActiveUiaReads.fetch_add(1) >= 4) { --gActiveUiaReads; return false; }
    auto state = new AccessibleCandidateRead(); state->candidate = candidate;
    HANDLE thread = state->completed ? CreateThread(nullptr, 0, AccessibleCandidateThread, state, 0, nullptr) : nullptr;
    if (!thread) { --gActiveUiaReads; delete state; return false; }
    CloseHandle(thread);
    const bool completed = WaitForSingleObject(state->completed, kTextTimeoutMs) == WAIT_OBJECT_0;
    const bool found = completed && state->success;
    if (found) candidate = state->candidate;
    if (InterlockedDecrement(&state->references) == 0) delete state;
    return found;
}

BOOL CALLBACK FindCandidates(HWND window, LPARAM parameter) {
    auto enumeration = reinterpret_cast<CandidateEnumeration*>(parameter);
    auto candidates = &enumeration->candidates;
    if (!IsWindowVisible(window) || GetWindow(window, GW_OWNER) != nullptr || candidates->size() >= 128) return TRUE;
    WindowCandidate candidate{};
    candidate.threadId = GetWindowThreadProcessId(window, &candidate.processId);
    if (!candidate.processId || !candidate.threadId) return TRUE;
    if (enumeration->filter && std::find(enumeration->processIds.begin(), enumeration->processIds.end(),
        candidate.processId) == enumeration->processIds.end()) return TRUE;
    candidate.top = window;
    EnumChildWindows(window, FindCandidateChild, reinterpret_cast<LPARAM>(&candidate));
    if (candidate.editorCount != 1 || candidate.sendCount != 1 || candidate.sendCommandId <= 0) {
        candidate.editor = nullptr; candidate.send = nullptr; candidate.sendCommandId = 0;
        if (!enumeration->filter || !BoundedAccessiblePair(candidate)) return TRUE;
    }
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
    CandidateEnumeration enumeration;
    if (info.Length() > 0) {
        if (!info[0].IsArray()) return Napi::Array::New(env);
        enumeration.filter = true;
        const auto ids = info[0].As<Napi::Array>();
        for (uint32_t index = 0; index < ids.Length() && index < 128; ++index)
            if (ids.Get(index).IsNumber()) enumeration.processIds.push_back(ids.Get(index).As<Napi::Number>().Uint32Value());
    }
    EnumWindows(FindCandidates, reinterpret_cast<LPARAM>(&enumeration));
    const auto& candidates = enumeration.candidates;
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
        item.Set("editorRuntimeId", Napi::String::New(env,
            reinterpret_cast<const char16_t*>(candidate.editorRuntimeId.data()), candidate.editorRuntimeId.size()));
        item.Set("editorPattern", Napi::String::New(env,
            reinterpret_cast<const char16_t*>(candidate.editorPattern.data()), candidate.editorPattern.size()));
        item.Set("accessible", candidate.accessible);
        auto rectangle = Napi::Object::New(env);
        rectangle.Set("left", candidate.sendRectangle.left); rectangle.Set("top", candidate.sendRectangle.top);
        rectangle.Set("right", candidate.sendRectangle.right); rectangle.Set("bottom", candidate.sendRectangle.bottom);
        item.Set("sendRectangle", rectangle);
        result.Set(index, item);
    }
    return result;
}

bool InspectEditor(HWND editor, bool& isPassword, bool& hasValuePattern, bool& hasTextPattern) {
    isPassword = false; hasValuePattern = false; hasTextPattern = false;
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
                IUIAutomationTextPattern* rawText = nullptr;
                if (SUCCEEDED(element->GetCurrentPatternAs(UIA_TextPatternId, IID_PPV_ARGS(&rawText))) && rawText) {
                    hasTextPattern = true; rawText->Release();
                }
                inspected = true;
            }
        }
    }
    if (SUCCEEDED(initialized)) CoUninitialize();
    return inspected;
}

bool InspectAccessibleEditor(HWND host, const std::wstring& runtimeId, bool& isPassword,
    bool& hasValuePattern, bool& hasTextPattern) {
    isPassword = false; hasValuePattern = false; hasTextPattern = false;
    const HRESULT initialized = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(initialized) && initialized != RPC_E_CHANGED_MODE) return false;
    bool inspected = false; IUIAutomation* rawAutomation = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_CUIAutomation, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&rawAutomation))) && rawAutomation) {
        ComPtr<IUIAutomation> automation(rawAutomation);
        IUIAutomationElement* rawElement = FindElementByRuntimeId(automation.get(), host, runtimeId);
        if (rawElement) {
            ComPtr<IUIAutomationElement> element(rawElement); BOOL password = FALSE;
            if (SUCCEEDED(element->get_CurrentIsPassword(&password))) isPassword = password != FALSE;
            IUnknown* available = nullptr;
            hasValuePattern = SUCCEEDED(element->GetCurrentPatternAs(UIA_ValuePatternId, IID_IUnknown, reinterpret_cast<void**>(&available))) && available;
            if (available) available->Release(); available = nullptr;
            hasTextPattern = SUCCEEDED(element->GetCurrentPatternAs(UIA_TextPatternId, IID_IUnknown, reinterpret_cast<void**>(&available))) && available;
            if (available) available->Release(); inspected = true;
        }
    }
    if (SUCCEEDED(initialized)) CoUninitialize(); return inspected;
}

bool IsStandardEdit(HWND editor, bool& isPassword) {
    wchar_t className[64]{};
    if (!GetClassNameW(editor, className, static_cast<int>(sizeof(className) / sizeof(className[0]))) ||
        _wcsicmp(className, L"Edit") != 0) return false;
    isPassword = (GetWindowLongPtrW(editor, GWL_STYLE) & ES_PASSWORD) != 0;
    return true;
}

struct EditorProbeState {
    volatile LONG references = 2;
    HANDLE completed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HWND editor = nullptr; std::wstring runtimeId;
    bool success = false, password = false, value = false, text = false;
    ~EditorProbeState() { if (completed) CloseHandle(completed); }
};
DWORD WINAPI EditorProbeThread(void* parameter) {
    auto state = static_cast<EditorProbeState*>(parameter);
    state->success = state->runtimeId.empty()
        ? InspectEditor(state->editor, state->password, state->value, state->text)
        : InspectAccessibleEditor(state->editor, state->runtimeId, state->password, state->value, state->text);
    SetEvent(state->completed);
    if (InterlockedDecrement(&state->references) == 0) delete state;
    --gActiveUiaReads; return 0;
}
bool BoundedInspectEditor(HWND editor, const std::wstring& runtimeId, bool& password, bool& value, bool& text) {
    if (gActiveUiaReads.fetch_add(1) >= 4) { --gActiveUiaReads; return false; }
    auto state = new EditorProbeState(); state->editor = editor; state->runtimeId = runtimeId;
    HANDLE thread = state->completed ? CreateThread(nullptr, 0, EditorProbeThread, state, 0, nullptr) : nullptr;
    if (!thread) { --gActiveUiaReads; delete state; return false; }
    CloseHandle(thread);
    const bool completed = WaitForSingleObject(state->completed, kTextTimeoutMs) == WAIT_OBJECT_0;
    const bool success = completed && state->success;
    if (success) { password = state->password; value = state->value; text = state->text; }
    if (InterlockedDecrement(&state->references) == 0) delete state;
    return success;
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

    const std::wstring requestedRuntimeId = descriptor.Has("editorRuntimeId") && descriptor.Get("editorRuntimeId").IsString()
        ? Wide(descriptor.Get("editorRuntimeId")) : L"";
    bool standardPassword = false, uiaPassword = false, hasValuePattern = false, hasTextPattern = false;
    const bool standardEdit = IsStandardEdit(editor, standardPassword);
    const bool uiaAvailable = !standardEdit && BoundedInspectEditor(editor, requestedRuntimeId,
        uiaPassword, hasValuePattern, hasTextPattern);
    const bool isPassword = standardPassword || uiaPassword;
    if (isPassword) return Unsupported(env, "PASSWORD_EDITOR");
    if (!standardEdit && (!uiaAvailable || (!hasValuePattern && !hasTextPattern))) return Unsupported(env, "TEXT_PATTERN_UNAVAILABLE");

    auto result = Napi::Object::New(env); result.Set("state", "active");
    auto editorResult = Napi::Object::New(env);
    editorResult.Set("processId", processId); editorResult.Set("processCreateTimeMs", Napi::Number::New(env, static_cast<double>(createTime)));
    editorResult.Set("topLevelWindow", HandleText(top)); editorResult.Set("editorWindow", HandleText(editor));
    editorResult.Set("runtimeId", requestedRuntimeId.empty() ? "hwnd:" + HandleText(editor).substr(2)
        : Napi::String::New(env, reinterpret_cast<const char16_t*>(requestedRuntimeId.data()), requestedRuntimeId.size()));
    editorResult.Set("isPassword", false); editorResult.Set("pattern", standardEdit ? "StandardEdit" : hasValuePattern ? "ValuePattern" : "TextPattern");
    result.Set("editor", editorResult); return result;
}

bool ParseEditor(const Napi::Object& input, uint32_t& processId, uint64_t& createTime, HWND& editor) {
    return ReadU32(input, "processId", processId) && ReadU64(input, "processCreateTimeMs", createTime) &&
        ReadHandle(input, "editorWindow", editor) && input.Get("runtimeId").IsString() && input.Get("pattern").IsString();
}

struct UiaReadState {
    volatile LONG references = 2;
    HANDLE completed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HWND editor = nullptr;
    bool useText = false;
    bool password = false;
    bool tooLarge = false;
    bool success = false;
    std::wstring text;
    std::wstring runtimeId;
    ~UiaReadState() { SecureZeroMemory(text.data(), text.size() * sizeof(wchar_t)); if (completed) CloseHandle(completed); }
};

void ReleaseUiaRead(UiaReadState* state) {
    if (InterlockedDecrement(&state->references) == 0) delete state;
}

DWORD WINAPI UiaReadThread(void* parameter) {
    auto state = static_cast<UiaReadState*>(parameter);
    const HRESULT initialized = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    IUIAutomation* rawAutomation = nullptr;
    if ((SUCCEEDED(initialized) || initialized == RPC_E_CHANGED_MODE) &&
        SUCCEEDED(CoCreateInstance(CLSID_CUIAutomation, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&rawAutomation))) && rawAutomation) {
        ComPtr<IUIAutomation> automation(rawAutomation);
        IUIAutomationElement* rawElement = nullptr;
        rawElement = state->runtimeId.empty() ? ([&]() { IUIAutomationElement* value = nullptr;
            automation->ElementFromHandle(state->editor, &value); return value; })()
            : FindElementByRuntimeId(automation.get(), state->editor, state->runtimeId);
        if (rawElement) {
            ComPtr<IUIAutomationElement> element(rawElement); BOOL password = FALSE;
            if (SUCCEEDED(element->get_CurrentIsPassword(&password))) state->password = password != FALSE;
            if (!state->password && !state->useText) {
                IUIAutomationValuePattern* rawValue = nullptr;
                if (SUCCEEDED(element->GetCurrentPatternAs(UIA_ValuePatternId, IID_PPV_ARGS(&rawValue))) && rawValue) {
                    ComPtr<IUIAutomationValuePattern> value(rawValue); BSTR text = nullptr;
                    if (SUCCEEDED(value->get_CurrentValue(&text)) && text) {
                        const UINT length = SysStringLen(text); state->tooLarge = length > kMaxTextChars;
                        if (!state->tooLarge) { state->text.assign(text, length); state->success = true; }
                        SysFreeString(text);
                    }
                }
            } else if (!state->password) {
                IUIAutomationTextPattern* rawPattern = nullptr;
                if (SUCCEEDED(element->GetCurrentPatternAs(UIA_TextPatternId, IID_PPV_ARGS(&rawPattern))) && rawPattern) {
                    ComPtr<IUIAutomationTextPattern> pattern(rawPattern); IUIAutomationTextRange* rawRange = nullptr;
                    if (SUCCEEDED(pattern->get_DocumentRange(&rawRange)) && rawRange) {
                        ComPtr<IUIAutomationTextRange> range(rawRange); BSTR text = nullptr;
                        if (SUCCEEDED(range->GetText(static_cast<int>(kMaxTextChars + 1), &text)) && text) {
                            const UINT length = SysStringLen(text); state->tooLarge = length > kMaxTextChars;
                            if (!state->tooLarge) { state->text.assign(text, length); state->success = true; }
                            SysFreeString(text);
                        }
                    }
                }
            }
        }
    }
    if (SUCCEEDED(initialized)) CoUninitialize();
    SetEvent(state->completed); ReleaseUiaRead(state); --gActiveUiaReads; return 0;
}

Napi::Value Snapshot(const Napi::CallbackInfo& info) {
    const auto env = info.Env();
    if (info.Length() != 1 || !info[0].IsObject()) return Unsupported(env, "INVALID_INPUT");
    auto input = info[0].As<Napi::Object>(); uint32_t processId = 0; uint64_t createTime = 0; HWND editor = nullptr;
    if (!ParseEditor(input, processId, createTime, editor)) return Unsupported(env, "INVALID_INPUT");
    if (!ValidateProcess(processId, createTime) || !ValidateWindow(editor, processId)) return Unsupported(env, "EDITOR_IDENTITY_MISMATCH");
    bool password = false;
    const bool standardEdit = IsStandardEdit(editor, password);
    if (password) return Unsupported(env, "PASSWORD_EDITOR");
    const std::string pattern = input.Get("pattern").As<Napi::String>().Utf8Value();
    if (!standardEdit) {
        if (gActiveUiaReads.fetch_add(1) >= 4) { --gActiveUiaReads; return Unsupported(env, "TEXT_PROVIDER_BUSY"); }
        auto state = new UiaReadState();
        if (!state->completed) { --gActiveUiaReads; ReleaseUiaRead(state); ReleaseUiaRead(state); return Unsupported(env, "TEXT_READ_FAILED"); }
        state->editor = editor; state->useText = pattern == "TextPattern"; state->runtimeId = Wide(input.Get("runtimeId"));
        if (state->runtimeId.rfind(L"hwnd:", 0) == 0) state->runtimeId.clear();
        HANDLE thread = CreateThread(nullptr, 0, UiaReadThread, state, 0, nullptr);
        if (!thread) { --gActiveUiaReads; ReleaseUiaRead(state); ReleaseUiaRead(state); return Unsupported(env, "TEXT_READ_FAILED"); }
        CloseHandle(thread);
        const DWORD wait = WaitForSingleObject(state->completed, kTextTimeoutMs);
        if (wait != WAIT_OBJECT_0) { ReleaseUiaRead(state); return Unsupported(env, "TEXT_READ_TIMEOUT"); }
        const bool readPassword = state->password, tooLarge = state->tooLarge, success = state->success;
        std::wstring text = state->text; ReleaseUiaRead(state);
        if (readPassword) return Unsupported(env, "PASSWORD_EDITOR");
        if (tooLarge) return Unsupported(env, "TEXT_TOO_LARGE");
        if (!success) return Unsupported(env, "TEXT_READ_FAILED");
        if (!ValidateProcess(processId, createTime) || !ValidateWindow(editor, processId)) return Unsupported(env, "EDITOR_IDENTITY_MISMATCH");
        auto result = Napi::Object::New(env); result.Set("state", "active");
        result.Set("text", Napi::String::New(env, reinterpret_cast<const char16_t*>(text.data()), text.size()));
        result.Set("runtimeId", input.Get("runtimeId")); return result;
    }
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
