#include "im_hook_protocol.h"

#include <windows.h>

#include <fstream>
#include <string>
#include <vector>

namespace {

constexpr int kSendCommandId = 1001;
constexpr wchar_t kWindowClass[] = L"PersonalSaferImTestChat";
HWND gTop = nullptr, gEditor = nullptr, gSend = nullptr, gPassword = nullptr, gStatic = nullptr;
WNDPROC gOriginalEdit = nullptr;
std::wstring gContractFile, gCommandFile;
std::vector<std::wstring> gDelivered;
bool gSwallowReturnChar = false;
uint64_t gLastCommand = 0;
bool gHangText = false;

uint64_t FileTimeToUnixMs(const FILETIME& value) {
    ULARGE_INTEGER ticks{}; ticks.LowPart = value.dwLowDateTime; ticks.HighPart = value.dwHighDateTime;
    constexpr uint64_t delta = 116444736000000000ULL;
    return ticks.QuadPart >= delta ? (ticks.QuadPart - delta) / 10000ULL : 0;
}

std::string Utf8(const std::wstring& value) {
    if (value.empty()) return {};
    const int size = WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    std::string result(size, '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), result.data(), size, nullptr, nullptr);
    return result;
}

std::string JsonEscape(const std::wstring& value) {
    std::string result;
    for (const unsigned char c : Utf8(value)) {
        if (c == '"' || c == '\\') { result.push_back('\\'); result.push_back(static_cast<char>(c)); }
        else if (c == '\n') result += "\\n";
        else if (c == '\r') result += "\\r";
        else if (c >= 0x20) result.push_back(static_cast<char>(c));
    }
    return result;
}

std::wstring FromUtf8(const std::string& value) {
    if (value.empty()) return {};
    const int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0);
    if (size <= 0) return {};
    std::wstring result(size, L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), result.data(), size);
    return result;
}

std::string HexHandle(HWND window) {
    char buffer[32]{};
    sprintf_s(buffer, "0x%llx", static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(window)));
    return buffer;
}

void WriteContract() {
    FILETIME created{}, exited{}, kernel{}, user{};
    GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user);
    const std::wstring temporary = gContractFile + L".tmp";
    std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
    output << "{\"schemaVersion\":1,\"processId\":" << GetCurrentProcessId()
           << ",\"processCreateTimeMs\":" << FileTimeToUnixMs(created)
           << ",\"uiThreadId\":" << GetCurrentThreadId()
           << ",\"topLevelWindow\":\"" << HexHandle(gTop)
           << "\",\"editorWindow\":\"" << HexHandle(gEditor)
           << "\",\"sendWindow\":\"" << HexHandle(gSend)
           << "\",\"passwordWindow\":\"" << HexHandle(gPassword)
           << "\",\"staticWindow\":\"" << HexHandle(gStatic)
           << "\",\"sendCommandId\":" << kSendCommandId << ",\"lastCommand\":" << gLastCommand
           << ",\"composeText\":\"";
    const int composeLength = GetWindowTextLengthW(gEditor);
    std::wstring compose(static_cast<size_t>(composeLength) + 1, L'\0');
    GetWindowTextW(gEditor, compose.data(), static_cast<int>(compose.size())); compose.resize(composeLength);
    output << JsonEscape(compose) << "\",\"delivered\":[";
    for (size_t i = 0; i < gDelivered.size(); ++i) {
        if (i) output << ',';
        output << '"' << JsonEscape(gDelivered[i]) << '"';
    }
    output << "]}"; output.close();
    MoveFileExW(temporary.c_str(), gContractFile.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
}

void ProcessCommand() {
    std::ifstream input(gCommandFile, std::ios::binary);
    if (!input) return;
    std::string sequenceLine, action, text;
    if (!std::getline(input, sequenceLine) || !std::getline(input, action)) return;
    text.assign(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
    char* end = nullptr; const uint64_t sequence = _strtoui64(sequenceLine.c_str(), &end, 10);
    if (!end || *end != '\0' || sequence <= gLastCommand) return;
    gLastCommand = sequence;
    if (action == "set") SetWindowTextW(gEditor, FromUtf8(text).c_str());
    else if (action == "delete") {
        SendMessageW(gEditor, EM_SETSEL, 0, -1); SendMessageW(gEditor, WM_KEYDOWN, VK_DELETE, 0);
    }
    else if (action == "undo") SendMessageW(gEditor, WM_UNDO, 0, 0);
    else if (action == "enter") PostMessageW(gEditor, WM_KEYDOWN, VK_RETURN, 0);
    else if (action == "ctrl-enter") {
        BYTE keys[256]{}; GetKeyboardState(keys); keys[VK_CONTROL] |= 0x80; SetKeyboardState(keys);
        PostMessageW(gEditor, WM_KEYDOWN, VK_RETURN, 0);
        PostMessageW(gTop, WM_APP + 2, 0, 0);
    }
    else if (action == "send") {
        PostMessageW(gSend, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(10, 10));
        PostMessageW(gSend, WM_LBUTTONUP, 0, MAKELPARAM(10, 10));
    }
    else if (action == "hang") { WriteContract(); gHangText = true; return; }
    else if (action == "unhang") gHangText = false;
    else if (action == "destroy-editor") { DestroyWindow(gEditor); gEditor = nullptr; }
    else if (action == "close") PostMessageW(gTop, WM_CLOSE, 0, 0);
    WriteContract();
}

void Deliver() {
    const int length = GetWindowTextLengthW(gEditor);
    std::wstring text(static_cast<size_t>(length) + 1, L'\0');
    GetWindowTextW(gEditor, text.data(), static_cast<int>(text.size())); text.resize(length);
    gDelivered.push_back(text);
    CallWindowProcW(gOriginalEdit, gEditor, WM_SETTEXT, 0, reinterpret_cast<LPARAM>(L""));
    WriteContract();
}

LRESULT CALLBACK EditProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam) {
    if (gHangText && (message == WM_GETTEXT || message == WM_GETTEXTLENGTH)) Sleep(250);
    if (message == WM_KEYDOWN && wParam == VK_RETURN) {
        gSwallowReturnChar = true;
        if ((GetKeyState(VK_CONTROL) & 0x8000) != 0) {
            const int length = GetWindowTextLengthW(window);
            SendMessageW(window, EM_SETSEL, length, length); SendMessageW(window, EM_REPLACESEL, TRUE, reinterpret_cast<LPARAM>(L"\r\n"));
            PostMessageW(gTop, PS_IM_MSG_CONTENT_CHANGED, 0, 0);
            WriteContract();
        } else Deliver();
        return 0;
    }
    if (message == WM_CHAR && wParam == L'\r' && gSwallowReturnChar) {
        gSwallowReturnChar = false;
        return 0;
    }
    const LRESULT result = CallWindowProcW(gOriginalEdit, window, message, wParam, lParam);
    if (message == WM_SETTEXT) {
        NotifyWinEvent(EVENT_OBJECT_VALUECHANGE, window, OBJID_CLIENT, CHILDID_SELF);
        PostMessageW(gTop, PS_IM_MSG_CONTENT_CHANGED, 0, 0);
    }
    return result;
}

LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam) {
    switch (message) {
        case WM_APP + 2: {
            BYTE keys[256]{}; GetKeyboardState(keys); keys[VK_CONTROL] &= 0x7f; SetKeyboardState(keys); return 0;
        }
        case WM_TIMER: ProcessCommand(); return 0;
        case WM_COMMAND:
            if (LOWORD(wParam) == kSendCommandId && HIWORD(wParam) == BN_CLICKED) { Deliver(); return 0; }
            break;
        case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(window, message, wParam, lParam);
}

}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR commandLine, int) {
    const std::wstring arguments(commandLine ? commandLine : L"");
    constexpr wchar_t prefix[] = L"--contract-file=";
    const size_t position = arguments.find(prefix);
    if (position == std::wstring::npos) return 2;
    gContractFile = arguments.substr(position + _countof(prefix) - 1);
    const size_t commandPosition = gContractFile.find(L" --command-file=");
    if (commandPosition == std::wstring::npos) return 2;
    gCommandFile = gContractFile.substr(commandPosition + 16);
    gContractFile.resize(commandPosition);

    WNDCLASSW windowClass{}; windowClass.lpfnWndProc = WindowProc; windowClass.hInstance = instance;
    windowClass.lpszClassName = kWindowClass; windowClass.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    if (!RegisterClassW(&windowClass)) return 3;
    gTop = CreateWindowExW(0, kWindowClass, L"PersonalSafer IM Test Chat", WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 520, 240, nullptr, nullptr, instance, nullptr);
    if (!gTop) return 4;
    HWND editorContainer = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE,
        20, 20, 360, 140, gTop, nullptr, instance, nullptr);
    gEditor = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_AUTOVSCROLL,
        0, 0, 360, 140, editorContainer, reinterpret_cast<HMENU>(static_cast<INT_PTR>(2001)), instance, nullptr);
    gSend = CreateWindowExW(0, L"BUTTON", L"Send", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        395, 110, 90, 35, gTop, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kSendCommandId)), instance, nullptr);
    gPassword = CreateWindowExW(0, L"EDIT", L"password", WS_CHILD | ES_PASSWORD,
        20, 170, 180, 24, gTop, reinterpret_cast<HMENU>(static_cast<INT_PTR>(2002)), instance, nullptr);
    gStatic = CreateWindowExW(0, L"STATIC", L"not an editor", WS_CHILD,
        220, 170, 160, 24, gTop, reinterpret_cast<HMENU>(static_cast<INT_PTR>(2003)), instance, nullptr);
    if (!gEditor || !gSend || !gPassword || !gStatic) return 5;
    SendMessageW(gEditor, EM_SETLIMITTEXT, 65535, 0);
    gOriginalEdit = reinterpret_cast<WNDPROC>(SetWindowLongPtrW(gEditor, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(EditProc)));
    ShowWindow(gTop, SW_SHOW); UpdateWindow(gTop); SetTimer(gTop, 1, 15, nullptr); WriteContract();
    MSG message{}; while (GetMessageW(&message, nullptr, 0, 0) > 0) { TranslateMessage(&message); DispatchMessageW(&message); }
    DeleteFileW(gContractFile.c_str()); DeleteFileW(gCommandFile.c_str()); return 0;
}
