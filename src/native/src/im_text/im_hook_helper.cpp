#include "im_hook_protocol.h"
#include <windows.h>
#include <shellapi.h>
#include <string>

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    int count = 0; LPWSTR* args = CommandLineToArgvW(GetCommandLineW(), &count);
    if (!args || count != 4) { if (args) LocalFree(args); return ERROR_INVALID_PARAMETER; }
    const DWORD pid = wcstoul(args[1], nullptr, 10), thread = wcstoul(args[2], nullptr, 10);
    const DWORD parentPid = wcstoul(args[3], nullptr, 10); LocalFree(args);
    if (!pid || !thread || !parentPid) return ERROR_INVALID_PARAMETER;
    HANDLE parent = OpenProcess(SYNCHRONIZE, FALSE, parentPid);
    if (!parent) return GetLastError();
    const auto name = L"Local\\PersonalSafer-ImHook-" + std::to_wstring(pid);
    HANDLE mapping = OpenFileMappingW(FILE_MAP_READ, FALSE, name.c_str());
    if (!mapping) { CloseHandle(parent); return GetLastError(); }
    auto context = static_cast<const PS_IM_HOOK_CONTEXT*>(MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, sizeof(PS_IM_HOOK_CONTEXT)));
    if (!context || context->magic != PS_IM_HOOK_MAGIC || context->version != PS_IM_HOOK_VERSION ||
        context->structSize != sizeof(*context) || context->processId != pid || context->uiThreadId != thread) {
        if (context) UnmapViewOfFile(context); CloseHandle(mapping); CloseHandle(parent); return ERROR_INVALID_DATA;
    }
    const auto prefix = name + L"-" + std::to_wstring(parentPid);
    HANDLE stop = OpenEventW(SYNCHRONIZE, FALSE, (prefix + L"-stop").c_str());
    DWORD failure = stop ? ERROR_SUCCESS : GetLastError();
    HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, (prefix + L"-ready").c_str());
    if (!ready && !failure) failure = GetLastError();
    wchar_t path[MAX_PATH]{}; GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring dll(path); dll.resize(dll.find_last_of(L"\\/") + 1); dll += L"PersonalSaferImHook.dll";
    HMODULE module = LoadLibraryW(dll.c_str());
    if (!module && !failure) failure = GetLastError();
    HHOOK hook = nullptr, observer = nullptr;
    if (module && stop && ready) {
        const auto callback = reinterpret_cast<HOOKPROC>(GetProcAddress(module, "GetMsgProc"));
        const auto observe = reinterpret_cast<HOOKPROC>(GetProcAddress(module, "CallWndProc"));
        if (callback && observe) {
            hook = SetWindowsHookExW(WH_GETMESSAGE, callback, module, thread);
            if (!hook && !failure) failure = GetLastError();
            observer = SetWindowsHookExW(WH_CALLWNDPROC, observe, module, thread);
            if (!observer && !failure) failure = GetLastError();
        }
        if (hook && observer) {
            SetEvent(ready);
            HANDLE waits[] = {stop, parent};
            while (MsgWaitForMultipleObjects(2, waits, FALSE, INFINITE, QS_ALLINPUT) == WAIT_OBJECT_0 + 2) {
                MSG message{}; while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&message);
            }
        }
    }
    const bool success = hook && observer;
    if (hook) UnhookWindowsHookEx(hook); if (observer) UnhookWindowsHookEx(observer);
    if (module) FreeLibrary(module); if (ready) CloseHandle(ready); if (stop) CloseHandle(stop);
    UnmapViewOfFile(context); CloseHandle(mapping); CloseHandle(parent);
    return success ? ERROR_SUCCESS : failure ? failure : ERROR_DLL_INIT_FAILED;
}
