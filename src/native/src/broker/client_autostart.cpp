#include "client_autostart.h"

#include <sddl.h>
#include <taskschd.h>
#include <tlhelp32.h>
#include <userenv.h>
#include <wtsapi32.h>

#pragma comment(lib, "wtsapi32.lib")
#pragma comment(lib, "userenv.lib")
#include <wrl/client.h>
#include <vector>

using Microsoft::WRL::ComPtr;

namespace {

DWORD HResultToWin32(HRESULT status) {
    if (HRESULT_FACILITY(status) == FACILITY_WIN32) return HRESULT_CODE(status);
    return static_cast<DWORD>(status);
}

class ComScope {
public:
    ComScope() : status_(CoInitializeEx(nullptr, COINIT_MULTITHREADED)) {}
    ~ComScope() { if (SUCCEEDED(status_)) CoUninitialize(); }
    HRESULT status() const { return status_ == RPC_E_CHANGED_MODE ? S_OK : status_; }
private:
    HRESULT status_;
};

HRESULT ConnectTaskService(ComPtr<ITaskService>& service) {
    HRESULT status = CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER,
        IID_PPV_ARGS(&service));
    if (FAILED(status)) return status;
    VARIANT empty;
    VariantInit(&empty);
    return service->Connect(empty, empty, empty, empty);
}

HRESULT SetPrincipalUser(IPrincipal* principal, const std::wstring& userSid) {
    BSTR value = SysAllocString(userSid.c_str());
    if (value == nullptr) return E_OUTOFMEMORY;
    HRESULT status = principal->put_UserId(value);
    SysFreeString(value);
    return status;
}

HRESULT SetLogonUser(ILogonTrigger* trigger, const std::wstring& userSid) {
    BSTR value = SysAllocString(userSid.c_str());
    if (value == nullptr) return E_OUTOFMEMORY;
    HRESULT status = trigger->put_UserId(value);
    SysFreeString(value);
    return status;
}

HRESULT SetExecText(IExecAction* action, const std::wstring& executablePath,
    const std::wstring& arguments) {
    BSTR path = SysAllocString(executablePath.c_str());
    if (path == nullptr) return E_OUTOFMEMORY;
    HRESULT status = action->put_Path(path);
    SysFreeString(path);
    if (FAILED(status)) return status;
    BSTR args = SysAllocString(arguments.c_str());
    if (args == nullptr) return E_OUTOFMEMORY;
    status = action->put_Arguments(args);
    SysFreeString(args);
    if (FAILED(status)) return status;
    const size_t separator = executablePath.find_last_of(L"\\/");
    if (separator == std::wstring::npos) return S_OK;
    const std::wstring directory = executablePath.substr(0, separator);
    BSTR workingDirectory = SysAllocString(directory.c_str());
    if (workingDirectory == nullptr) return E_OUTOFMEMORY;
    status = action->put_WorkingDirectory(workingDirectory);
    SysFreeString(workingDirectory);
    return status;
}

bool CanonicalImagePath(const std::wstring& path, std::wstring& canonical) {
    canonical.clear();
    HANDLE file = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    std::vector<wchar_t> buffer(32768, L'\0');
    const DWORD length = GetFinalPathNameByHandleW(file, buffer.data(),
        static_cast<DWORD>(buffer.size()), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(file);
    if (length == 0 || length >= buffer.size()) return false;
    canonical.assign(buffer.data(), length);
    if (canonical.rfind(L"\\\\?\\", 0) == 0) canonical.erase(0, 4);
    return true;
}

bool ProcessImageMatches(DWORD processId, const std::wstring& expected) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
    if (process == nullptr) return false;
    std::vector<wchar_t> buffer(32768, L'\0');
    DWORD length = static_cast<DWORD>(buffer.size());
    const bool queried = QueryFullProcessImageNameW(process, 0, buffer.data(), &length) != FALSE;
    CloseHandle(process);
    if (!queried) return false;
    std::wstring actual;
    return CanonicalImagePath(std::wstring(buffer.data(), length), actual) &&
        _wcsicmp(actual.c_str(), expected.c_str()) == 0;
}

} // namespace

DWORD LaunchClientInActiveSession(
    const std::wstring& executablePath, const std::wstring& arguments,
    bool checkExisting, DWORD* launchedProcessId, DWORD requestedSession) {
    if (launchedProcessId) *launchedProcessId = 0;
    if (executablePath.empty()) return ERROR_INVALID_PARAMETER;
    const DWORD attributes = GetFileAttributesW(executablePath.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        return ERROR_FILE_NOT_FOUND;
    }
    const DWORD activeSession = requestedSession == 0xffffffff ? WTSGetActiveConsoleSessionId() : requestedSession;
    if (activeSession == 0xffffffff) return ERROR_NO_SUCH_LOGON_SESSION;
    std::wstring canonicalExecutable;
    if (!CanonicalImagePath(executablePath, canonicalExecutable)) return ERROR_FILE_NOT_FOUND;
    HANDLE snapshot = checkExisting ? CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) : INVALID_HANDLE_VALUE;
    if (snapshot != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W entry = {};
        entry.dwSize = sizeof(entry);
        if (Process32FirstW(snapshot, &entry)) {
            do {
                DWORD processSession = 0;
                if (ProcessIdToSessionId(entry.th32ProcessID, &processSession) &&
                    processSession == activeSession &&
                    ProcessImageMatches(entry.th32ProcessID, canonicalExecutable)) {
                    if (launchedProcessId) *launchedProcessId = entry.th32ProcessID;
                    CloseHandle(snapshot);
                    return ERROR_ALREADY_EXISTS;
                }
            } while (Process32NextW(snapshot, &entry));
        }
        CloseHandle(snapshot);
    }
    HANDLE impersonationToken = nullptr;
    if (!WTSQueryUserToken(activeSession, &impersonationToken)) return GetLastError();
    HANDLE primaryToken = nullptr;
    if (!DuplicateTokenEx(impersonationToken, TOKEN_ALL_ACCESS, nullptr,
            SecurityImpersonation, TokenPrimary, &primaryToken)) {
        const DWORD error = GetLastError();
        CloseHandle(impersonationToken);
        return error;
    }
    CloseHandle(impersonationToken);
    void* environment = nullptr;
    if (!CreateEnvironmentBlock(&environment, primaryToken, FALSE)) {
        const DWORD error = GetLastError();
        CloseHandle(primaryToken);
        return error;
    }
    std::wstring command = L"\"" + executablePath + L"\"";
    if (!arguments.empty()) command += L" " + arguments;
    std::vector<wchar_t> mutableCommand(command.begin(), command.end());
    mutableCommand.push_back(L'\0');
    STARTUPINFOW startup = {};
    PROCESS_INFORMATION process = {};
    startup.cb = sizeof(startup);
    startup.lpDesktop = const_cast<wchar_t*>(L"winsta0\\default");
    const size_t separator = executablePath.find_last_of(L"\\/");
    const std::wstring workingDirectory = separator == std::wstring::npos
        ? std::wstring() : executablePath.substr(0, separator);
    const BOOL created = CreateProcessAsUserW(primaryToken, executablePath.c_str(),
        mutableCommand.data(), nullptr, nullptr, FALSE,
        CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_PROCESS_GROUP, environment,
        workingDirectory.empty() ? nullptr : workingDirectory.c_str(), &startup, &process);
    const DWORD result = created ? ERROR_SUCCESS : GetLastError();
    if (created) {
        if (launchedProcessId) *launchedProcessId = process.dwProcessId;
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }
    DestroyEnvironmentBlock(environment);
    CloseHandle(primaryToken);
    return result;
}

DWORD ResolveActiveConsoleUserSid(std::wstring& userSid) {
    userSid.clear();
    const DWORD activeSession = WTSGetActiveConsoleSessionId();
    if (activeSession == 0xffffffff) return ERROR_NO_SUCH_LOGON_SESSION;
    HANDLE token = nullptr;
    if (!WTSQueryUserToken(activeSession, &token)) return GetLastError();
    DWORD required = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &required);
    if (required == 0) { const DWORD error = GetLastError(); CloseHandle(token); return error; }
    std::vector<BYTE> buffer(required);
    if (!GetTokenInformation(token, TokenUser, buffer.data(), required, &required)) {
        const DWORD error = GetLastError(); CloseHandle(token); return error;
    }
    CloseHandle(token);
    LPWSTR sidText = nullptr;
    const auto* tokenUser = reinterpret_cast<const TOKEN_USER*>(buffer.data());
    if (!ConvertSidToStringSidW(tokenUser->User.Sid, &sidText)) return GetLastError();
    userSid.assign(sidText);
    LocalFree(sidText);
    return ERROR_SUCCESS;
}

DWORD EnumerateInteractiveSessions(std::vector<InteractiveSession>& sessions) {
    sessions.clear(); PWTS_SESSION_INFOW entries = nullptr; DWORD count = 0;
    if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &entries, &count)) return GetLastError();
    for (DWORD index = 0; index < count && sessions.size() < 32; ++index) {
        if (entries[index].SessionId == 0 || entries[index].State != WTSActive) continue;
        HANDLE token = nullptr;
        if (!WTSQueryUserToken(entries[index].SessionId, &token)) continue;
        DWORD bytes = 0; GetTokenInformation(token, TokenUser, nullptr, 0, &bytes);
        std::vector<BYTE> storage(bytes); LPWSTR sid = nullptr;
        if (bytes && GetTokenInformation(token, TokenUser, storage.data(), bytes, &bytes) &&
            ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(storage.data())->User.Sid, &sid)) {
            sessions.push_back({ entries[index].SessionId, sid }); LocalFree(sid);
        }
        CloseHandle(token);
    }
    WTSFreeMemory(entries); return ERROR_SUCCESS;
}

DWORD StopVerifiedSessionProcess(DWORD pid, ULONGLONG createTimeMs, DWORD sessionId, const std::wstring& executablePath) {
    if (!pid || !createTimeMs || !sessionId || executablePath.empty()) return ERROR_INVALID_PARAMETER;
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
    if (!process) return GetLastError() == ERROR_INVALID_PARAMETER ? ERROR_SUCCESS : GetLastError();
    FILETIME created{}, exit{}, kernel{}, user{}; DWORD actualSession = 0;
    ULARGE_INTEGER ticks{}; DWORD status = ERROR_ACCESS_DENIED;
    wchar_t image[32768]{}; DWORD length = 32768;
    if (GetProcessTimes(process, &created, &exit, &kernel, &user) && ProcessIdToSessionId(pid, &actualSession) &&
        QueryFullProcessImageNameW(process, 0, image, &length)) {
        ticks.LowPart = created.dwLowDateTime; ticks.HighPart = created.dwHighDateTime;
        const ULONGLONG actualCreated = ticks.QuadPart > 116444736000000000ULL
            ? (ticks.QuadPart - 116444736000000000ULL) / 10000 : 0;
        std::wstring actual, expected;
        if (actualCreated == createTimeMs && actualSession == sessionId && CanonicalImagePath(image, actual) &&
            CanonicalImagePath(executablePath, expected) && _wcsicmp(actual.c_str(), expected.c_str()) == 0) {
            if (WaitForSingleObject(process, 0) == WAIT_OBJECT_0) status = ERROR_SUCCESS;
            else if (!TerminateProcess(process, ERROR_PROCESS_ABORTED)) status = GetLastError();
            else status = WaitForSingleObject(process, 3000) == WAIT_OBJECT_0 ? ERROR_SUCCESS : ERROR_TIMEOUT;
        }
    }
    CloseHandle(process); return status;
}

DWORD RegisterClientAutostart(const ClientAutostartSpec& spec) {
    if (spec.taskName.empty() || spec.executablePath.empty() || spec.userSid.empty()) return ERROR_INVALID_PARAMETER;
    const DWORD attributes = GetFileAttributesW(spec.executablePath.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) return ERROR_FILE_NOT_FOUND;
    ComScope com;
    if (FAILED(com.status())) return HResultToWin32(com.status());
    ComPtr<ITaskService> service;
    HRESULT status = ConnectTaskService(service);
    if (FAILED(status)) return HResultToWin32(status);
    ComPtr<ITaskFolder> root;
    BSTR rootName = SysAllocString(L"\\");
    if (rootName == nullptr) return ERROR_NOT_ENOUGH_MEMORY;
    status = service->GetFolder(rootName, &root);
    SysFreeString(rootName);
    if (FAILED(status)) return HResultToWin32(status);
    ComPtr<ITaskDefinition> definition;
    status = service->NewTask(0, &definition);
    if (FAILED(status)) return HResultToWin32(status);
    ComPtr<IRegistrationInfo> registration;
    status = definition->get_RegistrationInfo(&registration);
    BSTR author = SysAllocString(L"PersonalSafer");
    if (SUCCEEDED(status) && author == nullptr) status = E_OUTOFMEMORY;
    if (SUCCEEDED(status)) status = registration->put_Author(author);
    if (author != nullptr) SysFreeString(author);
    ComPtr<ITaskSettings> settings;
    if (SUCCEEDED(status)) status = definition->get_Settings(&settings);
    if (SUCCEEDED(status)) status = settings->put_StartWhenAvailable(VARIANT_TRUE);
    if (SUCCEEDED(status)) status = settings->put_DisallowStartIfOnBatteries(VARIANT_FALSE);
    if (SUCCEEDED(status)) status = settings->put_StopIfGoingOnBatteries(VARIANT_FALSE);
    BSTR noTimeLimit = SysAllocString(L"PT0S");
    if (SUCCEEDED(status) && noTimeLimit == nullptr) status = E_OUTOFMEMORY;
    if (SUCCEEDED(status)) status = settings->put_ExecutionTimeLimit(noTimeLimit);
    if (noTimeLimit != nullptr) SysFreeString(noTimeLimit);
    if (SUCCEEDED(status)) status = settings->put_MultipleInstances(TASK_INSTANCES_IGNORE_NEW);
    ComPtr<IPrincipal> principal;
    if (SUCCEEDED(status)) status = definition->get_Principal(&principal);
    if (SUCCEEDED(status)) status = SetPrincipalUser(principal.Get(), spec.userSid);
    if (SUCCEEDED(status)) status = principal->put_LogonType(TASK_LOGON_INTERACTIVE_TOKEN);
    if (SUCCEEDED(status)) status = principal->put_RunLevel(TASK_RUNLEVEL_LUA);
    ComPtr<ITriggerCollection> triggers;
    if (SUCCEEDED(status)) status = definition->get_Triggers(&triggers);
    ComPtr<ITrigger> trigger;
    if (SUCCEEDED(status)) status = triggers->Create(TASK_TRIGGER_LOGON, &trigger);
    ComPtr<ILogonTrigger> logonTrigger;
    if (SUCCEEDED(status)) status = trigger.As(&logonTrigger);
    if (SUCCEEDED(status)) status = SetLogonUser(logonTrigger.Get(), spec.userSid);
    ComPtr<IActionCollection> actions;
    if (SUCCEEDED(status)) status = definition->get_Actions(&actions);
    ComPtr<IAction> rawAction;
    if (SUCCEEDED(status)) status = actions->Create(TASK_ACTION_EXEC, &rawAction);
    ComPtr<IExecAction> execAction;
    if (SUCCEEDED(status)) status = rawAction.As(&execAction);
    if (SUCCEEDED(status)) status = SetExecText(execAction.Get(), spec.executablePath, spec.arguments);
    if (FAILED(status)) return HResultToWin32(status);
    VARIANT user;
    VariantInit(&user);
    user.vt = VT_BSTR;
    user.bstrVal = SysAllocString(spec.userSid.c_str());
    VARIANT password;
    VariantInit(&password);
    ComPtr<IRegisteredTask> registered;
    BSTR taskName = SysAllocString(spec.taskName.c_str());
    if (user.bstrVal == nullptr || taskName == nullptr) status = E_OUTOFMEMORY;
    else status = root->RegisterTaskDefinition(taskName, definition.Get(), TASK_CREATE_OR_UPDATE,
        user, password, TASK_LOGON_INTERACTIVE_TOKEN, VARIANT{}, &registered);
    if (taskName != nullptr) SysFreeString(taskName);
    VariantClear(&user);
    return FAILED(status) ? HResultToWin32(status) : ERROR_SUCCESS;
}

DWORD RemoveClientAutostart(const std::wstring& taskName) {
    if (taskName.empty()) return ERROR_INVALID_PARAMETER;
    ComScope com;
    if (FAILED(com.status())) return HResultToWin32(com.status());
    ComPtr<ITaskService> service;
    HRESULT status = ConnectTaskService(service);
    if (FAILED(status)) return HResultToWin32(status);
    ComPtr<ITaskFolder> root;
    BSTR rootName = SysAllocString(L"\\");
    if (rootName == nullptr) return ERROR_NOT_ENOUGH_MEMORY;
    status = service->GetFolder(rootName, &root);
    SysFreeString(rootName);
    if (FAILED(status)) return HResultToWin32(status);
    BSTR name = SysAllocString(taskName.c_str());
    if (name == nullptr) return ERROR_NOT_ENOUGH_MEMORY;
    status = root->DeleteTask(name, 0);
    SysFreeString(name);
    if (status == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)) return ERROR_SUCCESS;
    return FAILED(status) ? HResultToWin32(status) : ERROR_SUCCESS;
}
