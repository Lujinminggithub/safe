#include <windows.h>

#include <cstdio>
#include <string>
#include <vector>

namespace {

constexpr wchar_t kServiceName[] = L"PersonalSaferBroker";
constexpr wchar_t kBrokerPipePath[] = L"\\\\.\\pipe\\PersonalSafer\\Control";
constexpr DWORD kBrokerStartupTimeoutMs = 30'000;
SERVICE_STATUS_HANDLE g_statusHandle = nullptr;
SERVICE_STATUS g_status = {};
HANDLE g_stopEvent = nullptr;
HANDLE g_childProcess = nullptr;
DWORD g_statusCheckpoint = 0;

std::wstring ServiceLogPath() {
    std::vector<wchar_t> programData(32768, L'\0');
    DWORD length = GetEnvironmentVariableW(
        L"ProgramData", programData.data(), static_cast<DWORD>(programData.size()));
    std::wstring root = length > 0 && length < programData.size()
        ? std::wstring(programData.data(), length)
        : L"C:\\ProgramData";
    const std::wstring productDirectory = root + L"\\PersonalSafer";
    const std::wstring logDirectory = productDirectory + L"\\log";
    CreateDirectoryW(productDirectory.c_str(), nullptr);
    CreateDirectoryW(logDirectory.c_str(), nullptr);
    return logDirectory + L"\\broker-service.log";
}

void LogServiceMessage(const std::wstring& message) {
    HANDLE file = CreateFileW(
        ServiceLogPath().c_str(), FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;

    SYSTEMTIME now = {};
    GetLocalTime(&now);
    wchar_t prefix[64] = {};
    swprintf_s(prefix, L"[%04u-%02u-%02u %02u:%02u:%02u] ",
        now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond);
    const std::wstring line = std::wstring(prefix) + message + L"\r\n";
    const int bytesRequired = WideCharToMultiByte(
        CP_UTF8, 0, line.c_str(), static_cast<int>(line.size()), nullptr, 0, nullptr, nullptr);
    if (bytesRequired > 0) {
        std::vector<char> utf8(static_cast<size_t>(bytesRequired));
        WideCharToMultiByte(
            CP_UTF8, 0, line.c_str(), static_cast<int>(line.size()),
            utf8.data(), bytesRequired, nullptr, nullptr);
        DWORD written = 0;
        WriteFile(file, utf8.data(), static_cast<DWORD>(utf8.size()), &written, nullptr);
    }
    CloseHandle(file);
}

void ReportStatus(DWORD state, DWORD win32ExitCode = NO_ERROR, DWORD waitHint = 0) {
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    g_status.dwWin32ExitCode = win32ExitCode;
    g_status.dwWaitHint = waitHint;
    g_status.dwCheckPoint = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING
        ? ++g_statusCheckpoint
        : 0;
    g_status.dwControlsAccepted = state == SERVICE_RUNNING
        ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        : 0;
    SetServiceStatus(g_statusHandle, &g_status);
}

std::wstring ModuleDirectory() {
    std::vector<wchar_t> path(32768, L'\0');
    DWORD length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (length == 0 || length >= path.size()) return {};
    std::wstring value(path.data(), length);
    const size_t separator = value.find_last_of(L"\\/");
    return separator == std::wstring::npos ? std::wstring() : value.substr(0, separator);
}

std::wstring ParentDirectory(const std::wstring& path) {
    const size_t separator = path.find_last_of(L"\\/");
    return separator == std::wstring::npos ? std::wstring() : path.substr(0, separator);
}

bool StartBrokerChild(DWORD& errorCode) {
    const std::wstring brokerDirectory = ModuleDirectory();
    const std::wstring installDirectory = ParentDirectory(ParentDirectory(brokerDirectory));
    const std::wstring executable = installDirectory + L"\\PersonalSafer.exe";
    std::wstring commandLine = L"\"" + executable + L"\" --ps-broker=1";
    std::vector<wchar_t> mutableCommand(commandLine.begin(), commandLine.end());
    mutableCommand.push_back(L'\0');

    STARTUPINFOW startup = {};
    PROCESS_INFORMATION process = {};
    startup.cb = sizeof(startup);
    const BOOL created = CreateProcessW(
        executable.c_str(), mutableCommand.data(), nullptr, nullptr, FALSE,
        CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT, nullptr,
        installDirectory.c_str(), &startup, &process);
    if (!created) {
        errorCode = GetLastError();
        LogServiceMessage(
            L"CreateProcess failed. executable=" + executable
            + L" win32=" + std::to_wstring(errorCode));
        return false;
    }
    CloseHandle(process.hThread);
    g_childProcess = process.hProcess;
    errorCode = NO_ERROR;
    LogServiceMessage(
        L"Broker child started. pid=" + std::to_wstring(process.dwProcessId)
        + L" executable=" + executable);
    return true;
}

bool WaitForBrokerReady(DWORD& errorCode) {
    const ULONGLONG deadline = GetTickCount64() + kBrokerStartupTimeoutMs;
    ULONGLONG nextStatusUpdate = GetTickCount64();
    while (GetTickCount64() < deadline) {
        if (g_stopEvent != nullptr && WaitForSingleObject(g_stopEvent, 0) == WAIT_OBJECT_0) {
            errorCode = ERROR_CANCELLED;
            LogServiceMessage(L"Broker startup cancelled by service stop request.");
            return false;
        }
        if (g_childProcess != nullptr && WaitForSingleObject(g_childProcess, 0) == WAIT_OBJECT_0) {
            DWORD childExitCode = ERROR_PROCESS_ABORTED;
            GetExitCodeProcess(g_childProcess, &childExitCode);
            errorCode = ERROR_PROCESS_ABORTED;
            LogServiceMessage(
                L"Broker child exited before pipe readiness. childExit="
                + std::to_wstring(childExitCode));
            return false;
        }
        if (WaitNamedPipeW(kBrokerPipePath, 250)) {
            errorCode = NO_ERROR;
            LogServiceMessage(L"Broker control pipe is ready.");
            return true;
        }
        WaitForSingleObject(g_childProcess, 200);
        if (GetTickCount64() >= nextStatusUpdate) {
            ReportStatus(SERVICE_START_PENDING, NO_ERROR, kBrokerStartupTimeoutMs + 5'000);
            nextStatusUpdate = GetTickCount64() + 2'000;
        }
    }
    errorCode = ERROR_TIMEOUT;
    LogServiceMessage(
        L"Timed out waiting for broker control pipe. win32="
        + std::to_wstring(GetLastError()));
    return false;
}

void RequestBrokerShutdown() {
    if (!WaitNamedPipeW(kBrokerPipePath, 1'000)) return;
    HANDLE pipe = CreateFileW(
        kBrokerPipePath,
        GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr);
    if (pipe == INVALID_HANDLE_VALUE) return;
    const char request[] =
        "{\"version\":1,\"id\":\"service-stop\",\"method\":\"service.shutdown\"}\n";
    DWORD written = 0;
    WriteFile(pipe, request, static_cast<DWORD>(sizeof(request) - 1), &written, nullptr);
    FlushFileBuffers(pipe);
    CloseHandle(pipe);
}

void StopBrokerChild() {
    if (g_childProcess == nullptr) return;
    RequestBrokerShutdown();
    if (WaitForSingleObject(g_childProcess, 5'000) == WAIT_TIMEOUT) {
        TerminateProcess(g_childProcess, ERROR_PROCESS_ABORTED);
        WaitForSingleObject(g_childProcess, 5'000);
    }
    CloseHandle(g_childProcess);
    g_childProcess = nullptr;
}

DWORD WINAPI ServiceControlHandler(DWORD control, DWORD, void*, void*) {
    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        ReportStatus(SERVICE_STOP_PENDING, NO_ERROR, 10'000);
        if (g_stopEvent != nullptr) SetEvent(g_stopEvent);
    }
    return NO_ERROR;
}

void WINAPI ServiceMain(DWORD, wchar_t**) {
    g_statusHandle = RegisterServiceCtrlHandlerExW(kServiceName, ServiceControlHandler, nullptr);
    if (g_statusHandle == nullptr) return;
    ReportStatus(SERVICE_START_PENDING, NO_ERROR, 15'000);
    LogServiceMessage(L"Service start requested.");
    g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    DWORD startupError = g_stopEvent == nullptr ? GetLastError() : NO_ERROR;
    if (g_stopEvent == nullptr || !StartBrokerChild(startupError)) {
        ReportStatus(SERVICE_STOPPED, startupError);
        if (g_stopEvent != nullptr) CloseHandle(g_stopEvent);
        g_stopEvent = nullptr;
        return;
    }

    if (!WaitForBrokerReady(startupError)) {
        StopBrokerChild();
        CloseHandle(g_stopEvent);
        g_stopEvent = nullptr;
        ReportStatus(SERVICE_STOPPED, startupError);
        return;
    }

    ReportStatus(SERVICE_RUNNING);
    LogServiceMessage(L"Service is running and broker pipe is ready.");
    HANDLE handles[] = { g_stopEvent, g_childProcess };
    const DWORD waitResult = WaitForMultipleObjects(2, handles, FALSE, INFINITE);
    DWORD exitCode = NO_ERROR;
    if (waitResult == WAIT_OBJECT_0 + 1) {
        GetExitCodeProcess(g_childProcess, &exitCode);
        if (exitCode == STILL_ACTIVE) exitCode = ERROR_PROCESS_ABORTED;
    }
    StopBrokerChild();
    CloseHandle(g_stopEvent);
    g_stopEvent = nullptr;
    LogServiceMessage(L"Service stopped. win32=" + std::to_wstring(exitCode));
    ReportStatus(SERVICE_STOPPED, exitCode);
}

} // namespace

int wmain() {
    SERVICE_TABLE_ENTRYW serviceTable[] = {
        { const_cast<wchar_t*>(kServiceName), ServiceMain },
        { nullptr, nullptr },
    };
    return StartServiceCtrlDispatcherW(serviceTable) ? 0 : static_cast<int>(GetLastError());
}
