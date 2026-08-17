#include "cleanup_roots.h"

#include <shlobj.h>
#include <wtsapi32.h>

namespace {
class ScopedHandle {
public:
    explicit ScopedHandle(HANDLE handle = nullptr) : handle_(handle) {}
    ~ScopedHandle() { if (handle_) CloseHandle(handle_); }
    HANDLE get() const { return handle_; }
private:
    HANDLE handle_;
};

DWORD KnownFolderForToken(REFKNOWNFOLDERID id, HANDLE token, std::wstring& value) {
    PWSTR path = nullptr;
    const HRESULT result = SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, token, &path);
    if (FAILED(result) || !path || !*path) {
        if (path) CoTaskMemFree(path);
        return HRESULT_FACILITY(result) == FACILITY_WIN32 ? HRESULT_CODE(result) : ERROR_PATH_NOT_FOUND;
    }
    value.assign(path);
    CoTaskMemFree(path);
    return ERROR_SUCCESS;
}
}

DWORD ResolveActiveUserCleanupRoots(CleanupRoots& roots) {
    roots = {};
    const DWORD sessionId = WTSGetActiveConsoleSessionId();
    if (sessionId == 0xffffffff) return ERROR_NO_SUCH_LOGON_SESSION;
    HANDLE rawToken = nullptr;
    if (!WTSQueryUserToken(sessionId, &rawToken)) return GetLastError();
    ScopedHandle token(rawToken);
    DWORD status = KnownFolderForToken(FOLDERID_LocalAppData, token.get(), roots.localAppData);
    if (status != ERROR_SUCCESS) return status;
    status = KnownFolderForToken(FOLDERID_RoamingAppData, token.get(), roots.roamingAppData);
    if (status != ERROR_SUCCESS) return status;
    wchar_t windowsPath[MAX_PATH + 1] = {};
    const UINT length = GetWindowsDirectoryW(windowsPath, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) return GetLastError() ? GetLastError() : ERROR_INSUFFICIENT_BUFFER;
    roots.windowsDirectory.assign(windowsPath, length);
    return ERROR_SUCCESS;
}
