#include <napi.h>
#include <windows.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <winspool.h>
#include <shellapi.h>
#include <string>
#include <vector>
#include <algorithm>

static std::string Narrow(const std::wstring& value) {
    if (value.empty()) return {};
    int size = WideCharToMultiByte(CP_UTF8, 0, value.c_str(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    std::string result(size, '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.c_str(), static_cast<int>(value.size()), result.data(), size, nullptr, nullptr);
    return result;
}

static std::wstring Wide(const Napi::Value& value) {
    std::u16string input = value.As<Napi::String>().Utf16Value();
    return std::wstring(reinterpret_cast<const wchar_t*>(input.data()), input.size());
}

static std::wstring DeviceProperty(HDEVINFO devices, SP_DEVINFO_DATA* info, DWORD property) {
    DWORD type = 0, bytes = 0;
    SetupDiGetDeviceRegistryPropertyW(devices, info, property, &type, nullptr, 0, &bytes);
    if (!bytes) return {};
    std::vector<BYTE> buffer(bytes + sizeof(wchar_t));
    if (!SetupDiGetDeviceRegistryPropertyW(devices, info, property, &type, buffer.data(), bytes, nullptr)) return {};
    return reinterpret_cast<const wchar_t*>(buffer.data());
}

static std::wstring DevNodeId(DEVINST node) {
    ULONG length = 0;
    if (CM_Get_Device_ID_Size(&length, node, 0) != CR_SUCCESS) return {};
    std::vector<wchar_t> value(length + 2);
    if (CM_Get_Device_IDW(node, value.data(), static_cast<ULONG>(value.size()), 0) != CR_SUCCESS) return {};
    return value.data();
}

static std::wstring Upper(std::wstring value) {
    std::transform(value.begin(), value.end(), value.begin(), towupper);
    return value;
}

static std::wstring ExtractToken(const std::wstring& value, const wchar_t* prefix, size_t length) {
    std::wstring upper = Upper(value);
    const size_t offset = upper.find(prefix);
    return offset == std::wstring::npos || offset + wcslen(prefix) + length > value.size()
        ? L""
        : value.substr(offset + wcslen(prefix), length);
}

static Napi::Value EnumerateUsbStorageDevices(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    Napi::Array output = Napi::Array::New(env);
    HDEVINFO devices = SetupDiGetClassDevsW(nullptr, L"USBSTOR", nullptr, DIGCF_ALLCLASSES | DIGCF_PRESENT);
    if (devices == INVALID_HANDLE_VALUE) return output;

    DWORD outputIndex = 0;
    for (DWORD index = 0;; ++index) {
        SP_DEVINFO_DATA item = { sizeof(SP_DEVINFO_DATA) };
        if (!SetupDiEnumDeviceInfo(devices, index, &item)) {
            if (GetLastError() == ERROR_NO_MORE_ITEMS) break;
            continue;
        }
        const std::wstring instanceId = DevNodeId(item.DevInst);
        std::wstring usbInstanceId;
        DEVINST parent = item.DevInst;
        for (int depth = 0; depth < 8; ++depth) {
            DEVINST next = 0;
            if (CM_Get_Parent(&next, parent, 0) != CR_SUCCESS) break;
            parent = next;
            const std::wstring candidate = DevNodeId(parent);
            if (Upper(candidate).rfind(L"USB\\VID_", 0) == 0) {
                usbInstanceId = candidate;
                break;
            }
        }
        ULONG status = 0, problem = 0;
        const CONFIGRET statusResult = CM_Get_DevNode_Status(&status, &problem, item.DevInst, 0);
        const std::wstring identitySource = usbInstanceId.empty() ? instanceId : usbInstanceId;
        const size_t serialOffset = identitySource.rfind(L'\\');
        Napi::Object device = Napi::Object::New(env);
        device.Set("instanceId", Narrow(instanceId));
        device.Set("usbInstanceId", Narrow(usbInstanceId));
        device.Set("vid", Narrow(ExtractToken(identitySource, L"VID_", 4)));
        device.Set("pid", Narrow(ExtractToken(identitySource, L"PID_", 4)));
        device.Set("serialNumber", serialOffset == std::wstring::npos ? "" : Narrow(identitySource.substr(serialOffset + 1)));
        std::wstring name = DeviceProperty(devices, &item, SPDRP_FRIENDLYNAME);
        if (name.empty()) name = DeviceProperty(devices, &item, SPDRP_DEVICEDESC);
        device.Set("name", Narrow(name));
        device.Set("enabled", statusResult == CR_SUCCESS && (status & DN_STARTED) != 0 && problem == 0);
        device.Set("problemCode", Napi::Number::New(env, problem));
        output.Set(outputIndex++, device);
    }
    SetupDiDestroyDeviceInfoList(devices);
    return output;
}

static Napi::Value SetUsbDeviceEnabled(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() < 2 || !info[0].IsString() || !info[1].IsBoolean()) {
        Napi::TypeError::New(env, "instanceId and enabled are required").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    std::wstring instanceId = Wide(info[0]);
    DEVINST node = 0;
    CONFIGRET result = CM_Locate_DevNodeW(&node, instanceId.data(), CM_LOCATE_DEVNODE_NORMAL);
    if (result == CR_SUCCESS) {
        result = info[1].As<Napi::Boolean>().Value()
            ? CM_Enable_DevNode(node, 0)
            : CM_Disable_DevNode(node, 0);
    }
    Napi::Object output = Napi::Object::New(env);
    output.Set("success", result == CR_SUCCESS);
    output.Set("configManagerResult", Napi::Number::New(env, result));
    output.Set("win32Error", Napi::Number::New(env, result == CR_SUCCESS ? 0 : CM_MapCrToWin32Err(result, ERROR_GEN_FAILURE)));
    return output;
}

static Napi::Value GetClipboardSnapshot(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    Napi::Object output = Napi::Object::New(env);
    output.Set("sequence", Napi::Number::New(env, GetClipboardSequenceNumber()));
    HWND owner = GetClipboardOwner();
    DWORD ownerPid = 0;
    if (owner) GetWindowThreadProcessId(owner, &ownerPid);
    output.Set("ownerProcessId", Napi::Number::New(env, ownerPid));
    if (!OpenClipboard(nullptr)) {
        output.Set("available", false);
        output.Set("errorCode", Napi::Number::New(env, GetLastError()));
        return output;
    }
    output.Set("available", true);
    Napi::Array formats = Napi::Array::New(env);
    UINT format = 0, formatIndex = 0;
    while ((format = EnumClipboardFormats(format)) != 0 && formatIndex < 128) formats.Set(formatIndex++, format);
    output.Set("formats", formats);
    if (IsClipboardFormatAvailable(CF_UNICODETEXT)) {
        HANDLE value = GetClipboardData(CF_UNICODETEXT);
        const wchar_t* text = value ? static_cast<const wchar_t*>(GlobalLock(value)) : nullptr;
        if (text) { output.Set("text", Narrow(text)); GlobalUnlock(value); }
    }
    Napi::Array files = Napi::Array::New(env);
    if (IsClipboardFormatAvailable(CF_HDROP)) {
        HDROP drop = static_cast<HDROP>(GetClipboardData(CF_HDROP));
        UINT count = drop ? DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0) : 0;
        for (UINT i = 0; i < count && i < 1024; ++i) {
            UINT length = DragQueryFileW(drop, i, nullptr, 0);
            std::vector<wchar_t> path(length + 1);
            DragQueryFileW(drop, i, path.data(), static_cast<UINT>(path.size()));
            files.Set(i, Narrow(path.data()));
        }
    }
    output.Set("files", files);
    output.Set("hasImage", IsClipboardFormatAvailable(CF_DIB) || IsClipboardFormatAvailable(CF_DIBV5) || IsClipboardFormatAvailable(CF_BITMAP));
    CloseClipboard();
    return output;
}

static Napi::Value ClearClipboardIfCurrent(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    DWORD expected = info.Length() > 0 && info[0].IsNumber() ? info[0].As<Napi::Number>().Uint32Value() : 0;
    if (expected && GetClipboardSequenceNumber() != expected) return Napi::Boolean::New(env, false);
    if (!OpenClipboard(nullptr)) return Napi::Boolean::New(env, false);
    BOOL result = EmptyClipboard();
    CloseClipboard();
    return Napi::Boolean::New(env, result != FALSE);
}

static Napi::Value EnumeratePrintJobs(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    Napi::Array output = Napi::Array::New(env);
    DWORD needed = 0, returned = 0;
    EnumPrintersW(PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS, nullptr, 4, nullptr, 0, &needed, &returned);
    if (!needed) return output;
    std::vector<BYTE> printerBuffer(needed);
    if (!EnumPrintersW(PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS, nullptr, 4, printerBuffer.data(), needed, &needed, &returned)) return output;
    auto printers = reinterpret_cast<PRINTER_INFO_4W*>(printerBuffer.data());
    uint32_t outIndex = 0;
    for (DWORD p = 0; p < returned; ++p) {
        HANDLE printer = nullptr;
        if (!OpenPrinterW(printers[p].pPrinterName, &printer, nullptr)) continue;
        DWORD jobBytes = 0, jobCount = 0;
        EnumJobsW(printer, 0, 0xFFFFFFFF, 1, nullptr, 0, &jobBytes, &jobCount);
        if (jobBytes) {
            std::vector<BYTE> jobBuffer(jobBytes);
            if (EnumJobsW(printer, 0, 0xFFFFFFFF, 1, jobBuffer.data(), jobBytes, &jobBytes, &jobCount)) {
                auto jobs = reinterpret_cast<JOB_INFO_1W*>(jobBuffer.data());
                for (DWORD j = 0; j < jobCount; ++j) {
                    Napi::Object item = Napi::Object::New(env);
                    item.Set("printerName", Narrow(printers[p].pPrinterName ? printers[p].pPrinterName : L""));
                    item.Set("jobId", jobs[j].JobId);
                    item.Set("userName", Narrow(jobs[j].pUserName ? jobs[j].pUserName : L""));
                    item.Set("document", Narrow(jobs[j].pDocument ? jobs[j].pDocument : L""));
                    item.Set("dataType", Narrow(jobs[j].pDatatype ? jobs[j].pDatatype : L""));
                    item.Set("status", jobs[j].Status);
                    item.Set("totalPages", jobs[j].TotalPages);
                    item.Set("pagesPrinted", jobs[j].PagesPrinted);
                    output.Set(outIndex++, item);
                }
            }
        }
        ClosePrinter(printer);
    }
    return output;
}

static Napi::Value CancelPrintJob(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() < 2 || !info[0].IsString() || !info[1].IsNumber()) return Napi::Boolean::New(env, false);
    std::wstring printerName = Wide(info[0]);
    HANDLE printer = nullptr;
    if (!OpenPrinterW(printerName.data(), &printer, nullptr)) return Napi::Boolean::New(env, false);
    BOOL result = SetJobW(printer, info[1].As<Napi::Number>().Uint32Value(), 0, nullptr, JOB_CONTROL_DELETE);
    ClosePrinter(printer);
    return Napi::Boolean::New(env, result != FALSE);
}

static Napi::Value GetForegroundProcessId(const Napi::CallbackInfo& info) {
    DWORD processId = 0;
    HWND window = GetForegroundWindow();
    if (window) GetWindowThreadProcessId(window, &processId);
    return Napi::Number::New(info.Env(), processId);
}

Napi::Object InitEndpointControlAddon(Napi::Env env, Napi::Object exports) {
    exports.Set("enumerateUsbStorageDevices", Napi::Function::New(env, EnumerateUsbStorageDevices));
    exports.Set("setUsbDeviceEnabled", Napi::Function::New(env, SetUsbDeviceEnabled));
    exports.Set("getClipboardSnapshot", Napi::Function::New(env, GetClipboardSnapshot));
    exports.Set("clearClipboardIfCurrent", Napi::Function::New(env, ClearClipboardIfCurrent));
    exports.Set("enumeratePrintJobs", Napi::Function::New(env, EnumeratePrintJobs));
    exports.Set("cancelPrintJob", Napi::Function::New(env, CancelPrintJob));
    exports.Set("getForegroundProcessId", Napi::Function::New(env, GetForegroundProcessId));
    return exports;
}
