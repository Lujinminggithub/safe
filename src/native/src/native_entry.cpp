/*
 * native_entry.cpp - N-API Module Entry Point
 * Exports all sub-modules to Node.js
 */

#include <napi.h>
#include <windows.h>
#include <wtsapi32.h>
#include <vector>
#include <string>

#include "broker/client_autostart.h"
#include "broker/cleanup_roots.h"
#include "broker/device_identity.h"
#include "broker/management_transport.h"
#include "im_text/im_shared_cache.h"

static Napi::Value DebugLog(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() < 2 || !info[0].IsString() || !info[1].IsString()) {
        return env.Undefined();
    }
    std::u16string moduleName = info[0].As<Napi::String>().Utf16Value();
    std::u16string message = info[1].As<Napi::String>().Utf16Value();
    std::wstring output = L"[PS][";
    output.append(moduleName.begin(), moduleName.end());
    output.append(L"] ");
    output.append(message.begin(), message.end());
    output.push_back(L'\n');
    OutputDebugStringW(output.c_str());
    return env.Undefined();
}

static std::wstring WideString(const Napi::Value& value) {
    const std::u16string text = value.As<Napi::String>().Utf16Value();
    return std::wstring(text.begin(), text.end());
}

static Napi::String NativeUtf16String(Napi::Env env, const std::wstring& value) {
    return Napi::String::New(env, std::u16string(value.begin(), value.end()));
}

static Napi::Value RegisterClientAutostartBinding(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() < 1 || !info[0].IsObject()) {
        Napi::TypeError::New(env, "CLIENT_AUTOSTART_SPEC_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    Napi::Object input = info[0].As<Napi::Object>();
    if (!input.Get("executablePath").IsString() || !input.Get("arguments").IsString()) {
        Napi::TypeError::New(env, "CLIENT_AUTOSTART_SPEC_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    std::wstring userSid;
    DWORD status = ResolveActiveConsoleUserSid(userSid);
    if (status == ERROR_SUCCESS) {
        status = RegisterClientAutostart({
            L"PersonalSafer Client",
            WideString(input.Get("executablePath")),
            WideString(input.Get("arguments")),
            userSid,
        });
    }
    Napi::Object result = Napi::Object::New(env);
    result.Set("success", Napi::Boolean::New(env, status == ERROR_SUCCESS));
    result.Set("win32Error", Napi::Number::New(env, status));
    return result;
}

static Napi::Value RemoveClientAutostartBinding(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    const DWORD status = RemoveClientAutostart(L"PersonalSafer Client");
    Napi::Object result = Napi::Object::New(env);
    result.Set("success", Napi::Boolean::New(env, status == ERROR_SUCCESS));
    result.Set("win32Error", Napi::Number::New(env, status));
    return result;
}

static Napi::Value ActiveClientSessionBinding(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    std::wstring userSid;
    const DWORD status = ResolveActiveConsoleUserSid(userSid);
    Napi::Object result = Napi::Object::New(env);
    result.Set("success", Napi::Boolean::New(env, status == ERROR_SUCCESS));
    result.Set("win32Error", Napi::Number::New(env, status));
    if (status == ERROR_SUCCESS) {
        result.Set("sessionId", Napi::Number::New(env, WTSGetActiveConsoleSessionId()));
        result.Set("userSid", NativeUtf16String(env, userSid));
    }
    return result;
}

static Napi::Value LaunchClientSessionBinding(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() != 1 || !info[0].IsObject()) {
        Napi::TypeError::New(env, "CLIENT_SESSION_LAUNCH_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    Napi::Object input = info[0].As<Napi::Object>();
    if (!input.Get("executablePath").IsString() || !input.Get("arguments").IsString() ||
        !input.Get("checkExisting").IsBoolean()) {
        Napi::TypeError::New(env, "CLIENT_SESSION_LAUNCH_INVALID").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    DWORD processId = 0;
    const DWORD requestedSession = input.Has("sessionId") && input.Get("sessionId").IsNumber()
        ? input.Get("sessionId").As<Napi::Number>().Uint32Value() : 0xffffffff;
    const DWORD status = LaunchClientInActiveSession(WideString(input.Get("executablePath")),
        WideString(input.Get("arguments")), input.Get("checkExisting").As<Napi::Boolean>().Value(), &processId, requestedSession);
    Napi::Object result = Napi::Object::New(env);
    result.Set("success", Napi::Boolean::New(env, status == ERROR_SUCCESS || status == ERROR_ALREADY_EXISTS));
    result.Set("win32Error", Napi::Number::New(env, status));
    result.Set("processId", Napi::Number::New(env, processId));
    return result;
}

static Napi::Value InteractiveSessionsBinding(const Napi::CallbackInfo& info) {
    std::vector<InteractiveSession> sessions;
    if (EnumerateInteractiveSessions(sessions) != ERROR_SUCCESS) {
        Napi::Error::New(info.Env(), "INTERACTIVE_SESSIONS_UNAVAILABLE").ThrowAsJavaScriptException(); return info.Env().Undefined();
    }
    auto result = Napi::Array::New(info.Env(), sessions.size());
    for (uint32_t index = 0; index < sessions.size(); ++index) {
        auto item = Napi::Object::New(info.Env()); item.Set("sessionId", sessions[index].sessionId);
        item.Set("userSid", NativeUtf16String(info.Env(), sessions[index].userSid)); result.Set(index, item);
    }
    return result;
}

static Napi::Value StopVerifiedSessionBinding(const Napi::CallbackInfo& info) {
    auto env = info.Env();
    if (info.Length() != 1 || !info[0].IsObject()) return Napi::Boolean::New(env, false);
    auto input = info[0].As<Napi::Object>();
    if (!input.Get("processId").IsNumber() || !input.Get("processCreateTimeMs").IsNumber() ||
        !input.Get("sessionId").IsNumber() || !input.Get("executablePath").IsString()) return Napi::Boolean::New(env, false);
    const DWORD status = StopVerifiedSessionProcess(input.Get("processId").As<Napi::Number>().Uint32Value(),
        static_cast<ULONGLONG>(input.Get("processCreateTimeMs").As<Napi::Number>().DoubleValue()),
        input.Get("sessionId").As<Napi::Number>().Uint32Value(), WideString(input.Get("executablePath")));
    auto result = Napi::Object::New(env); result.Set("success", status == ERROR_SUCCESS); result.Set("win32Error", status); return result;
}

static Napi::Value ResolveActiveUserRootsBinding(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    CleanupRoots roots;
    const DWORD status = ResolveActiveUserCleanupRoots(roots);
    if (status != ERROR_SUCCESS) {
        Napi::Error::New(env, "CLEANUP_ACTIVE_USER_ROOTS_UNAVAILABLE").ThrowAsJavaScriptException();
        return env.Undefined();
    }
    Napi::Object result = Napi::Object::New(env);
    result.Set("localAppData", NativeUtf16String(env, roots.localAppData));
    result.Set("roamingAppData", NativeUtf16String(env, roots.roamingAppData));
    result.Set("windowsDirectory", NativeUtf16String(env, roots.windowsDirectory));
    return result;
}

// Forward declarations for monitor sub-module initializers.
// "monitor" is a flat namespace: each of these adds its own methods
// (getCpuUsage/getMemoryInfo/...) directly onto the shared exports object.
Napi::Object InitCpuAddon(Napi::Env env, Napi::Object exports);
Napi::Object InitMemoryAddon(Napi::Env env, Napi::Object exports);
Napi::Object InitDiskAddon(Napi::Env env, Napi::Object exports);
Napi::Object InitNetworkAddon(Napi::Env env, Napi::Object exports);
Napi::Object InitRegistryAddon(Napi::Env env, Napi::Object exports);

// Forward declarations for DLP sub-module initializers.
// "dlp" is a nested namespace: each sub-module gets its own child object
// (dlp.kernel_comm, dlp.driver_loader, ...) matching the Electron-side
// addon.dlp.<name> access pattern in main/ipc/handler_registry.ts.
Napi::Object InitKernelCommAddon(Napi::Env env, Napi::Object exports);
Napi::Object InitDriverLoaderAddon(Napi::Env env, Napi::Object exports);
Napi::Object InitFileFilterHandlerAddon(Napi::Env env, Napi::Object exports);
Napi::Object InitNetFilterHandlerAddon(Napi::Env env, Napi::Object exports);
Napi::Object InitPolicyManagerAddon(Napi::Env env, Napi::Object exports);
Napi::Object InitIdentityResolverAddon(Napi::Env env, Napi::Object exports);
Napi::Object InitEndpointControlAddon(Napi::Env env, Napi::Object exports);
Napi::Object InitEdrProcessSensorAddon(Napi::Env env, Napi::Object exports);
Napi::Object InitEdrEventReaderAddon(Napi::Env env, Napi::Object exports);
Napi::Object InitEdrLocalSensorAddon(Napi::Env env, Napi::Object exports);
Napi::Object InitEdrResponseExecutorAddon(Napi::Env env, Napi::Object exports);
Napi::Object InitEdrResponseChannelAddon(Napi::Env env, Napi::Object exports);
Napi::Object InitEdrMalwareEngineAddon(Napi::Env env, Napi::Object exports);
Napi::Object InitEdrUsnJournalAddon(Napi::Env env, Napi::Object exports);

// Forward declarations for audit sub-module initializers.
// "audit" is also a nested namespace (audit.file_audit, audit.net_audit).
Napi::Object InitFileAuditAddon(Napi::Env env, Napi::Object exports);
Napi::Object InitNetAuditAddon(Napi::Env env, Napi::Object exports);

/*
 * InitMonitorAddon
 *
 * Merges all monitor sub-modules into a single flat "monitor" object.
 */
Napi::Object InitMonitorAddon(Napi::Env env, Napi::Object exports) {
    InitCpuAddon(env, exports);
    InitMemoryAddon(env, exports);
    InitDiskAddon(env, exports);
    InitNetworkAddon(env, exports);
    InitRegistryAddon(env, exports);
    return exports;
}

/*
 * InitDlpAddon
 *
 * Builds the "dlp" object with one child object per sub-module.
 */
Napi::Object InitDlpAddon(Napi::Env env, Napi::Object exports) {
    Napi::Object kernelComm = Napi::Object::New(env);
    InitKernelCommAddon(env, kernelComm);
    exports.Set("kernel_comm", kernelComm);

    Napi::Object driverLoader = Napi::Object::New(env);
    InitDriverLoaderAddon(env, driverLoader);
    exports.Set("driver_loader", driverLoader);

    Napi::Object fileFilterHandler = Napi::Object::New(env);
    InitFileFilterHandlerAddon(env, fileFilterHandler);
    exports.Set("file_filter_handler", fileFilterHandler);

    Napi::Object netFilterHandler = Napi::Object::New(env);
    InitNetFilterHandlerAddon(env, netFilterHandler);
    exports.Set("net_filter_handler", netFilterHandler);

    Napi::Object policyManager = Napi::Object::New(env);
    InitPolicyManagerAddon(env, policyManager);
    exports.Set("policy_manager", policyManager);

    Napi::Object identityResolver = Napi::Object::New(env);
    InitIdentityResolverAddon(env, identityResolver);
    exports.Set("identity_resolver", identityResolver);

    Napi::Object endpointControl = Napi::Object::New(env);
    InitEndpointControlAddon(env, endpointControl);
    exports.Set("endpoint_control", endpointControl);

    return exports;
}

/*
 * InitAuditAddon
 *
 * Builds the "audit" object with one child object per sub-module.
 */
Napi::Object InitAuditAddon(Napi::Env env, Napi::Object exports) {
    Napi::Object fileAudit = Napi::Object::New(env);
    InitFileAuditAddon(env, fileAudit);
    exports.Set("file_audit", fileAudit);

    Napi::Object netAudit = Napi::Object::New(env);
    InitNetAuditAddon(env, netAudit);
    exports.Set("net_audit", netAudit);

    return exports;
}

Napi::Object InitEdrAddon(Napi::Env env, Napi::Object exports) {
    Napi::Object processSensor = Napi::Object::New(env);
    InitEdrProcessSensorAddon(env, processSensor);
    exports.Set("process_sensor", processSensor);

    Napi::Object eventReader = Napi::Object::New(env);
    InitEdrEventReaderAddon(env, eventReader);
    exports.Set("event_reader", eventReader);
    Napi::Object localSensor = Napi::Object::New(env);
    InitEdrLocalSensorAddon(env, localSensor);
    exports.Set("local_sensor", localSensor);
    Napi::Object responseExecutor = Napi::Object::New(env);
    InitEdrResponseExecutorAddon(env, responseExecutor);
    exports.Set("response_executor", responseExecutor);
    Napi::Object responseChannel = Napi::Object::New(env);
    InitEdrResponseChannelAddon(env, responseChannel);
    exports.Set("response_channel", responseChannel);
    Napi::Object malwareEngine = Napi::Object::New(env);
    InitEdrMalwareEngineAddon(env, malwareEngine);
    exports.Set("malware_engine", malwareEngine);
    Napi::Object usnJournal = Napi::Object::New(env);
    InitEdrUsnJournalAddon(env, usnJournal);
    exports.Set("usn_journal", usnJournal);
    return exports;
}

// Addon registry
struct AddonRegistry {
    const char* name;
    Napi::Object (*init)(Napi::Env, Napi::Object);
};

static const std::vector<AddonRegistry> addons = {
    {"monitor", InitMonitorAddon},
    {"dlp", InitDlpAddon},
    {"edr", InitEdrAddon},
    {"audit", InitAuditAddon}
};

/*
 * Init - N-API module entry point
 * Initializes all sub-modules and exports them
 */
Napi::Object Init(Napi::Env env, Napi::Object exports) {
    for (const auto& addon : addons) {
        Napi::Object addonExports = addon.init(env, Napi::Object::New(env));
        exports.Set(addon.name, addonExports);
    }
    exports.Set("debugLog", Napi::Function::New(env, DebugLog));
    Napi::Object clientAutostart = Napi::Object::New(env);
    clientAutostart.Set("register", Napi::Function::New(env, RegisterClientAutostartBinding));
    clientAutostart.Set("remove", Napi::Function::New(env, RemoveClientAutostartBinding));
    clientAutostart.Set("activeSession", Napi::Function::New(env, ActiveClientSessionBinding));
    clientAutostart.Set("launch", Napi::Function::New(env, LaunchClientSessionBinding));
    clientAutostart.Set("sessions", Napi::Function::New(env, InteractiveSessionsBinding));
    clientAutostart.Set("stopVerified", Napi::Function::New(env, StopVerifiedSessionBinding));
    exports.Set("client_autostart", clientAutostart);
    Napi::Object diskCleanup = Napi::Object::New(env);
    diskCleanup.Set("resolveActiveUserRoots", Napi::Function::New(env, ResolveActiveUserRootsBinding));
    exports.Set("disk_cleanup", diskCleanup);
    Napi::Object deviceIdentity = Napi::Object::New(env);
    InitDeviceIdentityAddon(env, deviceIdentity);
    exports.Set("device_identity", deviceIdentity);
    Napi::Object managementTransport = Napi::Object::New(env);
    InitManagementTransportAddon(env, managementTransport);
    exports.Set("management_transport", managementTransport);
    Napi::Object imText = Napi::Object::New(env);
    InitImTextAddon(env, imText);
    exports.Set("im_text", imText);

    return exports;
}

// Register the module
NODE_API_MODULE(personal_safer, Init)
