/*
 * policy_manager.cpp - policy IOCTL bridge
 */

#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include "policy_manager.h"
#include "ps_shared.h"
#include <cwchar>
#include <string>
#include <algorithm>

static ULONG
FillIpPrefixArray(const Napi::Array& values, PS_IP_PREFIX* output)
{
    ULONG count = 0;
    for (uint32_t i = 0; i < values.Length() && count < PS_MAX_BLOCK_IP_PREFIX; ++i) {
        if (!values.Get(i).IsString()) continue;
        std::u16string raw16 = values.Get(i).As<Napi::String>().Utf16Value();
        std::wstring raw(raw16.begin(), raw16.end());
        const size_t slash = raw.find(L'/');
        std::wstring address = slash == std::wstring::npos ? raw : raw.substr(0, slash);
        PS_IP_PREFIX prefix{};
        if (InetPtonW(AF_INET, address.c_str(), prefix.Address) == 1) {
            prefix.AddressFamily = 4;
            prefix.PrefixLength = static_cast<UCHAR>(slash == std::wstring::npos ? 32 : _wtoi(raw.c_str() + slash + 1));
            if (prefix.PrefixLength > 32) continue;
        } else if (InetPtonW(AF_INET6, address.c_str(), prefix.Address) == 1) {
            prefix.AddressFamily = 6;
            prefix.PrefixLength = static_cast<UCHAR>(slash == std::wstring::npos ? 128 : _wtoi(raw.c_str() + slash + 1));
            if (prefix.PrefixLength > 128) continue;
        } else {
            continue;
        }
        output[count++] = prefix;
    }
    return count;
}

static Napi::Array
IpPrefixArrayToJs(Napi::Env env, const PS_POLICY_DATA* policy)
{
    Napi::Array output = Napi::Array::New(env);
    const ULONG count = std::min(policy->BlockedIpPrefixCount, (ULONG)PS_MAX_BLOCK_IP_PREFIX);
    uint32_t next = 0;
    for (ULONG i = 0; i < count; ++i) {
        const PS_IP_PREFIX& prefix = policy->BlockedIpPrefixes[i];
        wchar_t address[INET6_ADDRSTRLEN]{};
        const INT family = prefix.AddressFamily == 4 ? AF_INET : prefix.AddressFamily == 6 ? AF_INET6 : 0;
        if (family == 0 || InetNtopW(family, prefix.Address, address, ARRAYSIZE(address)) == nullptr) continue;
        std::wstring value(address);
        value += L"/" + std::to_wstring(prefix.PrefixLength);
        output.Set(next++, Napi::String::New(env, reinterpret_cast<const char16_t*>(value.data()), value.size()));
    }
    return output;
}

static ULONG
PolicyActionValue(
    const Napi::Object& object,
    const char* name,
    ULONG defaultValue
    )
{
    if (!object.Has(name)) return defaultValue;
    Napi::Value value = object.Get(name);
    if (value.IsNumber()) return value.As<Napi::Number>().Uint32Value();
    if (!value.IsString()) return defaultValue;
    std::string action = value.As<Napi::String>().Utf8Value();
    if (action == "none" || action == "allow") return 0;
    if (action == "log" || action == "audit") return 1;
    if (action == "block") return 2;
    if (action == "quarantine" || action == "redirect") return 3;
    return defaultValue;
}

static const char*
FileActionName(ULONG action)
{
    switch (action) {
        case 0: return "none";
        case 2: return "block";
        case 3: return "quarantine";
        case 1:
        default: return "log";
    }
}

static const char*
NetActionName(ULONG action)
{
    switch (action) {
        case 0: return "none";
        case 2: return "block";
        case 3: return "redirect";
        case 1:
        default: return "log";
    }
}

static const wchar_t* kDevicePath = L"\\\\.\\PersonalSafer";

static ULONG
FillWStringArray(
    const Napi::Array& arr,
    WCHAR* base,
    ULONG maxRows,
    ULONG cellLen
    )
{
    ULONG n = 0;

    for (uint32_t i = 0; i < arr.Length() && n < maxRows; i++) {
        Napi::Value v = arr.Get(i);
        if (!v.IsString()) {
            continue;
        }

        std::u16string s = v.As<Napi::String>().Utf16Value();
        WCHAR* row = base + (SIZE_T)n * cellLen;
        SIZE_T copy = s.size() < (SIZE_T)(cellLen - 1) ? s.size() : (SIZE_T)(cellLen - 1);

        for (SIZE_T k = 0; k < copy; k++) {
            row[k] = (WCHAR)towlower((wint_t)s[k]);
        }
        row[copy] = L'\0';
        n++;
    }

    return n;
}

static ULONG
FillKernelPathArray(
    const Napi::Array& arr,
    WCHAR* base,
    ULONG maxRows,
    ULONG cellLen
    )
{
    ULONG n = 0;
    for (uint32_t i = 0; i < arr.Length() && n < maxRows; ++i) {
        Napi::Value value = arr.Get(i);
        if (!value.IsString()) continue;
        std::u16string input = value.As<Napi::String>().Utf16Value();
        std::wstring path(reinterpret_cast<const wchar_t*>(input.data()), input.size());
        if (path.size() >= 3 && path[1] == L':' && (path[2] == L'\\' || path[2] == L'/')) {
            WCHAR drive[3] = { (WCHAR)towupper(path[0]), L':', L'\0' };
            WCHAR device[512] = {};
            if (QueryDosDeviceW(drive, device, ARRAYSIZE(device)) != 0) {
                path = std::wstring(device) + path.substr(2);
            }
        }
        WCHAR* row = base + (SIZE_T)n * cellLen;
        SIZE_T copy = std::min(path.size(), (SIZE_T)(cellLen - 1));
        for (SIZE_T k = 0; k < copy; ++k) row[k] = (WCHAR)towlower(path[k]);
        row[copy] = L'\0';
        if (copy > 0) ++n;
    }
    return n;
}

static void
AppendWStringArray(
    Napi::Env env,
    Napi::Array& target,
    const WCHAR* base,
    ULONG count,
    ULONG maxRows,
    ULONG cellLen
    )
{
    ULONG safeCount = count < maxRows ? count : maxRows;

    for (ULONG i = 0; i < safeCount; i++) {
        const WCHAR* row = base + (SIZE_T)i * cellLen;
        size_t rowLen = wcsnlen(row, cellLen);
        if (rowLen == 0) {
            continue;
        }

        target.Set(
            target.Length(),
            Napi::String::New(env, reinterpret_cast<const char16_t*>(row), rowLen));
    }
}

static HANDLE
OpenPolicyDevice(DWORD desiredAccess)
{
    return CreateFileW(
        kDevicePath,
        desiredAccess,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_EXISTING,
        0,
        NULL);
}

Napi::Value
GetPolicy(const Napi::CallbackInfo& info)
{
    Napi::Env env = info.Env();
    POLICY_COMMAND cmd;
    DWORD bytesReturned = 0;
    HANDLE h;
    BOOL ok;
    Napi::Object policy;
    Napi::Array blockedExtensions;
    Napi::Array processBlacklist;
    Napi::Array processWhitelist;
    Napi::Array blockedPorts;
    Napi::Array blockedDomains;
    Napi::Array blockedUrls;
    Napi::Array blockedFtpCommands;
    Napi::Array blockedFtpPaths;
    Napi::Array blockedFtpContentPatterns;
    Napi::Array blockedHttpHeaders;
    Napi::Array blockedHttpTrailers;
    Napi::Array blockedHttpBodyPatterns;
    Napi::Array blockedJsonKeys;
    Napi::Array blockedJsonPaths;
    Napi::Array blockedJsonValues;
    Napi::Array imProcesses;
    Napi::Array cloudProcesses;
    Napi::Array syncDirectories;
    Napi::Array blockedIpPrefixes;

    ZeroMemory(&cmd, sizeof(cmd));
    cmd.Magic = PS_POLICY_PROTOCOL_MAGIC;
    cmd.ProtocolMajor = PS_POLICY_PROTOCOL_MAJOR;
    cmd.ProtocolMinor = PS_POLICY_PROTOCOL_MINOR;
    cmd.CommandId = CMD_GET_POLICY;

    h = OpenPolicyDevice(GENERIC_READ);
    if (h == INVALID_HANDLE_VALUE) {
        return env.Null();
    }

    ok = DeviceIoControl(
        h,
        IOCTL_PS_GET_POLICY,
        NULL,
        0,
        &cmd,
        sizeof(cmd),
        &bytesReturned,
        NULL);
    CloseHandle(h);

    if (!ok || bytesReturned < sizeof(POLICY_COMMAND) ||
        cmd.Magic != PS_POLICY_PROTOCOL_MAGIC ||
        cmd.ProtocolMajor != PS_POLICY_PROTOCOL_MAJOR ||
        cmd.ProtocolMinor > PS_POLICY_PROTOCOL_MINOR ||
        cmd.PolicyGeneration == 0 ||
        cmd.PolicySize < sizeof(PS_POLICY_DATA)) {
        return env.Null();
    }

    const PS_POLICY_DATA* pol = reinterpret_cast<const PS_POLICY_DATA*>(cmd.PolicyData);
    policy = Napi::Object::New(env);
    blockedExtensions = Napi::Array::New(env);
    processBlacklist = Napi::Array::New(env);
    processWhitelist = Napi::Array::New(env);
    blockedPorts = Napi::Array::New(env);
    blockedDomains = Napi::Array::New(env);
    blockedUrls = Napi::Array::New(env);
    blockedFtpCommands = Napi::Array::New(env);
    blockedFtpPaths = Napi::Array::New(env);
    blockedFtpContentPatterns = Napi::Array::New(env);
    blockedHttpHeaders = Napi::Array::New(env);
    blockedHttpTrailers = Napi::Array::New(env);
    blockedHttpBodyPatterns = Napi::Array::New(env);
    blockedJsonKeys = Napi::Array::New(env);
    blockedJsonPaths = Napi::Array::New(env);
    blockedJsonValues = Napi::Array::New(env);
    imProcesses = Napi::Array::New(env);
    cloudProcesses = Napi::Array::New(env);
    syncDirectories = Napi::Array::New(env);
    blockedIpPrefixes = IpPrefixArrayToJs(env, pol);

    policy.Set("fileFilterEnabled", Napi::Boolean::New(env, pol->FileFilterEnabled != 0));
    policy.Set("networkFilterEnabled", Napi::Boolean::New(env, pol->NetworkFilterEnabled != 0));
    policy.Set("auditEnabled", Napi::Boolean::New(env, pol->AuditEnabled != 0));
    policy.Set("policyGeneration", Napi::Number::New(env, pol->PolicyGeneration));
    Napi::Object edrRuleActions = Napi::Object::New(env);
    edrRuleActions.Set("memoryInjection", FileActionName(pol->EdrMemoryInjectionAction));
    edrRuleActions.Set("credentialProcess", FileActionName(pol->EdrCredentialProcessAction));
    edrRuleActions.Set("credentialStore", FileActionName(pol->EdrCredentialStoreAction));
    edrRuleActions.Set("persistenceService", FileActionName(pol->EdrPersistenceServiceAction));
    edrRuleActions.Set("persistenceLogon", FileActionName(pol->EdrPersistenceLogonAction));
    edrRuleActions.Set("persistenceHijack", FileActionName(pol->EdrPersistenceHijackAction));
    edrRuleActions.Set("tamper", FileActionName(pol->EdrTamperAction));
    edrRuleActions.Set("driverLoad", FileActionName(pol->EdrDriverLoadAction));
    edrRuleActions.Set("recoveryInhibition", FileActionName(pol->EdrRecoveryInhibitionAction));
    policy.Set("edrRuleActions", edrRuleActions);
    Napi::Object contentInspection = Napi::Object::New(env);
    Napi::Object failureModes = Napi::Object::New(env);
    contentInspection.Set("enabled", Napi::Boolean::New(env, pol->ContentInspectionEnabled != 0));
    contentInspection.Set("brokerTimeoutSeconds", Napi::Number::New(env, pol->ContentBrokerTimeoutSeconds));
    contentInspection.Set("timeoutMs", Napi::Number::New(env, pol->ContentScanTimeoutMs));
    failureModes.Set("local", FileActionName(pol->ContentFailureLocalAction));
    failureModes.Set("vmware", FileActionName(pol->ContentFailureVmwareAction));
    failureModes.Set("networkShare", FileActionName(pol->ContentFailureNetworkShareAction));
    failureModes.Set("removable", FileActionName(pol->ContentFailureRemovableAction));
    failureModes.Set("im", FileActionName(pol->ContentFailureImAction));
    failureModes.Set("cloudDrive", FileActionName(pol->ContentFailureCloudDriveAction));
    contentInspection.Set("failureModeByChannel", failureModes);
    policy.Set("fileContentInspection", contentInspection);
    Napi::Object endpointControls = Napi::Object::New(env);
    Napi::Object registryControl = Napi::Object::New(env);
    Napi::Array registryTargets = Napi::Array::New(env);
    registryControl.Set("enabled", Napi::Boolean::New(env, pol->RegistryControlEnabled != 0));
    for (ULONG i = 0; i < std::min(pol->RegistryTargetCount, (ULONG)PS_MAX_REGISTRY_TARGET); ++i) {
        Napi::Object target = Napi::Object::New(env);
        size_t pathLength = wcsnlen(pol->RegistryPaths[i], PS_REGISTRY_PATH_LEN);
        size_t valueLength = wcsnlen(pol->RegistryValueNames[i], PS_REGISTRY_VALUE_LEN);
        target.Set("path", Napi::String::New(env, reinterpret_cast<const char16_t*>(pol->RegistryPaths[i]), pathLength));
        target.Set("valueName", Napi::String::New(env, reinterpret_cast<const char16_t*>(pol->RegistryValueNames[i]), valueLength));
        target.Set("action", pol->RegistryActions[i] == 2 ? "block" : "audit");
        registryTargets.Set(i, target);
    }
    registryControl.Set("targets", registryTargets);
    endpointControls.Set("registry", registryControl);
    policy.Set("endpointControls", endpointControls);
    Napi::Object applicationControl = Napi::Object::New(env);
    applicationControl.Set("enabled", Napi::Boolean::New(env, pol->ApplicationControlEnabled != 0));
    applicationControl.Set("imNetworkFallbackBlock", Napi::Boolean::New(env, pol->ImNetworkFallbackBlock != 0));
    applicationControl.Set("cloudNetworkFallbackBlock", Napi::Boolean::New(env, pol->CloudNetworkFallbackBlock != 0));
    AppendWStringArray(env, imProcesses, &pol->ImProcesses[0][0], pol->ImProcessCount,
        PS_MAX_IM_PROCESS, PS_PROC_LEN);
    AppendWStringArray(env, cloudProcesses, &pol->CloudProcesses[0][0], pol->CloudProcessCount,
        PS_MAX_CLOUD_PROCESS, PS_PROC_LEN);
    AppendWStringArray(env, syncDirectories, &pol->SyncDirectories[0][0], pol->SyncDirectoryCount,
        PS_MAX_SYNC_DIRECTORY, PS_SYNC_DIRECTORY_LEN);
    applicationControl.Set("imProcessNames", imProcesses);
    applicationControl.Set("cloudProcessNames", cloudProcesses);
    applicationControl.Set("syncDirectories", syncDirectories);
    policy.Set("applicationControl", applicationControl);
    Napi::Object webProtection = Napi::Object::New(env);
    webProtection.Set("enabled", Napi::Boolean::New(env, pol->NetworkFilterEnabled != 0));
    webProtection.Set("blockedIpPrefixes", blockedIpPrefixes);
    webProtection.Set("quicMode", pol->QuicFallbackBlock ? "block_when_inspection_required" : "allow");
    policy.Set("webProtection", webProtection);
    Napi::Object fileActions = Napi::Object::New(env);
    fileActions.Set("create", FileActionName(pol->FileCreateAction));
    fileActions.Set("write", FileActionName(pol->FileWriteAction));
    fileActions.Set("read", FileActionName(pol->FileReadAction));
    fileActions.Set("delete", FileActionName(pol->FileDeleteAction));
    fileActions.Set("rename", FileActionName(pol->FileRenameAction));
    fileActions.Set("vmwareInbound", FileActionName(pol->VmwareInboundAction));
    Napi::Object networkActions = Napi::Object::New(env);
    networkActions.Set("http", NetActionName(pol->NetHttpAction));
    networkActions.Set("https", NetActionName(pol->NetHttpsAction));
    networkActions.Set("ftp", NetActionName(pol->NetFtpAction));
    policy.Set("fileActions", fileActions);
    policy.Set("networkActions", networkActions);

    AppendWStringArray(
        env,
        blockedExtensions,
        &pol->BlockedExtensions[0][0],
        pol->BlockedExtCount,
        PS_MAX_BLOCK_EXT,
        PS_EXT_LEN);
    AppendWStringArray(
        env,
        processBlacklist,
        &pol->BlockedProcesses[0][0],
        pol->BlockedProcCount,
        PS_MAX_BLOCK_PROC,
        PS_PROC_LEN);
    AppendWStringArray(
        env,
        processWhitelist,
        &pol->AllowedProcesses[0][0],
        pol->AllowedProcCount,
        PS_MAX_ALLOW_PROC,
        PS_PROC_LEN);
    AppendWStringArray(
        env,
        blockedDomains,
        &pol->BlockedDomains[0][0],
        pol->BlockedDomainCount,
        PS_MAX_BLOCK_DOMAIN,
        PS_DOMAIN_LEN);
    AppendWStringArray(
        env,
        blockedUrls,
        &pol->BlockedUrls[0][0],
        pol->BlockedUrlCount,
        PS_MAX_BLOCK_URL,
        PS_URL_LEN);
    AppendWStringArray(
        env,
        blockedFtpCommands,
        &pol->BlockedFtpCommands[0][0],
        pol->BlockedFtpCommandCount,
        PS_MAX_BLOCK_FTP_CMD,
        PS_FTP_CMD_LEN);
    AppendWStringArray(
        env,
        blockedFtpPaths,
        &pol->BlockedFtpPaths[0][0],
        pol->BlockedFtpPathCount,
        PS_MAX_BLOCK_FTP_PATH,
        PS_FTP_PATH_LEN);
    AppendWStringArray(
        env,
        blockedFtpContentPatterns,
        &pol->BlockedFtpContentPatterns[0][0],
        pol->BlockedFtpContentPatternCount,
        PS_MAX_BLOCK_FTP_CONTENT,
        PS_FTP_CONTENT_LEN);
    AppendWStringArray(
        env,
        blockedHttpHeaders,
        &pol->BlockedHttpHeaders[0][0],
        pol->BlockedHttpHeaderCount,
        PS_MAX_BLOCK_HTTP_HEADER,
        PS_HTTP_HEADER_LEN);
    AppendWStringArray(
        env,
        blockedHttpTrailers,
        &pol->BlockedHttpTrailers[0][0],
        pol->BlockedHttpTrailerCount,
        PS_MAX_BLOCK_HTTP_TRAILER,
        PS_HTTP_HEADER_LEN);
    AppendWStringArray(
        env,
        blockedHttpBodyPatterns,
        &pol->BlockedHttpBodyPatterns[0][0],
        pol->BlockedHttpBodyPatternCount,
        PS_MAX_BLOCK_HTTP_BODY,
        PS_HTTP_BODY_LEN);
    AppendWStringArray(
        env,
        blockedJsonKeys,
        &pol->BlockedJsonKeys[0][0],
        pol->BlockedJsonKeyCount,
        PS_MAX_BLOCK_JSON_KEY,
        PS_JSON_KEY_LEN);
    AppendWStringArray(
        env,
        blockedJsonPaths,
        &pol->BlockedJsonPaths[0][0],
        pol->BlockedJsonPathCount,
        PS_MAX_BLOCK_JSON_PATH,
        PS_JSON_PATH_LEN);
    AppendWStringArray(
        env,
        blockedJsonValues,
        &pol->BlockedJsonValues[0][0],
        pol->BlockedJsonValueCount,
        PS_MAX_BLOCK_JSON_VALUE,
        PS_JSON_VALUE_LEN);

    for (ULONG i = 0; i < pol->BlockedPortCount && i < PS_MAX_BLOCK_PORT; i++) {
        blockedPorts.Set(blockedPorts.Length(), Napi::Number::New(env, pol->BlockedPorts[i]));
    }

    policy.Set("blockedExtensions", blockedExtensions);
    policy.Set("fileExtensions", blockedExtensions);
    policy.Set("processBlacklist", processBlacklist);
    policy.Set("processWhitelist", processWhitelist);
    policy.Set("blockedPorts", blockedPorts);
    policy.Set("blockedDomains", blockedDomains);
    policy.Set("blockedUrls", blockedUrls);
    policy.Set("blockedFtpCommands", blockedFtpCommands);
    policy.Set("blockedFtpPaths", blockedFtpPaths);
    policy.Set("blockedFtpContentPatterns", blockedFtpContentPatterns);
    policy.Set("blockedHttpHeaders", blockedHttpHeaders);
    policy.Set("blockedHttpTrailers", blockedHttpTrailers);
    policy.Set("blockedHttpBodyPatterns", blockedHttpBodyPatterns);
    policy.Set("blockedJsonKeys", blockedJsonKeys);
    policy.Set("blockedJsonPaths", blockedJsonPaths);
    policy.Set("blockedJsonValues", blockedJsonValues);

    return policy;
}

Napi::Value
SetPolicy(const Napi::CallbackInfo& info)
{
    Napi::Env env = info.Env();
    PS_POLICY_DATA pol;
    POLICY_COMMAND cmd;
    Napi::Object p;
    HANDLE h;
    DWORD ret = 0;

    if (info.Length() < 1 || !info[0].IsObject()) {
        return Napi::Boolean::New(env, false);
    }

    p = info[0].As<Napi::Object>();

    ZeroMemory(&pol, sizeof(pol));
    pol.PolicyGeneration = p.Has("policyGeneration")
        ? p.Get("policyGeneration").ToNumber().Uint32Value()
        : 1;
    if (pol.PolicyGeneration == 0) {
        return Napi::Boolean::New(env, false);
    }
    pol.FileFilterEnabled =
        (p.Has("fileFilterEnabled") && p.Get("fileFilterEnabled").ToBoolean().Value()) ? 1 : 0;
    pol.NetworkFilterEnabled =
        (p.Has("networkFilterEnabled") && p.Get("networkFilterEnabled").ToBoolean().Value()) ? 1 : 0;
    pol.AuditEnabled =
        (p.Has("auditEnabled") && p.Get("auditEnabled").ToBoolean().Value()) ? 1 : 0;
    pol.ContentBrokerTimeoutSeconds = 5;
    pol.ContentScanTimeoutMs = 30000;
    pol.ContentFailureLocalAction = 1;
    pol.ContentFailureVmwareAction = 1;
    pol.ContentFailureNetworkShareAction = 1;
    pol.ContentFailureRemovableAction = 1;
    pol.ContentFailureImAction = 2;
    pol.ContentFailureCloudDriveAction = 2;
    if (p.Has("edrRuleActions") && p.Get("edrRuleActions").IsObject()) {
        Napi::Object actions = p.Get("edrRuleActions").As<Napi::Object>();
        pol.EdrMemoryInjectionAction = PolicyActionValue(actions, "memoryInjection", 0);
        pol.EdrCredentialProcessAction = PolicyActionValue(actions, "credentialProcess", 0);
        pol.EdrCredentialStoreAction = PolicyActionValue(actions, "credentialStore", 0);
        pol.EdrPersistenceServiceAction = PolicyActionValue(actions, "persistenceService", 0);
        pol.EdrPersistenceLogonAction = PolicyActionValue(actions, "persistenceLogon", 0);
        pol.EdrPersistenceHijackAction = PolicyActionValue(actions, "persistenceHijack", 0);
        pol.EdrTamperAction = PolicyActionValue(actions, "tamper", 0);
        pol.EdrDriverLoadAction = PolicyActionValue(actions, "driverLoad", 0);
        pol.EdrRecoveryInhibitionAction = PolicyActionValue(actions, "recoveryInhibition", 0);
    }
    if (p.Has("fileContentInspection") && p.Get("fileContentInspection").IsObject()) {
        Napi::Object content = p.Get("fileContentInspection").As<Napi::Object>();
        pol.ContentInspectionEnabled = content.Has("enabled") && content.Get("enabled").ToBoolean().Value();
        if (content.Has("brokerTimeoutSeconds")) {
            pol.ContentBrokerTimeoutSeconds = content.Get("brokerTimeoutSeconds").ToNumber().Uint32Value();
        }
        if (content.Has("timeoutMs")) {
            pol.ContentScanTimeoutMs = content.Get("timeoutMs").ToNumber().Uint32Value();
        }
        if (content.Has("failureModeByChannel") && content.Get("failureModeByChannel").IsObject()) {
            Napi::Object modes = content.Get("failureModeByChannel").As<Napi::Object>();
            pol.ContentFailureLocalAction = PolicyActionValue(modes, "local", 1);
            pol.ContentFailureVmwareAction = PolicyActionValue(modes, "vmware", 1);
            pol.ContentFailureNetworkShareAction = PolicyActionValue(modes, "networkShare", 1);
            pol.ContentFailureRemovableAction = PolicyActionValue(modes, "removable", 1);
            pol.ContentFailureImAction = PolicyActionValue(modes, "im", 2);
            pol.ContentFailureCloudDriveAction = PolicyActionValue(modes, "cloudDrive", 2);
        }
    }
    if (p.Has("fileActions") && p.Get("fileActions").IsObject()) {
        Napi::Object actions = p.Get("fileActions").As<Napi::Object>();
        pol.FileCreateAction = PolicyActionValue(actions, "create", 1);
        pol.FileWriteAction = PolicyActionValue(actions, "write", 1);
        pol.FileReadAction = PolicyActionValue(actions, "read", 0);
        pol.FileDeleteAction = PolicyActionValue(actions, "delete", 1);
        pol.FileRenameAction = PolicyActionValue(actions, "rename", 1);
        pol.VmwareInboundAction = PolicyActionValue(actions, "vmwareInbound", 1);
    } else {
        pol.FileCreateAction = 1;
        pol.FileWriteAction = 1;
        pol.FileDeleteAction = 1;
        pol.FileRenameAction = 1;
        pol.VmwareInboundAction = 1;
    }
    if (p.Has("networkActions") && p.Get("networkActions").IsObject()) {
        Napi::Object actions = p.Get("networkActions").As<Napi::Object>();
        pol.NetHttpAction = PolicyActionValue(actions, "http", 1);
        pol.NetHttpsAction = PolicyActionValue(actions, "https", 1);
        pol.NetFtpAction = PolicyActionValue(actions, "ftp", 1);
    } else {
        pol.NetHttpAction = 1;
        pol.NetHttpsAction = 1;
        pol.NetFtpAction = 1;
    }
    if (p.Has("endpointControls") && p.Get("endpointControls").IsObject()) {
        Napi::Object endpoints = p.Get("endpointControls").As<Napi::Object>();
        if (endpoints.Has("registry") && endpoints.Get("registry").IsObject()) {
            Napi::Object registry = endpoints.Get("registry").As<Napi::Object>();
            pol.RegistryControlEnabled = registry.Has("enabled") && registry.Get("enabled").ToBoolean().Value();
            if (registry.Has("targets") && registry.Get("targets").IsArray()) {
                Napi::Array targets = registry.Get("targets").As<Napi::Array>();
                for (uint32_t i = 0; i < targets.Length() && pol.RegistryTargetCount < PS_MAX_REGISTRY_TARGET; ++i) {
                    Napi::Value value = targets.Get(i);
                    if (!value.IsObject()) continue;
                    Napi::Object target = value.As<Napi::Object>();
                    if (!target.Has("path") || !target.Get("path").IsString()) continue;
                    std::u16string path = target.Get("path").As<Napi::String>().Utf16Value();
                    std::u16string name = target.Has("valueName") && target.Get("valueName").IsString()
                        ? target.Get("valueName").As<Napi::String>().Utf16Value() : std::u16string();
                    ULONG row = pol.RegistryTargetCount++;
                    for (size_t j = 0; j < path.size() && j < PS_REGISTRY_PATH_LEN - 1; ++j) pol.RegistryPaths[row][j] = (WCHAR)towlower(path[j]);
                    for (size_t j = 0; j < name.size() && j < PS_REGISTRY_VALUE_LEN - 1; ++j) pol.RegistryValueNames[row][j] = (WCHAR)towlower(name[j]);
                    std::string action = target.Has("action") ? target.Get("action").ToString().Utf8Value() : "audit";
                    pol.RegistryActions[row] = action == "block" ? 2 : 1;
                }
            }
        }
    }
    if (p.Has("applicationControl") && p.Get("applicationControl").IsObject()) {
        Napi::Object control = p.Get("applicationControl").As<Napi::Object>();
        pol.ApplicationControlEnabled = control.Has("enabled") && control.Get("enabled").ToBoolean().Value();
        pol.ImNetworkFallbackBlock = control.Has("imNetworkFallbackBlock") &&
            control.Get("imNetworkFallbackBlock").ToBoolean().Value();
        pol.CloudNetworkFallbackBlock = control.Has("cloudNetworkFallbackBlock") &&
            control.Get("cloudNetworkFallbackBlock").ToBoolean().Value();
        if (control.Has("imProcessNames") && control.Get("imProcessNames").IsArray()) {
            pol.ImProcessCount = FillWStringArray(control.Get("imProcessNames").As<Napi::Array>(),
                &pol.ImProcesses[0][0], PS_MAX_IM_PROCESS, PS_PROC_LEN);
        }
        if (control.Has("cloudProcessNames") && control.Get("cloudProcessNames").IsArray()) {
            pol.CloudProcessCount = FillWStringArray(control.Get("cloudProcessNames").As<Napi::Array>(),
                &pol.CloudProcesses[0][0], PS_MAX_CLOUD_PROCESS, PS_PROC_LEN);
        }
        if (control.Has("syncDirectories") && control.Get("syncDirectories").IsArray()) {
            pol.SyncDirectoryCount = FillKernelPathArray(control.Get("syncDirectories").As<Napi::Array>(),
                &pol.SyncDirectories[0][0], PS_MAX_SYNC_DIRECTORY, PS_SYNC_DIRECTORY_LEN);
        }
    }

    if (p.Has("blockedExtensions") && p.Get("blockedExtensions").IsArray()) {
        pol.BlockedExtCount = FillWStringArray(
            p.Get("blockedExtensions").As<Napi::Array>(),
            &pol.BlockedExtensions[0][0],
            PS_MAX_BLOCK_EXT,
            PS_EXT_LEN);
    }

    if (p.Has("processBlacklist") && p.Get("processBlacklist").IsArray()) {
        pol.BlockedProcCount = FillWStringArray(
            p.Get("processBlacklist").As<Napi::Array>(),
            &pol.BlockedProcesses[0][0],
            PS_MAX_BLOCK_PROC,
            PS_PROC_LEN);
    }

    if (p.Has("processWhitelist") && p.Get("processWhitelist").IsArray()) {
        pol.AllowedProcCount = FillWStringArray(
            p.Get("processWhitelist").As<Napi::Array>(),
            &pol.AllowedProcesses[0][0],
            PS_MAX_ALLOW_PROC,
            PS_PROC_LEN);
    }

    if (p.Has("blockedPorts") && p.Get("blockedPorts").IsArray()) {
        Napi::Array ports = p.Get("blockedPorts").As<Napi::Array>();
        ULONG n = 0;

        for (uint32_t i = 0; i < ports.Length() && n < PS_MAX_BLOCK_PORT; i++) {
            Napi::Value v = ports.Get(i);
            if (v.IsNumber()) {
                pol.BlockedPorts[n++] = (UINT16)v.As<Napi::Number>().Uint32Value();
            }
        }
        pol.BlockedPortCount = n;
    }

    if (p.Has("blockedDomains") && p.Get("blockedDomains").IsArray()) {
        pol.BlockedDomainCount = FillWStringArray(
            p.Get("blockedDomains").As<Napi::Array>(),
            &pol.BlockedDomains[0][0],
            PS_MAX_BLOCK_DOMAIN,
            PS_DOMAIN_LEN);
    }

    if (p.Has("blockedIpPrefixes") && p.Get("blockedIpPrefixes").IsArray()) {
        pol.BlockedIpPrefixCount = FillIpPrefixArray(
            p.Get("blockedIpPrefixes").As<Napi::Array>(), pol.BlockedIpPrefixes);
    }
    if (p.Has("quicMode") && p.Get("quicMode").IsString()) {
        pol.QuicFallbackBlock = p.Get("quicMode").ToString().Utf8Value() == "block_when_inspection_required" ? 1 : 0;
    }

    if (p.Has("blockedUrls") && p.Get("blockedUrls").IsArray()) {
        pol.BlockedUrlCount = FillWStringArray(
            p.Get("blockedUrls").As<Napi::Array>(),
            &pol.BlockedUrls[0][0],
            PS_MAX_BLOCK_URL,
            PS_URL_LEN);
    }

    if (p.Has("blockedFtpCommands") && p.Get("blockedFtpCommands").IsArray()) {
        pol.BlockedFtpCommandCount = FillWStringArray(
            p.Get("blockedFtpCommands").As<Napi::Array>(),
            &pol.BlockedFtpCommands[0][0],
            PS_MAX_BLOCK_FTP_CMD,
            PS_FTP_CMD_LEN);
    }

    if (p.Has("blockedFtpPaths") && p.Get("blockedFtpPaths").IsArray()) {
        pol.BlockedFtpPathCount = FillWStringArray(
            p.Get("blockedFtpPaths").As<Napi::Array>(),
            &pol.BlockedFtpPaths[0][0],
            PS_MAX_BLOCK_FTP_PATH,
            PS_FTP_PATH_LEN);
    }

    if (p.Has("blockedFtpContentPatterns") && p.Get("blockedFtpContentPatterns").IsArray()) {
        pol.BlockedFtpContentPatternCount = FillWStringArray(
            p.Get("blockedFtpContentPatterns").As<Napi::Array>(),
            &pol.BlockedFtpContentPatterns[0][0],
            PS_MAX_BLOCK_FTP_CONTENT,
            PS_FTP_CONTENT_LEN);
    }

    if (p.Has("blockedHttpHeaders") && p.Get("blockedHttpHeaders").IsArray()) {
        pol.BlockedHttpHeaderCount = FillWStringArray(
            p.Get("blockedHttpHeaders").As<Napi::Array>(),
            &pol.BlockedHttpHeaders[0][0],
            PS_MAX_BLOCK_HTTP_HEADER,
            PS_HTTP_HEADER_LEN);
    }

    if (p.Has("blockedHttpTrailers") && p.Get("blockedHttpTrailers").IsArray()) {
        pol.BlockedHttpTrailerCount = FillWStringArray(
            p.Get("blockedHttpTrailers").As<Napi::Array>(),
            &pol.BlockedHttpTrailers[0][0],
            PS_MAX_BLOCK_HTTP_TRAILER,
            PS_HTTP_HEADER_LEN);
    }

    if (p.Has("blockedHttpBodyPatterns") && p.Get("blockedHttpBodyPatterns").IsArray()) {
        pol.BlockedHttpBodyPatternCount = FillWStringArray(
            p.Get("blockedHttpBodyPatterns").As<Napi::Array>(),
            &pol.BlockedHttpBodyPatterns[0][0],
            PS_MAX_BLOCK_HTTP_BODY,
            PS_HTTP_BODY_LEN);
    }

    if (p.Has("blockedJsonKeys") && p.Get("blockedJsonKeys").IsArray()) {
        pol.BlockedJsonKeyCount = FillWStringArray(
            p.Get("blockedJsonKeys").As<Napi::Array>(),
            &pol.BlockedJsonKeys[0][0],
            PS_MAX_BLOCK_JSON_KEY,
            PS_JSON_KEY_LEN);
    }

    if (p.Has("blockedJsonPaths") && p.Get("blockedJsonPaths").IsArray()) {
        pol.BlockedJsonPathCount = FillWStringArray(
            p.Get("blockedJsonPaths").As<Napi::Array>(),
            &pol.BlockedJsonPaths[0][0],
            PS_MAX_BLOCK_JSON_PATH,
            PS_JSON_PATH_LEN);
    }

    if (p.Has("blockedJsonValues") && p.Get("blockedJsonValues").IsArray()) {
        pol.BlockedJsonValueCount = FillWStringArray(
            p.Get("blockedJsonValues").As<Napi::Array>(),
            &pol.BlockedJsonValues[0][0],
            PS_MAX_BLOCK_JSON_VALUE,
            PS_JSON_VALUE_LEN);
    }

    ZeroMemory(&cmd, sizeof(cmd));
    cmd.Magic = PS_POLICY_PROTOCOL_MAGIC;
    cmd.ProtocolMajor = PS_POLICY_PROTOCOL_MAJOR;
    cmd.ProtocolMinor = PS_POLICY_PROTOCOL_MINOR;
    cmd.CommandId = CMD_SET_POLICY;
    cmd.PolicySize = sizeof(PS_POLICY_DATA);
    cmd.PolicyGeneration = pol.PolicyGeneration;
    memcpy(cmd.PolicyData, &pol, sizeof(PS_POLICY_DATA));

    h = OpenPolicyDevice(GENERIC_WRITE);
    if (h == INVALID_HANDLE_VALUE) {
        return Napi::Boolean::New(env, false);
    }

    BOOL ok = DeviceIoControl(
        h,
        IOCTL_PS_SET_POLICY,
        &cmd,
        sizeof(cmd),
        NULL,
        0,
        &ret,
        NULL);
    CloseHandle(h);

    return Napi::Boolean::New(env, ok != 0);
}

Napi::Value
ReloadPolicy(const Napi::CallbackInfo& info)
{
    Napi::Env env = info.Env();
    return Napi::Boolean::New(env, true);
}

Napi::Object
InitPolicyManagerAddon(Napi::Env env, Napi::Object exports)
{
    exports.Set("getPolicy", Napi::Function::New(env, GetPolicy));
    exports.Set("setPolicy", Napi::Function::New(env, SetPolicy));
    exports.Set("reloadPolicy", Napi::Function::New(env, ReloadPolicy));
    return exports;
}
