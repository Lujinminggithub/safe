#include <winsock2.h>
#include <ws2tcpip.h>
#include "response_channel.h"
#include "../dlp/ps_shared.h"
#include <string>

namespace {

std::wstring Wide(const std::string& value) {
    if (value.empty()) return {};
    int size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0);
    if (size <= 0) return {};
    std::wstring result(static_cast<size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), result.data(), size);
    return result;
}

HANDLE OpenDriver(DWORD access) {
    return CreateFileW(L"\\\\.\\PersonalSafer", access, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
}

Napi::Value SetNetworkIsolation(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() != 1 || !info[0].IsObject()) {
        Napi::TypeError::New(env, "EDR_ISOLATION_INPUT_INVALID").ThrowAsJavaScriptException(); return env.Undefined();
    }
    Napi::Object input = info[0].As<Napi::Object>();
    PS_EDR_ISOLATION_CONFIG config = {};
    config.Size = sizeof(config);
    config.Version = PS_EDR_ISOLATION_PROTOCOL_VERSION;
    config.Generation = static_cast<ULONGLONG>(input.Get("generation").ToNumber().Int64Value());
    config.Enabled = input.Get("enabled").ToBoolean().Value() ? 1 : 0;
    config.PolicyGeneration = input.Get("policyGeneration").ToNumber().Uint32Value();
    if (config.Generation == 0 || !input.Get("endpoints").IsArray()) {
        Napi::TypeError::New(env, "EDR_ISOLATION_INPUT_INVALID").ThrowAsJavaScriptException(); return env.Undefined();
    }
    Napi::Array endpoints = input.Get("endpoints").As<Napi::Array>();
    if (endpoints.Length() > PS_EDR_MAX_MANAGEMENT_ENDPOINTS || (config.Enabled && endpoints.Length() == 0)) {
        Napi::RangeError::New(env, "EDR_ISOLATION_ENDPOINT_COUNT_INVALID").ThrowAsJavaScriptException(); return env.Undefined();
    }
    config.EndpointCount = endpoints.Length();
    for (uint32_t index = 0; index < endpoints.Length(); ++index) {
        if (!endpoints.Get(index).IsObject()) {
            Napi::TypeError::New(env, "EDR_ISOLATION_ENDPOINT_INVALID").ThrowAsJavaScriptException(); return env.Undefined();
        }
        Napi::Object value = endpoints.Get(index).As<Napi::Object>();
        PS_EDR_MANAGEMENT_ENDPOINT& endpoint = config.Endpoints[index];
        endpoint.AddressFamily = static_cast<UCHAR>(value.Get("addressFamily").ToNumber().Uint32Value());
        endpoint.Protocol = static_cast<UCHAR>(value.Get("protocol").ToNumber().Uint32Value());
        endpoint.Port = static_cast<USHORT>(value.Get("port").ToNumber().Uint32Value());
        std::wstring address = Wide(value.Get("address").ToString().Utf8Value());
        int family = endpoint.AddressFamily == PS_EDR_ADDRESS_FAMILY_V4 ? AF_INET : endpoint.AddressFamily == PS_EDR_ADDRESS_FAMILY_V6 ? AF_INET6 : 0;
        if (family == 0 || (endpoint.Protocol != IPPROTO_TCP && endpoint.Protocol != IPPROTO_UDP) || endpoint.Port == 0 ||
            InetPtonW(family, address.c_str(), endpoint.Address) != 1) {
            Napi::TypeError::New(env, "EDR_ISOLATION_ENDPOINT_INVALID").ThrowAsJavaScriptException(); return env.Undefined();
        }
    }
    HANDLE device = OpenDriver(GENERIC_READ | GENERIC_WRITE);
    if (device == INVALID_HANDLE_VALUE) {
        Napi::Error::New(env, "EDR_ISOLATION_DEVICE_OPEN_FAILED:" + std::to_string(GetLastError())).ThrowAsJavaScriptException(); return env.Undefined();
    }
    DWORD returned = 0;
    BOOL ok = DeviceIoControl(device, IOCTL_PS_EDR_SET_ISOLATION, &config, sizeof(config), nullptr, 0, &returned, nullptr);
    DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    CloseHandle(device);
    if (!ok) {
        Napi::Error::New(env, "EDR_ISOLATION_SET_FAILED:" + std::to_string(error)).ThrowAsJavaScriptException(); return env.Undefined();
    }
    return Napi::Boolean::New(env, true);
}

Napi::Value GetNetworkIsolation(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    HANDLE device = OpenDriver(GENERIC_READ);
    if (device == INVALID_HANDLE_VALUE) {
        Napi::Error::New(env, "EDR_ISOLATION_DEVICE_OPEN_FAILED:" + std::to_string(GetLastError())).ThrowAsJavaScriptException(); return env.Undefined();
    }
    PS_EDR_ISOLATION_STATUS status = {};
    DWORD returned = 0;
    BOOL ok = DeviceIoControl(device, IOCTL_PS_EDR_QUERY_ISOLATION, nullptr, 0, &status, sizeof(status), &returned, nullptr);
    DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    CloseHandle(device);
    if (!ok || returned != sizeof(status) || status.Version != PS_EDR_ISOLATION_PROTOCOL_VERSION) {
        Napi::Error::New(env, "EDR_ISOLATION_QUERY_FAILED:" + std::to_string(error)).ThrowAsJavaScriptException(); return env.Undefined();
    }
    Napi::Object result = Napi::Object::New(env);
    result.Set("generation", Napi::String::New(env, std::to_string(status.Generation)));
    result.Set("enabled", Napi::Boolean::New(env, status.Enabled != 0));
    result.Set("endpointCount", status.EndpointCount);
    result.Set("policyGeneration", status.PolicyGeneration);
    return result;
}

Napi::Value SetProcessContainment(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() != 1 || !info[0].IsObject()) {
        Napi::TypeError::New(env, "EDR_CONTAINMENT_INPUT_INVALID").ThrowAsJavaScriptException(); return env.Undefined();
    }
    Napi::Object input = info[0].As<Napi::Object>();
    PS_EDR_PROCESS_CONTAINMENT_CONFIG config = {};
    config.Size = sizeof(config);
    config.Version = PS_EDR_PROCESS_CONTAINMENT_PROTOCOL_VERSION;
    config.Generation = static_cast<ULONGLONG>(input.Get("generation").ToNumber().Int64Value());
    config.PolicyGeneration = input.Get("policyGeneration").ToNumber().Uint32Value();
    config.ExpiresAtMs = static_cast<ULONGLONG>(input.Get("expiresAtMs").ToNumber().Int64Value());
    if (config.Generation == 0 || !input.Get("targets").IsArray()) {
        Napi::TypeError::New(env, "EDR_CONTAINMENT_INPUT_INVALID").ThrowAsJavaScriptException(); return env.Undefined();
    }
    Napi::Array targets = input.Get("targets").As<Napi::Array>();
    if (targets.Length() > PS_EDR_MAX_PROCESS_CONTAINMENT_TARGETS ||
        (targets.Length() == 0 && config.ExpiresAtMs != 0)) {
        Napi::RangeError::New(env, "EDR_CONTAINMENT_TARGET_COUNT_INVALID").ThrowAsJavaScriptException(); return env.Undefined();
    }
    config.TargetCount = targets.Length();
    for (uint32_t index = 0; index < targets.Length(); ++index) {
        if (!targets.Get(index).IsObject()) {
            Napi::TypeError::New(env, "EDR_CONTAINMENT_TARGET_INVALID").ThrowAsJavaScriptException(); return env.Undefined();
        }
        Napi::Object value = targets.Get(index).As<Napi::Object>();
        config.Targets[index].ProcessId = value.Get("pid").ToNumber().Uint32Value();
        config.Targets[index].ProcessCreateTimeMs = static_cast<ULONGLONG>(value.Get("createTimeMs").ToNumber().Int64Value());
        if (config.Targets[index].ProcessId == 0 || config.Targets[index].ProcessCreateTimeMs == 0) {
            Napi::RangeError::New(env, "EDR_CONTAINMENT_TARGET_INVALID").ThrowAsJavaScriptException(); return env.Undefined();
        }
    }
    HANDLE device = OpenDriver(GENERIC_READ | GENERIC_WRITE);
    if (device == INVALID_HANDLE_VALUE) {
        Napi::Error::New(env, "EDR_CONTAINMENT_DEVICE_OPEN_FAILED:" + std::to_string(GetLastError())).ThrowAsJavaScriptException(); return env.Undefined();
    }
    DWORD returned = 0;
    BOOL ok = DeviceIoControl(device, IOCTL_PS_EDR_SET_PROCESS_CONTAINMENT,
        &config, sizeof(config), nullptr, 0, &returned, nullptr);
    DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    CloseHandle(device);
    if (!ok) {
        Napi::Error::New(env, "EDR_CONTAINMENT_SET_FAILED:" + std::to_string(error)).ThrowAsJavaScriptException(); return env.Undefined();
    }
    return Napi::Boolean::New(env, true);
}

Napi::Value GetProcessContainment(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    HANDLE device = OpenDriver(GENERIC_READ);
    if (device == INVALID_HANDLE_VALUE) {
        Napi::Error::New(env, "EDR_CONTAINMENT_DEVICE_OPEN_FAILED:" + std::to_string(GetLastError())).ThrowAsJavaScriptException(); return env.Undefined();
    }
    PS_EDR_PROCESS_CONTAINMENT_STATUS status = {};
    DWORD returned = 0;
    BOOL ok = DeviceIoControl(device, IOCTL_PS_EDR_QUERY_PROCESS_CONTAINMENT,
        nullptr, 0, &status, sizeof(status), &returned, nullptr);
    DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    CloseHandle(device);
    if (!ok || returned != sizeof(status) || status.Version != PS_EDR_PROCESS_CONTAINMENT_PROTOCOL_VERSION) {
        Napi::Error::New(env, "EDR_CONTAINMENT_QUERY_FAILED:" + std::to_string(error)).ThrowAsJavaScriptException(); return env.Undefined();
    }
    Napi::Object result = Napi::Object::New(env);
    result.Set("generation", Napi::String::New(env, std::to_string(status.Generation)));
    result.Set("policyGeneration", status.PolicyGeneration);
    result.Set("targetCount", status.TargetCount);
    result.Set("expiresAtMs", Napi::String::New(env, std::to_string(status.ExpiresAtMs)));
    return result;
}

} // namespace

Napi::Object InitEdrResponseChannelAddon(Napi::Env env, Napi::Object exports) {
    exports.Set("setNetworkIsolation", Napi::Function::New(env, SetNetworkIsolation));
    exports.Set("getNetworkIsolation", Napi::Function::New(env, GetNetworkIsolation));
    exports.Set("setProcessContainment", Napi::Function::New(env, SetProcessContainment));
    exports.Set("getProcessContainment", Napi::Function::New(env, GetProcessContainment));
    return exports;
}
