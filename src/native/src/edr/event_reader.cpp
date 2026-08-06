/*
 * event_reader.cpp - Strict EDR V2 batch decoder.
 */

#include "event_reader.h"
#include "../dlp/kernel_comm.h"
#include "../dlp/ps_shared.h"

#include <cstddef>
#include <string>
#include <vector>

static Napi::Value ThrowInvalidBatch(Napi::Env env, const char* detail) {
    Napi::Error::New(env, std::string("EDR_EVENT_BATCH_INVALID: ") + detail)
        .ThrowAsJavaScriptException();
    return env.Undefined();
}

static ULONG EdrEventChecksum(
    const PS_EDR_EVENT_HEADER& header,
    const UCHAR* payload,
    ULONG payloadSize) {
    const UCHAR* headerBytes = reinterpret_cast<const UCHAR*>(&header);
    ULONG hash = 2166136261UL;
    for (ULONG index = 0; index < PS_EDR_EVENT_HEADER_SIZE - sizeof(header.Checksum); ++index) {
        hash = (hash ^ headerBytes[index]) * 16777619UL;
    }
    for (ULONG index = 0; index < payloadSize; ++index) {
        hash = (hash ^ payload[index]) * 16777619UL;
    }
    return hash;
}

static bool ValidateRecords(const UCHAR* payload, ULONG payloadSize) {
    ULONG offset = 0;
    while (offset < payloadSize) {
        if (payloadSize - offset < PS_EDR_RECORD_HEADER_SIZE) return false;
        const auto* record = reinterpret_cast<const PS_EDR_RECORD_HEADER*>(payload + offset);
        if (record->Type == 0 || record->Size < PS_EDR_RECORD_HEADER_SIZE ||
            record->Size > payloadSize - offset) {
            return false;
        }
        offset += record->Size;
    }
    return offset == payloadSize;
}

static Napi::Object UnavailableResult(Napi::Env env, DWORD errorCode) {
    Napi::Object result = Napi::Object::New(env);
    result.Set("available", Napi::Boolean::New(env, false));
    result.Set("errorCode", Napi::Number::New(env, errorCode));
    return result;
}

static Napi::Value ReadEventBatch(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    HANDLE device = GetKernelDeviceHandle();
    if (device == INVALID_HANDLE_VALUE) {
        Napi::Object result = UnavailableResult(env, ERROR_INVALID_HANDLE);
        result.Set("events", Napi::Array::New(env));
        return result;
    }

    std::vector<UCHAR> storage(sizeof(PS_EDR_EVENT_BATCH), 0);
    auto* batch = reinterpret_cast<PPS_EDR_EVENT_BATCH>(storage.data());
    DWORD bytesReturned = 0;
    const BOOL ok = DeviceIoControl(
        device,
        IOCTL_PS_EDR_EVENT_BATCH,
        nullptr,
        0,
        batch,
        static_cast<DWORD>(storage.size()),
        &bytesReturned,
        nullptr);
    if (!ok) {
        const DWORD error = GetLastError();
        if (error == ERROR_NO_MORE_ITEMS || error == ERROR_NO_MORE_FILES) {
            Napi::Object result = Napi::Object::New(env);
            result.Set("available", Napi::Boolean::New(env, true));
            result.Set("errorCode", Napi::Number::New(env, ERROR_SUCCESS));
            result.Set("events", Napi::Array::New(env));
            return result;
        }
        Napi::Object result = UnavailableResult(env, error);
        result.Set("events", Napi::Array::New(env));
        return result;
    }

    const ULONG baseSize = FIELD_OFFSET(PS_EDR_EVENT_BATCH, Events);
    if (bytesReturned < baseSize || batch->Count > PS_EDR_BATCH_MAX) {
        return ThrowInvalidBatch(env, "batch header bounds");
    }
    const ULONG expectedBytes = baseSize + batch->Count * sizeof(PS_EDR_EVENT_PACKET);
    if (batch->BytesUsed != expectedBytes || bytesReturned != expectedBytes) {
        return ThrowInvalidBatch(env, "batch byte count");
    }

    Napi::Array events = Napi::Array::New(env, batch->Count);
    for (ULONG index = 0; index < batch->Count; ++index) {
        const PS_EDR_EVENT_PACKET& packet = batch->Events[index];
        const PS_EDR_EVENT_HEADER& header = packet.Header;
        if (header.Magic != PS_EDR_PROTOCOL_MAGIC ||
            header.ProtocolMajor != PS_EDR_PROTOCOL_MAJOR ||
            header.ProtocolMinor > PS_EDR_PROTOCOL_MINOR ||
            header.HeaderSize != PS_EDR_EVENT_HEADER_SIZE ||
            header.EventType == PsEdrEventUnknown ||
            header.Priority > PsEdrPriorityCritical ||
            header.Outcome > PsEdrOutcomeFailed ||
            header.PayloadSize > PS_EDR_MAX_PAYLOAD_SIZE) {
            return ThrowInvalidBatch(env, "event header");
        }
        if (header.Checksum != EdrEventChecksum(header, packet.Payload, header.PayloadSize)) {
            return ThrowInvalidBatch(env, "event checksum");
        }
        if (!ValidateRecords(packet.Payload, header.PayloadSize)) {
            return ThrowInvalidBatch(env, "record bounds");
        }

        Napi::Object event = Napi::Object::New(env);
        event.Set("type", Napi::Number::New(env, header.EventType));
        event.Set("priority", Napi::Number::New(env, header.Priority));
        event.Set("outcome", Napi::Number::New(env, header.Outcome));
        event.Set("flags", Napi::Number::New(env, header.Flags));
        event.Set("sequence", Napi::String::New(env, std::to_string(header.Sequence)));
        event.Set("monotonicTime100ns", Napi::String::New(env, std::to_string(header.MonotonicTime100ns)));
        event.Set("wallClockTime100ns", Napi::String::New(env, std::to_string(header.WallClockTime100ns)));
        event.Set("processCreateTime100ns", Napi::String::New(env, std::to_string(header.ProcessCreateTime100ns)));
        event.Set("processId", Napi::Number::New(env, header.ProcessId));
        event.Set("parentProcessId", Napi::Number::New(env, header.ParentProcessId));
        event.Set("policyGeneration", Napi::Number::New(env, header.PolicyGeneration));
        event.Set("bootIdHash", Napi::String::New(env, std::to_string(header.BootIdHash)));
        event.Set("payload", Napi::Buffer<UCHAR>::Copy(env, packet.Payload, header.PayloadSize));
        events.Set(index, event);
    }

    Napi::Object result = Napi::Object::New(env);
    result.Set("available", Napi::Boolean::New(env, true));
    result.Set("errorCode", Napi::Number::New(env, ERROR_SUCCESS));
    result.Set("events", events);
    return result;
}

static Napi::Value GetQueueStats(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    HANDLE device = GetKernelDeviceHandle();
    if (device == INVALID_HANDLE_VALUE) {
        return UnavailableResult(env, ERROR_INVALID_HANDLE);
    }

    PS_EDR_QUEUE_STATS stats = {};
    DWORD bytesReturned = 0;
    const BOOL ok = DeviceIoControl(
        device,
        IOCTL_PS_EDR_QUEUE_STATS,
        nullptr,
        0,
        &stats,
        sizeof(stats),
        &bytesReturned,
        nullptr);
    if (!ok) return UnavailableResult(env, GetLastError());
    if (bytesReturned != sizeof(stats)) return ThrowInvalidBatch(env, "queue stats size");

    Napi::Object result = Napi::Object::New(env);
    result.Set("available", Napi::Boolean::New(env, true));
    result.Set("errorCode", Napi::Number::New(env, ERROR_SUCCESS));
    result.Set("criticalDepth", Napi::Number::New(env, stats.CriticalDepth));
    result.Set("criticalCapacity", Napi::Number::New(env, stats.CriticalCapacity));
    result.Set("criticalDropped", Napi::String::New(env, std::to_string(stats.CriticalDropped)));
    result.Set("criticalHighWater", Napi::Number::New(env, stats.CriticalHighWater));
    result.Set("normalDepth", Napi::Number::New(env, stats.NormalDepth));
    result.Set("normalCapacity", Napi::Number::New(env, stats.NormalCapacity));
    result.Set("normalDropped", Napi::String::New(env, std::to_string(stats.NormalDropped)));
    result.Set("normalHighWater", Napi::Number::New(env, stats.NormalHighWater));
    result.Set("lastSequence", Napi::String::New(env, std::to_string(stats.LastSequence)));
    return result;
}

Napi::Object InitEdrEventReaderAddon(Napi::Env env, Napi::Object exports) {
    exports.Set("readEventBatch", Napi::Function::New(env, ReadEventBatch));
    exports.Set("getQueueStats", Napi::Function::New(env, GetQueueStats));
    return exports;
}

