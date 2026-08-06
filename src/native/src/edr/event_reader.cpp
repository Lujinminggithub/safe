/*
 * event_reader.cpp - Strict EDR V2 batch decoder.
 */

#include "event_reader.h"
#include "../dlp/kernel_comm.h"
#include "../dlp/ps_shared.h"

#include <cstddef>
#include <cstring>
#include <string>
#include <type_traits>
#include <vector>

static Napi::Value ThrowInvalidBatch(Napi::Env env, const char* detail) {
    Napi::Error::New(env, std::string("EDR_EVENT_BATCH_INVALID: ") + detail)
        .ThrowAsJavaScriptException();
    return env.Undefined();
}

static Napi::Value ThrowInvalidRecord(Napi::Env env, const char* detail) {
    Napi::Error::New(env, std::string("EDR_EVENT_RECORD_INVALID: ") + detail)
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

template <typename T>
static bool ReadExactRecord(const UCHAR* body, ULONG bodySize, T* value) {
    static_assert(std::is_trivially_copyable_v<T>);
    if (bodySize != sizeof(T)) return false;
    std::memcpy(value, body, sizeof(T));
    return true;
}

static void SetCounter(Napi::Object object, const char* name, ULONGLONG value) {
    object.Set(name, Napi::String::New(object.Env(), std::to_string(value)));
}

static Napi::Value DecodeRecords(Napi::Env env, const UCHAR* payload, ULONG payloadSize) {
    bool seen[PsEdrRecordFileOperation + 1] = {};
    ULONG offset = 0;
    ULONG knownCount = 0;
    ULONG unknownCount = 0;
    std::vector<Napi::Object> records;

    while (offset < payloadSize) {
        if (payloadSize - offset < PS_EDR_RECORD_HEADER_SIZE) {
            return ThrowInvalidRecord(env, "record bounds");
        }
        PS_EDR_RECORD_HEADER header = {};
        std::memcpy(&header, payload + offset, sizeof(header));
        if (header.Type == 0 || header.Size < PS_EDR_RECORD_HEADER_SIZE ||
            header.Size > payloadSize - offset) {
            return ThrowInvalidRecord(env, "record bounds");
        }

        const UCHAR* body = payload + offset + PS_EDR_RECORD_HEADER_SIZE;
        const ULONG bodySize = header.Size - PS_EDR_RECORD_HEADER_SIZE;
        offset += header.Size;
        if (header.Type > PsEdrRecordFileOperation) {
            ++unknownCount;
            continue;
        }
        if (seen[header.Type]) return ThrowInvalidRecord(env, "duplicate record");
        seen[header.Type] = true;

        Napi::Object record = Napi::Object::New(env);
        record.Set("type", Napi::Number::New(env, header.Type));
        record.Set("flags", Napi::Number::New(env, header.Flags));
        switch (header.Type) {
        case PsEdrRecordActor: {
            PS_EDR_ACTOR_RECORD value = {};
            if (!ReadExactRecord(body, bodySize, &value)) return ThrowInvalidRecord(env, "actor size");
            record.Set("kind", "actor");
            record.Set("processId", value.ProcessId);
            record.Set("parentProcessId", value.ParentProcessId);
            SetCounter(record, "processCreateTime100ns", value.ProcessCreateTime100ns);
            SetCounter(record, "parentCreateTime100ns", value.ParentCreateTime100ns);
            break;
        }
        case PsEdrRecordImagePath:
        case PsEdrRecordCommandLine:
        case PsEdrRecordTargetPath:
        case PsEdrRecordRegistryValueName:
        case PsEdrRecordRegistryStringData: {
            if (bodySize < sizeof(PS_EDR_UTF16_RECORD_PREFIX)) return ThrowInvalidRecord(env, "UTF-16 prefix");
            PS_EDR_UTF16_RECORD_PREFIX prefix = {};
            std::memcpy(&prefix, body, sizeof(prefix));
            if (prefix.Encoding != PS_EDR_STRING_ENCODING_UTF16LE) return ThrowInvalidRecord(env, "UTF-16 encoding");
            if ((prefix.ByteLength & 1) != 0) return ThrowInvalidRecord(env, "UTF-16 byte length");
            if (prefix.ByteLength > PS_EDR_MAX_STRING_BYTES ||
                prefix.ByteLength != bodySize - sizeof(prefix)) {
                return ThrowInvalidRecord(env, "UTF-16 bounds");
            }
            std::u16string value(prefix.ByteLength / sizeof(char16_t), u'\0');
            if (prefix.ByteLength != 0) {
                std::memcpy(value.data(), body + sizeof(prefix), prefix.ByteLength);
            }
            if (header.Type == PsEdrRecordRegistryStringData &&
                prefix.ByteLength > PS_EDR_MAX_REGISTRY_STRING_DATA_BYTES) {
                return ThrowInvalidRecord(env, "registry string data bounds");
            }
            const char* kind = header.Type == PsEdrRecordImagePath ? "image_path" :
                header.Type == PsEdrRecordCommandLine ? "command_line" :
                header.Type == PsEdrRecordTargetPath ? "target_path" :
                header.Type == PsEdrRecordRegistryValueName ? "registry_value_name" : "registry_string_data";
            record.Set("kind", kind);
            record.Set("value", Napi::String::New(env, value));
            break;
        }
        case PsEdrRecordRegistry: {
            PS_EDR_REGISTRY_RECORD value = {};
            if (!ReadExactRecord(body, bodySize, &value)) return ThrowInvalidRecord(env, "registry size");
            record.Set("kind", "registry");
            record.Set("operation", value.Operation);
            record.Set("targetFamily", value.TargetFamily);
            record.Set("valueType", value.ValueType);
            record.Set("valueSize", value.ValueSize);
            SetCounter(record, "valueDigest", value.ValueDigest);
            SetCounter(record, "numericValue", value.NumericValue);
            record.Set("numericValuePresent", Napi::Boolean::New(env, value.NumericValuePresent != 0));
            break;
        }
        case PsEdrRecordNetworkEndpoint: {
            PS_EDR_NETWORK_ENDPOINT_RECORD value = {};
            if (!ReadExactRecord(body, bodySize, &value)) return ThrowInvalidRecord(env, "network endpoint size");
            if (value.LocalAddressLength > sizeof(value.LocalAddress) ||
                value.RemoteAddressLength > sizeof(value.RemoteAddress)) {
                return ThrowInvalidRecord(env, "network address length");
            }
            record.Set("kind", "network_endpoint");
            record.Set("operation", value.Operation);
            record.Set("direction", value.Direction);
            record.Set("protocol", value.Protocol);
            record.Set("addressFamily", value.AddressFamily);
            record.Set("localPort", value.LocalPort);
            record.Set("remotePort", value.RemotePort);
            record.Set("localAddress", Napi::String::New(env,
                reinterpret_cast<const char*>(value.LocalAddress), value.LocalAddressLength));
            record.Set("remoteAddress", Napi::String::New(env,
                reinterpret_cast<const char*>(value.RemoteAddress), value.RemoteAddressLength));
            break;
        }
        case PsEdrRecordFileOperation: {
            PS_EDR_FILE_OPERATION_RECORD value = {};
            if (!ReadExactRecord(body, bodySize, &value)) return ThrowInvalidRecord(env, "file operation size");
            record.Set("kind", "file_operation");
            record.Set("operation", value.Operation);
            record.Set("direction", value.Direction);
            record.Set("channel", value.Channel);
            record.Set("action", value.Action);
            break;
        }
        case PsEdrRecordHandleAccess: {
            PS_EDR_HANDLE_ACCESS_RECORD value = {};
            if (!ReadExactRecord(body, bodySize, &value)) return ThrowInvalidRecord(env, "handle access size");
            record.Set("kind", "handle_access");
            record.Set("sourceProcessId", value.SourceProcessId);
            record.Set("targetProcessId", value.TargetProcessId);
            record.Set("requestedAccess", value.RequestedAccess);
            record.Set("grantedAccess", value.GrantedAccess);
            record.Set("removedAccess", value.RemovedAccess);
            SetCounter(record, "sourceCreateTime100ns", value.SourceCreateTime100ns);
            SetCounter(record, "targetCreateTime100ns", value.TargetCreateTime100ns);
            record.Set("objectType", value.ObjectType);
            record.Set("operation", value.Operation);
            record.Set("decision", value.Decision);
            record.Set("targetFlags", value.TargetFlags);
            record.Set("targetCredential", Napi::Boolean::New(env,
                (value.TargetFlags & PS_EDR_HANDLE_TARGET_CREDENTIAL) != 0));
            record.Set("targetProduct", Napi::Boolean::New(env,
                (value.TargetFlags & PS_EDR_HANDLE_TARGET_PRODUCT) != 0));
            break;
        }
        case PsEdrRecordImageLoad: {
            PS_EDR_IMAGE_LOAD_RECORD value = {};
            if (!ReadExactRecord(body, bodySize, &value)) return ThrowInvalidRecord(env, "image load size");
            record.Set("kind", "image_load");
            SetCounter(record, "imageBase", value.ImageBase);
            SetCounter(record, "imageSize", value.ImageSize);
            record.Set("systemModeImage", Napi::Boolean::New(env, value.SystemModeImage != 0));
            record.Set("signatureLevel", value.SignatureLevel);
            record.Set("signatureType", value.SignatureType);
            break;
        }
        case PsEdrRecordFileIdentity: {
            PS_EDR_FILE_IDENTITY_RECORD value = {};
            if (!ReadExactRecord(body, bodySize, &value)) return ThrowInvalidRecord(env, "file identity size");
            record.Set("kind", "file_identity");
            SetCounter(record, "volumeId", value.VolumeId);
            SetCounter(record, "fileIdLow", value.FileIdLow);
            SetCounter(record, "fileIdHigh", value.FileIdHigh);
            SetCounter(record, "fileSize", value.FileSize);
            SetCounter(record, "lastWriteTime100ns", value.LastWriteTime100ns);
            break;
        }
        case PsEdrRecordHealth: {
            PS_EDR_HEALTH_RECORD value = {};
            if (!ReadExactRecord(body, bodySize, &value)) return ThrowInvalidRecord(env, "health size");
            record.Set("kind", "health");
            record.Set("sensorId", value.SensorId);
            record.Set("state", value.State);
            record.Set("errorCode", value.ErrorCode);
            SetCounter(record, "produced", value.Produced);
            SetCounter(record, "dropped", value.Dropped);
            break;
        }
        default:
            return ThrowInvalidRecord(env, "known record decoder missing");
        }
        records.push_back(record);
        ++knownCount;
    }

    Napi::Array outputRecords = Napi::Array::New(env, knownCount);
    for (ULONG index = 0; index < knownCount; ++index) outputRecords.Set(index, records[index]);
    Napi::Object output = Napi::Object::New(env);
    output.Set("records", outputRecords);
    output.Set("unknownRecordCount", Napi::Number::New(env, unknownCount));
    return output;
}

static Napi::Value DecodeEventPayload(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    if (info.Length() != 1 || !info[0].IsBuffer()) {
        return ThrowInvalidRecord(env, "payload buffer required");
    }
    const auto payload = info[0].As<Napi::Buffer<UCHAR>>();
    if (payload.Length() > PS_EDR_MAX_PAYLOAD_SIZE) return ThrowInvalidRecord(env, "payload size");
    return DecodeRecords(env, payload.Data(), static_cast<ULONG>(payload.Length()));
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
        Napi::Value decoded = DecodeRecords(env, packet.Payload, header.PayloadSize);
        if (env.IsExceptionPending()) return env.Undefined();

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
        Napi::Object decodedObject = decoded.As<Napi::Object>();
        event.Set("records", decodedObject.Get("records"));
        event.Set("unknownRecordCount", decodedObject.Get("unknownRecordCount"));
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
    exports.Set("decodeEventPayload", Napi::Function::New(env, DecodeEventPayload));
    return exports;
}
