/*
 * edr_record_builder.c - Bounded allocation-free EDR record writer.
 */

#include "edr_record_builder.h"

static
NTSTATUS
EdrRecordBuilderReserve(
    _In_ const EDR_RECORD_BUILDER* Builder,
    _In_ ULONG Required
    )
{
    if (Builder == NULL || Builder->Buffer == NULL || Builder->Length > Builder->Capacity) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Required > Builder->Capacity - Builder->Length) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    return STATUS_SUCCESS;
}

NTSTATUS
EdrRecordBuilderInitialize(
    _Out_ PEDR_RECORD_BUILDER Builder,
    _Out_writes_bytes_(Capacity) PUCHAR Buffer,
    _In_ ULONG Capacity
    )
{
    if (Builder == NULL || Buffer == NULL || Capacity == 0 ||
        Capacity > PS_EDR_MAX_PAYLOAD_SIZE) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlZeroMemory(Builder, sizeof(*Builder));
    RtlZeroMemory(Buffer, Capacity);
    Builder->Buffer = Buffer;
    Builder->Capacity = Capacity;
    return STATUS_SUCCESS;
}

NTSTATUS
EdrRecordBuilderAppend(
    _Inout_ PEDR_RECORD_BUILDER Builder,
    _In_ USHORT Type,
    _In_ USHORT Flags,
    _In_reads_bytes_opt_(DataSize) const VOID* Data,
    _In_ ULONG DataSize
    )
{
    PPS_EDR_RECORD_HEADER record;
    ULONG recordSize;
    NTSTATUS status;

    if (Type == 0 || (DataSize != 0 && Data == NULL) ||
        DataSize > MAXULONG - PS_EDR_RECORD_HEADER_SIZE) {
        return STATUS_INVALID_PARAMETER;
    }
    recordSize = PS_EDR_RECORD_HEADER_SIZE + DataSize;
    status = EdrRecordBuilderReserve(Builder, recordSize);
    if (!NT_SUCCESS(status)) return status;

    record = (PPS_EDR_RECORD_HEADER)(Builder->Buffer + Builder->Length);
    record->Type = Type;
    record->Flags = Flags;
    record->Size = recordSize;
    if (DataSize != 0) {
        RtlCopyMemory((PUCHAR)record + PS_EDR_RECORD_HEADER_SIZE, Data, DataSize);
    }
    Builder->Length += recordSize;
    ++Builder->RecordCount;
    return STATUS_SUCCESS;
}

NTSTATUS
EdrRecordBuilderAppendUtf16(
    _Inout_ PEDR_RECORD_BUILDER Builder,
    _In_ USHORT Type,
    _In_ USHORT Flags,
    _In_opt_ PCUNICODE_STRING Value,
    _In_ USHORT MaximumBytes
    )
{
    PPS_EDR_RECORD_HEADER record;
    PPS_EDR_UTF16_RECORD_PREFIX prefix;
    USHORT valueLength = Value != NULL ? Value->Length : 0;
    ULONG recordSize;
    NTSTATUS status;

    if (Type == 0 || MaximumBytes > PS_EDR_MAX_STRING_BYTES ||
        (valueLength != 0 && (Value->Buffer == NULL || (valueLength & 1) != 0))) {
        return STATUS_INVALID_PARAMETER;
    }
    if (valueLength > MaximumBytes) return STATUS_NAME_TOO_LONG;

    recordSize = PS_EDR_RECORD_HEADER_SIZE + sizeof(*prefix) + valueLength;
    status = EdrRecordBuilderReserve(Builder, recordSize);
    if (!NT_SUCCESS(status)) return status;

    record = (PPS_EDR_RECORD_HEADER)(Builder->Buffer + Builder->Length);
    record->Type = Type;
    record->Flags = Flags;
    record->Size = recordSize;
    prefix = (PPS_EDR_UTF16_RECORD_PREFIX)((PUCHAR)record + PS_EDR_RECORD_HEADER_SIZE);
    prefix->Encoding = PS_EDR_STRING_ENCODING_UTF16LE;
    prefix->ByteLength = valueLength;
    if (valueLength != 0) {
        RtlCopyMemory((PUCHAR)prefix + sizeof(*prefix), Value->Buffer, valueLength);
    }
    Builder->Length += recordSize;
    ++Builder->RecordCount;
    return STATUS_SUCCESS;
}

ULONG
EdrRecordBuilderLength(
    _In_ const EDR_RECORD_BUILDER* Builder
    )
{
    return Builder != NULL ? Builder->Length : 0;
}

