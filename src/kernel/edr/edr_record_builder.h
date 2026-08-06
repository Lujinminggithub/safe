/*
 * edr_record_builder.h - Bounded allocation-free EDR record writer.
 */

#pragma once

#include <fltKernel.h>
#include "edr_protocol.h"

typedef struct _EDR_RECORD_BUILDER {
    PUCHAR Buffer;
    ULONG Capacity;
    ULONG Length;
    ULONG RecordCount;
} EDR_RECORD_BUILDER, *PEDR_RECORD_BUILDER;

NTSTATUS
EdrRecordBuilderInitialize(
    _Out_ PEDR_RECORD_BUILDER Builder,
    _Out_writes_bytes_(Capacity) PUCHAR Buffer,
    _In_ ULONG Capacity
    );

NTSTATUS
EdrRecordBuilderAppend(
    _Inout_ PEDR_RECORD_BUILDER Builder,
    _In_ USHORT Type,
    _In_ USHORT Flags,
    _In_reads_bytes_opt_(DataSize) const VOID* Data,
    _In_ ULONG DataSize
    );

NTSTATUS
EdrRecordBuilderAppendUtf16(
    _Inout_ PEDR_RECORD_BUILDER Builder,
    _In_ USHORT Type,
    _In_ USHORT Flags,
    _In_opt_ PCUNICODE_STRING Value,
    _In_ USHORT MaximumBytes
    );

ULONG
EdrRecordBuilderLength(
    _In_ const EDR_RECORD_BUILDER* Builder
    );

