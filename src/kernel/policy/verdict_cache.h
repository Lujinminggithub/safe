#pragma once

#include <fltKernel.h>
#include "../common/shared_types.h"

VOID VerdictCacheInitialize(VOID);
VOID VerdictCacheInvalidateAll(VOID);
NTSTATUS VerdictCacheSubmit(_In_ const PS_FILE_VERDICT_SUBMISSION* Submission);
BOOLEAN VerdictCacheQuery(
    _In_z_ PCWSTR FileName,
    _In_ ULONG PolicyGeneration,
    _In_ ULONG FileSize,
    _In_ ULONG FileSizeHigh,
    _In_ ULONG LastWriteTimeLow,
    _In_ ULONG LastWriteTimeHigh,
    _Out_ ACTION_RESULT* Action);
NTSTATUS VerdictCacheHeartbeat(_In_ const PS_CONTENT_HEARTBEAT* Heartbeat);
BOOLEAN VerdictCacheBrokerAvailable(
    _In_ ULONG PolicyGeneration,
    _In_ ULONG TimeoutSeconds);
BOOLEAN VerdictCacheWait(
    _In_z_ PCWSTR FileName,
    _In_ ULONG PolicyGeneration,
    _In_ ULONG FileSize,
    _In_ ULONG FileSizeHigh,
    _In_ ULONG LastWriteTimeLow,
    _In_ ULONG LastWriteTimeHigh,
    _In_ ULONG TimeoutMs,
    _Out_ ACTION_RESULT* Action);
