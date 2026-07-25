#include "verdict_cache.h"

#define PS_VERDICT_CACHE_ENTRIES 128

typedef struct _PS_VERDICT_CACHE_ENTRY {
    BOOLEAN Valid;
    ULONG PolicyGeneration;
    ULONG FileSize;
    ULONG FileSizeHigh;
    ULONG LastWriteTimeLow;
    ULONG LastWriteTimeHigh;
    ACTION_RESULT Action;
    LARGE_INTEGER ExpiresAt;
    WCHAR FileName[PS_FILE_VERDICT_PATH_LEN];
} PS_VERDICT_CACHE_ENTRY;

static KSPIN_LOCK gVerdictCacheLock;
static PS_VERDICT_CACHE_ENTRY gVerdictCache[PS_VERDICT_CACHE_ENTRIES];
static ULONG gVerdictCacheCursor;
static LARGE_INTEGER gLastHeartbeat;
static ULONG gHeartbeatGeneration;

static BOOLEAN PathEqualsNoCase(_In_z_ PCWSTR Left, _In_z_ PCWSTR Right) {
    SIZE_T i;
    for (i = 0; i < PS_FILE_VERDICT_PATH_LEN; ++i) {
        WCHAR left = Left[i];
        WCHAR right = Right[i];
        if (left >= L'a' && left <= L'z') left -= L'a' - L'A';
        if (right >= L'a' && right <= L'z') right -= L'a' - L'A';
        if (left != right) return FALSE;
        if (left == L'\0') return TRUE;
    }
    return FALSE;
}

VOID VerdictCacheInitialize(VOID) {
    KeInitializeSpinLock(&gVerdictCacheLock);
    RtlZeroMemory(gVerdictCache, sizeof(gVerdictCache));
    gVerdictCacheCursor = 0;
    gLastHeartbeat.QuadPart = 0;
    gHeartbeatGeneration = 0;
}

NTSTATUS VerdictCacheHeartbeat(_In_ const PS_CONTENT_HEARTBEAT* Heartbeat) {
    KIRQL oldIrql;
    LARGE_INTEGER now;
    if (Heartbeat == NULL || Heartbeat->Magic != PS_POLICY_PROTOCOL_MAGIC ||
        Heartbeat->ProtocolMajor != PS_POLICY_PROTOCOL_MAJOR ||
        Heartbeat->ProtocolMinor > PS_POLICY_PROTOCOL_MINOR ||
        Heartbeat->PolicyGeneration == 0) return STATUS_INVALID_PARAMETER;
    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&gVerdictCacheLock, &oldIrql);
    gLastHeartbeat = now;
    gHeartbeatGeneration = Heartbeat->PolicyGeneration;
    KeReleaseSpinLock(&gVerdictCacheLock, oldIrql);
    return STATUS_SUCCESS;
}

BOOLEAN VerdictCacheBrokerAvailable(
    _In_ ULONG PolicyGeneration,
    _In_ ULONG TimeoutSeconds)
{
    KIRQL oldIrql;
    LARGE_INTEGER now;
    LARGE_INTEGER heartbeat;
    ULONG generation;
    if (PolicyGeneration == 0 || TimeoutSeconds == 0) return FALSE;
    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&gVerdictCacheLock, &oldIrql);
    heartbeat = gLastHeartbeat;
    generation = gHeartbeatGeneration;
    KeReleaseSpinLock(&gVerdictCacheLock, oldIrql);
    return generation == PolicyGeneration && heartbeat.QuadPart > 0 &&
        now.QuadPart - heartbeat.QuadPart <= (LONGLONG)TimeoutSeconds * 10000000LL;
}

VOID VerdictCacheInvalidateAll(VOID) {
    KIRQL oldIrql;
    KeAcquireSpinLock(&gVerdictCacheLock, &oldIrql);
    RtlZeroMemory(gVerdictCache, sizeof(gVerdictCache));
    gVerdictCacheCursor = 0;
    KeReleaseSpinLock(&gVerdictCacheLock, oldIrql);
}

NTSTATUS VerdictCacheSubmit(_In_ const PS_FILE_VERDICT_SUBMISSION* Submission) {
    KIRQL oldIrql;
    LARGE_INTEGER now;
    ULONG index;

    if (Submission == NULL || Submission->Magic != PS_POLICY_PROTOCOL_MAGIC ||
        Submission->ProtocolMajor != PS_POLICY_PROTOCOL_MAJOR ||
        Submission->ProtocolMinor > PS_POLICY_PROTOCOL_MINOR ||
        Submission->PolicyGeneration == 0 || Submission->TtlSeconds == 0 ||
        Submission->TtlSeconds > PS_FILE_VERDICT_MAX_TTL_SECONDS ||
        Submission->Action > ActionQuarantined || Submission->FileName[0] == L'\0' ||
        Submission->FileName[PS_FILE_VERDICT_PATH_LEN - 1] != L'\0') {
        return STATUS_INVALID_PARAMETER;
    }

    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&gVerdictCacheLock, &oldIrql);
    index = gVerdictCacheCursor++ % PS_VERDICT_CACHE_ENTRIES;
    RtlZeroMemory(&gVerdictCache[index], sizeof(gVerdictCache[index]));
    gVerdictCache[index].PolicyGeneration = Submission->PolicyGeneration;
    gVerdictCache[index].FileSize = Submission->FileSize;
    gVerdictCache[index].FileSizeHigh = Submission->FileSizeHigh;
    gVerdictCache[index].LastWriteTimeLow = Submission->LastWriteTimeLow;
    gVerdictCache[index].LastWriteTimeHigh = Submission->LastWriteTimeHigh;
    gVerdictCache[index].Action = (ACTION_RESULT)Submission->Action;
    gVerdictCache[index].ExpiresAt.QuadPart = now.QuadPart +
        (LONGLONG)Submission->TtlSeconds * 10000000LL;
    RtlCopyMemory(
        gVerdictCache[index].FileName,
        Submission->FileName,
        sizeof(gVerdictCache[index].FileName));
    gVerdictCache[index].Valid = TRUE;
    KeReleaseSpinLock(&gVerdictCacheLock, oldIrql);
    return STATUS_SUCCESS;
}

BOOLEAN VerdictCacheQuery(
    _In_z_ PCWSTR FileName,
    _In_ ULONG PolicyGeneration,
    _In_ ULONG FileSize,
    _In_ ULONG FileSizeHigh,
    _In_ ULONG LastWriteTimeLow,
    _In_ ULONG LastWriteTimeHigh,
    _Out_ ACTION_RESULT* Action)
{
    KIRQL oldIrql;
    LARGE_INTEGER now;
    ULONG i;
    BOOLEAN found = FALSE;

    if (FileName == NULL || Action == NULL || PolicyGeneration == 0) return FALSE;
    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&gVerdictCacheLock, &oldIrql);
    for (i = 0; i < PS_VERDICT_CACHE_ENTRIES; ++i) {
        PS_VERDICT_CACHE_ENTRY* entry = &gVerdictCache[i];
        if (!entry->Valid) continue;
        if (entry->ExpiresAt.QuadPart <= now.QuadPart) {
            entry->Valid = FALSE;
            continue;
        }
        if (entry->PolicyGeneration == PolicyGeneration &&
            entry->FileSize == FileSize &&
            entry->FileSizeHigh == FileSizeHigh &&
            entry->LastWriteTimeLow == LastWriteTimeLow &&
            entry->LastWriteTimeHigh == LastWriteTimeHigh &&
            PathEqualsNoCase(entry->FileName, FileName)) {
            *Action = entry->Action;
            found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&gVerdictCacheLock, oldIrql);
    return found;
}

BOOLEAN VerdictCacheWait(
    _In_z_ PCWSTR FileName,
    _In_ ULONG PolicyGeneration,
    _In_ ULONG FileSize,
    _In_ ULONG FileSizeHigh,
    _In_ ULONG LastWriteTimeLow,
    _In_ ULONG LastWriteTimeHigh,
    _In_ ULONG TimeoutMs,
    _Out_ ACTION_RESULT* Action)
{
    LARGE_INTEGER delay;
    ULONG elapsed = 0;
    const ULONG intervalMs = 50;

    if (FileName == NULL || Action == NULL || TimeoutMs == 0 ||
        KeGetCurrentIrql() != PASSIVE_LEVEL) return FALSE;
    delay.QuadPart = -(LONGLONG)intervalMs * 10000LL;
    while (elapsed < TimeoutMs) {
        if (VerdictCacheQuery(FileName, PolicyGeneration, FileSize, FileSizeHigh,
                LastWriteTimeLow, LastWriteTimeHigh, Action)) return TRUE;
        KeDelayExecutionThread(KernelMode, FALSE, &delay);
        elapsed += intervalMs;
    }
    return VerdictCacheQuery(FileName, PolicyGeneration, FileSize, FileSizeHigh,
        LastWriteTimeLow, LastWriteTimeHigh, Action);
}
