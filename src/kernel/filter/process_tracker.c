/*
 * process_tracker.c - process attribution cache for file/network events
 */

#include "process_tracker.h"
#include "../common/shared_events.h"
#include "../edr/edr_event_queue.h"
#include "../edr/edr_record_builder.h"
#include "../policy/policy_engine.h"

#undef DLP_LOG
#define DLP_LOG(level, fmt, ...) DLP_LOG_MODULE(level, "fltmgr", fmt, ##__VA_ARGS__)
#include "../core/protect.h"

NTKERNELAPI PUCHAR NTAPI PsGetProcessImageFileName(_In_ PEPROCESS Process);

static PROCESS_TRACK_TABLE gProcessTable;
#define PROCESS_INSTANCE_CACHE_CAPACITY 4096
typedef struct _PROCESS_INSTANCE_CACHE_ENTRY {
    ULONG ProcessId;
    ULONG ParentProcessId;
    LONGLONG CreateTime100ns;
} PROCESS_INSTANCE_CACHE_ENTRY;
static PROCESS_INSTANCE_CACHE_ENTRY gProcessInstanceCache[PROCESS_INSTANCE_CACHE_CAPACITY];
static KSPIN_LOCK gProcessInstanceCacheLock;
static BOOLEAN gProcessNotifyRegistered = FALSE;
static NPAGED_LOOKASIDE_LIST gProcessEventPayloadLookaside;
static BOOLEAN gProcessEventPayloadLookasideInitialized = FALSE;
static const LONGLONG kProcessTrackerTombstoneGrace = 5LL * 60LL * 1000LL * 1000LL * 10LL;

static WCHAR
ProcessTrackerFoldCommandChar(_In_ WCHAR Value)
{
    return Value >= L'A' && Value <= L'Z' ? Value + (L'a' - L'A') : Value;
}

static BOOLEAN
ProcessTrackerUnicodeEndsWith(_In_opt_ PCUNICODE_STRING Value, _In_z_ PCWSTR Suffix)
{
    USHORT valueChars;
    USHORT suffixChars = 0;
    USHORT index;
    if (Value == NULL || Value->Buffer == NULL) return FALSE;
    while (Suffix[suffixChars] != L'\0') ++suffixChars;
    valueChars = Value->Length / sizeof(WCHAR);
    if (valueChars < suffixChars) return FALSE;
    for (index = 0; index < suffixChars; ++index) {
        if (ProcessTrackerFoldCommandChar(Value->Buffer[valueChars - suffixChars + index]) !=
            ProcessTrackerFoldCommandChar(Suffix[index])) return FALSE;
    }
    return TRUE;
}

static BOOLEAN
ProcessTrackerCommandHasToken(_In_opt_ PCUNICODE_STRING CommandLine, _In_z_ PCWSTR Token)
{
    USHORT chars;
    USHORT tokenChars = 0;
    USHORT offset;
    if (CommandLine == NULL || CommandLine->Buffer == NULL) return FALSE;
    while (Token[tokenChars] != L'\0') ++tokenChars;
    chars = CommandLine->Length / sizeof(WCHAR);
    for (offset = 0; offset + tokenChars <= chars; ++offset) {
        USHORT index;
        BOOLEAN leftBoundary = offset == 0 || CommandLine->Buffer[offset - 1] == L' ' ||
            CommandLine->Buffer[offset - 1] == L'\t' || CommandLine->Buffer[offset - 1] == L'"' ||
            CommandLine->Buffer[offset - 1] == L'\'';
        BOOLEAN rightBoundary;
        if (!leftBoundary) continue;
        for (index = 0; index < tokenChars; ++index) {
            if (ProcessTrackerFoldCommandChar(CommandLine->Buffer[offset + index]) !=
                ProcessTrackerFoldCommandChar(Token[index])) break;
        }
        if (index != tokenChars) continue;
        rightBoundary = offset + tokenChars == chars || CommandLine->Buffer[offset + tokenChars] == L' ' ||
            CommandLine->Buffer[offset + tokenChars] == L'\t' || CommandLine->Buffer[offset + tokenChars] == L'"' ||
            CommandLine->Buffer[offset + tokenChars] == L'\'';
        if (rightBoundary) return TRUE;
    }
    return FALSE;
}

static BOOLEAN
ProcessTrackerIsRecoveryInhibitionCommand(_In_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    PCUNICODE_STRING image;
    PCUNICODE_STRING command;
    if (CreateInfo == NULL) return FALSE;
    image = CreateInfo->ImageFileName;
    command = CreateInfo->CommandLine;
    if (ProcessTrackerUnicodeEndsWith(image, L"\\vssadmin.exe")) {
        return ProcessTrackerCommandHasToken(command, L"delete") && ProcessTrackerCommandHasToken(command, L"shadows");
    }
    if (ProcessTrackerUnicodeEndsWith(image, L"\\wmic.exe")) {
        return ProcessTrackerCommandHasToken(command, L"shadowcopy") && ProcessTrackerCommandHasToken(command, L"delete");
    }
    if (ProcessTrackerUnicodeEndsWith(image, L"\\wbadmin.exe")) {
        return ProcessTrackerCommandHasToken(command, L"delete") &&
            (ProcessTrackerCommandHasToken(command, L"catalog") ||
             ProcessTrackerCommandHasToken(command, L"systemstatebackup"));
    }
    if (ProcessTrackerUnicodeEndsWith(image, L"\\reagentc.exe")) {
        return ProcessTrackerCommandHasToken(command, L"/disable");
    }
    if (ProcessTrackerUnicodeEndsWith(image, L"\\bcdedit.exe")) {
        return ProcessTrackerCommandHasToken(command, L"/set") &&
            ((ProcessTrackerCommandHasToken(command, L"recoveryenabled") && ProcessTrackerCommandHasToken(command, L"no")) ||
             (ProcessTrackerCommandHasToken(command, L"bootstatuspolicy") && ProcessTrackerCommandHasToken(command, L"ignoreallfailures")));
    }
    if (ProcessTrackerUnicodeEndsWith(image, L"\\powershell.exe") ||
        ProcessTrackerUnicodeEndsWith(image, L"\\pwsh.exe")) {
        return (ProcessTrackerCommandHasToken(command, L"remove-wmiobject") ||
                ProcessTrackerCommandHasToken(command, L"remove-ciminstance")) &&
            ProcessTrackerCommandHasToken(command, L"win32_shadowcopy");
    }
    if (ProcessTrackerUnicodeEndsWith(image, L"\\sc.exe") &&
        (ProcessTrackerCommandHasToken(command, L"stop") ||
         (ProcessTrackerCommandHasToken(command, L"config") &&
          ProcessTrackerCommandHasToken(command, L"start=") &&
          ProcessTrackerCommandHasToken(command, L"disabled")))) {
        return ProcessTrackerCommandHasToken(command, L"vss") ||
            ProcessTrackerCommandHasToken(command, L"swprv") ||
            ProcessTrackerCommandHasToken(command, L"sdrsvc") ||
            ProcessTrackerCommandHasToken(command, L"wbengine");
    }
    if (ProcessTrackerUnicodeEndsWith(image, L"\\net.exe") &&
        ProcessTrackerCommandHasToken(command, L"stop")) {
        return ProcessTrackerCommandHasToken(command, L"vss") ||
            ProcessTrackerCommandHasToken(command, L"swprv") ||
            ProcessTrackerCommandHasToken(command, L"sdrsvc") ||
            ProcessTrackerCommandHasToken(command, L"wbengine");
    }
    return FALSE;
}

static
VOID
ProcessTrackerInstanceCacheSet(
    _In_ ULONG ProcessId,
    _In_ ULONG ParentProcessId,
    _In_ LONGLONG CreateTime100ns
    )
{
    KIRQL oldIrql;
    ULONG index = ProcessId % PROCESS_INSTANCE_CACHE_CAPACITY;

    KeAcquireSpinLock(&gProcessInstanceCacheLock, &oldIrql);
    gProcessInstanceCache[index].ProcessId = ProcessId;
    gProcessInstanceCache[index].ParentProcessId = ParentProcessId;
    gProcessInstanceCache[index].CreateTime100ns = CreateTime100ns;
    KeReleaseSpinLock(&gProcessInstanceCacheLock, oldIrql);
}

static
VOID
ProcessTrackerInstanceCacheClear(
    _In_ ULONG ProcessId,
    _In_ LONGLONG CreateTime100ns
    )
{
    KIRQL oldIrql;
    ULONG index = ProcessId % PROCESS_INSTANCE_CACHE_CAPACITY;

    KeAcquireSpinLock(&gProcessInstanceCacheLock, &oldIrql);
    if (gProcessInstanceCache[index].ProcessId == ProcessId &&
        gProcessInstanceCache[index].CreateTime100ns == CreateTime100ns) {
        RtlZeroMemory(&gProcessInstanceCache[index], sizeof(gProcessInstanceCache[index]));
    }
    KeReleaseSpinLock(&gProcessInstanceCacheLock, oldIrql);
}

static
BOOLEAN
ProcessTrackerCopySystemName(
    _Out_writes_to_(BufferLengthInChars, return) PWCHAR Buffer,
    _In_ USHORT BufferLengthInChars
    )
{
    static const WCHAR kSystemName[] = L"System";
    USHORT copyLen;

    if (Buffer == NULL || BufferLengthInChars == 0) {
        return FALSE;
    }

    copyLen = (USHORT)(RTL_NUMBER_OF(kSystemName) - 1);
    if (copyLen >= BufferLengthInChars) {
        copyLen = (USHORT)(BufferLengthInChars - 1);
    }

    RtlCopyMemory(Buffer, kSystemName, copyLen * sizeof(WCHAR));
    Buffer[copyLen] = L'\0';
    return TRUE;
}

static
USHORT
ProcessTrackerCopyNameFromUnicodeString(
    _In_opt_ PCUNICODE_STRING Source,
    _Out_writes_to_(BufferLengthInChars, return) PWCHAR Buffer,
    _In_ USHORT BufferLengthInChars
    )
{
    USHORT srcChars;
    USHORT startIndex;
    USHORT copyLen;
    USHORT i;

    if (Source == NULL || Source->Buffer == NULL || Source->Length == 0 ||
        Buffer == NULL || BufferLengthInChars == 0) {
        return 0;
    }

    srcChars = (USHORT)(Source->Length / sizeof(WCHAR));
    startIndex = 0;
    for (i = 0; i < srcChars; i++) {
        if (Source->Buffer[i] == L'\\' || Source->Buffer[i] == L'/') {
            startIndex = (USHORT)(i + 1);
        }
    }

    if (startIndex >= srcChars) {
        startIndex = 0;
    }

    copyLen = (USHORT)(srcChars - startIndex);
    if (copyLen >= BufferLengthInChars) {
        copyLen = (USHORT)(BufferLengthInChars - 1);
    }

    if (copyLen == 0) {
        return 0;
    }

    RtlCopyMemory(Buffer, Source->Buffer + startIndex, copyLen * sizeof(WCHAR));
    Buffer[copyLen] = L'\0';
    return copyLen;
}

static
USHORT
ProcessTrackerCopyAnsiProcessName(
    _In_ PEPROCESS Process,
    _Out_writes_to_(BufferLengthInChars, return) PWCHAR Buffer,
    _In_ USHORT BufferLengthInChars
    )
{
    PUCHAR imageFileName;
    USHORT nameLen;
    USHORT copyLen;
    USHORT i;

    if (Process == NULL || Buffer == NULL || BufferLengthInChars == 0) {
        return 0;
    }

    imageFileName = PsGetProcessImageFileName(Process);
    if (imageFileName == NULL) {
        return 0;
    }

    nameLen = (USHORT)strlen((char*)imageFileName);
    copyLen = min(nameLen, (USHORT)(BufferLengthInChars - 1));

    for (i = 0; i < copyLen; i++) {
        Buffer[i] = (WCHAR)imageFileName[i];
    }
    Buffer[copyLen] = L'\0';

    return copyLen;
}

static
USHORT
ProcessTrackerCopyNameFromLocatedImagePath(
    _In_ PEPROCESS Process,
    _Out_writes_to_(BufferLengthInChars, return) PWCHAR Buffer,
    _In_ USHORT BufferLengthInChars
    )
{
    PUNICODE_STRING imagePath = NULL;
    USHORT copied = 0;

    if (Process == NULL || Buffer == NULL || BufferLengthInChars == 0) {
        return 0;
    }

    if (NT_SUCCESS(SeLocateProcessImageName(Process, &imagePath)) &&
        imagePath != NULL) {
        copied = ProcessTrackerCopyNameFromUnicodeString(
            imagePath,
            Buffer,
            BufferLengthInChars);
        ExFreePool(imagePath);
    }

    return copied;
}

static
PPROCESS_TRACK_ENTRY
ProcessTrackerFindEntryLocked(
    _In_ ULONG ProcessId
    )
{
    PLIST_ENTRY entry;

    entry = gProcessTable.ProcessList.Flink;
    while (entry != &gProcessTable.ProcessList) {
        PPROCESS_TRACK_ENTRY trackEntry;

        trackEntry = CONTAINING_RECORD(entry, PROCESS_TRACK_ENTRY, ListEntry);
        if (trackEntry->ProcessId == ProcessId) {
            return trackEntry;
        }
        entry = entry->Flink;
    }

    return NULL;
}

static
VOID
ProcessTrackerReapExpiredEntriesLocked(
    _In_ BOOLEAN ForceOneIfFull
    )
{
    PLIST_ENTRY entry;
    LARGE_INTEGER now;

    if (!ForceOneIfFull && IsListEmpty(&gProcessTable.ProcessList)) {
        return;
    }

    KeQuerySystemTime(&now);
    entry = gProcessTable.ProcessList.Flink;
    while (entry != &gProcessTable.ProcessList) {
        PPROCESS_TRACK_ENTRY trackEntry;
        PLIST_ENTRY nextEntry;
        BOOLEAN shouldDelete = FALSE;

        trackEntry = CONTAINING_RECORD(entry, PROCESS_TRACK_ENTRY, ListEntry);
        nextEntry = entry->Flink;

        if (!trackEntry->Active) {
            if (trackEntry->ExitTime.QuadPart != 0 &&
                (now.QuadPart - trackEntry->ExitTime.QuadPart) >= kProcessTrackerTombstoneGrace) {
                shouldDelete = TRUE;
            } else if (ForceOneIfFull) {
                shouldDelete = TRUE;
            }
        }

        if (shouldDelete) {
            RemoveEntryList(&trackEntry->ListEntry);
            if (trackEntry->ProcessObject != NULL) {
                ObDereferenceObject(trackEntry->ProcessObject);
            }
            ExFreePool(trackEntry);
            if (gProcessTable.EntryCount > 0) {
                gProcessTable.EntryCount--;
            }
            if (ForceOneIfFull && gProcessTable.EntryCount < gProcessTable.MaxEntries) {
                break;
            }
        }

        entry = nextEntry;
    }
}

static
VOID
ProcessTrackerSetEntryName(
    _Inout_ PPROCESS_TRACK_ENTRY Entry,
    _In_opt_ PCUNICODE_STRING ImageFileName,
    _In_opt_ PEPROCESS Process
    )
{
    if (Entry == NULL) {
        return;
    }

    RtlZeroMemory(Entry->ProcessName, sizeof(Entry->ProcessName));
    Entry->ProcessNameLength = 0;

    if (ProcessTrackerIsSystemProcessId((HANDLE)(ULONG_PTR)Entry->ProcessId)) {
        if (ProcessTrackerCopySystemName(Entry->ProcessName, ARRAYSIZE(Entry->ProcessName))) {
            Entry->ProcessNameLength = (USHORT)wcslen(Entry->ProcessName);
        }
        return;
    }

    if (ImageFileName != NULL) {
        Entry->ProcessNameLength = ProcessTrackerCopyNameFromUnicodeString(
            ImageFileName,
            Entry->ProcessName,
            ARRAYSIZE(Entry->ProcessName));
    }

    if (Entry->ProcessNameLength == 0 && Process != NULL) {
        Entry->ProcessNameLength = ProcessTrackerCopyNameFromLocatedImagePath(
            Process,
            Entry->ProcessName,
            ARRAYSIZE(Entry->ProcessName));
    }

    if (Entry->ProcessNameLength == 0 && Process != NULL) {
        Entry->ProcessNameLength = ProcessTrackerCopyAnsiProcessName(
            Process,
            Entry->ProcessName,
            ARRAYSIZE(Entry->ProcessName));
    }
}

static
VOID
ProcessTrackerDestroyEntryLocked(
    _In_ PPROCESS_TRACK_ENTRY Entry
    )
{
    RemoveEntryList(&Entry->ListEntry);
    if (Entry->ProcessObject != NULL) {
        ObDereferenceObject(Entry->ProcessObject);
    }
    ExFreePool(Entry);
    if (gProcessTable.EntryCount > 0) {
        --gProcessTable.EntryCount;
    }
}

static
PPROCESS_TRACK_ENTRY
ProcessTrackerUpsertProcessLocked(
    _In_opt_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _In_opt_ PCUNICODE_STRING ImageFileName,
    _In_ BOOLEAN IncrementFileOps
    )
{
    ULONG pid;
    PPROCESS_TRACK_ENTRY entry;
    LONGLONG processCreateTime;

    pid = (ULONG)(ULONG_PTR)ProcessId;
    processCreateTime = Process != NULL
        ? PsGetProcessCreateTimeQuadPart(Process)
        : 0;
    entry = ProcessTrackerFindEntryLocked(pid);
    if (entry != NULL && processCreateTime != 0 &&
        entry->CreateTime.QuadPart != processCreateTime) {
        ProcessTrackerDestroyEntryLocked(entry);
        entry = NULL;
    }
    if (entry != NULL) {
        if (IncrementFileOps) {
            entry->FileOpCount++;
        }
        if (entry->ProcessNameLength == 0 || ImageFileName != NULL) {
            ProcessTrackerSetEntryName(entry, ImageFileName, Process);
        }
        if (entry->ProcessObject == NULL && Process != NULL) {
            ObReferenceObject(Process);
            entry->ProcessObject = Process;
        }
        entry->Active = TRUE;
        entry->ExitTime.QuadPart = 0;
        return entry;
    }

    if (gProcessTable.EntryCount >= gProcessTable.MaxEntries) {
        ProcessTrackerReapExpiredEntriesLocked(TRUE);
        if (gProcessTable.EntryCount >= gProcessTable.MaxEntries) {
            return NULL;
        }
    }

    entry = (PPROCESS_TRACK_ENTRY)ExAllocatePoolZero(
        NonPagedPoolNx,
        sizeof(PROCESS_TRACK_ENTRY),
        'ktSP');
    if (entry == NULL) {
        return NULL;
    }

    entry->ProcessId = pid;
    entry->ProcessObject = NULL;
    entry->FileOpCount = IncrementFileOps ? 1 : 0;
    entry->Active = TRUE;
    entry->ExitTime.QuadPart = 0;
    if (processCreateTime != 0) {
        entry->CreateTime.QuadPart = processCreateTime;
    } else {
        KeQuerySystemTime(&entry->CreateTime);
    }

    if (Process != NULL) {
        ObReferenceObject(Process);
        entry->ProcessObject = Process;
    }

    ProcessTrackerSetEntryName(entry, ImageFileName, Process);
    InsertTailList(&gProcessTable.ProcessList, &entry->ListEntry);
    gProcessTable.EntryCount++;

    return entry;
}

static
VOID
ProcessTrackerEmitLifecycleEvent(
    _In_ USHORT EventType,
    _In_ ULONG ProcessId,
    _In_ ULONG ParentProcessId,
    _In_ LONGLONG ProcessCreateTime,
    _In_ LONGLONG ParentCreateTime,
    _In_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo
    )
{
    PUCHAR payload;
    EDR_RECORD_BUILDER builder;
    PS_EDR_ACTOR_RECORD actor;
    PS_EDR_EVENT_CONTEXT context;
    LARGE_INTEGER wallTime;
    NTSTATUS status;

    if (!gProcessEventPayloadLookasideInitialized) return;
    payload = (PUCHAR)ExAllocateFromNPagedLookasideList(&gProcessEventPayloadLookaside);
    if (payload == NULL) return;

    status = EdrRecordBuilderInitialize(&builder, payload, PS_EDR_MAX_PAYLOAD_SIZE);
    if (!NT_SUCCESS(status)) goto Exit;

    RtlZeroMemory(&actor, sizeof(actor));
    actor.ProcessId = ProcessId;
    actor.ParentProcessId = ParentProcessId;
    actor.ProcessCreateTime100ns = (ULONGLONG)ProcessCreateTime;
    actor.ParentCreateTime100ns = (ULONGLONG)ParentCreateTime;
    status = EdrRecordBuilderAppend(
        &builder,
        PsEdrRecordActor,
        0,
        &actor,
        sizeof(actor));
    if (!NT_SUCCESS(status)) goto Exit;

    RtlZeroMemory(&context, sizeof(context));
    context.MonotonicTime100ns = KeQueryInterruptTime();
    KeQuerySystemTimePrecise(&wallTime);
    context.WallClockTime100ns = (ULONGLONG)wallTime.QuadPart;
    context.ProcessCreateTime100ns = (ULONGLONG)ProcessCreateTime;
    context.ProcessId = ProcessId;
    context.ParentProcessId = ParentProcessId;
    context.Outcome = CreateInfo != NULL && !NT_SUCCESS(CreateInfo->CreationStatus)
        ? PsEdrOutcomeBlocked
        : PsEdrOutcomeObserved;

    if (CreateInfo != NULL) {
        if (CreateInfo->ImageFileName != NULL) {
            status = EdrRecordBuilderAppendUtf16(
                &builder,
                PsEdrRecordImagePath,
                0,
                CreateInfo->ImageFileName,
                PS_EDR_MAX_STRING_BYTES);
            if (!NT_SUCCESS(status)) context.Flags |= PS_EDR_EVENT_FLAG_OPTIONAL_DATA_MISSING;
        } else {
            context.Flags |= PS_EDR_EVENT_FLAG_OPTIONAL_DATA_MISSING;
        }

        if (CreateInfo->CommandLine != NULL) {
            status = EdrRecordBuilderAppendUtf16(
                &builder,
                PsEdrRecordCommandLine,
                0,
                CreateInfo->CommandLine,
                PS_EDR_MAX_COMMAND_LINE_BYTES);
            if (!NT_SUCCESS(status)) context.Flags |= PS_EDR_EVENT_FLAG_COMMAND_LINE_OMITTED;
        } else {
            context.Flags |= PS_EDR_EVENT_FLAG_COMMAND_LINE_OMITTED;
        }
    }

    (VOID)EdrEventQueueEnqueue(
        PsEdrPriorityCritical,
        EventType,
        payload,
        EdrRecordBuilderLength(&builder),
        &context);

Exit:
    ExFreeToNPagedLookasideList(&gProcessEventPayloadLookaside, payload);
}

static
VOID
ProcessTrackerProcessNotifyEx(
    _Inout_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo
    )
{
    if (CreateInfo != NULL) {
        PPROCESS_TRACK_ENTRY entry;
        LONGLONG createTime = PsGetProcessCreateTimeQuadPart(Process);
        LONGLONG parentCreateTime = 0;
        ULONG parentProcessId = (ULONG)(ULONG_PTR)CreateInfo->ParentProcessId;

        if (PolicyEngineQueryEdrRuleAction(PS_EDR_KERNEL_RULE_RECOVERY_INHIBIT) == FileActionBlock &&
            ProcessTrackerIsRecoveryInhibitionCommand(CreateInfo) &&
            !ProtectIsMaintenanceProcess(parentProcessId)) {
            (VOID)ProcessTrackerGetInstanceById(
                CreateInfo->ParentProcessId, &parentCreateTime, NULL);
            CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
            ProcessTrackerEmitLifecycleEvent(
                PsEdrEventProcessCreate,
                (ULONG)(ULONG_PTR)ProcessId,
                parentProcessId,
                createTime,
                parentCreateTime,
                CreateInfo);
            DLP_LOG(DLP_DEBUG_WARN, "EDR recovery-inhibition process blocked: pid=%lu", (ULONG)(ULONG_PTR)ProcessId);
            return;
        }

        ProtectProcessStarted((ULONG)(ULONG_PTR)ProcessId, CreateInfo->ImageFileName);
        ExAcquireFastMutex(&gProcessTable.TableLock);
        entry = ProcessTrackerUpsertProcessLocked(
            Process,
            ProcessId,
            CreateInfo->ImageFileName,
            FALSE);
        if (entry != NULL) {
            PPROCESS_TRACK_ENTRY parent = ProcessTrackerFindEntryLocked(parentProcessId);
            entry->ParentProcessId = parentProcessId;
            if (parent != NULL) parentCreateTime = parent->CreateTime.QuadPart;
            entry->ParentCreateTime.QuadPart = parentCreateTime;
            createTime = entry->CreateTime.QuadPart;
        }
        ExReleaseFastMutex(&gProcessTable.TableLock);
        ProcessTrackerInstanceCacheSet(
            (ULONG)(ULONG_PTR)ProcessId,
            parentProcessId,
            createTime);
        ProcessTrackerEmitLifecycleEvent(
            PsEdrEventProcessCreate,
            (ULONG)(ULONG_PTR)ProcessId,
            parentProcessId,
            createTime,
            parentCreateTime,
            CreateInfo);
    } else {
        LONGLONG createTime = PsGetProcessCreateTimeQuadPart(Process);
        LONGLONG parentCreateTime = 0;
        ULONG parentProcessId = 0;

        ExAcquireFastMutex(&gProcessTable.TableLock);
        {
            PPROCESS_TRACK_ENTRY entry = ProcessTrackerFindEntryLocked((ULONG)(ULONG_PTR)ProcessId);
            if (entry != NULL) {
                createTime = entry->CreateTime.QuadPart;
                parentCreateTime = entry->ParentCreateTime.QuadPart;
                parentProcessId = entry->ParentProcessId;
            }
        }
        ExReleaseFastMutex(&gProcessTable.TableLock);
        ProcessTrackerEmitLifecycleEvent(
            PsEdrEventProcessExit,
            (ULONG)(ULONG_PTR)ProcessId,
            parentProcessId,
            createTime,
            parentCreateTime,
            NULL);
        ProcessTrackerInstanceCacheClear(
            (ULONG)(ULONG_PTR)ProcessId,
            createTime);
        ProtectProcessStopped((ULONG)(ULONG_PTR)ProcessId);
        ProcessTrackerUntrackProcess(ProcessId);
    }
}

NTSTATUS
ProcessTrackerInitialize(VOID)
{
    InitializeListHead(&gProcessTable.ProcessList);
    gProcessTable.EntryCount = 0;
    gProcessTable.MaxEntries = 4096;
    ExInitializeFastMutex(&gProcessTable.TableLock);
    KeInitializeSpinLock(&gProcessInstanceCacheLock);
    RtlZeroMemory(gProcessInstanceCache, sizeof(gProcessInstanceCache));

    ExInitializeNPagedLookasideList(
        &gProcessEventPayloadLookaside,
        NULL,
        NULL,
        POOL_NX_ALLOCATION,
        PS_EDR_MAX_PAYLOAD_SIZE,
        'pEdP',
        0);
    gProcessEventPayloadLookasideInitialized = TRUE;

    if (!gProcessNotifyRegistered) {
        NTSTATUS status;

        status = PsSetCreateProcessNotifyRoutineEx(ProcessTrackerProcessNotifyEx, FALSE);
        if (!NT_SUCCESS(status)) {
            DLP_LOG(DLP_DEBUG_ERROR, "Process notify registration failed: 0x%x", status);
            ExDeleteNPagedLookasideList(&gProcessEventPayloadLookaside);
            gProcessEventPayloadLookasideInitialized = FALSE;
            return status;
        }
        gProcessNotifyRegistered = TRUE;
    }

    DLP_LOG(DLP_DEBUG_INFO, "Process tracker initialized");
    return STATUS_SUCCESS;
}

VOID
ProcessTrackerCleanup(VOID)
{
    if (gProcessNotifyRegistered) {
        PsSetCreateProcessNotifyRoutineEx(ProcessTrackerProcessNotifyEx, TRUE);
        gProcessNotifyRegistered = FALSE;
    }

    if (gProcessEventPayloadLookasideInitialized) {
        gProcessEventPayloadLookasideInitialized = FALSE;
        ExDeleteNPagedLookasideList(&gProcessEventPayloadLookaside);
    }

    ExAcquireFastMutex(&gProcessTable.TableLock);
    ProcessTrackerReapExpiredEntriesLocked(FALSE);
    while (!IsListEmpty(&gProcessTable.ProcessList)) {
        PLIST_ENTRY entry;
        PPROCESS_TRACK_ENTRY trackEntry;

        entry = RemoveHeadList(&gProcessTable.ProcessList);
        trackEntry = CONTAINING_RECORD(entry, PROCESS_TRACK_ENTRY, ListEntry);

        if (trackEntry->ProcessObject != NULL) {
            ObDereferenceObject(trackEntry->ProcessObject);
        }

        ExFreePool(trackEntry);
        if (gProcessTable.EntryCount > 0) {
            gProcessTable.EntryCount--;
        }
    }
    ExReleaseFastMutex(&gProcessTable.TableLock);
    RtlZeroMemory(gProcessInstanceCache, sizeof(gProcessInstanceCache));

    DLP_LOG(DLP_DEBUG_INFO, "Process tracker cleaned up");
}

PPROCESS_TRACK_ENTRY
ProcessTrackerTrackProcess(
    _In_ PEPROCESS Process
    )
{
    PPROCESS_TRACK_ENTRY entry;
    HANDLE processId;

    if (Process == NULL) {
        return NULL;
    }

    processId = PsGetProcessId(Process);

    ExAcquireFastMutex(&gProcessTable.TableLock);
    entry = ProcessTrackerFindEntryLocked((ULONG)(ULONG_PTR)processId);
    if (entry != NULL) {
        entry->FileOpCount++;
        entry->Active = TRUE;
        entry->ExitTime.QuadPart = 0;
        ExReleaseFastMutex(&gProcessTable.TableLock);
        return entry;
    }
    ExReleaseFastMutex(&gProcessTable.TableLock);

    /* Existing processes predate the create callback. Resolve their image once,
       when they first enter the file path, rather than on every file operation. */
    if (KeGetCurrentIrql() == PASSIVE_LEVEL) ProtectObserveProcess(Process);

    ExAcquireFastMutex(&gProcessTable.TableLock);
    entry = ProcessTrackerUpsertProcessLocked(
        Process,
        processId,
        NULL,
        TRUE);
    ExReleaseFastMutex(&gProcessTable.TableLock);

    return entry;
}

VOID
ProcessTrackerUntrackProcess(
    _In_ HANDLE ProcessId
    )
{
    ULONG pid;

    pid = (ULONG)(ULONG_PTR)ProcessId;

    ExAcquireFastMutex(&gProcessTable.TableLock);
    {
        PPROCESS_TRACK_ENTRY trackEntry;

        trackEntry = ProcessTrackerFindEntryLocked(pid);
        if (trackEntry != NULL) {
            trackEntry->Active = FALSE;
            KeQuerySystemTime(&trackEntry->ExitTime);
            if (trackEntry->ProcessObject != NULL) {
                ObDereferenceObject(trackEntry->ProcessObject);
                trackEntry->ProcessObject = NULL;
            }
        }
    }
    ExReleaseFastMutex(&gProcessTable.TableLock);
}

USHORT
ProcessTrackerGetProcessName(
    _In_ PEPROCESS Process,
    _Out_writes_to_(BufferLengthInChars, return) PWCHAR Buffer,
    _In_ USHORT BufferLengthInChars
    )
{
    ULONG pid;
    USHORT copied = 0;

    if (Process == NULL || Buffer == NULL || BufferLengthInChars == 0) {
        return 0;
    }

    pid = (ULONG)(ULONG_PTR)PsGetProcessId(Process);
    copied = ProcessTrackerGetProcessNameById((HANDLE)(ULONG_PTR)pid, Buffer, BufferLengthInChars);
    if (copied != 0) {
        return copied;
    }

    if (ProcessTrackerIsSystemProcessId((HANDLE)(ULONG_PTR)pid)) {
        if (ProcessTrackerCopySystemName(Buffer, BufferLengthInChars)) {
            return (USHORT)wcslen(Buffer);
        }
        return 0;
    }

    return ProcessTrackerCopyAnsiProcessName(Process, Buffer, BufferLengthInChars);
}

USHORT
ProcessTrackerGetProcessNameById(
    _In_ HANDLE ProcessId,
    _Out_writes_to_(BufferLengthInChars, return) PWCHAR Buffer,
    _In_ USHORT BufferLengthInChars
    )
{
    ULONG pid;
    USHORT copyLen = 0;

    if (Buffer == NULL || BufferLengthInChars == 0) {
        return 0;
    }

    pid = (ULONG)(ULONG_PTR)ProcessId;
    Buffer[0] = L'\0';

    if (ProcessTrackerIsSystemProcessId(ProcessId)) {
        if (ProcessTrackerCopySystemName(Buffer, BufferLengthInChars)) {
            return (USHORT)wcslen(Buffer);
        }
        return 0;
    }

    ExAcquireFastMutex(&gProcessTable.TableLock);
    ProcessTrackerReapExpiredEntriesLocked(FALSE);
    {
        PPROCESS_TRACK_ENTRY trackEntry;

        trackEntry = ProcessTrackerFindEntryLocked(pid);
        if (trackEntry != NULL && trackEntry->ProcessNameLength > 0) {
            copyLen = trackEntry->ProcessNameLength;
            if (copyLen >= BufferLengthInChars) {
                copyLen = (USHORT)(BufferLengthInChars - 1);
            }
            RtlCopyMemory(Buffer, trackEntry->ProcessName, copyLen * sizeof(WCHAR));
            Buffer[copyLen] = L'\0';
        }
    }
    ExReleaseFastMutex(&gProcessTable.TableLock);

    return copyLen;
}

ULONG
ProcessTrackerGetProcessId(
    _In_ PEPROCESS Process
    )
{
    if (Process == NULL) {
        return 0;
    }

    return (ULONG)(ULONG_PTR)PsGetProcessId(Process);
}

BOOLEAN
ProcessTrackerIsSystemProcessId(
    _In_ HANDLE ProcessId
    )
{
    ULONG pid;

    pid = (ULONG)(ULONG_PTR)ProcessId;
    return (pid == 0 || pid == 4);
}

BOOLEAN
ProcessTrackerGetInstanceById(
    _In_ HANDLE ProcessId,
    _Out_ PLONGLONG CreateTime100ns,
    _Out_opt_ PULONG ParentProcessId
    )
{
    KIRQL oldIrql;
    ULONG pid;
    ULONG index;
    BOOLEAN found = FALSE;

    if (CreateTime100ns == NULL) return FALSE;
    *CreateTime100ns = 0;
    if (ParentProcessId != NULL) *ParentProcessId = 0;

    pid = (ULONG)(ULONG_PTR)ProcessId;
    index = pid % PROCESS_INSTANCE_CACHE_CAPACITY;
    KeAcquireSpinLock(&gProcessInstanceCacheLock, &oldIrql);
    if (gProcessInstanceCache[index].ProcessId == pid &&
        gProcessInstanceCache[index].CreateTime100ns != 0) {
        *CreateTime100ns = gProcessInstanceCache[index].CreateTime100ns;
        if (ParentProcessId != NULL) {
            *ParentProcessId = gProcessInstanceCache[index].ParentProcessId;
        }
        found = TRUE;
    }
    KeReleaseSpinLock(&gProcessInstanceCacheLock, oldIrql);
    return found;
}
