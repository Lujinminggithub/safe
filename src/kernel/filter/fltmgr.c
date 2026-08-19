/*
 * fltmgr.c - MiniFilter file operation callbacks
 */

#include "fltmgr.h"
#include <ntstrsafe.h>
#include "process_tracker.h"
#include "file_event.h"
#include "../driver.h"
#include "../policy/policy_engine.h"
#include "../core/protect.h"
#include "../common/shared_events.h"
#include "../edr/image_sensor.h"
#include "../edr/edr_response.h"

#undef DLP_LOG
#define DLP_LOG(level, fmt, ...) DLP_LOG_MODULE(level, "fltmgr", fmt, ##__VA_ARGS__)

#define PS_COPY_CHUNK_SIZE (64 * 1024)
#define MAX_INTERACTIVE_VERDICT_WAIT_MS 500u

typedef struct _PS_QUARANTINE_MAP_ENTRY {
    LIST_ENTRY ListEntry;
    LARGE_INTEGER UpdateTime;
    USHORT OriginalPathLength;
    WCHAR OriginalPath[512];
    USHORT QuarantinePathLength;
    WCHAR QuarantinePath[512];
    BOOLEAN OutboundStaging;
    ULONG ProcessId;
    USHORT ProcessNameLength;
    WCHAR ProcessName[260];
    FILE_OPERATION_DIRECTION Direction;
    FILE_OPERATION_CHANNEL Channel;
    LARGE_INTEGER Timestamp;
} PS_QUARANTINE_MAP_ENTRY, *PPS_QUARANTINE_MAP_ENTRY;

typedef struct _PS_SYNTHETIC_CONTEXT_SCRATCH {
    PS_QUARANTINE_SETTINGS Settings;
    WCHAR QuarantinePath[640];
} PS_SYNTHETIC_CONTEXT_SCRATCH, *PPS_SYNTHETIC_CONTEXT_SCRATCH;

typedef struct _PS_CREATE_REDIRECT_SCRATCH {
    PS_QUARANTINE_SETTINGS Settings;
    WCHAR QuarantinePath[640];
    WCHAR OriginalPath[512];
} PS_CREATE_REDIRECT_SCRATCH, *PPS_CREATE_REDIRECT_SCRATCH;

typedef struct _PS_DIRECTORY_POST_SCRATCH {
    WCHAR OriginalPath[640];
    WCHAR QuarantinePath[640];
    FILE_NETWORK_OPEN_INFORMATION NetworkInfo;
} PS_DIRECTORY_POST_SCRATCH, *PPS_DIRECTORY_POST_SCRATCH;

typedef struct _PS_OUTBOUND_METADATA_SCRATCH {
    WCHAR StreamPath[640];
    PS_OUTBOUND_STAGING_METADATA Metadata;
} PS_OUTBOUND_METADATA_SCRATCH, *PPS_OUTBOUND_METADATA_SCRATCH;

static FAST_MUTEX gQuarantineMapLock;
static LIST_ENTRY gQuarantineMapList;
static BOOLEAN gQuarantineMapInitialized = FALSE;

static
VOID
SetEventOriginalPath(
    _Inout_ DLP_FILE_EVENT* Event,
    _In_opt_z_ PCWSTR OriginalPath
    );

static
VOID
SetEventQuarantinePath(
    _Inout_ DLP_FILE_EVENT* Event,
    _In_opt_z_ PCWSTR QuarantinePath
    );

static
BOOLEAN
ShouldBypassFileOperation(_Inout_ PFLT_CALLBACK_DATA Data)
{
    PEPROCESS process;
    ULONG processId;

    process = FltGetRequestorProcess(Data);
    if (process == NULL) return FALSE;
    processId = HandleToULong(PsGetProcessId(process));
    if (ProtectShouldBypassDlp(processId)) return TRUE;

    ProcessTrackerTrackProcess(process);
    return ProtectShouldBypassDlp(processId);
}

static
FLT_PREOP_CALLBACK_STATUS
BlockProtectedProductMutation(_Inout_ PFLT_CALLBACK_DATA Data)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    PEPROCESS process = FltGetRequestorProcess(Data);
    ULONG processId = process == NULL
        ? HandleToULong(PsGetCurrentProcessId())
        : HandleToULong(PsGetProcessId(process));
    NTSTATUS status;

    if (ProtectIsMaintenanceProcess(processId)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    status = FltGetFileNameInformation(
        Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);
    if (!NT_SUCCESS(status) || nameInfo == NULL) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!ProtectIsUnicodePathProtected(&nameInfo->Name, processId)) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    DLP_LOG(DLP_DEBUG_WARN, "product mutation blocked: pid=%lu path=%wZ",
        processId, &nameInfo->Name);
    FltReleaseFileNameInformation(nameInfo);
    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

VOID
QuarantineWriteContextCleanup(
    _In_ PFLT_CONTEXT Context,
    _In_ FLT_CONTEXT_TYPE ContextType
    )
{
    PPS_QUARANTINE_WRITE_CONTEXT writeContext;

    UNREFERENCED_PARAMETER(ContextType);

    writeContext = (PPS_QUARANTINE_WRITE_CONTEXT)Context;
    if (writeContext->QuarantineHandle != NULL) {
        FltClose(writeContext->QuarantineHandle);
        writeContext->QuarantineHandle = NULL;
    }
    if (writeContext->QuarantineFileObject != NULL) {
        ObDereferenceObject(writeContext->QuarantineFileObject);
        writeContext->QuarantineFileObject = NULL;
    }
}

static
VOID
EnsureQuarantineMapInitialized(VOID)
{
    if (!gQuarantineMapInitialized) {
        ExInitializeFastMutex(&gQuarantineMapLock);
        InitializeListHead(&gQuarantineMapList);
        gQuarantineMapInitialized = TRUE;
    }
}

static
PPS_QUARANTINE_MAP_ENTRY
FindQuarantineMapEntryLocked(
    _In_ PCWSTR OriginalPath
    )
{
    PLIST_ENTRY entry;

    if (OriginalPath == NULL) {
        return NULL;
    }

    entry = gQuarantineMapList.Flink;
    while (entry != &gQuarantineMapList) {
        PPS_QUARANTINE_MAP_ENTRY mapEntry;

        mapEntry = CONTAINING_RECORD(entry, PS_QUARANTINE_MAP_ENTRY, ListEntry);
        if (_wcsicmp(mapEntry->OriginalPath, OriginalPath) == 0) {
            return mapEntry;
        }
        entry = entry->Flink;
    }

    return NULL;
}

static
PPS_QUARANTINE_MAP_ENTRY
FindQuarantineMapByTargetLocked(
    _In_ PCWSTR QuarantinePath
    )
{
    PLIST_ENTRY entry;

    if (QuarantinePath == NULL) return NULL;
    entry = gQuarantineMapList.Flink;
    while (entry != &gQuarantineMapList) {
        PPS_QUARANTINE_MAP_ENTRY mapEntry =
            CONTAINING_RECORD(entry, PS_QUARANTINE_MAP_ENTRY, ListEntry);
        PCWSTR mappedName;
        PCWSTR candidateName;
        if (_wcsicmp(mapEntry->QuarantinePath, QuarantinePath) == 0) return mapEntry;
        mappedName = wcsrchr(mapEntry->QuarantinePath, L'\\');
        candidateName = wcsrchr(QuarantinePath, L'\\');
        mappedName = mappedName == NULL ? mapEntry->QuarantinePath : mappedName + 1;
        candidateName = candidateName == NULL ? QuarantinePath : candidateName + 1;
        if (_wcsicmp(mappedName, candidateName) == 0) return mapEntry;
        entry = entry->Flink;
    }
    return NULL;
}

static
VOID
RegisterQuarantineMapping(
    _In_ PCWSTR OriginalPath,
    _In_ PCWSTR QuarantinePath
    )
{
    PPS_QUARANTINE_MAP_ENTRY entry;
    LARGE_INTEGER now;

    if (OriginalPath == NULL || QuarantinePath == NULL || OriginalPath[0] == L'\0' || QuarantinePath[0] == L'\0') {
        return;
    }

    EnsureQuarantineMapInitialized();
    ExAcquireFastMutex(&gQuarantineMapLock);
    entry = FindQuarantineMapEntryLocked(OriginalPath);
    if (entry == NULL) {
        entry = (PPS_QUARANTINE_MAP_ENTRY)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*entry), 'mqSP');
        if (entry != NULL) {
            RtlZeroMemory(entry, sizeof(*entry));
            InsertTailList(&gQuarantineMapList, &entry->ListEntry);
        }
    }

    if (entry != NULL) {
        entry->OriginalPathLength = (USHORT)min(wcslen(OriginalPath), ARRAYSIZE(entry->OriginalPath) - 1);
        entry->QuarantinePathLength = (USHORT)min(wcslen(QuarantinePath), ARRAYSIZE(entry->QuarantinePath) - 1);
        RtlCopyMemory(entry->OriginalPath, OriginalPath, entry->OriginalPathLength * sizeof(WCHAR));
        entry->OriginalPath[entry->OriginalPathLength] = L'\0';
        RtlCopyMemory(entry->QuarantinePath, QuarantinePath, entry->QuarantinePathLength * sizeof(WCHAR));
        entry->QuarantinePath[entry->QuarantinePathLength] = L'\0';
        KeQuerySystemTime(&now);
        entry->UpdateTime = now;
    }
    ExReleaseFastMutex(&gQuarantineMapLock);
}

static
VOID
RegisterOutboundStagingMapping(
    _In_ const DLP_FILE_EVENT* Event,
    _In_ PCWSTR StagingPath
    )
{
    PPS_QUARANTINE_MAP_ENTRY entry;
    LARGE_INTEGER now;

    if (Event == NULL || Event->FileName[0] == L'\0' ||
        StagingPath == NULL || StagingPath[0] == L'\0') return;

    EnsureQuarantineMapInitialized();
    ExAcquireFastMutex(&gQuarantineMapLock);
    entry = (PPS_QUARANTINE_MAP_ENTRY)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(*entry), 'smSP');
    if (entry != NULL) {
        RtlZeroMemory(entry, sizeof(*entry));
        InsertTailList(&gQuarantineMapList, &entry->ListEntry);
    }
    if (entry != NULL) {
        entry->OriginalPathLength = (USHORT)min(
            wcslen(Event->FileName), ARRAYSIZE(entry->OriginalPath) - 1);
        entry->QuarantinePathLength = (USHORT)min(
            wcslen(StagingPath), ARRAYSIZE(entry->QuarantinePath) - 1);
        entry->ProcessNameLength = min(
            Event->ProcessNameLength, (USHORT)(ARRAYSIZE(entry->ProcessName) - 1));
        RtlCopyMemory(entry->OriginalPath, Event->FileName,
            entry->OriginalPathLength * sizeof(WCHAR));
        RtlCopyMemory(entry->QuarantinePath, StagingPath,
            entry->QuarantinePathLength * sizeof(WCHAR));
        RtlCopyMemory(entry->ProcessName, Event->ProcessName,
            entry->ProcessNameLength * sizeof(WCHAR));
        entry->OriginalPath[entry->OriginalPathLength] = L'\0';
        entry->QuarantinePath[entry->QuarantinePathLength] = L'\0';
        entry->ProcessName[entry->ProcessNameLength] = L'\0';
        entry->OutboundStaging = TRUE;
        entry->ProcessId = Event->ProcessId;
        entry->Direction = Event->Direction;
        entry->Channel = Event->Channel;
        entry->Timestamp = Event->Timestamp;
        KeQuerySystemTime(&now);
        entry->UpdateTime = now;
    }
    ExReleaseFastMutex(&gQuarantineMapLock);
}

static
VOID
UnregisterOutboundStagingMapping(
    _In_ PCWSTR StagingPath
    )
{
    PPS_QUARANTINE_MAP_ENTRY entry;

    if (!gQuarantineMapInitialized || StagingPath == NULL) return;
    ExAcquireFastMutex(&gQuarantineMapLock);
    entry = FindQuarantineMapByTargetLocked(StagingPath);
    if (entry != NULL && entry->OutboundStaging) {
        RemoveEntryList(&entry->ListEntry);
        ExFreePool(entry);
    }
    ExReleaseFastMutex(&gQuarantineMapLock);
}

static
BOOLEAN
BuildOutboundRedirectCompletion(
    _In_ PCWSTR StagingPath,
    _Out_ PPS_CREATE_REDIRECT_COMPLETION Completion
    )
{
    PPS_QUARANTINE_MAP_ENTRY entry;
    BOOLEAN found = FALSE;

    if (!gQuarantineMapInitialized || StagingPath == NULL || Completion == NULL) return FALSE;
    ExAcquireFastMutex(&gQuarantineMapLock);
    entry = FindQuarantineMapByTargetLocked(StagingPath);
    if (entry != NULL && entry->OutboundStaging) {
        Completion->OutboundStaging = TRUE;
        Completion->ProcessId = entry->ProcessId;
        Completion->ProcessNameLength = entry->ProcessNameLength;
        Completion->Direction = entry->Direction;
        Completion->Channel = entry->Channel;
        Completion->Timestamp = entry->Timestamp;
        Completion->OriginalPathLength = entry->OriginalPathLength;
        Completion->QuarantinePathLength = entry->QuarantinePathLength;
        RtlCopyMemory(Completion->ProcessName, entry->ProcessName,
            entry->ProcessNameLength * sizeof(WCHAR));
        RtlCopyMemory(Completion->OriginalPath, entry->OriginalPath,
            entry->OriginalPathLength * sizeof(WCHAR));
        RtlCopyMemory(Completion->QuarantinePath, entry->QuarantinePath,
            entry->QuarantinePathLength * sizeof(WCHAR));
        Completion->ProcessName[Completion->ProcessNameLength] = L'\0';
        Completion->OriginalPath[Completion->OriginalPathLength] = L'\0';
        Completion->QuarantinePath[Completion->QuarantinePathLength] = L'\0';
        found = TRUE;
    }
    ExReleaseFastMutex(&gQuarantineMapLock);
    return found;
}

static
BOOLEAN
LookupQuarantineMapping(
    _In_ PCWSTR OriginalPath,
    _Out_writes_(DestinationCch) PWCHAR QuarantinePath,
    _In_ SIZE_T DestinationCch
    )
{
    PPS_QUARANTINE_MAP_ENTRY entry;
    BOOLEAN found = FALSE;

    if (!gQuarantineMapInitialized || OriginalPath == NULL || QuarantinePath == NULL || DestinationCch == 0) {
        return FALSE;
    }

    QuarantinePath[0] = L'\0';
    ExAcquireFastMutex(&gQuarantineMapLock);
    entry = FindQuarantineMapEntryLocked(OriginalPath);
    if (entry != NULL) {
        RtlStringCchCopyW(QuarantinePath, DestinationCch, entry->QuarantinePath);
        found = TRUE;
    }
    ExReleaseFastMutex(&gQuarantineMapLock);
    return found;
}

VOID
FltMgrCleanup(VOID)
{
    if (!gQuarantineMapInitialized) {
        return;
    }

    ExAcquireFastMutex(&gQuarantineMapLock);
    while (!IsListEmpty(&gQuarantineMapList)) {
        PLIST_ENTRY entry = RemoveHeadList(&gQuarantineMapList);
        PPS_QUARANTINE_MAP_ENTRY mapEntry = CONTAINING_RECORD(entry, PS_QUARANTINE_MAP_ENTRY, ListEntry);
        ExFreePool(mapEntry);
    }
    ExReleaseFastMutex(&gQuarantineMapLock);
}

static
PCWSTR
FileProcessBaseName(
    _In_ PCWSTR ProcessName
    )
{
    PCWSTR cursor;
    PCWSTR base = ProcessName;

    if (ProcessName == NULL) return NULL;
    for (cursor = ProcessName; *cursor != L'\0'; cursor++) {
        if (*cursor == L'\\' || *cursor == L'/') base = cursor + 1;
    }
    return base;
}

static
BOOLEAN
IsVmwareInboundProcess(
    _In_ PCWSTR ProcessName
    )
{
    PCWSTR base = FileProcessBaseName(ProcessName);

    if (base == NULL) return FALSE;
    return _wcsicmp(base, L"vmtoolsd.exe") == 0 ||
        _wcsicmp(base, L"vmwarednd.exe") == 0 ||
        _wcsicmp(base, L"vmwareuser.exe") == 0 ||
        _wcsicmp(base, L"vmwaretray.exe") == 0;
}

static
BOOLEAN
IsOperatingSystemReadPath(
    _In_ PCWSTR FileName
    )
{
    PCWSTR cursor;

    if (FileName == NULL) return FALSE;
    for (cursor = FileName; *cursor != L'\0'; cursor++) {
        if (*cursor == L'\\' &&
            (_wcsnicmp(cursor, L"\\Windows\\", 9) == 0 ||
             _wcsnicmp(cursor, L"\\Program Files\\", 15) == 0 ||
             _wcsnicmp(cursor, L"\\Program Files (x86)\\", 21) == 0 ||
             _wcsnicmp(cursor, L"\\ProgramData\\PersonalSafer\\", 27) == 0 ||
             _wcsnicmp(cursor, L"\\ProgramData\\VMware\\", 20) == 0 ||
             _wcsnicmp(cursor, L"\\$Recycle.Bin\\", 14) == 0 ||
             _wcsnicmp(cursor, L"\\System Volume Information\\", 27) == 0)) {
            return TRUE;
        }
    }
    return FALSE;
}

static
BOOLEAN
IsUserWritableDriverPath(
    _In_ PCUNICODE_STRING FileName
    )
{
    USHORT characters;
    PCWSTR suffix;
    PCWSTR cursor;

    if (FileName == NULL || FileName->Buffer == NULL || FileName->Length < 4 * sizeof(WCHAR)) return FALSE;
    characters = FileName->Length / sizeof(WCHAR);
    suffix = FileName->Buffer + characters - 4;
    if (_wcsnicmp(suffix, L".sys", 4) != 0) return FALSE;
    for (cursor = FileName->Buffer; cursor < FileName->Buffer + characters; cursor++) {
        SIZE_T remaining;
        if (*cursor != L'\\') continue;
        remaining = (SIZE_T)((FileName->Buffer + characters) - cursor);
        if ((remaining >= 7 && _wcsnicmp(cursor, L"\\Users\\", 7) == 0) ||
            (remaining >= 13 && _wcsnicmp(cursor, L"\\ProgramData\\", 13) == 0) ||
            (remaining >= 14 && _wcsnicmp(cursor, L"\\Windows\\Temp\\", 14) == 0)) return TRUE;
    }
    return FALSE;
}

FLT_PREOP_CALLBACK_STATUS
PreAcquireForSectionSynchronization(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
    )
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    ULONG protection;
    HANDLE processId;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    PAGED_CODE();

    if (Data->Iopb->Parameters.AcquireForSectionSynchronization.SyncType == SyncTypeCreateSection) {
        protection = Data->Iopb->Parameters.AcquireForSectionSynchronization.PageProtection & 0xff;
        if (protection == PAGE_READWRITE || protection == PAGE_WRITECOPY ||
            protection == PAGE_EXECUTE_READWRITE || protection == PAGE_EXECUTE_WRITECOPY) {
            FLT_PREOP_CALLBACK_STATUS productStatus = BlockProtectedProductMutation(Data);
            if (productStatus == FLT_PREOP_COMPLETE) return productStatus;
        }
    }
    if (Data->Iopb->Parameters.AcquireForSectionSynchronization.SyncType != SyncTypeCreateSection ||
        PolicyEngineQueryEdrRuleAction(PS_EDR_KERNEL_RULE_DRIVER_LOAD) != FileActionBlock) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    protection = Data->Iopb->Parameters.AcquireForSectionSynchronization.PageProtection & 0xff;
    if (protection < PAGE_EXECUTE || protection > PAGE_EXECUTE_WRITECOPY) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    processId = PsGetCurrentProcessId();
    if (ProtectIsMaintenanceProcess(HandleToULong(processId))) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo);
    if (!NT_SUCCESS(status) || nameInfo == NULL) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!IsUserWritableDriverPath(&nameInfo->Name)) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    ImageSensorEmitBlockedLoad(&nameInfo->Name, processId);
    DLP_LOG(DLP_DEBUG_WARN, "EDR driver mapping blocked: pid=%lu path=%wZ",
        HandleToULong(processId), &nameInfo->Name);
    FltReleaseFileNameInformation(nameInfo);
    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

static
BOOLEAN
IsVmwareInboundStagingPath(
    _In_ PCWSTR FileName
    )
{
    PCWSTR cursor;

    if (FileName == NULL) return FALSE;
    for (cursor = FileName; *cursor != L'\0'; cursor++) {
        if (*cursor == L'\\' &&
            (_wcsnicmp(cursor, L"\\VMwareDnD\\", 11) == 0 ||
             _wcsnicmp(cursor, L"\\AppData\\Local\\Temp\\vmware", 26) == 0 ||
             _wcsnicmp(cursor, L"\\Windows\\Temp\\vmware", 20) == 0 ||
             _wcsnicmp(cursor, L"\\Temp\\vmware", 12) == 0)) {
            return TRUE;
        }
    }
    return FALSE;
}

static
BOOLEAN
PopulateFileIdentity(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PDLP_FILE_EVENT Event
    )
{
    FILE_NETWORK_OPEN_INFORMATION information;
    NTSTATUS status;

    RtlZeroMemory(&information, sizeof(information));
    status = FltQueryInformationFile(
        FltObjects->Instance,
        FltObjects->FileObject,
        &information,
        sizeof(information),
        FileNetworkOpenInformation,
        NULL);
    if (!NT_SUCCESS(status)) return FALSE;
    Event->FileSize = information.EndOfFile.LowPart;
    Event->FileSizeHigh = information.EndOfFile.HighPart;
    Event->LastWriteTimeLow = information.LastWriteTime.LowPart;
    Event->LastWriteTimeHigh = information.LastWriteTime.HighPart;
    return TRUE;
}

static
BOOLEAN
IsCreateMutationIntent(
    _In_ PFLT_CALLBACK_DATA Data
    )
{
    ACCESS_MASK desiredAccess;
    UCHAR disposition;

    if (Data->Iopb->Parameters.Create.SecurityContext == NULL) return FALSE;
    desiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    disposition = (UCHAR)((Data->Iopb->Parameters.Create.Options >> 24) & 0xff);
    if (FlagOn(desiredAccess,
            FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES |
            FILE_WRITE_EA | DELETE | WRITE_DAC | WRITE_OWNER)) {
        return TRUE;
    }
    return disposition == FILE_CREATE || disposition == FILE_OPEN_IF ||
        disposition == FILE_OVERWRITE || disposition == FILE_OVERWRITE_IF ||
        disposition == FILE_SUPERSEDE;
}

static
BOOLEAN
PathContainsCredentialStoreLeaf(_In_z_ PCWSTR Path, _In_z_ PCWSTR Marker)
{
    SIZE_T pathLength;
    SIZE_T markerLength;
    SIZE_T offset;

    if (Path == NULL || Marker == NULL) return FALSE;
    pathLength = wcslen(Path);
    markerLength = wcslen(Marker);
    if (markerLength == 0 || pathLength < markerLength) return FALSE;
    for (offset = 0; offset + markerLength <= pathLength; ++offset) {
        PCWSTR suffix;
        if (_wcsnicmp(Path + offset, Marker, markerLength) != 0) continue;
        suffix = Path + offset + markerLength;
        if (*suffix == L'\0' || *suffix == L':' ||
            _wcsicmp(suffix, L".LOG") == 0 ||
            _wcsicmp(suffix, L".LOG1") == 0 ||
            _wcsicmp(suffix, L".LOG2") == 0 ||
            _wcsicmp(suffix, L".blf") == 0 ||
            _wcsicmp(suffix, L".regtrans-ms") == 0) return TRUE;
    }
    return FALSE;
}

static
BOOLEAN
IsCredentialStoreFilePath(_In_z_ PCWSTR Path)
{
    return PathContainsCredentialStoreLeaf(Path, L"\\Windows\\System32\\config\\SAM") ||
        PathContainsCredentialStoreLeaf(Path, L"\\Windows\\System32\\config\\SECURITY") ||
        PathContainsCredentialStoreLeaf(Path, L"\\Windows\\System32\\config\\SYSTEM") ||
        PathContainsCredentialStoreLeaf(Path, L"\\NTDS\\ntds.dit");
}

static
BOOLEAN
IsRemovableVolume(
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    )
{
    PDEVICE_OBJECT deviceObject = NULL;
    NTSTATUS status;
    BOOLEAN removable = FALSE;

    if (FltObjects == NULL || FltObjects->Volume == NULL) return FALSE;
    status = FltGetDiskDeviceObject(FltObjects->Volume, &deviceObject);
    if (!NT_SUCCESS(status) || deviceObject == NULL) return FALSE;
    removable = FlagOn(deviceObject->Characteristics, FILE_REMOVABLE_MEDIA) ? TRUE : FALSE;
    ObDereferenceObject(deviceObject);
    return removable;
}

static
BOOLEAN
BuildFileEvent(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ DLP_EVENT_TYPE EventType,
    _Out_ DLP_FILE_EVENT* Event,
    _Outptr_ PFLT_FILE_NAME_INFORMATION* NameInfoOut
    )
{
    PEPROCESS process;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status;

    if (Event == NULL || NameInfoOut == NULL || KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return FALSE;
    }

    process = FltGetRequestorProcess(Data);
    if (process == NULL) {
        return FALSE;
    }

    status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo);
    if (!NT_SUCCESS(status)) {
        return FALSE;
    }

    FltParseFileNameInformation(nameInfo);
    RtlZeroMemory(Event, sizeof(*Event));
    Event->EventType = EventType;
    Event->ProcessId = (ULONG)(ULONG_PTR)PsGetProcessId(process);
    KeQuerySystemTime(&Event->Timestamp);
    Event->ProcessNameLength = ProcessTrackerGetProcessName(
        process,
        Event->ProcessName,
        ARRAYSIZE(Event->ProcessName));
    Event->Direction = FileDirectionLocal;
    Event->Channel = FileChannelLocal;
    if (IsVmwareInboundProcess(Event->ProcessName)) {
        Event->Direction = EventType == EventFileRead
            ? FileDirectionOutbound
            : FileDirectionInbound;
        Event->Channel = FileChannelVmware;
    }

    if (nameInfo->Name.Buffer != NULL && nameInfo->Name.Length > 0) {
        Event->FileNameLength = (USHORT)min(
            nameInfo->Name.Length / sizeof(WCHAR),
            ARRAYSIZE(Event->FileName) - 1);
        RtlCopyMemory(
            Event->FileName,
            nameInfo->Name.Buffer,
            Event->FileNameLength * sizeof(WCHAR));
        Event->FileName[Event->FileNameLength] = L'\0';
    }
    if (IsVmwareInboundStagingPath(Event->FileName)) {
        Event->Channel = FileChannelVmware;
        Event->Direction = FileDirectionInbound;
    }
    if (Event->FileNameLength >= 12 &&
        _wcsnicmp(Event->FileName, L"\\Device\\Mup\\", 12) == 0) {
        Event->Channel = FileChannelNetworkShare;
        Event->Direction = EventType == EventFileRead
            ? FileDirectionInbound
            : FileDirectionOutbound;
    } else if (Event->Channel == FileChannelLocal && IsRemovableVolume(FltObjects)) {
        Event->Channel = FileChannelRemovable;
        Event->Direction = EventType == EventFileRead
            ? FileDirectionInbound
            : FileDirectionOutbound;
    }
    if (Event->Channel == FileChannelLocal) {
        FILE_OPERATION_CHANNEL applicationChannel = PolicyEngineClassifyApplicationChannel(
            Event->ProcessName, Event->FileName, EventType);
        if (applicationChannel != FileChannelLocal) {
            Event->Channel = applicationChannel;
            Event->Direction = FileDirectionOutbound;
        }
    }
    SetEventOriginalPath(Event, Event->FileName);
    SetEventQuarantinePath(Event, NULL);

    if (EventType == EventFileWrite) {
        Event->FileSize = Data->Iopb->Parameters.Write.Length;
    }

    *NameInfoOut = nameInfo;
    return TRUE;
}

static
VOID
SetEventOriginalPath(
    _Inout_ DLP_FILE_EVENT* Event,
    _In_opt_z_ PCWSTR OriginalPath
    )
{
    if (Event == NULL) {
        return;
    }

    Event->OriginalFileNameLength = 0;
    Event->OriginalFileName[0] = L'\0';
    if (OriginalPath == NULL || OriginalPath[0] == L'\0') {
        return;
    }

    Event->OriginalFileNameLength = (USHORT)min(wcslen(OriginalPath), ARRAYSIZE(Event->OriginalFileName) - 1);
    RtlCopyMemory(Event->OriginalFileName, OriginalPath, Event->OriginalFileNameLength * sizeof(WCHAR));
    Event->OriginalFileName[Event->OriginalFileNameLength] = L'\0';
}

static
VOID
SetEventQuarantinePath(
    _Inout_ DLP_FILE_EVENT* Event,
    _In_opt_z_ PCWSTR QuarantinePath
    )
{
    if (Event == NULL) {
        return;
    }

    Event->QuarantineFileNameLength = 0;
    Event->QuarantineFileName[0] = L'\0';
    if (QuarantinePath == NULL || QuarantinePath[0] == L'\0') {
        return;
    }

    Event->QuarantineFileNameLength = (USHORT)min(wcslen(QuarantinePath), ARRAYSIZE(Event->QuarantineFileName) - 1);
    RtlCopyMemory(Event->QuarantineFileName, QuarantinePath, Event->QuarantineFileNameLength * sizeof(WCHAR));
    Event->QuarantineFileName[Event->QuarantineFileNameLength] = L'\0';
}

static
VOID
InitializeContextOnlyFileEvent(
    _Out_ DLP_FILE_EVENT* Event,
    _In_ PPS_QUARANTINE_WRITE_CONTEXT Context
    )
{
    if (Event == NULL || Context == NULL) {
        return;
    }

    RtlZeroMemory(Event, sizeof(*Event));
    Event->EventType = EventFileWrite;
    Event->ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    KeQuerySystemTime(&Event->Timestamp);
    SetEventOriginalPath(Event, Context->OriginalPath);
    SetEventQuarantinePath(Event, Context->QuarantinePath);
}

static
BOOLEAN
IsCreateDispositionRedirectable(
    _In_ PFLT_CALLBACK_DATA Data
    )
{
    ULONG disposition = (Data->Iopb->Parameters.Create.Options >> 24) & 0xFF;

    switch (disposition) {
        case FILE_CREATE:
        case FILE_SUPERSEDE:
        case FILE_OPEN_IF:
        case FILE_OVERWRITE:
        case FILE_OVERWRITE_IF:
            return TRUE;
        default:
            return FALSE;
    }
}

static
BOOLEAN
ShouldInheritAppendOnlyAccess(
    _In_ PFLT_CALLBACK_DATA Data
    )
{
    ACCESS_MASK desiredAccess;

    if (Data == NULL ||
        Data->Iopb == NULL ||
        Data->Iopb->Parameters.Create.SecurityContext == NULL) {
        return FALSE;
    }

    desiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    return FlagOn(desiredAccess, FILE_APPEND_DATA) && !FlagOn(desiredAccess, FILE_WRITE_DATA);
}

static
VOID
SanitizeComponent(
    _In_ const UNICODE_STRING* Component,
    _Out_writes_(OutputCch) PWSTR Output,
    _In_ SIZE_T OutputCch
    )
{
    SIZE_T i;
    SIZE_T out = 0;

    if (Output == NULL || OutputCch == 0) {
        return;
    }

    Output[0] = L'\0';
    if (Component == NULL || Component->Buffer == NULL || Component->Length == 0) {
        RtlStringCchCopyW(Output, OutputCch, L"quarantined.bin");
        return;
    }

    for (i = 0; i < Component->Length / sizeof(WCHAR) && out < OutputCch - 1; i++) {
        WCHAR ch = Component->Buffer[i];
        switch (ch) {
            case L'\\':
            case L'/':
            case L':':
            case L'*':
            case L'?':
            case L'"':
            case L'<':
            case L'>':
            case L'|':
                Output[out++] = L'_';
                break;
            default:
                Output[out++] = ch;
                break;
        }
    }

    Output[out] = L'\0';
    if (out == 0) {
        RtlStringCchCopyW(Output, OutputCch, L"quarantined.bin");
    }
}

static
BOOLEAN
BuildQuarantinePath(
    _In_ const PS_QUARANTINE_SETTINGS* Settings,
    _In_ const UNICODE_STRING* FinalComponent,
    _In_ ULONG ProcessId,
    _In_ LARGE_INTEGER Timestamp,
    _Out_writes_(DestinationCch) PWSTR Destination,
    _In_ SIZE_T DestinationCch
    )
{
    WCHAR safeName[260];
    WCHAR stamp[64];
    SIZE_T rootLen;
    BOOLEAN rootIsNtPath;

    if (Settings == NULL || Destination == NULL || DestinationCch == 0) {
        return FALSE;
    }

    Destination[0] = L'\0';
    if (!Settings->Enabled || Settings->RootDirectory[0] == L'\0') {
        return FALSE;
    }

    rootLen = wcsnlen(Settings->RootDirectory, ARRAYSIZE(Settings->RootDirectory));
    if (rootLen == 0) {
        return FALSE;
    }

    rootIsNtPath =
        rootLen >= 4 &&
        Settings->RootDirectory[0] == L'\\' &&
        Settings->RootDirectory[1] == L'?' &&
        Settings->RootDirectory[2] == L'?' &&
        Settings->RootDirectory[3] == L'\\';

    if (!rootIsNtPath && rootLen >= 2 && Settings->RootDirectory[1] == L':') {
        if (!NT_SUCCESS(RtlStringCchCopyW(Destination, DestinationCch, L"\\??\\"))) {
            return FALSE;
        }
    }

    if (!NT_SUCCESS(RtlStringCchCatW(Destination, DestinationCch, Settings->RootDirectory))) {
        return FALSE;
    }

    rootLen = wcslen(Destination);
    if (rootLen == 0 || Destination[rootLen - 1] != L'\\') {
        if (!NT_SUCCESS(RtlStringCchCatW(Destination, DestinationCch, L"\\"))) {
            return FALSE;
        }
    }

    SanitizeComponent(FinalComponent, safeName, ARRAYSIZE(safeName));
    if (!NT_SUCCESS(RtlStringCchPrintfW(
            stamp,
            ARRAYSIZE(stamp),
            L"%08lu_%I64u_",
            ProcessId,
            Timestamp.QuadPart))) {
        return FALSE;
    }

    if (!NT_SUCCESS(RtlStringCchCatW(Destination, DestinationCch, stamp))) {
        return FALSE;
    }
    if (!NT_SUCCESS(RtlStringCchCatW(Destination, DestinationCch, safeName))) {
        return FALSE;
    }

    return TRUE;
}

static
BOOLEAN
BuildOutboundStagingPath(
    _In_ const PS_QUARANTINE_SETTINGS* Settings,
    _In_ const UNICODE_STRING* FinalComponent,
    _In_ ULONG ProcessId,
    _In_ LARGE_INTEGER Timestamp,
    _Out_writes_(DestinationCch) PWSTR Destination,
    _In_ SIZE_T DestinationCch
    )
{
    PWSTR fileName;
    SIZE_T tailLength;
    const WCHAR prefix[] = L"OutboundStaging\\outbound_";

    if (!BuildQuarantinePath(Settings, FinalComponent, ProcessId, Timestamp,
            Destination, DestinationCch)) return FALSE;
    fileName = wcsrchr(Destination, L'\\');
    fileName = fileName == NULL ? Destination : fileName + 1;
    tailLength = wcslen(fileName) + 1;
    if (wcslen(Destination) + ARRAYSIZE(prefix) > DestinationCch) return FALSE;
    RtlMoveMemory(fileName + ARRAYSIZE(prefix) - 1, fileName,
        tailLength * sizeof(WCHAR));
    RtlCopyMemory(fileName, prefix, (ARRAYSIZE(prefix) - 1) * sizeof(WCHAR));
    return TRUE;
}

static
BOOLEAN
IsPathInsideQuarantineRoot(
    _In_ PCWSTR Path
    )
{
    PS_QUARANTINE_SETTINGS settings;
    SIZE_T pathLen;
    SIZE_T rootLen;
    PCWSTR root = NULL;

    if (Path == NULL) {
        return FALSE;
    }

    if (!NT_SUCCESS(PolicyEngineGetQuarantineSettings(&settings)) || !settings.Enabled) {
        return FALSE;
    }

    root = settings.RootDirectory;
    if (_wcsnicmp(root, L"\\??\\", 4) == 0) {
        root += 4;
    }

    pathLen = wcslen(Path);
    if (_wcsnicmp(Path, L"\\??\\", 4) == 0) {
        Path += 4;
        pathLen = wcslen(Path);
    }

    rootLen = wcslen(root);
    if (rootLen == 0 || pathLen < rootLen) {
        return FALSE;
    }

    if (_wcsnicmp(Path, root, rootLen) != 0) {
        return FALSE;
    }

    return pathLen == rootLen || Path[rootLen] == L'\\';
}

static
BOOLEAN
GetWriteBufferAddress(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _Outptr_result_bytebuffer_(Length) PUCHAR* Buffer,
    _In_ ULONG Length
    )
{
    PMDL mdl;

    if (Buffer == NULL) {
        return FALSE;
    }

    *Buffer = NULL;
    mdl = Data->Iopb->Parameters.Write.MdlAddress;
    if (mdl == NULL) {
        if (!NT_SUCCESS(FltLockUserBuffer(Data))) {
            return FALSE;
        }
        mdl = Data->Iopb->Parameters.Write.MdlAddress;
    }

    if (mdl != NULL) {
        *Buffer = (PUCHAR)MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority);
        return *Buffer != NULL;
    }

    if (Data->Iopb->Parameters.Write.WriteBuffer != NULL && Length != 0) {
        *Buffer = (PUCHAR)Data->Iopb->Parameters.Write.WriteBuffer;
        return TRUE;
    }

    return FALSE;
}

static
BOOLEAN
GetReadBufferAddress(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _Outptr_result_bytebuffer_(Length) PUCHAR* Buffer,
    _In_ ULONG Length
    )
{
    PMDL mdl;

    if (Buffer == NULL) {
        return FALSE;
    }

    *Buffer = NULL;
    mdl = Data->Iopb->Parameters.Read.MdlAddress;
    if (mdl == NULL) {
        if (!NT_SUCCESS(FltLockUserBuffer(Data))) {
            return FALSE;
        }
        mdl = Data->Iopb->Parameters.Read.MdlAddress;
    }

    if (mdl != NULL) {
        *Buffer = (PUCHAR)MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority);
        return *Buffer != NULL;
    }

    if (Data->Iopb->Parameters.Read.ReadBuffer != NULL && Length != 0) {
        *Buffer = (PUCHAR)Data->Iopb->Parameters.Read.ReadBuffer;
        return TRUE;
    }

    return FALSE;
}

static
NTSTATUS
ResolveWriteOffset(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PPS_QUARANTINE_WRITE_CONTEXT Context,
    _In_ LARGE_INTEGER RequestedOffset,
    _Out_ PLARGE_INTEGER ResolvedOffset
    )
{
    FILE_STANDARD_INFORMATION standardInfo;
    NTSTATUS status;

    if (ResolvedOffset == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    *ResolvedOffset = RequestedOffset;
    if (RequestedOffset.HighPart != -1) {
        if (Context != NULL && Context->AppendWritesToEnd) {
            FILE_STANDARD_INFORMATION appendInfo;

            status = FltQueryInformationFile(
                FltObjects->Instance,
                Context->QuarantineFileObject,
                &appendInfo,
                sizeof(appendInfo),
                FileStandardInformation,
                NULL);
            if (!NT_SUCCESS(status)) {
                return status;
            }
            *ResolvedOffset = appendInfo.EndOfFile;
        }
        return STATUS_SUCCESS;
    }

    if (Context != NULL && Context->AppendWritesToEnd) {
        status = FltQueryInformationFile(
            FltObjects->Instance,
            Context->QuarantineFileObject,
            &standardInfo,
            sizeof(standardInfo),
            FileStandardInformation,
            NULL);
        if (!NT_SUCCESS(status)) {
            return status;
        }
        *ResolvedOffset = standardInfo.EndOfFile;
        return STATUS_SUCCESS;
    }

    if ((ULONG)RequestedOffset.LowPart == FILE_USE_FILE_POINTER_POSITION) {
        *ResolvedOffset = FltObjects->FileObject->CurrentByteOffset;
        return STATUS_SUCCESS;
    }

    if ((ULONG)RequestedOffset.LowPart == FILE_WRITE_TO_END_OF_FILE) {
        if (Context != NULL) {
            Context->AppendWritesToEnd = TRUE;
        }
        status = FltQueryInformationFile(
            FltObjects->Instance,
            Context->QuarantineFileObject,
            &standardInfo,
            sizeof(standardInfo),
            FileStandardInformation,
            NULL);
        if (!NT_SUCCESS(status)) {
            return status;
        }
        *ResolvedOffset = standardInfo.EndOfFile;
    }

    return STATUS_SUCCESS;
}

static
NTSTATUS
ResolveReadOffset(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ LARGE_INTEGER RequestedOffset,
    _Out_ PLARGE_INTEGER ResolvedOffset
    )
{
    if (ResolvedOffset == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    *ResolvedOffset = RequestedOffset;
    if (RequestedOffset.HighPart != -1) {
        return STATUS_SUCCESS;
    }

    if ((ULONG)RequestedOffset.LowPart == FILE_USE_FILE_POINTER_POSITION) {
        *ResolvedOffset = FltObjects->FileObject->CurrentByteOffset;
        return STATUS_SUCCESS;
    }

    return STATUS_SUCCESS;
}

static
NTSTATUS
CopyOriginalFileToQuarantine(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PPS_QUARANTINE_WRITE_CONTEXT Context
    )
{
    FILE_STANDARD_INFORMATION standardInfo;
    LARGE_INTEGER offset;
    NTSTATUS status;
    PUCHAR buffer = NULL;
    ULONG bytesRead;
    ULONG bytesWritten;

    status = FltQueryInformationFile(
        FltObjects->Instance,
        FltObjects->FileObject,
        &standardInfo,
        sizeof(standardInfo),
        FileStandardInformation,
        NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    if (standardInfo.EndOfFile.QuadPart <= 0) {
        return STATUS_SUCCESS;
    }

    buffer = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, PS_COPY_CHUNK_SIZE, 'cqSP');
    if (buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    offset.QuadPart = 0;
    while (offset.QuadPart < standardInfo.EndOfFile.QuadPart) {
        ULONG toRead = (ULONG)min(
            (LONGLONG)PS_COPY_CHUNK_SIZE,
            standardInfo.EndOfFile.QuadPart - offset.QuadPart);

        bytesRead = 0;
        status = FltReadFile(
            FltObjects->Instance,
            FltObjects->FileObject,
            &offset,
            toRead,
            buffer,
            FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
            &bytesRead,
            NULL,
            NULL);
        if (!NT_SUCCESS(status) || bytesRead == 0) {
            break;
        }

        bytesWritten = 0;
        status = FltWriteFile(
            FltObjects->Instance,
            Context->QuarantineFileObject,
            &offset,
            bytesRead,
            buffer,
            FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
            &bytesWritten,
            NULL,
            NULL);
        if (!NT_SUCCESS(status) || bytesWritten != bytesRead) {
            break;
        }

        offset.QuadPart += bytesRead;
    }

    ExFreePoolWithTag(buffer, 'cqSP');
    return status;
}

static
NTSTATUS
OpenQuarantineTargetForWrite(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ const WCHAR* QuarantinePath,
    _Out_ PPS_QUARANTINE_WRITE_CONTEXT Context
    )
{
    OBJECT_ATTRIBUTES objectAttributes;
    IO_STATUS_BLOCK ioStatus;
    UNICODE_STRING path;
    NTSTATUS status;

    if (QuarantinePath == NULL || Context == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlInitUnicodeString(&path, QuarantinePath);
    InitializeObjectAttributes(
        &objectAttributes,
        &path,
        OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
        NULL,
        NULL);

    status = FltCreateFileEx(
        gFilterHandle,
        FltObjects->Instance,
        &Context->QuarantineHandle,
        &Context->QuarantineFileObject,
        FILE_GENERIC_READ | FILE_GENERIC_WRITE | SYNCHRONIZE,
        &objectAttributes,
        &ioStatus,
        NULL,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OVERWRITE_IF,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        NULL,
        0,
        0);

    return status;
}

static
NTSTATUS
PersistOutboundStagingMetadata(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PPS_QUARANTINE_WRITE_CONTEXT Context
    )
{
    PPS_OUTBOUND_METADATA_SCRATCH scratch;
    OBJECT_ATTRIBUTES objectAttributes;
    IO_STATUS_BLOCK ioStatus;
    UNICODE_STRING path;
    HANDLE handle = NULL;
    PFILE_OBJECT fileObject = NULL;
    LARGE_INTEGER offset;
    ULONG bytesWritten = 0;
    NTSTATUS status;

    if (FltObjects == NULL || Context == NULL || !Context->OutboundStaging ||
        KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_PARAMETER;
    scratch = (PPS_OUTBOUND_METADATA_SCRATCH)ExAllocatePool2(
        POOL_FLAG_PAGED, sizeof(*scratch), 'mdSP');
    if (scratch == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(scratch, sizeof(*scratch));
    status = RtlStringCchPrintfW(scratch->StreamPath,
        ARRAYSIZE(scratch->StreamPath), L"%s%s", Context->QuarantinePath,
        PS_OUTBOUND_METADATA_STREAM);
    if (!NT_SUCCESS(status)) goto Exit;

    scratch->Metadata.Magic = PS_OUTBOUND_METADATA_MAGIC;
    scratch->Metadata.Version = PS_OUTBOUND_METADATA_VERSION;
    scratch->Metadata.Size = sizeof(scratch->Metadata);
    scratch->Metadata.ProcessId = Context->ProcessId;
    scratch->Metadata.Channel = (ULONG)Context->Channel;
    scratch->Metadata.Timestamp = (ULONGLONG)Context->Timestamp.QuadPart;
    scratch->Metadata.ProcessNameLength = Context->ProcessNameLength;
    scratch->Metadata.TargetPathLength = Context->OriginalPathLength;
    RtlCopyMemory(scratch->Metadata.ProcessName, Context->ProcessName,
        Context->ProcessNameLength * sizeof(WCHAR));
    RtlCopyMemory(scratch->Metadata.TargetPath, Context->OriginalPath,
        Context->OriginalPathLength * sizeof(WCHAR));

    RtlInitUnicodeString(&path, scratch->StreamPath);
    InitializeObjectAttributes(&objectAttributes, &path,
        OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    status = FltCreateFileEx(gFilterHandle, FltObjects->Instance, &handle,
        &fileObject, FILE_GENERIC_WRITE | SYNCHRONIZE, &objectAttributes,
        &ioStatus, NULL, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM,
        FILE_SHARE_READ | FILE_SHARE_DELETE, FILE_OVERWRITE_IF,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0, 0);
    if (!NT_SUCCESS(status)) goto Exit;

    offset.QuadPart = 0;
    status = FltWriteFile(FltObjects->Instance, fileObject, &offset,
        sizeof(scratch->Metadata), &scratch->Metadata,
        FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET, &bytesWritten,
        NULL, NULL);
    if (NT_SUCCESS(status) && bytesWritten != sizeof(scratch->Metadata)) {
        status = STATUS_DISK_FULL;
    }
    if (NT_SUCCESS(status)) status = FltFlushBuffers(FltObjects->Instance, fileObject);

Exit:
    if (handle != NULL) FltClose(handle);
    if (fileObject != NULL) ObDereferenceObject(fileObject);
    ExFreePool(scratch);
    return status;
}

static
NTSTATUS
EnsureSyntheticWriteContextWithScratch(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ const PFLT_FILE_NAME_INFORMATION NameInfo,
    _Inout_ DLP_FILE_EVENT* Event,
    _Outptr_ PPS_QUARANTINE_WRITE_CONTEXT* ContextOut,
    _Inout_ PPS_SYNTHETIC_CONTEXT_SCRATCH Scratch
    )
{
    PPS_QUARANTINE_WRITE_CONTEXT context = NULL;
    PPS_QUARANTINE_WRITE_CONTEXT existing = NULL;
    NTSTATUS status;
    SIZE_T pathLen;

    if (ContextOut == NULL || NameInfo == NULL || Event == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return STATUS_UNSUCCESSFUL;
    }

    UNREFERENCED_PARAMETER(Data);

    *ContextOut = NULL;
    status = FltGetStreamHandleContext(FltObjects->Instance, FltObjects->FileObject, &existing);
    if (NT_SUCCESS(status) && existing != NULL) {
        *ContextOut = existing;
        return STATUS_SUCCESS;
    }

    status = PolicyEngineGetQuarantineSettings(&Scratch->Settings);
    if (!NT_SUCCESS(status) || !Scratch->Settings.Enabled) {
        return STATUS_ACCESS_DENIED;
    }

    if (!BuildQuarantinePath(
            &Scratch->Settings,
            &NameInfo->FinalComponent,
            Event->ProcessId,
            Event->Timestamp,
            Scratch->QuarantinePath,
            ARRAYSIZE(Scratch->QuarantinePath))) {
        return STATUS_INVALID_PARAMETER;
    }

    status = FltAllocateContext(
        gFilterHandle,
        FLT_STREAMHANDLE_CONTEXT,
        sizeof(PS_QUARANTINE_WRITE_CONTEXT),
        NonPagedPoolNx,
        (PFLT_CONTEXT*)&context);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlZeroMemory(context, sizeof(*context));
    status = OpenQuarantineTargetForWrite(FltObjects, Scratch->QuarantinePath, context);
    if (!NT_SUCCESS(status)) {
        FltReleaseContext(context);
        return status;
    }

    pathLen = wcslen(Scratch->QuarantinePath);
    context->RedirectedByCreate = FALSE;
    context->MappingRegistered = FALSE;
    context->OriginalPathLength = min(Event->FileNameLength, (USHORT)(ARRAYSIZE(context->OriginalPath) - 1));
    RtlCopyMemory(context->OriginalPath, Event->FileName, context->OriginalPathLength * sizeof(WCHAR));
    context->OriginalPath[context->OriginalPathLength] = L'\0';
    context->AppendWritesToEnd = FALSE;
    context->QuarantinePathLength = (USHORT)min(pathLen, ARRAYSIZE(context->QuarantinePath) - 1);
    RtlCopyMemory(context->QuarantinePath, Scratch->QuarantinePath, context->QuarantinePathLength * sizeof(WCHAR));
    context->QuarantinePath[context->QuarantinePathLength] = L'\0';

    status = CopyOriginalFileToQuarantine(FltObjects, context);
    if (!NT_SUCCESS(status)) {
        FltReleaseContext(context);
        return status;
    }

    status = FltSetStreamHandleContext(
        FltObjects->Instance,
        FltObjects->FileObject,
        FLT_SET_CONTEXT_KEEP_IF_EXISTS,
        context,
        (PFLT_CONTEXT*)&existing);
    if (status == STATUS_FLT_CONTEXT_ALREADY_DEFINED && existing != NULL) {
        FltReleaseContext(context);
        *ContextOut = existing;
        return STATUS_SUCCESS;
    }
    if (!NT_SUCCESS(status)) {
        FltReleaseContext(context);
        return status;
    }

    context->MappingRegistered = TRUE;
    RegisterQuarantineMapping(context->OriginalPath, context->QuarantinePath);
    *ContextOut = context;
    return STATUS_SUCCESS;
}

static
NTSTATUS
EnsureSyntheticWriteContext(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ const PFLT_FILE_NAME_INFORMATION NameInfo,
    _Inout_ DLP_FILE_EVENT* Event,
    _Outptr_ PPS_QUARANTINE_WRITE_CONTEXT* ContextOut
    )
{
    PPS_SYNTHETIC_CONTEXT_SCRATCH scratch;
    NTSTATUS status;

    scratch = (PPS_SYNTHETIC_CONTEXT_SCRATCH)ExAllocatePool2(
        POOL_FLAG_PAGED,
        sizeof(*scratch),
        'wCsP');
    if (scratch == NULL) return STATUS_INSUFFICIENT_RESOURCES;
    status = EnsureSyntheticWriteContextWithScratch(
        Data, FltObjects, NameInfo, Event, ContextOut, scratch);
    ExFreePool(scratch);
    return status;
}

static
BOOLEAN
TryRedirectToQuarantineWithScratch(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ const PFLT_FILE_NAME_INFORMATION NameInfo,
    _Inout_ DLP_FILE_EVENT* Event,
    _Outptr_opt_result_maybenull_ PPS_CREATE_REDIRECT_COMPLETION* CompletionContextOut,
    _Inout_ PPS_CREATE_REDIRECT_SCRATCH Scratch
    )
{
    NTSTATUS status;
    SIZE_T nameLen;

    if (CompletionContextOut != NULL) {
        *CompletionContextOut = NULL;
    }

    if (NameInfo == NULL || Event == NULL || !IsCreateDispositionRedirectable(Data)) {
        return FALSE;
    }

    status = PolicyEngineGetQuarantineSettings(&Scratch->Settings);
    if (!NT_SUCCESS(status) || !Scratch->Settings.Enabled) {
        return FALSE;
    }

    if (!BuildQuarantinePath(
            &Scratch->Settings,
            &NameInfo->FinalComponent,
            Event->ProcessId,
            Event->Timestamp,
            Scratch->QuarantinePath,
            ARRAYSIZE(Scratch->QuarantinePath))) {
        return FALSE;
    }

    if (Event->FileNameLength > 0) {
        USHORT copyLen = min(Event->FileNameLength, (USHORT)(ARRAYSIZE(Scratch->OriginalPath) - 1));
        RtlCopyMemory(Scratch->OriginalPath, Event->FileName, copyLen * sizeof(WCHAR));
        Scratch->OriginalPath[copyLen] = L'\0';
    } else {
        Scratch->OriginalPath[0] = L'\0';
    }

    status = IoReplaceFileObjectName(
        Data->Iopb->TargetFileObject,
        Scratch->QuarantinePath,
        (USHORT)(wcslen(Scratch->QuarantinePath) * sizeof(WCHAR)));
    if (!NT_SUCCESS(status)) {
        return FALSE;
    }

    FltSetCallbackDataDirty(Data);

    nameLen = wcslen(Scratch->QuarantinePath);
    SetEventOriginalPath(Event, Scratch->OriginalPath);
    SetEventQuarantinePath(Event, Scratch->QuarantinePath);
    Event->ActionResult = ActionQuarantined;
    RegisterQuarantineMapping(Scratch->OriginalPath, Scratch->QuarantinePath);

    if (CompletionContextOut != NULL) {
        PPS_CREATE_REDIRECT_COMPLETION completion;

        completion = (PPS_CREATE_REDIRECT_COMPLETION)ExAllocatePool2(
            POOL_FLAG_PAGED,
            sizeof(*completion),
            'rcSP');
        if (completion != NULL) {
            RtlZeroMemory(completion, sizeof(*completion));
            completion->AppendWritesToEnd = ShouldInheritAppendOnlyAccess(Data) ? TRUE : FALSE;
            completion->OriginalPathLength = (USHORT)min(wcslen(Scratch->OriginalPath), ARRAYSIZE(completion->OriginalPath) - 1);
            completion->QuarantinePathLength = (USHORT)min(nameLen, ARRAYSIZE(completion->QuarantinePath) - 1);
            RtlCopyMemory(completion->OriginalPath, Scratch->OriginalPath, completion->OriginalPathLength * sizeof(WCHAR));
            completion->OriginalPath[completion->OriginalPathLength] = L'\0';
            RtlCopyMemory(completion->QuarantinePath, Scratch->QuarantinePath, completion->QuarantinePathLength * sizeof(WCHAR));
            completion->QuarantinePath[completion->QuarantinePathLength] = L'\0';
            *CompletionContextOut = completion;
        }
    }
    return TRUE;
}

static
BOOLEAN
TryRedirectToQuarantine(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ const PFLT_FILE_NAME_INFORMATION NameInfo,
    _Inout_ DLP_FILE_EVENT* Event,
    _Outptr_opt_result_maybenull_ PPS_CREATE_REDIRECT_COMPLETION* CompletionContextOut
    )
{
    PPS_CREATE_REDIRECT_SCRATCH scratch;
    BOOLEAN redirected;

    scratch = (PPS_CREATE_REDIRECT_SCRATCH)ExAllocatePool2(
        POOL_FLAG_PAGED,
        sizeof(*scratch),
        'rCsP');
    if (scratch == NULL) return FALSE;
    redirected = TryRedirectToQuarantineWithScratch(
        Data, NameInfo, Event, CompletionContextOut, scratch);
    ExFreePool(scratch);
    return redirected;
}

static
BOOLEAN
TryStageOutboundCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ const PFLT_FILE_NAME_INFORMATION NameInfo,
    _Inout_ DLP_FILE_EVENT* Event
    )
{
    PPS_CREATE_REDIRECT_SCRATCH scratch;
    NTSTATUS status;
    BOOLEAN staged = FALSE;

    if (Data == NULL || NameInfo == NULL || Event == NULL ||
        FlagOn(Data->Iopb->Parameters.Create.Options, FILE_DIRECTORY_FILE)) return FALSE;

    scratch = (PPS_CREATE_REDIRECT_SCRATCH)ExAllocatePool2(
        POOL_FLAG_PAGED, sizeof(*scratch), 'sOsP');
    if (scratch == NULL) return FALSE;
    RtlZeroMemory(scratch, sizeof(*scratch));
    status = PolicyEngineGetQuarantineSettings(&scratch->Settings);
    if (!NT_SUCCESS(status) || !scratch->Settings.Enabled ||
        !BuildOutboundStagingPath(&scratch->Settings, &NameInfo->FinalComponent,
            Event->ProcessId, Event->Timestamp, scratch->QuarantinePath,
            ARRAYSIZE(scratch->QuarantinePath))) {
        ExFreePool(scratch);
        return FALSE;
    }

    status = IoReplaceFileObjectName(Data->Iopb->TargetFileObject,
        scratch->QuarantinePath,
        (USHORT)(wcslen(scratch->QuarantinePath) * sizeof(WCHAR)));
    if (NT_SUCCESS(status)) {
        RegisterOutboundStagingMapping(Event, scratch->QuarantinePath);
        SetEventOriginalPath(Event, Event->FileName);
        SetEventQuarantinePath(Event, scratch->QuarantinePath);
        Event->ActionResult = ActionQuarantined;
        Data->IoStatus.Status = STATUS_REPARSE;
        Data->IoStatus.Information = IO_REPARSE;
        staged = TRUE;
    }
    ExFreePool(scratch);
    return staged;
}

static
BOOLEAN
TryBindOutboundStagingCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _Outptr_opt_result_maybenull_ PVOID* CompletionContext
    )
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    PPS_CREATE_REDIRECT_COMPLETION completion = NULL;
    NTSTATUS status;
    BOOLEAN found = FALSE;

    if (CompletionContext == NULL || KeGetCurrentIrql() != PASSIVE_LEVEL) return FALSE;
    *CompletionContext = NULL;
    status = FltGetFileNameInformation(Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);
    if (!NT_SUCCESS(status) || nameInfo == NULL) return FALSE;
    FltParseFileNameInformation(nameInfo);
    completion = (PPS_CREATE_REDIRECT_COMPLETION)ExAllocatePool2(
        POOL_FLAG_PAGED, sizeof(*completion), 'bcSP');
    if (completion != NULL && nameInfo->Name.Buffer != NULL) {
        USHORT length;
        RtlZeroMemory(completion, sizeof(*completion));
        length = min(nameInfo->Name.Length / sizeof(WCHAR),
            ARRAYSIZE(completion->QuarantinePath) - 1);
        RtlCopyMemory(completion->QuarantinePath, nameInfo->Name.Buffer,
            length * sizeof(WCHAR));
        completion->QuarantinePath[length] = L'\0';
        found = BuildOutboundRedirectCompletion(completion->QuarantinePath, completion);
    }
    FltReleaseFileNameInformation(nameInfo);
    if (!found) {
        if (completion != NULL) ExFreePool(completion);
        return FALSE;
    }
    *CompletionContext = completion;
    return TRUE;
}

static
FLT_PREOP_CALLBACK_STATUS
PerformSyntheticQuarantineRead(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PPS_QUARANTINE_WRITE_CONTEXT Context,
    _Inout_ DLP_FILE_EVENT* Event
    )
{
    LARGE_INTEGER resolvedOffset;
    ULONG length;
    PUCHAR buffer = NULL;
    ULONG bytesRead = 0;
    NTSTATUS status;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        Data->IoStatus.Status = STATUS_UNSUCCESSFUL;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    if (Context == NULL || Context->QuarantineFileObject == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    length = Data->Iopb->Parameters.Read.Length;
    if (length == 0) {
        Event->ActionResult = ActionQuarantined;
        SetEventOriginalPath(Event, Context->OriginalPath);
        SetEventQuarantinePath(Event, Context->QuarantinePath);
        Data->IoStatus.Status = STATUS_SUCCESS;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    if (!GetReadBufferAddress(Data, &buffer, length)) {
        Data->IoStatus.Status = STATUS_INVALID_USER_BUFFER;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    status = ResolveReadOffset(
        FltObjects,
        Data->Iopb->Parameters.Read.ByteOffset,
        &resolvedOffset);
    if (!NT_SUCCESS(status)) {
        Data->IoStatus.Status = status;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    status = FltReadFile(
        FltObjects->Instance,
        Context->QuarantineFileObject,
        &resolvedOffset,
        length,
        buffer,
        FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
        &bytesRead,
        NULL,
        NULL);
    if (!NT_SUCCESS(status)) {
        Data->IoStatus.Status = status;
        Data->IoStatus.Information = bytesRead;
        return FLT_PREOP_COMPLETE;
    }

    if (Data->Iopb->Parameters.Read.ByteOffset.HighPart == -1 &&
        (ULONG)Data->Iopb->Parameters.Read.ByteOffset.LowPart == FILE_USE_FILE_POINTER_POSITION) {
        FltObjects->FileObject->CurrentByteOffset.QuadPart = resolvedOffset.QuadPart + bytesRead;
    }

    Event->ActionResult = ActionQuarantined;
    SetEventOriginalPath(Event, Context->OriginalPath);
    SetEventQuarantinePath(Event, Context->QuarantinePath);
    Data->IoStatus.Status = STATUS_SUCCESS;
    Data->IoStatus.Information = bytesRead;
    return FLT_PREOP_COMPLETE;
}

static
NTSTATUS
CompleteNameInformationFromContext(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PPS_QUARANTINE_WRITE_CONTEXT Context
    )
{
    PVOID buffer;
    ULONG length;
    PFILE_NAME_INFORMATION nameInfo;
    ULONG required;

    if (Context == NULL || Context->OriginalPathLength == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    buffer = Data->Iopb->Parameters.QueryFileInformation.InfoBuffer;
    length = Data->Iopb->Parameters.QueryFileInformation.Length;
    if (buffer == NULL || length < sizeof(FILE_NAME_INFORMATION)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    nameInfo = (PFILE_NAME_INFORMATION)buffer;
    required = FIELD_OFFSET(FILE_NAME_INFORMATION, FileName) +
        Context->OriginalPathLength * sizeof(WCHAR);
    if (length < required) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    __try {
        nameInfo->FileNameLength = Context->OriginalPathLength * sizeof(WCHAR);
        RtlCopyMemory(nameInfo->FileName, Context->OriginalPath, nameInfo->FileNameLength);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }

    Data->IoStatus.Information = required;
    return STATUS_SUCCESS;
}

static
NTSTATUS
CompleteQueryInformationFromContext(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ PPS_QUARANTINE_WRITE_CONTEXT Context
    )
{
    FILE_INFORMATION_CLASS infoClass;
    PVOID buffer;
    ULONG length;
    ULONG bytesReturned = 0;
    NTSTATUS status;

    if (Context == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    infoClass = Data->Iopb->Parameters.QueryFileInformation.FileInformationClass;
    if (infoClass == FileNameInformation || infoClass == FileNormalizedNameInformation) {
        return CompleteNameInformationFromContext(Data, Context);
    }

    if (Context->QuarantineFileObject == NULL) {
        return STATUS_NOT_SUPPORTED;
    }

    buffer = Data->Iopb->Parameters.QueryFileInformation.InfoBuffer;
    length = Data->Iopb->Parameters.QueryFileInformation.Length;
    if (buffer == NULL || length == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    status = FltQueryInformationFile(
        FltObjects->Instance,
        Context->QuarantineFileObject,
        buffer,
        length,
        infoClass,
        &bytesReturned);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    Data->IoStatus.Information = bytesReturned;
    return STATUS_SUCCESS;
}

static
BOOLEAN
BuildDirectoryEntryFullPath(
    _In_ PCWSTR DirectoryPath,
    _In_ const WCHAR* FileName,
    _In_ USHORT FileNameLengthChars,
    _Out_writes_(OutputCch) PWCHAR Output,
    _In_ SIZE_T OutputCch
    )
{
    size_t directoryLen;

    if (DirectoryPath == NULL || FileName == NULL || Output == NULL || OutputCch == 0) {
        return FALSE;
    }

    if (!NT_SUCCESS(RtlStringCchCopyW(Output, OutputCch, DirectoryPath))) {
        return FALSE;
    }

    directoryLen = wcslen(Output);
    if (directoryLen == 0 || Output[directoryLen - 1] != L'\\') {
        if (!NT_SUCCESS(RtlStringCchCatW(Output, OutputCch, L"\\"))) {
            return FALSE;
        }
    }

    if (!NT_SUCCESS(RtlStringCchCatNW(Output, OutputCch, FileName, FileNameLengthChars))) {
        return FALSE;
    }

    return TRUE;
}

static
BOOLEAN
QueryQuarantineFileNetworkInfo(
    _In_ PCWSTR QuarantinePath,
    _Out_ PFILE_NETWORK_OPEN_INFORMATION NetworkInfo
    )
{
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES objectAttributes;
    IO_STATUS_BLOCK ioStatus;
    HANDLE handle = NULL;
    NTSTATUS status;

    if (QuarantinePath == NULL || NetworkInfo == NULL) {
        return FALSE;
    }

    RtlInitUnicodeString(&path, QuarantinePath);
    InitializeObjectAttributes(&objectAttributes, &path, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    status = ZwCreateFile(
        &handle,
        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        &objectAttributes,
        &ioStatus,
        NULL,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
        NULL,
        0);
    if (!NT_SUCCESS(status)) {
        return FALSE;
    }

    status = ZwQueryInformationFile(
        handle,
        &ioStatus,
        NetworkInfo,
        sizeof(*NetworkInfo),
        FileNetworkOpenInformation);
    ZwClose(handle);
    return NT_SUCCESS(status);
}

static
VOID
RewriteDirectoryEntryMetadata(
    _In_ FILE_INFORMATION_CLASS InfoClass,
    _Inout_ PVOID Entry,
    _In_ const FILE_NETWORK_OPEN_INFORMATION* NetworkInfo
    )
{
    if (Entry == NULL || NetworkInfo == NULL) {
        return;
    }

    switch (InfoClass) {
        case FileDirectoryInformation:
        {
            PFILE_DIRECTORY_INFORMATION info = (PFILE_DIRECTORY_INFORMATION)Entry;
            info->CreationTime = NetworkInfo->CreationTime;
            info->LastAccessTime = NetworkInfo->LastAccessTime;
            info->LastWriteTime = NetworkInfo->LastWriteTime;
            info->ChangeTime = NetworkInfo->ChangeTime;
            info->EndOfFile = NetworkInfo->EndOfFile;
            info->AllocationSize = NetworkInfo->AllocationSize;
            info->FileAttributes = NetworkInfo->FileAttributes;
            break;
        }
        case FileFullDirectoryInformation:
        {
            PFILE_FULL_DIR_INFORMATION info = (PFILE_FULL_DIR_INFORMATION)Entry;
            info->CreationTime = NetworkInfo->CreationTime;
            info->LastAccessTime = NetworkInfo->LastAccessTime;
            info->LastWriteTime = NetworkInfo->LastWriteTime;
            info->ChangeTime = NetworkInfo->ChangeTime;
            info->EndOfFile = NetworkInfo->EndOfFile;
            info->AllocationSize = NetworkInfo->AllocationSize;
            info->FileAttributes = NetworkInfo->FileAttributes;
            break;
        }
        case FileBothDirectoryInformation:
        {
            PFILE_BOTH_DIR_INFORMATION info = (PFILE_BOTH_DIR_INFORMATION)Entry;
            info->CreationTime = NetworkInfo->CreationTime;
            info->LastAccessTime = NetworkInfo->LastAccessTime;
            info->LastWriteTime = NetworkInfo->LastWriteTime;
            info->ChangeTime = NetworkInfo->ChangeTime;
            info->EndOfFile = NetworkInfo->EndOfFile;
            info->AllocationSize = NetworkInfo->AllocationSize;
            info->FileAttributes = NetworkInfo->FileAttributes;
            break;
        }
        case FileIdBothDirectoryInformation:
        {
            PFILE_ID_BOTH_DIR_INFORMATION info = (PFILE_ID_BOTH_DIR_INFORMATION)Entry;
            info->CreationTime = NetworkInfo->CreationTime;
            info->LastAccessTime = NetworkInfo->LastAccessTime;
            info->LastWriteTime = NetworkInfo->LastWriteTime;
            info->ChangeTime = NetworkInfo->ChangeTime;
            info->EndOfFile = NetworkInfo->EndOfFile;
            info->AllocationSize = NetworkInfo->AllocationSize;
            info->FileAttributes = NetworkInfo->FileAttributes;
            break;
        }
        case FileIdFullDirectoryInformation:
        {
            PFILE_ID_FULL_DIR_INFORMATION info = (PFILE_ID_FULL_DIR_INFORMATION)Entry;
            info->CreationTime = NetworkInfo->CreationTime;
            info->LastAccessTime = NetworkInfo->LastAccessTime;
            info->LastWriteTime = NetworkInfo->LastWriteTime;
            info->ChangeTime = NetworkInfo->ChangeTime;
            info->EndOfFile = NetworkInfo->EndOfFile;
            info->AllocationSize = NetworkInfo->AllocationSize;
            info->FileAttributes = NetworkInfo->FileAttributes;
            break;
        }
        default:
            break;
    }
}

static
BOOLEAN
GetDirectoryEntryView(
    _In_ FILE_INFORMATION_CLASS InfoClass,
    _Inout_ PVOID Entry,
    _Out_ PULONG NextEntryOffset,
    _Out_ PULONG FileNameLength,
    _Outptr_ PWCHAR* FileName
    )
{
    if (Entry == NULL || NextEntryOffset == NULL || FileNameLength == NULL || FileName == NULL) {
        return FALSE;
    }

    switch (InfoClass) {
        case FileDirectoryInformation:
        {
            PFILE_DIRECTORY_INFORMATION info = (PFILE_DIRECTORY_INFORMATION)Entry;
            *NextEntryOffset = info->NextEntryOffset;
            *FileNameLength = info->FileNameLength;
            *FileName = info->FileName;
            return TRUE;
        }
        case FileFullDirectoryInformation:
        {
            PFILE_FULL_DIR_INFORMATION info = (PFILE_FULL_DIR_INFORMATION)Entry;
            *NextEntryOffset = info->NextEntryOffset;
            *FileNameLength = info->FileNameLength;
            *FileName = info->FileName;
            return TRUE;
        }
        case FileBothDirectoryInformation:
        {
            PFILE_BOTH_DIR_INFORMATION info = (PFILE_BOTH_DIR_INFORMATION)Entry;
            *NextEntryOffset = info->NextEntryOffset;
            *FileNameLength = info->FileNameLength;
            *FileName = info->FileName;
            return TRUE;
        }
        case FileIdBothDirectoryInformation:
        {
            PFILE_ID_BOTH_DIR_INFORMATION info = (PFILE_ID_BOTH_DIR_INFORMATION)Entry;
            *NextEntryOffset = info->NextEntryOffset;
            *FileNameLength = info->FileNameLength;
            *FileName = info->FileName;
            return TRUE;
        }
        case FileIdFullDirectoryInformation:
        {
            PFILE_ID_FULL_DIR_INFORMATION info = (PFILE_ID_FULL_DIR_INFORMATION)Entry;
            *NextEntryOffset = info->NextEntryOffset;
            *FileNameLength = info->FileNameLength;
            *FileName = info->FileName;
            return TRUE;
        }
        default:
            return FALSE;
    }
}

static
FLT_PREOP_CALLBACK_STATUS
PerformSyntheticQuarantineWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Inout_ PPS_QUARANTINE_WRITE_CONTEXT Context,
    _Inout_ DLP_FILE_EVENT* Event
    )
{
    LARGE_INTEGER resolvedOffset;
    ULONG length;
    PUCHAR buffer = NULL;
    ULONG bytesWritten = 0;
    NTSTATUS status;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        Data->IoStatus.Status = STATUS_UNSUCCESSFUL;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    length = Data->Iopb->Parameters.Write.Length;
    if (length == 0) {
        Event->ActionResult = ActionQuarantined;
        SetEventOriginalPath(Event, Context->OriginalPath);
        SetEventQuarantinePath(Event, Context->QuarantinePath);
        Data->IoStatus.Status = STATUS_SUCCESS;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    if (!GetWriteBufferAddress(Data, &buffer, length)) {
        Data->IoStatus.Status = STATUS_INVALID_USER_BUFFER;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    status = ResolveWriteOffset(
        FltObjects,
        Context,
        Data->Iopb->Parameters.Write.ByteOffset,
        &resolvedOffset);
    if (!NT_SUCCESS(status)) {
        Data->IoStatus.Status = status;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    status = FltWriteFile(
        FltObjects->Instance,
        Context->QuarantineFileObject,
        &resolvedOffset,
        length,
        buffer,
        FLTFL_IO_OPERATION_DO_NOT_UPDATE_BYTE_OFFSET,
        &bytesWritten,
        NULL,
        NULL);
    if (!NT_SUCCESS(status) || bytesWritten != length) {
        Data->IoStatus.Status = !NT_SUCCESS(status) ? status : STATUS_UNSUCCESSFUL;
        Data->IoStatus.Information = bytesWritten;
        return FLT_PREOP_COMPLETE;
    }

    if (Data->Iopb->Parameters.Write.ByteOffset.HighPart == -1 &&
        (ULONG)Data->Iopb->Parameters.Write.ByteOffset.LowPart == FILE_USE_FILE_POINTER_POSITION) {
        FltObjects->FileObject->CurrentByteOffset.QuadPart = resolvedOffset.QuadPart + bytesWritten;
    }

    Event->ActionResult = ActionQuarantined;
    SetEventOriginalPath(Event, Context->OriginalPath);
    SetEventQuarantinePath(Event, Context->QuarantinePath);
    Data->IoStatus.Status = STATUS_SUCCESS;
    Data->IoStatus.Information = bytesWritten;
    return FLT_PREOP_COMPLETE;
}

static
FLT_PREOP_CALLBACK_STATUS
HandleClassifiedFileOperation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ DLP_EVENT_TYPE EventType,
    _In_ BOOLEAN AllowQuarantineRedirect,
    _Inout_opt_ PVOID* CompletionContext
    )
{
    PDLP_FILE_EVENT event;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    PPS_QUARANTINE_WRITE_CONTEXT writeContext = NULL;
    PPS_CREATE_REDIRECT_COMPLETION redirectCompletion = NULL;
    ACTION_RESULT action;
    NTSTATUS status;
    FLT_PREOP_CALLBACK_STATUS preopStatus;

    event = FileEventAllocate();
    if (event == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (!BuildFileEvent(Data, FltObjects, EventType, event, &nameInfo)) {
        FileEventFree(event);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (ProtectIsPathProtected(event->FileName, event->ProcessId) &&
        (EventType != EventFileCreate ||
         (Data->Iopb->Parameters.Create.SecurityContext != NULL &&
          FlagOn(Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess,
              DELETE | FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES |
              WRITE_DAC | WRITE_OWNER)))) {
        event->ActionResult = ActionBlocked;
        FileEventEnqueue(event);
        FltReleaseFileNameInformation(nameInfo);
        FileEventFree(event);
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    if (PolicyEngineQueryEdrCredentialStoreAction() == FileActionBlock &&
        IsCredentialStoreFilePath(event->FileName) &&
        !ProtectShouldBypassDlp(event->ProcessId)) {
        event->ActionResult = ActionBlocked;
        FileEventEnqueue(event);
        FltReleaseFileNameInformation(nameInfo);
        FileEventFree(event);
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    if (EventType != EventFileRead &&
        EdrContainmentShouldBlockFileMutation(event->ProcessId) &&
        !ProtectIsMaintenanceProcess(event->ProcessId)) {
        event->ActionResult = ActionBlocked;
        FileEventEnqueue(event);
        FltReleaseFileNameInformation(nameInfo);
        FileEventFree(event);
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    if (EventType == EventFileWrite) {
        status = FltGetStreamHandleContext(FltObjects->Instance, FltObjects->FileObject, &writeContext);
        if (NT_SUCCESS(status) && writeContext != NULL) {
            preopStatus = PerformSyntheticQuarantineWrite(Data, FltObjects, writeContext, event);
            FileEventEnqueue(event);
            FltReleaseContext(writeContext);
            FltReleaseFileNameInformation(nameInfo);
            FileEventFree(event);
            return preopStatus;
        }
        if (IsPathInsideQuarantineRoot(event->FileName)) {
            event->ActionResult = ActionQuarantined;
            SetEventOriginalPath(event, NULL);
            SetEventQuarantinePath(event, event->FileName);
            FileEventEnqueue(event);
            FltReleaseFileNameInformation(nameInfo);
            FileEventFree(event);
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
        }
    }

    action = ProtectIsMaintenanceProcess(event->ProcessId)
        ? ActionAllowed
        : PolicyEngineQueryFileAction(
            event->ProcessId,
            event->ProcessName,
            event->FileName,
            EventType,
            event->Direction,
            event->Channel);
    event->ActionResult = action;

    if (action == ActionBlocked || action == ActionQuarantined) {
        DLP_LOG(DLP_DEBUG_WARN,
            "File blocked: pid=%lu event=%lu direction=%lu channel=%lu action=%lu process=%ws path=%ws",
            event->ProcessId,
            (ULONG)EventType,
            (ULONG)event->Direction,
            (ULONG)event->Channel,
            (ULONG)action,
            event->ProcessName,
            event->FileName);
    } else if (event->Channel == FileChannelVmware) {
        DLP_LOG(DLP_DEBUG_VERBOSE,
            "VMware file decision: pid=%lu event=%lu direction=%lu action=%lu process=%ws path=%ws",
            event->ProcessId,
            (ULONG)EventType,
            (ULONG)event->Direction,
            (ULONG)action,
            event->ProcessName,
            event->FileName);
    }

    if (EventType == EventFileCreate && action != ActionBlocked &&
        PolicyEngineShouldStageOutbound(event->ProcessId, event->ProcessName,
            event->Direction, event->Channel) &&
        TryStageOutboundCreate(Data, nameInfo, event)) {
        FileEventEnqueue(event);
        FltReleaseFileNameInformation(nameInfo);
        FileEventFree(event);
        return FLT_PREOP_COMPLETE;
    }

    if (action == ActionQuarantined &&
        AllowQuarantineRedirect &&
        TryRedirectToQuarantine(Data, nameInfo, event, &redirectCompletion)) {
        if (CompletionContext != NULL) {
            *CompletionContext = redirectCompletion;
        }
        FileEventEnqueue(event);
        FltReleaseFileNameInformation(nameInfo);
        FileEventFree(event);
        return redirectCompletion != NULL ? FLT_PREOP_SUCCESS_WITH_CALLBACK : FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (action == ActionQuarantined && EventType == EventFileWrite) {
        status = EnsureSyntheticWriteContext(Data, FltObjects, nameInfo, event, &writeContext);
        if (NT_SUCCESS(status) && writeContext != NULL) {
            preopStatus = PerformSyntheticQuarantineWrite(Data, FltObjects, writeContext, event);
            FileEventEnqueue(event);
            FltReleaseContext(writeContext);
            FltReleaseFileNameInformation(nameInfo);
            FileEventFree(event);
            return preopStatus;
        }
    }

    FileEventEnqueue(event);
    FltReleaseFileNameInformation(nameInfo);
    FileEventFree(event);

    if (action == ActionBlocked || action == ActionQuarantined) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_POSTOP_CALLBACK_STATUS
PostCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
    )
{
    PPS_CREATE_REDIRECT_COMPLETION redirectCompletion = (PPS_CREATE_REDIRECT_COMPLETION)CompletionContext;
    PPS_QUARANTINE_WRITE_CONTEXT context = NULL;
    PPS_QUARANTINE_WRITE_CONTEXT existing = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(Flags);

    if (redirectCompletion == NULL) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (NT_SUCCESS(Data->IoStatus.Status) &&
        FltObjects != NULL &&
        FltObjects->Instance != NULL &&
        FltObjects->FileObject != NULL &&
        KeGetCurrentIrql() == PASSIVE_LEVEL) {
        status = FltAllocateContext(
            gFilterHandle,
            FLT_STREAMHANDLE_CONTEXT,
            sizeof(PS_QUARANTINE_WRITE_CONTEXT),
            NonPagedPoolNx,
            (PFLT_CONTEXT*)&context);
        if (NT_SUCCESS(status) && context != NULL) {
            RtlZeroMemory(context, sizeof(*context));
            context->RedirectedByCreate = TRUE;
            context->MappingRegistered = TRUE;
            context->AppendWritesToEnd = redirectCompletion->AppendWritesToEnd;
            context->OutboundStaging = redirectCompletion->OutboundStaging;
            context->ProcessId = redirectCompletion->ProcessId;
            context->ProcessNameLength = min(
                redirectCompletion->ProcessNameLength,
                (USHORT)(ARRAYSIZE(context->ProcessName) - 1));
            context->Direction = redirectCompletion->Direction;
            context->Channel = redirectCompletion->Channel;
            context->Timestamp = redirectCompletion->Timestamp;
            context->OriginalPathLength = min(
                redirectCompletion->OriginalPathLength,
                (USHORT)(ARRAYSIZE(context->OriginalPath) - 1));
            context->QuarantinePathLength = min(
                redirectCompletion->QuarantinePathLength,
                (USHORT)(ARRAYSIZE(context->QuarantinePath) - 1));
            RtlCopyMemory(
                context->OriginalPath,
                redirectCompletion->OriginalPath,
                context->OriginalPathLength * sizeof(WCHAR));
            context->OriginalPath[context->OriginalPathLength] = L'\0';
            RtlCopyMemory(
                context->ProcessName,
                redirectCompletion->ProcessName,
                context->ProcessNameLength * sizeof(WCHAR));
            context->ProcessName[context->ProcessNameLength] = L'\0';
            RtlCopyMemory(
                context->QuarantinePath,
                redirectCompletion->QuarantinePath,
                context->QuarantinePathLength * sizeof(WCHAR));
            context->QuarantinePath[context->QuarantinePathLength] = L'\0';

            if (context->OutboundStaging) {
                status = PersistOutboundStagingMetadata(FltObjects, context);
                if (!NT_SUCCESS(status)) {
                    UnregisterOutboundStagingMapping(context->QuarantinePath);
                    FltReleaseContext(context);
                    context = NULL;
                    FltCancelFileOpen(FltObjects->Instance, FltObjects->FileObject);
                    Data->IoStatus.Status = status;
                    Data->IoStatus.Information = 0;
                    goto PostCreateExit;
                }
            }

            context->QuarantineFileObject = FltObjects->FileObject;
            ObReferenceObject(context->QuarantineFileObject);
            if (!context->OutboundStaging) {
                RegisterQuarantineMapping(context->OriginalPath, context->QuarantinePath);
            }

            status = FltSetStreamHandleContext(
                FltObjects->Instance,
                FltObjects->FileObject,
                FLT_SET_CONTEXT_KEEP_IF_EXISTS,
                context,
                (PFLT_CONTEXT*)&existing);
            if (existing != NULL) {
                FltReleaseContext(existing);
            }
            FltReleaseContext(context);
        }
    }

PostCreateExit:
    ExFreePool(redirectCompletion);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

FLT_PREOP_CALLBACK_STATUS
PreRead(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
    )
{
    PDLP_FILE_EVENT event;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    PPS_QUARANTINE_WRITE_CONTEXT writeContext = NULL;
    NTSTATUS status;
    ACTION_RESULT action;
    FLT_PREOP_CALLBACK_STATUS preopStatus;

    UNREFERENCED_PARAMETER(CompletionContext);
    PAGED_CODE();

    if (Data->RequestorMode != UserMode ||
        FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (ShouldBypassFileOperation(Data)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    event = FileEventAllocate();
    if (event == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (!BuildFileEvent(Data, FltObjects, EventFileRead, event, &nameInfo)) {
        FileEventFree(event);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (IsOperatingSystemReadPath(event->FileName)) {
        FltReleaseFileNameInformation(nameInfo);
        FileEventFree(event);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltGetStreamHandleContext(FltObjects->Instance, FltObjects->FileObject, &writeContext);
    if (NT_SUCCESS(status) && writeContext != NULL) {
        preopStatus = PerformSyntheticQuarantineRead(Data, FltObjects, writeContext, event);
        FileEventEnqueue(event);
        FltReleaseContext(writeContext);
        FltReleaseFileNameInformation(nameInfo);
        FileEventFree(event);
        return preopStatus;
    }

    if (PolicyEngineShouldInspectOutboundRead(
            event->ProcessId,
            event->ProcessName,
            event->Direction,
            event->Channel)) {
        if (!PopulateFileIdentity(FltObjects, event)) {
            action = PolicyEngineGetContentFailureAction(event->Channel);
            event->ActionResult = action;
            FileEventEnqueue(event);
        } else if (!PolicyEngineTryGetFileVerdict(
                event->FileName,
                event->FileSize,
                event->FileSizeHigh,
                event->LastWriteTimeLow,
                event->LastWriteTimeHigh,
                &action)) {
            /* Publish the request before waiting so the broker can scan this file. */
            event->ActionResult = ActionLogged;
            status = FileEventEnqueue(event);
            if (NT_SUCCESS(status)) {
                action = PolicyEngineWaitForFileVerdict(
                    event->FileName,
                    event->Channel,
                    event->FileSize,
                    event->FileSizeHigh,
                    event->LastWriteTimeLow,
                    event->LastWriteTimeHigh,
                    MAX_INTERACTIVE_VERDICT_WAIT_MS);
            } else {
                action = ActionBlocked;
            }
        } else {
            event->ActionResult = action;
            FileEventEnqueue(event);
        }
        if (action == ActionBlocked || action == ActionQuarantined) {
            DLP_LOG(DLP_DEBUG_WARN,
                "Outbound content blocked: pid=%lu direction=%lu channel=%lu action=%lu process=%ws path=%ws",
                event->ProcessId,
                (ULONG)event->Direction,
                (ULONG)event->Channel,
                (ULONG)action,
                event->ProcessName,
                event->FileName);
        } else {
            DLP_LOG(DLP_DEBUG_VERBOSE,
                "Outbound content decision: pid=%lu direction=%lu action=%lu process=%ws path=%ws",
                event->ProcessId,
                (ULONG)event->Direction,
                (ULONG)action,
                event->ProcessName,
                event->FileName);
        }
        FltReleaseFileNameInformation(nameInfo);
        FileEventFree(event);
        if (action == ActionBlocked || action == ActionQuarantined) {
            Data->IoStatus.Status = STATUS_ACCESS_DENIED;
            Data->IoStatus.Information = 0;
            return FLT_PREOP_COMPLETE;
        }
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    action = ProtectIsMaintenanceProcess(event->ProcessId)
        ? ActionAllowed
        : PolicyEngineQueryFileAction(
            event->ProcessId,
            event->ProcessName,
            event->FileName,
            EventFileRead,
            event->Direction,
            event->Channel);
    event->ActionResult = action;
    FileEventEnqueue(event);
    FltReleaseFileNameInformation(nameInfo);
    FileEventFree(event);
    if (action == ActionBlocked || action == ActionQuarantined) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS
PreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
    )
{
    PAGED_CODE();

    if (IsCreateMutationIntent(Data)) {
        FLT_PREOP_CALLBACK_STATUS productStatus = BlockProtectedProductMutation(Data);
        if (productStatus == FLT_PREOP_COMPLETE) return productStatus;
    }

    if (Data->RequestorMode != UserMode ||
        FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (ShouldBypassFileOperation(Data)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    if (!IsCreateMutationIntent(Data)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    if (TryBindOutboundStagingCreate(Data, CompletionContext)) {
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }

    return HandleClassifiedFileOperation(Data, FltObjects, EventFileCreate, TRUE, CompletionContext);
}

FLT_PREOP_CALLBACK_STATUS
PreCleanup(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
    )
{
    PPS_QUARANTINE_WRITE_CONTEXT context = NULL;
    PDLP_FILE_EVENT event = NULL;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    FILE_STANDARD_INFORMATION standardInfo;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(CompletionContext);
    PAGED_CODE();

    /* VMware clipboard copy can write the destination directly without a
       staging-file read. Queue a post-write content scan when that handle is
       cleaned up so sensitive data cannot remain at the destination. */
    if (Data->RequestorMode == UserMode &&
        FltObjects->FileObject != NULL &&
        FltObjects->FileObject->WriteAccess &&
        !ShouldBypassFileOperation(Data)) {
        event = FileEventAllocate();
        if (event != NULL &&
            BuildFileEvent(Data, FltObjects, EventFileInboundReady, event, &nameInfo)) {
            if (event->Channel == FileChannelVmware &&
                event->Direction == FileDirectionInbound &&
                !IsOperatingSystemReadPath(event->FileName)) {
                FltFlushBuffers(FltObjects->Instance, FltObjects->FileObject);
                PopulateFileIdentity(FltObjects, event);
                event->ActionResult = ActionLogged;
                DLP_LOG(DLP_DEBUG_INFO,
                    "Inbound file ready: pid=%lu process=%ws path=%ws size=%lu:%lu",
                    event->ProcessId,
                    event->ProcessName,
                    event->FileName,
                    event->FileSizeHigh,
                    event->FileSize);
                FileEventEnqueue(event);
            }
            FltReleaseFileNameInformation(nameInfo);
        }
        if (event != NULL) {
            FileEventFree(event);
            event = NULL;
        }
    }

    status = FltGetStreamHandleContext(
        FltObjects->Instance, FltObjects->FileObject, &context);
    if (!NT_SUCCESS(status) || context == NULL) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!context->OutboundStaging ||
        InterlockedCompareExchange(&context->CompletionEventQueued, 1, 0) != 0) {
        FltReleaseContext(context);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    FltFlushBuffers(FltObjects->Instance, FltObjects->FileObject);
    event = FileEventAllocate();
    if (event != NULL) {
        RtlZeroMemory(event, sizeof(*event));
        event->EventType = EventFileOutboundReady;
        event->ProcessId = context->ProcessId;
        event->ProcessNameLength = context->ProcessNameLength;
        event->Direction = context->Direction;
        event->Channel = context->Channel;
        event->ActionResult = ActionQuarantined;
        KeQuerySystemTime(&event->Timestamp);
        RtlCopyMemory(event->ProcessName, context->ProcessName,
            context->ProcessNameLength * sizeof(WCHAR));
        event->ProcessName[event->ProcessNameLength] = L'\0';
        event->FileNameLength = context->OriginalPathLength;
        RtlCopyMemory(event->FileName, context->OriginalPath,
            context->OriginalPathLength * sizeof(WCHAR));
        event->FileName[event->FileNameLength] = L'\0';
        SetEventOriginalPath(event, context->OriginalPath);
        SetEventQuarantinePath(event, context->QuarantinePath);
        RtlZeroMemory(&standardInfo, sizeof(standardInfo));
        if (NT_SUCCESS(FltQueryInformationFile(FltObjects->Instance,
                FltObjects->FileObject, &standardInfo, sizeof(standardInfo),
                FileStandardInformation, NULL))) {
            event->FileSize = standardInfo.EndOfFile.QuadPart > MAXULONG
                ? MAXULONG : (ULONG)standardInfo.EndOfFile.QuadPart;
        }
        status = FileEventEnqueue(event);
        if (NT_SUCCESS(status)) {
            UnregisterOutboundStagingMapping(context->QuarantinePath);
            context->MappingRegistered = FALSE;
        }
        FileEventFree(event);
    }
    FltReleaseContext(context);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS
PreWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
    )
{
    UNREFERENCED_PARAMETER(CompletionContext);
    PAGED_CODE();

    /* Cache Manager paging writes can arrive while NTFS FCB resources are held.
       Never query names, issue nested file I/O, or wait for policy on this path. */
    if (FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    {
        FLT_PREOP_CALLBACK_STATUS productStatus = BlockProtectedProductMutation(Data);
        if (productStatus == FLT_PREOP_COMPLETE) return productStatus;
    }

    if (Data->RequestorMode != UserMode) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (ShouldBypassFileOperation(Data)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    return HandleClassifiedFileOperation(Data, FltObjects, EventFileWrite, FALSE, NULL);
}

FLT_PREOP_CALLBACK_STATUS
PreQueryInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
    )
{
    PPS_QUARANTINE_WRITE_CONTEXT writeContext = NULL;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(CompletionContext);
    PAGED_CODE();

    if (Data->RequestorMode != UserMode) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltGetStreamHandleContext(FltObjects->Instance, FltObjects->FileObject, &writeContext);
    if (!NT_SUCCESS(status) || writeContext == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = CompleteQueryInformationFromContext(Data, FltObjects, writeContext);
    FltReleaseContext(writeContext);
    if (status == STATUS_NOT_SUPPORTED) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    Data->IoStatus.Status = status;
    if (!NT_SUCCESS(status)) {
        Data->IoStatus.Information = 0;
    }
    return FLT_PREOP_COMPLETE;
}

FLT_PREOP_CALLBACK_STATUS
PreDirectoryControl(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
    )
{
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    PAGED_CODE();
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static
FLT_POSTOP_CALLBACK_STATUS
PostDirectoryControlWithScratch(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags,
    _Inout_ PPS_DIRECTORY_POST_SCRATCH Scratch
    )
{
    PFLT_FILE_NAME_INFORMATION directoryName = NULL;
    PVOID entry;
    FILE_INFORMATION_CLASS infoClass;
    ULONG nextOffset;
    ULONG fileNameLength;
    PWCHAR fileName;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    UNREFERENCED_PARAMETER(Flags);
    PAGED_CODE();

    if (!NT_SUCCESS(Data->IoStatus.Status) ||
        Data->Iopb->MinorFunction != IRP_MN_QUERY_DIRECTORY ||
        KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    infoClass = Data->Iopb->Parameters.DirectoryControl.QueryDirectory.FileInformationClass;
    if (infoClass != FileDirectoryInformation &&
        infoClass != FileFullDirectoryInformation &&
        infoClass != FileBothDirectoryInformation &&
        infoClass != FileIdBothDirectoryInformation &&
        infoClass != FileIdFullDirectoryInformation) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (!NT_SUCCESS(FltGetFileNameInformation(
            Data,
            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
            &directoryName)) ||
        directoryName == NULL) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    FltParseFileNameInformation(directoryName);
    entry = Data->Iopb->Parameters.DirectoryControl.QueryDirectory.DirectoryBuffer;
    if (entry == NULL) {
        FltReleaseFileNameInformation(directoryName);
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    while (entry != NULL &&
           GetDirectoryEntryView(infoClass, entry, &nextOffset, &fileNameLength, &fileName)) {
        if (BuildDirectoryEntryFullPath(
                directoryName->Name.Buffer,
                fileName,
                (USHORT)(fileNameLength / sizeof(WCHAR)),
                Scratch->OriginalPath,
                ARRAYSIZE(Scratch->OriginalPath)) &&
            LookupQuarantineMapping(
                Scratch->OriginalPath,
                Scratch->QuarantinePath,
                ARRAYSIZE(Scratch->QuarantinePath)) &&
            QueryQuarantineFileNetworkInfo(Scratch->QuarantinePath, &Scratch->NetworkInfo)) {
            RewriteDirectoryEntryMetadata(infoClass, entry, &Scratch->NetworkInfo);
        }

        if (nextOffset == 0) {
            break;
        }
        entry = (PUCHAR)entry + nextOffset;
    }

    FltReleaseFileNameInformation(directoryName);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

FLT_POSTOP_CALLBACK_STATUS
PostDirectoryControl(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
    )
{
    PPS_DIRECTORY_POST_SCRATCH scratch;
    FLT_POSTOP_CALLBACK_STATUS status;

    PAGED_CODE();
    scratch = (PPS_DIRECTORY_POST_SCRATCH)ExAllocatePool2(
        POOL_FLAG_PAGED,
        sizeof(*scratch),
        'dPsP');
    if (scratch == NULL) return FLT_POSTOP_FINISHED_PROCESSING;
    status = PostDirectoryControlWithScratch(
        Data, FltObjects, CompletionContext, Flags, scratch);
    ExFreePool(scratch);
    return status;
}

FLT_PREOP_CALLBACK_STATUS
PreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
    )
{
    FILE_INFORMATION_CLASS infoClass;
    DLP_EVENT_TYPE eventType;

    UNREFERENCED_PARAMETER(CompletionContext);
    PAGED_CODE();

    infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    if (infoClass == FileDispositionInformation ||
        infoClass == FileDispositionInformationEx ||
        infoClass == FileRenameInformation ||
        infoClass == FileRenameInformationEx ||
        infoClass == FileLinkInformation ||
        infoClass == FileLinkInformationEx ||
        infoClass == FileEndOfFileInformation ||
        infoClass == FileAllocationInformation) {
        FLT_PREOP_CALLBACK_STATUS productStatus = BlockProtectedProductMutation(Data);
        if (productStatus == FLT_PREOP_COMPLETE) return productStatus;
    }

    if (Data->RequestorMode != UserMode) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (ShouldBypassFileOperation(Data)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    if (infoClass == FileDispositionInformation ||
        infoClass == FileDispositionInformationEx) {
        eventType = EventFileDelete;
    } else if (infoClass == FileRenameInformation ||
               infoClass == FileRenameInformationEx) {
        eventType = EventFileRename;
    } else {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    return HandleClassifiedFileOperation(Data, FltObjects, eventType, FALSE, NULL);
}

FLT_PREOP_CALLBACK_STATUS
PreSetSecurity(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
    )
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    PAGED_CODE();
    return BlockProtectedProductMutation(Data);
}
