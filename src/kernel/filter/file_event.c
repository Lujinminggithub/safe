/*
 * file_event.c - fixed-size ring buffer for file events
 */

#include "file_event.h"
#include "../common/shared_events.h"
#include "../edr/edr_event_queue.h"
#include "../edr/edr_record_builder.h"
#include "process_tracker.h"

#undef DLP_LOG
#define DLP_LOG(level, fmt, ...) DLP_LOG_MODULE(level, "fltmgr", fmt, ##__VA_ARGS__)
#include "../core/protect.h"
#include "../policy/policy_engine.h"

static FILE_EVENT_BUFFER gEventBuffer;
static NPAGED_LOOKASIDE_LIST gFileEventLookaside;
static BOOLEAN gFileEventLookasideInitialized;
static NPAGED_LOOKASIDE_LIST gFileEdrPayloadLookaside;
static BOOLEAN gFileEdrPayloadLookasideInitialized;

#define FILE_EVENT_SLOT_SIZE (sizeof(DLP_FILE_EVENT))
#define FILE_EVENT_POOL_TAG 'EvtF'
#define FILE_EVENT_OUTBOUND_RESERVE_SLOTS 32UL

static
VOID
FileEventEmitEdr(
    _In_ const DLP_FILE_EVENT* Event
    )
{
    PUCHAR payload;
    EDR_RECORD_BUILDER builder;
    PS_EDR_ACTOR_RECORD actor;
    PS_EDR_FILE_OPERATION_RECORD operation;
    PS_EDR_FILE_IDENTITY_RECORD identity;
    PS_EDR_EVENT_CONTEXT context;
    UNICODE_STRING path;
    LONGLONG createTime = 0;
    ULONG parentProcessId = 0;
    NTSTATUS status;

    if (!gFileEdrPayloadLookasideInitialized) return;
    payload = (PUCHAR)ExAllocateFromNPagedLookasideList(&gFileEdrPayloadLookaside);
    if (payload == NULL) return;
    status = EdrRecordBuilderInitialize(&builder, payload, PS_EDR_MAX_PAYLOAD_SIZE);
    if (!NT_SUCCESS(status)) goto Exit;

    (VOID)ProcessTrackerGetInstanceById(
        (HANDLE)(ULONG_PTR)Event->ProcessId, &createTime, &parentProcessId);
    RtlZeroMemory(&actor, sizeof(actor));
    actor.ProcessId = Event->ProcessId;
    actor.ParentProcessId = parentProcessId;
    actor.ProcessCreateTime100ns = (ULONGLONG)createTime;
    if (!NT_SUCCESS(EdrRecordBuilderAppend(
            &builder, PsEdrRecordActor, 0, &actor, sizeof(actor)))) goto Exit;

    RtlZeroMemory(&operation, sizeof(operation));
    operation.Operation = (USHORT)Event->EventType;
    operation.Direction = (UCHAR)Event->Direction;
    operation.Channel = (UCHAR)Event->Channel;
    operation.Action = (UCHAR)Event->ActionResult;
    if (!NT_SUCCESS(EdrRecordBuilderAppend(
            &builder, PsEdrRecordFileOperation, 0, &operation, sizeof(operation)))) goto Exit;

    RtlZeroMemory(&identity, sizeof(identity));
    identity.FileSize = ((ULONGLONG)Event->FileSizeHigh << 32) | Event->FileSize;
    identity.LastWriteTime100ns =
        ((ULONGLONG)Event->LastWriteTimeHigh << 32) | Event->LastWriteTimeLow;
    if (!NT_SUCCESS(EdrRecordBuilderAppend(
            &builder, PsEdrRecordFileIdentity, 0, &identity, sizeof(identity)))) goto Exit;

    RtlZeroMemory(&context, sizeof(context));
    context.MonotonicTime100ns = KeQueryInterruptTime();
    context.WallClockTime100ns = (ULONGLONG)Event->Timestamp.QuadPart;
    context.ProcessCreateTime100ns = (ULONGLONG)createTime;
    context.ProcessId = Event->ProcessId;
    context.ParentProcessId = parentProcessId;
    context.Outcome = Event->ActionResult == ActionBlocked
        ? PsEdrOutcomeBlocked
        : PsEdrOutcomeObserved;

    if (Event->FileNameLength <= RTL_NUMBER_OF(Event->FileName)) {
        path.Buffer = (PWCHAR)Event->FileName;
        path.Length = (USHORT)(Event->FileNameLength * sizeof(WCHAR));
        path.MaximumLength = sizeof(Event->FileName);
        status = EdrRecordBuilderAppendUtf16(
            &builder, PsEdrRecordTargetPath, 0, &path, PS_EDR_MAX_STRING_BYTES);
        if (!NT_SUCCESS(status)) context.Flags |= PS_EDR_EVENT_FLAG_OPTIONAL_DATA_MISSING;
    } else {
        context.Flags |= PS_EDR_EVENT_FLAG_OPTIONAL_DATA_MISSING;
    }

    (VOID)EdrEventQueueEnqueue(
        Event->ActionResult == ActionBlocked || Event->ActionResult == ActionQuarantined
            ? PsEdrPriorityCritical
            : PsEdrPriorityNormal,
        PsEdrEventFile,
        payload,
        EdrRecordBuilderLength(&builder),
        &context);

Exit:
    ExFreeToNPagedLookasideList(&gFileEdrPayloadLookaside, payload);
}

static
ULONG
FileEventGetFreeSlotsLocked(VOID)
{
    ULONG usedBytes = gEventBuffer.WriteOffset >= gEventBuffer.ReadOffset
        ? gEventBuffer.WriteOffset - gEventBuffer.ReadOffset
        : gEventBuffer.BufferSize - gEventBuffer.ReadOffset + gEventBuffer.WriteOffset;
    ULONG totalSlots = gEventBuffer.BufferSize / FILE_EVENT_SLOT_SIZE;
    ULONG usedSlots = usedBytes / FILE_EVENT_SLOT_SIZE;
    return totalSlots > usedSlots ? totalSlots - usedSlots - 1 : 0;
}

NTSTATUS
FileEventInitialize(VOID)
{
    RtlZeroMemory(&gEventBuffer, sizeof(gEventBuffer));
    gEventBuffer.BufferSize = sizeof(gEventBuffer.Buffer) -
        (sizeof(gEventBuffer.Buffer) % FILE_EVENT_SLOT_SIZE);
    KeInitializeSpinLock(&gEventBuffer.BufferLock);
    KeInitializeEvent(&gEventBuffer.NotEmptyEvent, NotificationEvent, FALSE);
    ExInitializeNPagedLookasideList(
        &gFileEventLookaside,
        NULL,
        NULL,
        POOL_NX_ALLOCATION,
        sizeof(DLP_FILE_EVENT),
        FILE_EVENT_POOL_TAG,
        0);
    gFileEventLookasideInitialized = TRUE;
    ExInitializeNPagedLookasideList(
        &gFileEdrPayloadLookaside, NULL, NULL, POOL_NX_ALLOCATION,
        PS_EDR_MAX_PAYLOAD_SIZE, 'fEdP', 0);
    gFileEdrPayloadLookasideInitialized = TRUE;

    DLP_LOG(DLP_DEBUG_INFO, "File event buffer initialized (size=%lu)", gEventBuffer.BufferSize);
    return STATUS_SUCCESS;
}

VOID
FileEventCleanup(VOID)
{
    if (gFileEdrPayloadLookasideInitialized) {
        gFileEdrPayloadLookasideInitialized = FALSE;
        ExDeleteNPagedLookasideList(&gFileEdrPayloadLookaside);
    }
    if (gFileEventLookasideInitialized) {
        gFileEventLookasideInitialized = FALSE;
        ExDeleteNPagedLookasideList(&gFileEventLookaside);
    }
    RtlZeroMemory(&gEventBuffer, sizeof(gEventBuffer));
    DLP_LOG(DLP_DEBUG_INFO, "File event buffer cleaned up");
}

PDLP_FILE_EVENT
FileEventAllocate(VOID)
{
    PDLP_FILE_EVENT event;

    if (!gFileEventLookasideInitialized) {
        return NULL;
    }

    event = (PDLP_FILE_EVENT)ExAllocateFromNPagedLookasideList(&gFileEventLookaside);
    if (event != NULL) {
        RtlZeroMemory(event, sizeof(*event));
    }
    return event;
}

VOID
FileEventFree(
    _In_opt_ PDLP_FILE_EVENT Event
    )
{
    if (Event != NULL && gFileEventLookasideInitialized) {
        ExFreeToNPagedLookasideList(&gFileEventLookaside, Event);
    }
}

NTSTATUS
FileEventEnqueue(
    _In_ PDLP_FILE_EVENT Event
    )
{
    KIRQL oldIrql;
    ULONG writePos;
    ULONG bytesToWrite;
    BOOLEAN isRequiredEvent;

    if (Event == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    isRequiredEvent = Event->EventType == EventFileOutboundReady ||
        Event->EventType == EventFileInboundReady ||
        (Event->EventType == EventFileRead &&
         Event->Channel == FileChannelVmware);
    if (ProtectShouldBypassDlp(Event->ProcessId)) return STATUS_SUCCESS;
    FileEventEmitEdr(Event);
    if (!PolicyEngineIsAuditEnabled() && !isRequiredEvent) {
        return STATUS_SUCCESS;
    }

    KeAcquireSpinLock(&gEventBuffer.BufferLock, &oldIrql);
    if (FileEventIsBufferFull() ||
        (!isRequiredEvent &&
         FileEventGetFreeSlotsLocked() <= FILE_EVENT_OUTBOUND_RESERVE_SLOTS)) {
        InterlockedIncrement((volatile LONG*)&gEventBuffer.DroppedEvents);
        KeReleaseSpinLock(&gEventBuffer.BufferLock, oldIrql);
        return STATUS_BUFFER_OVERFLOW;
    }

    writePos = gEventBuffer.WriteOffset;
    bytesToWrite = min(FILE_EVENT_SLOT_SIZE, gEventBuffer.BufferSize - writePos);
    RtlCopyMemory(&gEventBuffer.Buffer[writePos], Event, bytesToWrite);

    if (bytesToWrite < FILE_EVENT_SLOT_SIZE) {
        RtlCopyMemory(
            gEventBuffer.Buffer,
            (PUCHAR)Event + bytesToWrite,
            FILE_EVENT_SLOT_SIZE - bytesToWrite);
    }

    gEventBuffer.WriteOffset = (gEventBuffer.WriteOffset + FILE_EVENT_SLOT_SIZE) % gEventBuffer.BufferSize;
    KeSetEvent(&gEventBuffer.NotEmptyEvent, IO_NO_INCREMENT, FALSE);
    KeReleaseSpinLock(&gEventBuffer.BufferLock, oldIrql);
    return STATUS_SUCCESS;
}

NTSTATUS
FileEventDequeue(
    _Out_ PDLP_FILE_EVENT Event,
    _In_ ULONG TimeoutMs
    )
{
    KIRQL oldIrql;
    ULONG readPos;
    ULONG bytesToRead;

    UNREFERENCED_PARAMETER(TimeoutMs);

    if (Event == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    KeAcquireSpinLock(&gEventBuffer.BufferLock, &oldIrql);
    if (gEventBuffer.ReadOffset == gEventBuffer.WriteOffset) {
        KeReleaseSpinLock(&gEventBuffer.BufferLock, oldIrql);
        return STATUS_NO_MORE_ENTRIES;
    }

    readPos = gEventBuffer.ReadOffset;
    bytesToRead = min(FILE_EVENT_SLOT_SIZE, gEventBuffer.BufferSize - readPos);
    RtlCopyMemory(Event, &gEventBuffer.Buffer[readPos], bytesToRead);

    if (bytesToRead < FILE_EVENT_SLOT_SIZE) {
        RtlCopyMemory(
            (PUCHAR)Event + bytesToRead,
            gEventBuffer.Buffer,
            FILE_EVENT_SLOT_SIZE - bytesToRead);
    }

    gEventBuffer.ReadOffset = (gEventBuffer.ReadOffset + FILE_EVENT_SLOT_SIZE) % gEventBuffer.BufferSize;
    if (gEventBuffer.ReadOffset == gEventBuffer.WriteOffset) {
        KeResetEvent(&gEventBuffer.NotEmptyEvent);
    }
    KeReleaseSpinLock(&gEventBuffer.BufferLock, oldIrql);
    return STATUS_SUCCESS;
}

NTSTATUS
FileEventDequeueBatch(
    _Out_ PDLP_FILE_EVENT_BATCH Batch
    )
{
    ULONG i;
    NTSTATUS status;

    if (Batch == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(Batch, sizeof(*Batch));
    for (i = 0; i < PS_FILE_BATCH_MAX; i++) {
        status = FileEventDequeue(&Batch->Events[i], 0);
        if (!NT_SUCCESS(status)) {
            if (i == 0) {
                return status;
            }
            break;
        }
        Batch->Count++;
    }

    return Batch->Count > 0 ? STATUS_SUCCESS : STATUS_NO_MORE_ENTRIES;
}

ULONG
FileEventGetQueueLength(VOID)
{
    return (gEventBuffer.WriteOffset >= gEventBuffer.ReadOffset)
        ? (gEventBuffer.WriteOffset - gEventBuffer.ReadOffset) / FILE_EVENT_SLOT_SIZE
        : (gEventBuffer.BufferSize - gEventBuffer.ReadOffset + gEventBuffer.WriteOffset) / FILE_EVENT_SLOT_SIZE;
}

BOOLEAN
FileEventIsBufferFull(VOID)
{
    ULONG nextWrite = (gEventBuffer.WriteOffset + FILE_EVENT_SLOT_SIZE) % gEventBuffer.BufferSize;
    return nextWrite == gEventBuffer.ReadOffset;
}

ULONG
FileEventGetDroppedCount(VOID)
{
    return gEventBuffer.DroppedEvents;
}

PKEVENT
FileEventGetWaitEvent(VOID)
{
    return &gEventBuffer.NotEmptyEvent;
}
