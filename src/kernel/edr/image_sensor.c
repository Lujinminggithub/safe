/*
 * image_sensor.c - Bounded image and driver load telemetry.
 */

#include "image_sensor.h"
#include "edr_event_queue.h"
#include "edr_record_builder.h"
#include "../filter/process_tracker.h"

static NPAGED_LOOKASIDE_LIST gImagePayloadLookaside;
static BOOLEAN gImagePayloadLookasideInitialized;
static BOOLEAN gImageNotifyRegistered;

static
VOID
ImageSensorEmit(
    _In_opt_ PUNICODE_STRING FullImageName,
    _In_ HANDLE ProcessId,
    _In_ ULONGLONG ImageBase,
    _In_ ULONGLONG ImageSize,
    _In_ BOOLEAN SystemModeImage,
    _In_ UCHAR SignatureLevel,
    _In_ UCHAR SignatureType,
    _In_ UCHAR Outcome
    )
{
    PUCHAR payload;
    EDR_RECORD_BUILDER builder;
    PS_EDR_IMAGE_LOAD_RECORD image;
    PS_EDR_ACTOR_RECORD actor;
    PS_EDR_EVENT_CONTEXT context;
    LARGE_INTEGER wallTime;
    LONGLONG createTime = 0;
    ULONG parentProcessId = 0;
    UCHAR priority;
    NTSTATUS status;

    if (!gImagePayloadLookasideInitialized) return;
    payload = (PUCHAR)ExAllocateFromNPagedLookasideList(&gImagePayloadLookaside);
    if (payload == NULL) return;
    status = EdrRecordBuilderInitialize(&builder, payload, PS_EDR_MAX_PAYLOAD_SIZE);
    if (!NT_SUCCESS(status)) goto Exit;

    (VOID)ProcessTrackerGetInstanceById(ProcessId, &createTime, &parentProcessId);
    RtlZeroMemory(&actor, sizeof(actor));
    actor.ProcessId = (ULONG)(ULONG_PTR)ProcessId;
    actor.ParentProcessId = parentProcessId;
    actor.ProcessCreateTime100ns = (ULONGLONG)createTime;
    status = EdrRecordBuilderAppend(&builder, PsEdrRecordActor, 0, &actor, sizeof(actor));
    if (!NT_SUCCESS(status)) goto Exit;

    RtlZeroMemory(&image, sizeof(image));
    image.ImageBase = ImageBase;
    image.ImageSize = ImageSize;
    image.SystemModeImage = (UCHAR)(SystemModeImage != FALSE);
    image.SignatureLevel = SignatureLevel;
    image.SignatureType = SignatureType;
    status = EdrRecordBuilderAppend(
        &builder,
        PsEdrRecordImageLoad,
        0,
        &image,
        sizeof(image));
    if (!NT_SUCCESS(status)) goto Exit;

    RtlZeroMemory(&context, sizeof(context));
    context.MonotonicTime100ns = KeQueryInterruptTime();
    KeQuerySystemTimePrecise(&wallTime);
    context.WallClockTime100ns = (ULONGLONG)wallTime.QuadPart;
    context.ProcessCreateTime100ns = (ULONGLONG)createTime;
    context.ProcessId = (ULONG)(ULONG_PTR)ProcessId;
    context.ParentProcessId = parentProcessId;
    context.Outcome = Outcome;

    if (FullImageName != NULL) {
        status = EdrRecordBuilderAppendUtf16(
            &builder,
            PsEdrRecordImagePath,
            0,
            FullImageName,
            PS_EDR_MAX_STRING_BYTES);
        if (!NT_SUCCESS(status)) context.Flags |= PS_EDR_EVENT_FLAG_OPTIONAL_DATA_MISSING;
    } else {
        context.Flags |= PS_EDR_EVENT_FLAG_OPTIONAL_DATA_MISSING;
    }

    priority = SystemModeImage
        ? PsEdrPriorityCritical
        : PsEdrPriorityNormal;
    (VOID)EdrEventQueueEnqueue(
        priority,
        PsEdrEventImageLoad,
        payload,
        EdrRecordBuilderLength(&builder),
        &context);

Exit:
    ExFreeToNPagedLookasideList(&gImagePayloadLookaside, payload);
}

static
VOID
ImageSensorNotify(
    _In_opt_ PUNICODE_STRING FullImageName,
    _In_ HANDLE ProcessId,
    _In_ PIMAGE_INFO ImageInfo
    )
{
    if (ImageInfo == NULL) return;
    ImageSensorEmit(
        FullImageName,
        ProcessId,
        (ULONGLONG)(ULONG_PTR)ImageInfo->ImageBase,
        (ULONGLONG)ImageInfo->ImageSize,
        ImageInfo->SystemModeImage != 0,
        (UCHAR)ImageInfo->ImageSignatureLevel,
        (UCHAR)ImageInfo->ImageSignatureType,
        PsEdrOutcomeObserved);
}

VOID
ImageSensorEmitBlockedLoad(
    _In_ PUNICODE_STRING FullImageName,
    _In_ HANDLE ProcessId
    )
{
    ImageSensorEmit(
        FullImageName,
        ProcessId,
        0,
        0,
        TRUE,
        0,
        0,
        PsEdrOutcomeBlocked);
}

NTSTATUS
ImageSensorInitialize(VOID)
{
    NTSTATUS status;

    if (gImageNotifyRegistered) return STATUS_ALREADY_INITIALIZED;
    ExInitializeNPagedLookasideList(
        &gImagePayloadLookaside,
        NULL,
        NULL,
        POOL_NX_ALLOCATION,
        PS_EDR_MAX_PAYLOAD_SIZE,
        'iEdP',
        0);
    gImagePayloadLookasideInitialized = TRUE;

    status = PsSetLoadImageNotifyRoutine(ImageSensorNotify);
    if (!NT_SUCCESS(status)) {
        gImagePayloadLookasideInitialized = FALSE;
        ExDeleteNPagedLookasideList(&gImagePayloadLookaside);
        return status;
    }
    gImageNotifyRegistered = TRUE;
    return STATUS_SUCCESS;
}

VOID
ImageSensorCleanup(VOID)
{
    if (gImageNotifyRegistered) {
        (VOID)PsRemoveLoadImageNotifyRoutine(ImageSensorNotify);
        gImageNotifyRegistered = FALSE;
    }
    if (gImagePayloadLookasideInitialized) {
        gImagePayloadLookasideInitialized = FALSE;
        ExDeleteNPagedLookasideList(&gImagePayloadLookaside);
    }
}
