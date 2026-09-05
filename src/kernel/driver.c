/*
 * driver.c - PersonalSafer kernel driver entry/unload
 */

#include "driver.h"
#include "device.h"
#include "ioctls.h"
#include "common/shared_types.h"
#include "common/shared_events.h"
#include "edr/edr_event_queue.h"
#include "edr/image_sensor.h"
#include "edr/edr_response.h"
#include "filter/fltmgr.h"
#include "filter/process_tracker.h"
#include "filter/file_event.h"
#include "network/net_event.h"
#include "network/classification.h"
#include "network/wfp_callout.h"
#include "policy/policy_engine.h"
#include "core/protect.h"

#undef DLP_LOG
#define DLP_LOG(level, fmt, ...) DLP_LOG_MODULE(level, "driver", fmt, ##__VA_ARGS__)

#pragma prefast(disable:__WARNING_ENCODE_MEMBER_FUNCTION_POINTER, "Not valid for kernel mode drivers.")

PFLT_FILTER gFilterHandle = NULL;
BOOLEAN gDriverStarted = FALSE;
BOOLEAN gDriverAcceptingIo = FALSE;
LARGE_INTEGER gDriverStartTime = { 0 };
IO_REMOVE_LOCK gDeviceRemoveLock;
ULONG gDlpDebugMask = 0;

static
VOID
InitializeDebugMask(VOID)
{
    RTL_QUERY_REGISTRY_TABLE query[2];
    ULONG defaultMask = 0;

    RtlZeroMemory(query, sizeof(query));
    query[0].Flags = RTL_QUERY_REGISTRY_DIRECT;
    query[0].Name = L"DebugMask";
    query[0].EntryContext = &gDlpDebugMask;
    query[0].DefaultType = REG_DWORD;
    query[0].DefaultData = &defaultMask;
    query[0].DefaultLength = sizeof(defaultMask);
    (VOID)RtlQueryRegistryValues(
        RTL_REGISTRY_SERVICES,
        L"PersonalSafer\\Parameters",
        query,
        NULL,
        NULL);
}

CONST FLT_CONTEXT_REGISTRATION gContextRegistration[] = {
    { FLT_STREAMHANDLE_CONTEXT, 0, QuarantineWriteContextCleanup, sizeof(PS_QUARANTINE_WRITE_CONTEXT), 'qspS' },
    { FLT_CONTEXT_END }
};

CONST FLT_OPERATION_REGISTRATION gCallbacks[] = {
    { IRP_MJ_CREATE,             0, PreCreate,            PostCreate },
    { IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION, 0, PreAcquireForSectionSynchronization, NULL },
    { IRP_MJ_READ,               0, PreRead,              NULL },
    { IRP_MJ_WRITE,              0, PreWrite,             NULL },
    { IRP_MJ_QUERY_INFORMATION,  0, PreQueryInformation,  NULL },
    { IRP_MJ_DIRECTORY_CONTROL,  0, PreDirectoryControl,  PostDirectoryControl },
    { IRP_MJ_SET_INFORMATION,    0, PreSetInformation,    NULL },
    { IRP_MJ_SET_SECURITY,       0, PreSetSecurity,       NULL },
    { IRP_MJ_CLEANUP,            0, PreCleanup,           NULL },
    { IRP_MJ_OPERATION_END }
};

CONST FLT_REGISTRATION gFilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP,
    gContextRegistration,
    gCallbacks,
    PsFilterUnload,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    )
{
    NTSTATUS status;

    PAGED_CODE();
    InitializeDebugMask();
    DLP_LOG(DLP_DEBUG_INFO, "PersonalSafer DriverEntry started");

    status = DeviceCreate(DriverObject, RegistryPath);
    if (!NT_SUCCESS(status)) {
        DLP_LOG(DLP_DEBUG_ERROR, "DeviceCreate failed: 0x%x", status);
        return status;
    }

    status = EdrEventQueueInitialize();
    if (!NT_SUCCESS(status)) {
        DLP_LOG(DLP_DEBUG_ERROR, "EdrEventQueueInitialize failed: 0x%x", status);
        DeviceCleanup();
        return status;
    }

    status = EdrResponseInitialize();
    if (!NT_SUCCESS(status)) {
        EdrEventQueueCleanup();
        DeviceCleanup();
        return status;
    }

    status = ProtectInitialize(DriverObject);
    if (!NT_SUCCESS(status)) {
        DLP_LOG(DLP_DEBUG_ERROR, "ProtectInitialize failed: 0x%x", status);
        EdrResponseCleanup();
        EdrEventQueueCleanup();
        DeviceCleanup();
        return status;
    }

    status = ProcessTrackerInitialize();
    if (!NT_SUCCESS(status)) {
        DLP_LOG(DLP_DEBUG_ERROR, "ProcessTrackerInitialize failed: 0x%x", status);
        ProtectCleanup();
        EdrEventQueueCleanup();
        DeviceCleanup();
        return status;
    }

    status = FileEventInitialize();
    if (!NT_SUCCESS(status)) {
        DLP_LOG(DLP_DEBUG_ERROR, "FileEventInitialize failed: 0x%x", status);
        ProcessTrackerCleanup();
        ProtectCleanup();
        EdrEventQueueCleanup();
        DeviceCleanup();
        return status;
    }

    status = NetEventInitialize();
    if (!NT_SUCCESS(status)) {
        DLP_LOG(DLP_DEBUG_ERROR, "NetEventInitialize failed: 0x%x", status);
        FileEventCleanup();
        ProcessTrackerCleanup();
        ProtectCleanup();
        EdrEventQueueCleanup();
        DeviceCleanup();
        return status;
    }

    status = PolicyEngineInitialize();
    if (!NT_SUCCESS(status)) {
        DLP_LOG(DLP_DEBUG_ERROR, "PolicyEngineInitialize failed: 0x%x", status);
        NetEventCleanup();
        FileEventCleanup();
        ProcessTrackerCleanup();
        ProtectCleanup();
        EdrEventQueueCleanup();
        DeviceCleanup();
        return status;
    }

    status = ClassificationInitialize();
    if (!NT_SUCCESS(status)) {
        DLP_LOG(DLP_DEBUG_ERROR, "ClassificationInitialize failed: 0x%x", status);
        PolicyEngineCleanup();
        NetEventCleanup();
        FileEventCleanup();
        ProcessTrackerCleanup();
        ProtectCleanup();
        EdrEventQueueCleanup();
        DeviceCleanup();
        return status;
    }

    status = WfpCalloutInitialize();
    if (!NT_SUCCESS(status)) {
        DLP_LOG(DLP_DEBUG_ERROR, "WfpCalloutInitialize failed: 0x%x", status);
        ProtectCleanup();
        ClassificationCleanup();
        PolicyEngineCleanup();
        NetEventCleanup();
        FileEventCleanup();
        ProcessTrackerCleanup();
        EdrEventQueueCleanup();
        DeviceCleanup();
        return status;
    }

    status = ImageSensorInitialize();
    if (!NT_SUCCESS(status)) {
        DLP_LOG(DLP_DEBUG_ERROR, "ImageSensorInitialize failed: 0x%x", status);
        WfpCalloutCleanup();
        ProtectCleanup();
        ClassificationCleanup();
        PolicyEngineCleanup();
        NetEventCleanup();
        FileEventCleanup();
        ProcessTrackerCleanup();
        EdrEventQueueCleanup();
        DeviceCleanup();
        return status;
    }

    /* Start file callbacks last. Every callback can now rely on process/system
       bypass state, policy storage, event queues, and self-protection. */
    status = FltRegisterFilter(DriverObject, &gFilterRegistration, &gFilterHandle);
    if (NT_SUCCESS(status)) {
        status = FltStartFiltering(gFilterHandle);
        if (NT_SUCCESS(status)) {
            gDriverStarted = TRUE;
            KeQuerySystemTime(&gDriverStartTime);
            DLP_LOG(DLP_DEBUG_INFO, "MiniFilter started successfully");
        } else {
            FltUnregisterFilter(gFilterHandle);
            gFilterHandle = NULL;
        }
    }

    if (!NT_SUCCESS(status)) {
        DLP_LOG(DLP_DEBUG_ERROR, "MiniFilter registration failed: 0x%x", status);
        ImageSensorCleanup();
        WfpCalloutCleanup();
        ProtectCleanup();
        ClassificationCleanup();
        PolicyEngineCleanup();
        NetEventCleanup();
        FileEventCleanup();
        ProcessTrackerCleanup();
        EdrEventQueueCleanup();
        DeviceCleanup();
        return status;
    }

    return STATUS_SUCCESS;
}

NTSTATUS
PsFilterUnload(
    _In_ FLT_FILTER_UNLOAD_FLAGS Flags
    )
{
    PAGED_CODE();
    DLP_LOG(DLP_DEBUG_INFO, "PsFilterUnload called");

    if (!FlagOn(Flags, FLTFL_FILTER_UNLOAD_MANDATORY) && !ProtectCanUnload()) {
        DLP_LOG(DLP_DEBUG_WARN, "Protected unload rejected while locked");
        return STATUS_FLT_DO_NOT_DETACH;
    }

    gDriverAcceptingIo = FALSE;
    DeviceBeginUnload();

    /* Stop callback producers before destroying state they consult. */
    if (gFilterHandle != NULL) {
        FltUnregisterFilter(gFilterHandle);
        gFilterHandle = NULL;
    }

    gDriverStarted = FALSE;

    ImageSensorCleanup();
    WfpCalloutCleanup();
    ProtectCleanup();
    ClassificationCleanup();
    FltMgrCleanup();
    PolicyEngineCleanup();
    NetEventCleanup();
    FileEventCleanup();
    ProcessTrackerCleanup();
    EdrResponseCleanup();
    EdrEventQueueCleanup();
    DeviceCleanup();

    DLP_LOG(DLP_DEBUG_INFO, "Driver unloaded");
    return STATUS_SUCCESS;
}
