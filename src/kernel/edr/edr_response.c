#include "edr_response.h"
#include "edr_event_queue.h"
#include "edr_record_builder.h"
#include "../filter/process_tracker.h"
#include "../policy/policy_engine.h"
#include <ntstrsafe.h>

static PS_EDR_ISOLATION_CONFIG gIsolationSnapshots[2];
static volatile LONG gIsolationIndex;
static KSPIN_LOCK gIsolationLock;
static PS_EDR_PROCESS_CONTAINMENT_CONFIG gContainmentSnapshots[2];
static volatile LONG gContainmentIndex;
static KSPIN_LOCK gContainmentLock;

#define EDR_IPPROTO_TCP 6
#define EDR_IPPROTO_UDP 17

static BOOLEAN IsInfrastructureAllowed(UCHAR Protocol, USHORT Port) {
    return Protocol == EDR_IPPROTO_UDP && (Port == 53 || Port == 67 || Port == 68 || Port == 123);
}

static BOOLEAN MatchEndpoint(const PS_EDR_MANAGEMENT_ENDPOINT* Endpoint, UCHAR Family, UCHAR Protocol, USHORT Port, const UCHAR* Address) {
    ULONG bytes = Family == PS_EDR_ADDRESS_FAMILY_V4 ? 4 : 16;
    return Endpoint->AddressFamily == Family && Endpoint->Protocol == Protocol && Endpoint->Port == Port &&
        RtlCompareMemory(Endpoint->Address, Address, bytes) == bytes;
}

static BOOLEAN ShouldBlock(UCHAR Family, UCHAR Protocol, USHORT Port, const UCHAR* Address) {
    KIRQL oldIrql;
    BOOLEAN block = FALSE;
    ULONG index;
    KeAcquireSpinLock(&gIsolationLock, &oldIrql);
    index = (ULONG)InterlockedCompareExchange(&gIsolationIndex, 0, 0);
    if (gIsolationSnapshots[index].Enabled != 0) {
        ULONG endpointIndex;
        block = TRUE;
        if (IsInfrastructureAllowed(Protocol, Port)) block = FALSE;
        for (endpointIndex = 0; block && endpointIndex < gIsolationSnapshots[index].EndpointCount; ++endpointIndex) {
            if (MatchEndpoint(&gIsolationSnapshots[index].Endpoints[endpointIndex], Family, Protocol, Port, Address)) block = FALSE;
        }
    }
    KeReleaseSpinLock(&gIsolationLock, oldIrql);
    return block;
}

NTSTATUS EdrResponseInitialize(VOID) {
    RtlZeroMemory(gIsolationSnapshots, sizeof(gIsolationSnapshots));
    KeInitializeSpinLock(&gIsolationLock);
    InterlockedExchange(&gIsolationIndex, 0);
    RtlZeroMemory(gContainmentSnapshots, sizeof(gContainmentSnapshots));
    KeInitializeSpinLock(&gContainmentLock);
    InterlockedExchange(&gContainmentIndex, 0);
    return STATUS_SUCCESS;
}

static ULONGLONG CurrentUnixTimeMs(VOID) {
    LARGE_INTEGER now;
    const ULONGLONG epoch = 116444736000000000ULL;
    KeQuerySystemTimePrecise(&now);
    return (ULONGLONG)now.QuadPart > epoch ? ((ULONGLONG)now.QuadPart - epoch) / 10000ULL : 0;
}

NTSTATUS HandleEdrSetProcessContainmentIrp(PIRP Irp) {
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    PPS_EDR_PROCESS_CONTAINMENT_CONFIG input;
    ULONGLONG now = CurrentUnixTimeMs();
    ULONG current;
    ULONG next;
    ULONG index;
    KIRQL oldIrql;
    if (stack->Parameters.DeviceIoControl.InputBufferLength != sizeof(*input) ||
        Irp->AssociatedIrp.SystemBuffer == NULL) return STATUS_INFO_LENGTH_MISMATCH;
    input = (PPS_EDR_PROCESS_CONTAINMENT_CONFIG)Irp->AssociatedIrp.SystemBuffer;
    if (input->Size != sizeof(*input) || input->Version != PS_EDR_PROCESS_CONTAINMENT_PROTOCOL_VERSION ||
        input->Generation == 0 || input->TargetCount > PS_EDR_MAX_PROCESS_CONTAINMENT_TARGETS ||
        input->PolicyGeneration != PolicyEngineGetPolicyGeneration() ||
        (input->TargetCount == 0 ? input->ExpiresAtMs != 0 :
         (input->ExpiresAtMs <= now || input->ExpiresAtMs - now > 30ULL * 60ULL * 1000ULL))) {
        return STATUS_INVALID_PARAMETER;
    }
    for (index = 0; index < input->TargetCount; ++index) {
        if (input->Targets[index].ProcessId == 0 || input->Targets[index].ProcessId == 4 ||
            input->Targets[index].ProcessCreateTimeMs == 0) return STATUS_INVALID_PARAMETER;
    }
    KeAcquireSpinLock(&gContainmentLock, &oldIrql);
    current = (ULONG)InterlockedCompareExchange(&gContainmentIndex, 0, 0);
    if (input->Generation <= gContainmentSnapshots[current].Generation) {
        KeReleaseSpinLock(&gContainmentLock, oldIrql);
        return STATUS_REVISION_MISMATCH;
    }
    next = current ^ 1;
    RtlCopyMemory(&gContainmentSnapshots[next], input, sizeof(*input));
    KeMemoryBarrier();
    InterlockedExchange(&gContainmentIndex, (LONG)next);
    KeReleaseSpinLock(&gContainmentLock, oldIrql);
    Irp->IoStatus.Information = 0;
    return STATUS_SUCCESS;
}

NTSTATUS HandleEdrQueryProcessContainmentIrp(PIRP Irp) {
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    PPS_EDR_PROCESS_CONTAINMENT_STATUS output;
    ULONG current;
    KIRQL oldIrql;
    if (stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(*output) ||
        Irp->AssociatedIrp.SystemBuffer == NULL) return STATUS_BUFFER_TOO_SMALL;
    output = (PPS_EDR_PROCESS_CONTAINMENT_STATUS)Irp->AssociatedIrp.SystemBuffer;
    RtlZeroMemory(output, sizeof(*output));
    KeAcquireSpinLock(&gContainmentLock, &oldIrql);
    current = (ULONG)InterlockedCompareExchange(&gContainmentIndex, 0, 0);
    output->Size = sizeof(*output);
    output->Version = PS_EDR_PROCESS_CONTAINMENT_PROTOCOL_VERSION;
    output->Generation = gContainmentSnapshots[current].Generation;
    output->PolicyGeneration = gContainmentSnapshots[current].PolicyGeneration;
    output->ExpiresAtMs = gContainmentSnapshots[current].ExpiresAtMs;
    output->TargetCount = output->ExpiresAtMs > CurrentUnixTimeMs()
        ? gContainmentSnapshots[current].TargetCount : 0;
    KeReleaseSpinLock(&gContainmentLock, oldIrql);
    Irp->IoStatus.Information = sizeof(*output);
    return STATUS_SUCCESS;
}

BOOLEAN EdrContainmentShouldBlockFileMutation(ULONG ProcessId) {
    LONGLONG createTime100ns = 0;
    ULONGLONG createTimeMs;
    ULONGLONG now = CurrentUnixTimeMs();
    ULONG current;
    ULONG index;
    BOOLEAN blocked = FALSE;
    KIRQL oldIrql;
    const ULONGLONG epoch = 116444736000000000ULL;
    if (!ProcessTrackerGetInstanceById((HANDLE)(ULONG_PTR)ProcessId, &createTime100ns, NULL) ||
        (ULONGLONG)createTime100ns <= epoch) return FALSE;
    createTimeMs = ((ULONGLONG)createTime100ns - epoch) / 10000ULL;
    KeAcquireSpinLock(&gContainmentLock, &oldIrql);
    current = (ULONG)InterlockedCompareExchange(&gContainmentIndex, 0, 0);
    if (gContainmentSnapshots[current].ExpiresAtMs > now) {
        for (index = 0; index < gContainmentSnapshots[current].TargetCount; ++index) {
            if (gContainmentSnapshots[current].Targets[index].ProcessId == ProcessId &&
                gContainmentSnapshots[current].Targets[index].ProcessCreateTimeMs == createTimeMs) {
                blocked = TRUE;
                break;
            }
        }
    }
    KeReleaseSpinLock(&gContainmentLock, oldIrql);
    return blocked;
}

VOID EdrResponseCleanup(VOID) {
    /* Isolation is intentionally not cleared by a Broker disconnect. Driver
       unload is coordinated with the durable recovery record in user mode. */
}

NTSTATUS HandleEdrSetIsolationIrp(PIRP Irp) {
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    PPS_EDR_ISOLATION_CONFIG input;
    ULONG current;
    ULONG next;
    ULONG i;
    KIRQL oldIrql;
    if (stack->Parameters.DeviceIoControl.InputBufferLength != sizeof(PS_EDR_ISOLATION_CONFIG) || Irp->AssociatedIrp.SystemBuffer == NULL) return STATUS_INFO_LENGTH_MISMATCH;
    input = (PPS_EDR_ISOLATION_CONFIG)Irp->AssociatedIrp.SystemBuffer;
    if (input->Size != sizeof(*input) || input->Version != PS_EDR_ISOLATION_PROTOCOL_VERSION) return STATUS_REVISION_MISMATCH;
    if (input->Enabled > 1 || input->EndpointCount > PS_EDR_MAX_MANAGEMENT_ENDPOINTS || (input->Enabled && input->EndpointCount == 0)) return STATUS_INVALID_PARAMETER;
    for (i = 0; i < input->EndpointCount; ++i) {
        if ((input->Endpoints[i].AddressFamily != PS_EDR_ADDRESS_FAMILY_V4 && input->Endpoints[i].AddressFamily != PS_EDR_ADDRESS_FAMILY_V6) ||
            (input->Endpoints[i].Protocol != EDR_IPPROTO_TCP && input->Endpoints[i].Protocol != EDR_IPPROTO_UDP) || input->Endpoints[i].Port == 0) return STATUS_INVALID_PARAMETER;
    }
    KeAcquireSpinLock(&gIsolationLock, &oldIrql);
    current = (ULONG)InterlockedCompareExchange(&gIsolationIndex, 0, 0);
    if (input->Generation <= gIsolationSnapshots[current].Generation) {
        KeReleaseSpinLock(&gIsolationLock, oldIrql);
        return STATUS_REVISION_MISMATCH;
    }
    next = current ^ 1;
    RtlCopyMemory(&gIsolationSnapshots[next], input, sizeof(*input));
    KeMemoryBarrier();
    InterlockedExchange(&gIsolationIndex, (LONG)next);
    KeReleaseSpinLock(&gIsolationLock, oldIrql);
    Irp->IoStatus.Information = 0;
    return STATUS_SUCCESS;
}

NTSTATUS HandleEdrQueryIsolationIrp(PIRP Irp) {
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    PPS_EDR_ISOLATION_STATUS output;
    ULONG index;
    KIRQL oldIrql;
    if (stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(*output) || Irp->AssociatedIrp.SystemBuffer == NULL) return STATUS_BUFFER_TOO_SMALL;
    output = (PPS_EDR_ISOLATION_STATUS)Irp->AssociatedIrp.SystemBuffer;
    RtlZeroMemory(output, sizeof(*output));
    KeAcquireSpinLock(&gIsolationLock, &oldIrql);
    index = (ULONG)InterlockedCompareExchange(&gIsolationIndex, 0, 0);
    output->Size = sizeof(*output);
    output->Version = PS_EDR_ISOLATION_PROTOCOL_VERSION;
    output->Generation = gIsolationSnapshots[index].Generation;
    output->Enabled = gIsolationSnapshots[index].Enabled;
    output->EndpointCount = gIsolationSnapshots[index].EndpointCount;
    output->PolicyGeneration = gIsolationSnapshots[index].PolicyGeneration;
    KeReleaseSpinLock(&gIsolationLock, oldIrql);
    Irp->IoStatus.Information = sizeof(*output);
    return STATUS_SUCCESS;
}

BOOLEAN EdrIsolationShouldBlockV4(UCHAR Protocol, USHORT RemotePort, ULONG RemoteAddress, ULONG ProcessId) {
    UCHAR address[4];
    UNREFERENCED_PARAMETER(ProcessId);
    address[0] = (UCHAR)(RemoteAddress >> 24); address[1] = (UCHAR)(RemoteAddress >> 16); address[2] = (UCHAR)(RemoteAddress >> 8); address[3] = (UCHAR)RemoteAddress;
    if (address[0] == 127) return FALSE;
    return ShouldBlock(PS_EDR_ADDRESS_FAMILY_V4, Protocol, RemotePort, address);
}

BOOLEAN EdrIsolationShouldBlockV6(UCHAR Protocol, USHORT RemotePort, const UCHAR* RemoteAddress, ULONG ProcessId) {
    static const UCHAR loopback[16] = { 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1 };
    UNREFERENCED_PARAMETER(ProcessId);
    if (RemoteAddress == NULL || RtlCompareMemory(RemoteAddress, loopback, 16) == 16) return FALSE;
    return ShouldBlock(PS_EDR_ADDRESS_FAMILY_V6, Protocol, RemotePort, RemoteAddress);
}

static VOID PublishBlocked(ULONG ProcessId, UCHAR Family, UCHAR Protocol, USHORT RemotePort, const UCHAR* Address) {
    PUCHAR payload;
    EDR_RECORD_BUILDER builder;
    PS_EDR_ACTOR_RECORD actor;
    PS_EDR_NETWORK_ENDPOINT_RECORD endpoint;
    PS_EDR_EVENT_CONTEXT context;
    LONGLONG createTime = 0;
    ULONG parentPid = 0;
    payload = (PUCHAR)ExAllocatePoolZero(NonPagedPoolNx, PS_EDR_MAX_PAYLOAD_SIZE, 'rEdP');
    if (payload == NULL) return;
    if (!NT_SUCCESS(EdrRecordBuilderInitialize(&builder, payload, PS_EDR_MAX_PAYLOAD_SIZE))) goto Exit;
    RtlZeroMemory(&actor, sizeof(actor));
    (VOID)ProcessTrackerGetInstanceById((HANDLE)(ULONG_PTR)ProcessId, &createTime, &parentPid);
    actor.ProcessId = ProcessId; actor.ParentProcessId = parentPid; actor.ProcessCreateTime100ns = (ULONGLONG)createTime;
    if (!NT_SUCCESS(EdrRecordBuilderAppend(&builder, PsEdrRecordActor, 0, &actor, sizeof(actor)))) goto Exit;
    RtlZeroMemory(&endpoint, sizeof(endpoint));
    endpoint.Operation = PsEdrNetworkBlock; endpoint.Protocol = Protocol; endpoint.AddressFamily = Family; endpoint.RemotePort = RemotePort;
    if (Family == PS_EDR_ADDRESS_FAMILY_V4 && NT_SUCCESS(RtlStringCbPrintfA(
            (char*)endpoint.RemoteAddress, sizeof(endpoint.RemoteAddress), "%u.%u.%u.%u",
            Address[0], Address[1], Address[2], Address[3]))) {
        endpoint.RemoteAddressLength = (USHORT)strlen((char*)endpoint.RemoteAddress);
    } else if (Family == PS_EDR_ADDRESS_FAMILY_V6 && NT_SUCCESS(RtlStringCbPrintfA(
            (char*)endpoint.RemoteAddress, sizeof(endpoint.RemoteAddress), "%x:%x:%x:%x:%x:%x:%x:%x",
            ((USHORT)Address[0] << 8) | Address[1], ((USHORT)Address[2] << 8) | Address[3],
            ((USHORT)Address[4] << 8) | Address[5], ((USHORT)Address[6] << 8) | Address[7],
            ((USHORT)Address[8] << 8) | Address[9], ((USHORT)Address[10] << 8) | Address[11],
            ((USHORT)Address[12] << 8) | Address[13], ((USHORT)Address[14] << 8) | Address[15]))) {
        endpoint.RemoteAddressLength = (USHORT)strlen((char*)endpoint.RemoteAddress);
    }
    if (!NT_SUCCESS(EdrRecordBuilderAppend(&builder, PsEdrRecordNetworkEndpoint, 0, &endpoint, sizeof(endpoint)))) goto Exit;
    RtlZeroMemory(&context, sizeof(context));
    context.MonotonicTime100ns = KeQueryInterruptTime(); KeQuerySystemTime((PLARGE_INTEGER)&context.WallClockTime100ns);
    context.ProcessId = ProcessId; context.ParentProcessId = parentPid; context.ProcessCreateTime100ns = (ULONGLONG)createTime; context.Outcome = PsEdrOutcomeBlocked;
    (VOID)EdrEventQueueEnqueue(PsEdrPriorityCritical, PsEdrEventNetwork, payload, EdrRecordBuilderLength(&builder), &context);
Exit:
    ExFreePoolWithTag(payload, 'rEdP');
}

VOID EdrIsolationPublishBlockedV4(ULONG ProcessId, UCHAR Protocol, USHORT RemotePort, ULONG RemoteAddress) {
    UCHAR address[4] = { (UCHAR)(RemoteAddress >> 24), (UCHAR)(RemoteAddress >> 16), (UCHAR)(RemoteAddress >> 8), (UCHAR)RemoteAddress };
    PublishBlocked(ProcessId, PS_EDR_ADDRESS_FAMILY_V4, Protocol, RemotePort, address);
}

VOID EdrIsolationPublishBlockedV6(ULONG ProcessId, UCHAR Protocol, USHORT RemotePort, const UCHAR* RemoteAddress) {
    PublishBlocked(ProcessId, PS_EDR_ADDRESS_FAMILY_V6, Protocol, RemotePort, RemoteAddress);
}
