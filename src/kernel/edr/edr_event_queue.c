/*
 * edr_event_queue.c - Fixed-capacity nonpaged EDR V2 priority queues.
 */

#include "edr_event_queue.h"

#define EDR_QUEUE_POOL_TAG 'qEdP'

typedef struct _EDR_EVENT_RING {
    PPS_EDR_EVENT_PACKET Slots;
    ULONG Capacity;
    ULONG Head;
    ULONG Tail;
    ULONG Count;
    ULONG HighWater;
    volatile LONG64 Dropped;
    KSPIN_LOCK Lock;
} EDR_EVENT_RING, *PEDR_EVENT_RING;

static EDR_EVENT_RING gCriticalQueue;
static EDR_EVENT_RING gNormalQueue;
static volatile LONG gQueueAccepting;
static volatile LONG64 gLastSequence;

static
VOID
EdrEventRingInitialize(
    _Out_ PEDR_EVENT_RING Ring,
    _In_ ULONG Capacity
    )
{
    RtlZeroMemory(Ring, sizeof(*Ring));
    Ring->Capacity = Capacity;
    KeInitializeSpinLock(&Ring->Lock);
}

static
NTSTATUS
EdrEventRingAllocate(
    _Inout_ PEDR_EVENT_RING Ring
    )
{
    SIZE_T bytes = (SIZE_T)Ring->Capacity * sizeof(PS_EDR_EVENT_PACKET);

    Ring->Slots = (PPS_EDR_EVENT_PACKET)ExAllocatePoolZero(
        NonPagedPoolNx,
        bytes,
        EDR_QUEUE_POOL_TAG);
    return Ring->Slots != NULL ? STATUS_SUCCESS : STATUS_INSUFFICIENT_RESOURCES;
}

static
VOID
EdrEventRingFree(
    _Inout_ PEDR_EVENT_RING Ring
    )
{
    if (Ring->Slots != NULL) {
        ExFreePoolWithTag(Ring->Slots, EDR_QUEUE_POOL_TAG);
        Ring->Slots = NULL;
    }
    Ring->Head = 0;
    Ring->Tail = 0;
    Ring->Count = 0;
    Ring->HighWater = 0;
}

static
ULONG
EdrEventChecksum(
    _In_ const PS_EDR_EVENT_HEADER* Header,
    _In_reads_bytes_opt_(PayloadSize) const UCHAR* Payload,
    _In_ ULONG PayloadSize
    )
{
    const UCHAR* headerBytes = (const UCHAR*)Header;
    ULONG hash = 2166136261UL;
    ULONG i;

    for (i = 0; i < PS_EDR_EVENT_HEADER_SIZE - sizeof(Header->Checksum); ++i) {
        hash = (hash ^ headerBytes[i]) * 16777619UL;
    }
    for (i = 0; i < PayloadSize; ++i) {
        hash = (hash ^ Payload[i]) * 16777619UL;
    }
    return hash;
}

NTSTATUS
EdrEventQueueInitialize(VOID)
{
    NTSTATUS status;

    if (InterlockedCompareExchange(&gQueueAccepting, 0, 0) != 0) {
        return STATUS_ALREADY_INITIALIZED;
    }

    EdrEventRingInitialize(&gCriticalQueue, EDR_CRITICAL_QUEUE_CAPACITY);
    EdrEventRingInitialize(&gNormalQueue, EDR_NORMAL_QUEUE_CAPACITY);
    gLastSequence = 0;

    status = EdrEventRingAllocate(&gCriticalQueue);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = EdrEventRingAllocate(&gNormalQueue);
    if (!NT_SUCCESS(status)) {
        EdrEventRingFree(&gCriticalQueue);
        return status;
    }

    InterlockedExchange(&gQueueAccepting, 1);
    return STATUS_SUCCESS;
}

VOID
EdrEventQueueCleanup(VOID)
{
    KIRQL oldIrql;

    InterlockedExchange(&gQueueAccepting, 0);

    KeAcquireSpinLock(&gCriticalQueue.Lock, &oldIrql);
    EdrEventRingFree(&gCriticalQueue);
    KeReleaseSpinLock(&gCriticalQueue.Lock, oldIrql);

    KeAcquireSpinLock(&gNormalQueue.Lock, &oldIrql);
    EdrEventRingFree(&gNormalQueue);
    KeReleaseSpinLock(&gNormalQueue.Lock, oldIrql);
}

NTSTATUS
EdrEventQueueEnqueue(
    _In_ UCHAR Priority,
    _In_ USHORT EventType,
    _In_reads_bytes_opt_(PayloadSize) const VOID* Payload,
    _In_ ULONG PayloadSize,
    _In_ const PS_EDR_EVENT_CONTEXT* Context
    )
{
    PEDR_EVENT_RING ring;
    PPS_EDR_EVENT_PACKET packet;
    KIRQL oldIrql;

    if (Context == NULL || PayloadSize > PS_EDR_MAX_PAYLOAD_SIZE ||
        (PayloadSize != 0 && Payload == NULL) || EventType == PsEdrEventUnknown) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Priority != PsEdrPriorityCritical && Priority != PsEdrPriorityNormal) {
        return STATUS_INVALID_PARAMETER;
    }
    if (InterlockedCompareExchange(&gQueueAccepting, 0, 0) == 0) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    ring = Priority == PsEdrPriorityCritical ? &gCriticalQueue : &gNormalQueue;
    KeAcquireSpinLock(&ring->Lock, &oldIrql);
    if (InterlockedCompareExchange(&gQueueAccepting, 0, 0) == 0 || ring->Slots == NULL) {
        KeReleaseSpinLock(&ring->Lock, oldIrql);
        return STATUS_INVALID_DEVICE_STATE;
    }
    if (ring->Count == ring->Capacity) {
        InterlockedIncrement64(&ring->Dropped);
        KeReleaseSpinLock(&ring->Lock, oldIrql);
        return STATUS_BUFFER_OVERFLOW;
    }

    packet = &ring->Slots[ring->Tail];
    RtlZeroMemory(packet, sizeof(*packet));
    packet->Header.Magic = PS_EDR_PROTOCOL_MAGIC;
    packet->Header.ProtocolMajor = PS_EDR_PROTOCOL_MAJOR;
    packet->Header.ProtocolMinor = PS_EDR_PROTOCOL_MINOR;
    packet->Header.HeaderSize = PS_EDR_EVENT_HEADER_SIZE;
    packet->Header.EventType = EventType;
    packet->Header.Priority = Priority;
    packet->Header.Outcome = Context->Outcome;
    packet->Header.Flags = (USHORT)(Context->Flags & MAXUSHORT);
    packet->Header.PayloadSize = PayloadSize;
    packet->Header.MonotonicTime100ns = Context->MonotonicTime100ns;
    packet->Header.WallClockTime100ns = Context->WallClockTime100ns;
    packet->Header.ProcessCreateTime100ns = Context->ProcessCreateTime100ns;
    packet->Header.ProcessId = Context->ProcessId;
    packet->Header.ParentProcessId = Context->ParentProcessId;
    packet->Header.PolicyGeneration = Context->PolicyGeneration;
    packet->Header.BootIdHash = Context->BootIdHash;
    if (PayloadSize != 0) {
        RtlCopyMemory(packet->Payload, Payload, PayloadSize);
    }
    packet->Header.Checksum = EdrEventChecksum(&packet->Header, packet->Payload, PayloadSize);

    ring->Tail = (ring->Tail + 1) % ring->Capacity;
    ++ring->Count;
    if (ring->Count > ring->HighWater) {
        ring->HighWater = ring->Count;
    }
    KeReleaseSpinLock(&ring->Lock, oldIrql);
    return STATUS_SUCCESS;
}

static
BOOLEAN
EdrEventRingDequeue(
    _Inout_ PEDR_EVENT_RING Ring,
    _Out_ PPS_EDR_EVENT_PACKET Packet
    )
{
    KIRQL oldIrql;
    BOOLEAN found = FALSE;

    KeAcquireSpinLock(&Ring->Lock, &oldIrql);
    if (Ring->Slots != NULL && Ring->Count != 0) {
        RtlCopyMemory(Packet, &Ring->Slots[Ring->Head], sizeof(*Packet));
        RtlZeroMemory(&Ring->Slots[Ring->Head], sizeof(*Packet));
        Ring->Head = (Ring->Head + 1) % Ring->Capacity;
        --Ring->Count;
        found = TRUE;
    }
    KeReleaseSpinLock(&Ring->Lock, oldIrql);
    return found;
}

NTSTATUS
EdrEventQueueDequeueBatch(
    _Out_writes_bytes_(OutputSize) PPS_EDR_EVENT_BATCH Batch,
    _In_ ULONG OutputSize
    )
{
    ULONG index;

    if (Batch == NULL || OutputSize < sizeof(*Batch)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (InterlockedCompareExchange(&gQueueAccepting, 0, 0) == 0) {
        return STATUS_INVALID_DEVICE_STATE;
    }

    RtlZeroMemory(Batch, sizeof(*Batch));
    for (index = 0; index < PS_EDR_BATCH_MAX; ++index) {
        PPS_EDR_EVENT_PACKET packet = &Batch->Events[index];
        if (!EdrEventRingDequeue(&gCriticalQueue, packet) &&
            !EdrEventRingDequeue(&gNormalQueue, packet)) {
            break;
        }
        packet->Header.Sequence = (ULONGLONG)InterlockedIncrement64(&gLastSequence);
        packet->Header.Checksum = EdrEventChecksum(
            &packet->Header,
            packet->Payload,
            packet->Header.PayloadSize);
        ++Batch->Count;
    }
    Batch->BytesUsed = FIELD_OFFSET(PS_EDR_EVENT_BATCH, Events) +
        Batch->Count * sizeof(PS_EDR_EVENT_PACKET);
    return Batch->Count != 0 ? STATUS_SUCCESS : STATUS_NO_MORE_ENTRIES;
}

VOID
EdrEventQueueGetStats(
    _Out_ PPS_EDR_QUEUE_STATS Stats
    )
{
    KIRQL oldIrql;

    if (Stats == NULL) {
        return;
    }
    RtlZeroMemory(Stats, sizeof(*Stats));

    KeAcquireSpinLock(&gCriticalQueue.Lock, &oldIrql);
    Stats->CriticalDepth = gCriticalQueue.Count;
    Stats->CriticalCapacity = gCriticalQueue.Capacity;
    Stats->CriticalDropped = (ULONGLONG)gCriticalQueue.Dropped;
    Stats->CriticalHighWater = gCriticalQueue.HighWater;
    KeReleaseSpinLock(&gCriticalQueue.Lock, oldIrql);

    KeAcquireSpinLock(&gNormalQueue.Lock, &oldIrql);
    Stats->NormalDepth = gNormalQueue.Count;
    Stats->NormalCapacity = gNormalQueue.Capacity;
    Stats->NormalDropped = (ULONGLONG)gNormalQueue.Dropped;
    Stats->NormalHighWater = gNormalQueue.HighWater;
    KeReleaseSpinLock(&gNormalQueue.Lock, oldIrql);

    Stats->LastSequence = (ULONGLONG)InterlockedCompareExchange64(&gLastSequence, 0, 0);
}

