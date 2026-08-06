/*
 * edr_event_queue.h - Fixed-capacity EDR V2 priority queues.
 */

#pragma once

#include <fltKernel.h>
#include "edr_protocol.h"

#define EDR_CRITICAL_QUEUE_CAPACITY 128
#define EDR_NORMAL_QUEUE_CAPACITY 512

NTSTATUS
EdrEventQueueInitialize(VOID);

VOID
EdrEventQueueCleanup(VOID);

_Must_inspect_result_
NTSTATUS
EdrEventQueueEnqueue(
    _In_ UCHAR Priority,
    _In_ USHORT EventType,
    _In_reads_bytes_opt_(PayloadSize) const VOID* Payload,
    _In_ ULONG PayloadSize,
    _In_ const PS_EDR_EVENT_CONTEXT* Context
    );

_Must_inspect_result_
NTSTATUS
EdrEventQueueDequeueBatch(
    _Out_writes_bytes_(OutputSize) PPS_EDR_EVENT_BATCH Batch,
    _In_ ULONG OutputSize
    );

VOID
EdrEventQueueGetStats(
    _Out_ PPS_EDR_QUEUE_STATS Stats
    );

