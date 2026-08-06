/*
 * edr_protocol.h - Shared EDR V2 kernel/user-mode event transport ABI.
 *
 * This ABI is additive. Existing DLP structures and IOCTL numbers remain
 * unchanged so older user-mode components can continue to operate.
 */

#pragma once

#define PS_EDR_PROTOCOL_MAGIC 0x32524445UL
#define PS_EDR_PROTOCOL_MAJOR 2
#define PS_EDR_PROTOCOL_MINOR 0

#define PS_EDR_EVENT_HEADER_SIZE 80
#define PS_EDR_RECORD_HEADER_SIZE 8
#define PS_EDR_MAX_PAYLOAD_SIZE 1536
#define PS_EDR_BATCH_MAX 16

typedef enum _PS_EDR_EVENT_PRIORITY {
    PsEdrPriorityNormal = 0,
    PsEdrPriorityCritical = 1
} PS_EDR_EVENT_PRIORITY;

typedef enum _PS_EDR_EVENT_OUTCOME {
    PsEdrOutcomeObserved = 0,
    PsEdrOutcomeAllowed = 1,
    PsEdrOutcomeBlocked = 2,
    PsEdrOutcomeFailed = 3
} PS_EDR_EVENT_OUTCOME;

typedef enum _PS_EDR_EVENT_TYPE {
    PsEdrEventUnknown = 0,
    PsEdrEventProcessCreate = 1,
    PsEdrEventProcessExit = 2,
    PsEdrEventImageLoad = 3,
    PsEdrEventHandleAccess = 4,
    PsEdrEventRegistry = 5,
    PsEdrEventFile = 6,
    PsEdrEventNetwork = 7,
    PsEdrEventTask = 8,
    PsEdrEventWmi = 9,
    PsEdrEventAccount = 10,
    PsEdrEventResponse = 11
} PS_EDR_EVENT_TYPE;

#pragma pack(push, 1)

typedef struct _PS_EDR_EVENT_HEADER {
    ULONG Magic;
    USHORT ProtocolMajor;
    USHORT ProtocolMinor;
    USHORT HeaderSize;
    USHORT EventType;
    UCHAR Priority;
    UCHAR Outcome;
    USHORT Flags;
    ULONG PayloadSize;
    ULONGLONG Sequence;
    ULONGLONG MonotonicTime100ns;
    ULONGLONG WallClockTime100ns;
    ULONGLONG ProcessCreateTime100ns;
    ULONG ProcessId;
    ULONG ParentProcessId;
    ULONG PolicyGeneration;
    ULONG Reserved;
    ULONGLONG BootIdHash;
    ULONG Checksum;
} PS_EDR_EVENT_HEADER, *PPS_EDR_EVENT_HEADER;

typedef struct _PS_EDR_RECORD_HEADER {
    USHORT Type;
    USHORT Flags;
    ULONG Size;
} PS_EDR_RECORD_HEADER, *PPS_EDR_RECORD_HEADER;

typedef struct _PS_EDR_EVENT_CONTEXT {
    ULONGLONG MonotonicTime100ns;
    ULONGLONG WallClockTime100ns;
    ULONGLONG ProcessCreateTime100ns;
    ULONG ProcessId;
    ULONG ParentProcessId;
    ULONG PolicyGeneration;
    ULONG Flags;
    ULONGLONG BootIdHash;
    UCHAR Outcome;
    UCHAR Reserved[7];
} PS_EDR_EVENT_CONTEXT, *PPS_EDR_EVENT_CONTEXT;

typedef struct _PS_EDR_EVENT_PACKET {
    PS_EDR_EVENT_HEADER Header;
    UCHAR Payload[PS_EDR_MAX_PAYLOAD_SIZE];
} PS_EDR_EVENT_PACKET, *PPS_EDR_EVENT_PACKET;

typedef struct _PS_EDR_EVENT_BATCH {
    ULONG Count;
    ULONG BytesUsed;
    PS_EDR_EVENT_PACKET Events[PS_EDR_BATCH_MAX];
} PS_EDR_EVENT_BATCH, *PPS_EDR_EVENT_BATCH;

typedef struct _PS_EDR_QUEUE_STATS {
    ULONG CriticalDepth;
    ULONG CriticalCapacity;
    ULONGLONG CriticalDropped;
    ULONG CriticalHighWater;
    ULONG NormalDepth;
    ULONG NormalCapacity;
    ULONGLONG NormalDropped;
    ULONG NormalHighWater;
    ULONGLONG LastSequence;
} PS_EDR_QUEUE_STATS, *PPS_EDR_QUEUE_STATS;

#pragma pack(pop)

#if defined(__cplusplus)
static_assert(sizeof(PS_EDR_EVENT_HEADER) == PS_EDR_EVENT_HEADER_SIZE,
    "PS_EDR_EVENT_HEADER ABI mismatch");
static_assert(sizeof(PS_EDR_RECORD_HEADER) == PS_EDR_RECORD_HEADER_SIZE,
    "PS_EDR_RECORD_HEADER ABI mismatch");
#else
C_ASSERT(sizeof(PS_EDR_EVENT_HEADER) == PS_EDR_EVENT_HEADER_SIZE);
C_ASSERT(sizeof(PS_EDR_RECORD_HEADER) == PS_EDR_RECORD_HEADER_SIZE);
#endif
