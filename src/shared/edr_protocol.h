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
#define PS_EDR_MAX_STRING_BYTES 1024
#define PS_EDR_MAX_COMMAND_LINE_BYTES 384
#define PS_EDR_MAX_REGISTRY_VALUE_NAME_BYTES 256
#define PS_EDR_MAX_REGISTRY_STRING_DATA_BYTES 512
#define PS_EDR_STRING_ENCODING_UTF16LE 1
#define PS_EDR_EVENT_FLAG_OPTIONAL_DATA_MISSING 0x0001UL
#define PS_EDR_EVENT_FLAG_COMMAND_LINE_OMITTED 0x0002UL
#define PS_EDR_HANDLE_OBJECT_PROCESS 1
#define PS_EDR_HANDLE_OBJECT_THREAD 2
#define PS_EDR_HANDLE_OPERATION_CREATE 1
#define PS_EDR_HANDLE_OPERATION_DUPLICATE 2
#define PS_EDR_HANDLE_DECISION_OBSERVED 0
#define PS_EDR_HANDLE_DECISION_RIGHTS_REMOVED 1
#define PS_EDR_HANDLE_TARGET_CREDENTIAL 0x01
#define PS_EDR_HANDLE_TARGET_PRODUCT 0x02
#define PS_EDR_ISOLATION_PROTOCOL_VERSION 1
#define PS_EDR_PROCESS_CONTAINMENT_PROTOCOL_VERSION 1
#define PS_EDR_MAX_PROCESS_CONTAINMENT_TARGETS 256
#define PS_EDR_MAX_MANAGEMENT_ENDPOINTS 64
#define PS_EDR_ADDRESS_FAMILY_V4 4
#define PS_EDR_ADDRESS_FAMILY_V6 6

typedef enum _PS_EDR_RECORD_TYPE {
    PsEdrRecordActor = 1,
    PsEdrRecordImagePath = 2,
    PsEdrRecordCommandLine = 3,
    PsEdrRecordTargetPath = 4,
    PsEdrRecordRegistry = 5,
    PsEdrRecordNetworkEndpoint = 6,
    PsEdrRecordHandleAccess = 7,
    PsEdrRecordImageLoad = 8,
    PsEdrRecordFileIdentity = 9,
    PsEdrRecordHealth = 10,
    PsEdrRecordRegistryValueName = 11,
    PsEdrRecordFileOperation = 12,
    PsEdrRecordRegistryStringData = 13
} PS_EDR_RECORD_TYPE;

#define PS_EDR_REGISTRY_FAMILY_OTHER 0
#define PS_EDR_REGISTRY_FAMILY_PRODUCT 1
#define PS_EDR_REGISTRY_FAMILY_PERSISTENCE 2
#define PS_EDR_REGISTRY_FAMILY_CREDENTIAL 3
#define PS_EDR_REGISTRY_FAMILY_RECOVERY 4
#define PS_EDR_REGISTRY_FAMILY_FIREWALL 5
#define PS_EDR_REGISTRY_FAMILY_ACCOUNT 6

typedef enum _PS_EDR_REGISTRY_OPERATION {
    PsEdrRegistryUnknown = 0,
    PsEdrRegistryCreateKey = 1,
    PsEdrRegistrySetValue = 2,
    PsEdrRegistryDeleteKey = 3,
    PsEdrRegistryDeleteValue = 4,
    PsEdrRegistryRenameKey = 5,
    PsEdrRegistrySaveHive = 6,
    PsEdrRegistrySetInformation = 7,
    PsEdrRegistrySetSecurity = 8
} PS_EDR_REGISTRY_OPERATION;

typedef enum _PS_EDR_NETWORK_OPERATION {
    PsEdrNetworkUnknown = 0,
    PsEdrNetworkConnect = 1,
    PsEdrNetworkListen = 2,
    PsEdrNetworkRedirect = 3,
    PsEdrNetworkBlock = 4
} PS_EDR_NETWORK_OPERATION;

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

typedef struct _PS_EDR_UTF16_RECORD_PREFIX {
    USHORT Encoding;
    USHORT ByteLength;
} PS_EDR_UTF16_RECORD_PREFIX, *PPS_EDR_UTF16_RECORD_PREFIX;

typedef struct _PS_EDR_ACTOR_RECORD {
    ULONG ProcessId;
    ULONG ParentProcessId;
    ULONGLONG ProcessCreateTime100ns;
    ULONGLONG ParentCreateTime100ns;
} PS_EDR_ACTOR_RECORD, *PPS_EDR_ACTOR_RECORD;

typedef struct _PS_EDR_REGISTRY_RECORD {
    USHORT Operation;
    USHORT TargetFamily;
    ULONG ValueType;
    ULONG ValueSize;
    ULONGLONG ValueDigest;
    ULONGLONG NumericValue;
    UCHAR NumericValuePresent;
    UCHAR Reserved[7];
} PS_EDR_REGISTRY_RECORD, *PPS_EDR_REGISTRY_RECORD;

typedef struct _PS_EDR_NETWORK_ENDPOINT_RECORD {
    UCHAR Operation;
    UCHAR Direction;
    UCHAR Protocol;
    UCHAR AddressFamily;
    USHORT LocalPort;
    USHORT RemotePort;
    USHORT LocalAddressLength;
    USHORT RemoteAddressLength;
    UCHAR LocalAddress[128];
    UCHAR RemoteAddress[128];
} PS_EDR_NETWORK_ENDPOINT_RECORD, *PPS_EDR_NETWORK_ENDPOINT_RECORD;

typedef struct _PS_EDR_FILE_OPERATION_RECORD {
    USHORT Operation;
    UCHAR Direction;
    UCHAR Channel;
    UCHAR Action;
    UCHAR Reserved[3];
} PS_EDR_FILE_OPERATION_RECORD, *PPS_EDR_FILE_OPERATION_RECORD;

typedef struct _PS_EDR_HANDLE_ACCESS_RECORD {
    ULONG SourceProcessId;
    ULONG TargetProcessId;
    ULONG RequestedAccess;
    ULONG GrantedAccess;
    ULONG RemovedAccess;
    ULONGLONG SourceCreateTime100ns;
    ULONGLONG TargetCreateTime100ns;
    UCHAR ObjectType;
    UCHAR Operation;
    UCHAR Decision;
    UCHAR TargetFlags;
} PS_EDR_HANDLE_ACCESS_RECORD, *PPS_EDR_HANDLE_ACCESS_RECORD;

typedef struct _PS_EDR_IMAGE_LOAD_RECORD {
    ULONGLONG ImageBase;
    ULONGLONG ImageSize;
    UCHAR SystemModeImage;
    UCHAR SignatureLevel;
    UCHAR SignatureType;
    UCHAR Reserved;
} PS_EDR_IMAGE_LOAD_RECORD, *PPS_EDR_IMAGE_LOAD_RECORD;

typedef struct _PS_EDR_FILE_IDENTITY_RECORD {
    ULONGLONG VolumeId;
    ULONGLONG FileIdLow;
    ULONGLONG FileIdHigh;
    ULONGLONG FileSize;
    ULONGLONG LastWriteTime100ns;
} PS_EDR_FILE_IDENTITY_RECORD, *PPS_EDR_FILE_IDENTITY_RECORD;

typedef struct _PS_EDR_HEALTH_RECORD {
    ULONG SensorId;
    ULONG State;
    ULONG ErrorCode;
    ULONG Reserved;
    ULONGLONG Produced;
    ULONGLONG Dropped;
} PS_EDR_HEALTH_RECORD, *PPS_EDR_HEALTH_RECORD;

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

typedef struct _PS_EDR_MANAGEMENT_ENDPOINT {
    UCHAR AddressFamily;
    UCHAR Protocol;
    USHORT Port;
    UCHAR Address[16];
    ULONG Reserved;
} PS_EDR_MANAGEMENT_ENDPOINT, *PPS_EDR_MANAGEMENT_ENDPOINT;

typedef struct _PS_EDR_ISOLATION_CONFIG {
    ULONG Size;
    ULONG Version;
    ULONGLONG Generation;
    ULONG Enabled;
    ULONG EndpointCount;
    ULONG PolicyGeneration;
    ULONG Reserved;
    PS_EDR_MANAGEMENT_ENDPOINT Endpoints[PS_EDR_MAX_MANAGEMENT_ENDPOINTS];
} PS_EDR_ISOLATION_CONFIG, *PPS_EDR_ISOLATION_CONFIG;

typedef struct _PS_EDR_ISOLATION_STATUS {
    ULONG Size;
    ULONG Version;
    ULONGLONG Generation;
    ULONG Enabled;
    ULONG EndpointCount;
    ULONG PolicyGeneration;
    ULONG Reserved;
} PS_EDR_ISOLATION_STATUS, *PPS_EDR_ISOLATION_STATUS;

typedef struct _PS_EDR_PROCESS_CONTAINMENT_TARGET {
    ULONG ProcessId;
    ULONG Reserved;
    ULONGLONG ProcessCreateTimeMs;
} PS_EDR_PROCESS_CONTAINMENT_TARGET, *PPS_EDR_PROCESS_CONTAINMENT_TARGET;

typedef struct _PS_EDR_PROCESS_CONTAINMENT_CONFIG {
    ULONG Size;
    ULONG Version;
    ULONGLONG Generation;
    ULONG PolicyGeneration;
    ULONG TargetCount;
    ULONGLONG ExpiresAtMs;
    PS_EDR_PROCESS_CONTAINMENT_TARGET Targets[PS_EDR_MAX_PROCESS_CONTAINMENT_TARGETS];
} PS_EDR_PROCESS_CONTAINMENT_CONFIG, *PPS_EDR_PROCESS_CONTAINMENT_CONFIG;

typedef struct _PS_EDR_PROCESS_CONTAINMENT_STATUS {
    ULONG Size;
    ULONG Version;
    ULONGLONG Generation;
    ULONG PolicyGeneration;
    ULONG TargetCount;
    ULONGLONG ExpiresAtMs;
} PS_EDR_PROCESS_CONTAINMENT_STATUS, *PPS_EDR_PROCESS_CONTAINMENT_STATUS;

#pragma pack(pop)

#if defined(__cplusplus)
static_assert(sizeof(PS_EDR_EVENT_HEADER) == PS_EDR_EVENT_HEADER_SIZE,
    "PS_EDR_EVENT_HEADER ABI mismatch");
static_assert(sizeof(PS_EDR_RECORD_HEADER) == PS_EDR_RECORD_HEADER_SIZE,
    "PS_EDR_RECORD_HEADER ABI mismatch");
static_assert(sizeof(PS_EDR_MANAGEMENT_ENDPOINT) == 24, "PS_EDR_MANAGEMENT_ENDPOINT ABI mismatch");
static_assert(sizeof(PS_EDR_ISOLATION_CONFIG) == 1568, "PS_EDR_ISOLATION_CONFIG ABI mismatch");
static_assert(sizeof(PS_EDR_ISOLATION_STATUS) == 32, "PS_EDR_ISOLATION_STATUS ABI mismatch");
static_assert(sizeof(PS_EDR_PROCESS_CONTAINMENT_TARGET) == 16, "PS_EDR_PROCESS_CONTAINMENT_TARGET ABI mismatch");
static_assert(sizeof(PS_EDR_PROCESS_CONTAINMENT_CONFIG) == 4128, "PS_EDR_PROCESS_CONTAINMENT_CONFIG ABI mismatch");
static_assert(sizeof(PS_EDR_PROCESS_CONTAINMENT_STATUS) == 32, "PS_EDR_PROCESS_CONTAINMENT_STATUS ABI mismatch");
#else
C_ASSERT(sizeof(PS_EDR_EVENT_HEADER) == PS_EDR_EVENT_HEADER_SIZE);
C_ASSERT(sizeof(PS_EDR_RECORD_HEADER) == PS_EDR_RECORD_HEADER_SIZE);
C_ASSERT(sizeof(PS_EDR_MANAGEMENT_ENDPOINT) == 24);
C_ASSERT(sizeof(PS_EDR_ISOLATION_CONFIG) == 1568);
C_ASSERT(sizeof(PS_EDR_ISOLATION_STATUS) == 32);
C_ASSERT(sizeof(PS_EDR_PROCESS_CONTAINMENT_TARGET) == 16);
C_ASSERT(sizeof(PS_EDR_PROCESS_CONTAINMENT_CONFIG) == 4128);
C_ASSERT(sizeof(PS_EDR_PROCESS_CONTAINMENT_STATUS) == 32);
#endif
