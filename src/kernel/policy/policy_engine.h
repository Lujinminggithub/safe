/*
 * policy_engine.h - kernel policy engine declarations
 */

#pragma once

#include <fltKernel.h>
#include "../common/shared_types.h"

typedef enum _FILE_ACTION_POLICY {
    FileActionNone = 0,
    FileActionLog,
    FileActionBlock,
    FileActionQuarantine
} FILE_ACTION_POLICY;

typedef enum _NET_ACTION_POLICY {
    NetActionNone = 0,
    NetActionLog,
    NetActionBlock,
    NetActionRedirect
} NET_ACTION_POLICY;

typedef struct _POLICY_ENGINE_STATE {
    PS_POLICY_DATA Policy;
    PS_QUARANTINE_SETTINGS Quarantine;
    KSPIN_LOCK Lock;
    NPAGED_LOOKASIDE_LIST SnapshotLookaside;
    BOOLEAN Initialized;
    BOOLEAN SnapshotLookasideInitialized;
} POLICY_ENGINE_STATE, *PPOLICY_ENGINE_STATE;

BOOLEAN
PolicyEngineIsProcessBlocked(
    _In_ PCWSTR ProcessName
);

NTSTATUS
PolicyEngineInitialize(VOID);

VOID
PolicyEngineCleanup(VOID);

BOOLEAN
PolicyEngineIsAuditEnabled(VOID);

ULONG
PolicyEngineGetPolicyGeneration(VOID);

ULONG
PolicyEngineQueryEdrCredentialProcessAction(VOID);

ULONG
PolicyEngineQueryEdrCredentialStoreAction(VOID);

#define PS_EDR_KERNEL_RULE_PERSIST_SERVICE 1
#define PS_EDR_KERNEL_RULE_PERSIST_LOGON 2
#define PS_EDR_KERNEL_RULE_PERSIST_HIJACK 3
#define PS_EDR_KERNEL_RULE_TAMPER 4
#define PS_EDR_KERNEL_RULE_DRIVER_LOAD 5
#define PS_EDR_KERNEL_RULE_RECOVERY_INHIBIT 6

ULONG
PolicyEngineQueryEdrRuleAction(_In_ ULONG RuleId);

ULONG
PolicyEngineQueryRegistryAction(
    _In_ PCUNICODE_STRING KeyPath,
    _In_opt_ PCUNICODE_STRING ValueName
);

NTSTATUS
PolicyEngineSetPolicy(
    _In_ PPOLICY_COMMAND Command
);

NTSTATUS
PolicyEngineGetPolicy(
    _Out_writes_bytes_(bufferSize) PVOID Buffer,
    _In_ ULONG bufferSize,
    _Out_ PULONG bytesReturned
);

NTSTATUS
PolicyEngineSubmitFileVerdict(
    _In_ const PS_FILE_VERDICT_SUBMISSION* Submission
);

NTSTATUS
PolicyEngineContentHeartbeat(
    _In_ const PS_CONTENT_HEARTBEAT* Heartbeat
);

NTSTATUS
PolicyEngineReload(VOID);

NTSTATUS
PolicyEngineSetQuarantineSettings(
    _In_ const PS_QUARANTINE_SETTINGS* Settings
);

NTSTATUS
PolicyEngineGetQuarantineSettings(
    _Out_ PS_QUARANTINE_SETTINGS* Settings
);

ACTION_RESULT
PolicyEngineQueryFileAction(
    _In_ ULONG ProcessId,
    _In_ PCWSTR ProcessName,
    _In_ PCWSTR FileName,
    _In_ DLP_EVENT_TYPE EventType,
    _In_ FILE_OPERATION_DIRECTION Direction,
    _In_ FILE_OPERATION_CHANNEL Channel
);

BOOLEAN
PolicyEngineShouldStageOutbound(
    _In_ ULONG ProcessId,
    _In_ PCWSTR ProcessName,
    _In_ FILE_OPERATION_DIRECTION Direction,
    _In_ FILE_OPERATION_CHANNEL Channel
);

BOOLEAN
PolicyEngineShouldInspectOutboundRead(
    _In_ ULONG ProcessId,
    _In_ PCWSTR ProcessName,
    _In_ FILE_OPERATION_DIRECTION Direction,
    _In_ FILE_OPERATION_CHANNEL Channel
);

FILE_OPERATION_CHANNEL
PolicyEngineClassifyApplicationChannel(
    _In_ PCWSTR ProcessName,
    _In_ PCWSTR FileName,
    _In_ DLP_EVENT_TYPE EventType
);

BOOLEAN
PolicyEngineTryGetFileVerdict(
    _In_ PCWSTR FileName,
    _In_ ULONG FileSize,
    _In_ ULONG FileSizeHigh,
    _In_ ULONG LastWriteTimeLow,
    _In_ ULONG LastWriteTimeHigh,
    _Out_ ACTION_RESULT* Action
);

ACTION_RESULT
PolicyEngineWaitForFileVerdict(
    _In_ PCWSTR FileName,
    _In_ FILE_OPERATION_CHANNEL Channel,
    _In_ ULONG FileSize,
    _In_ ULONG FileSizeHigh,
    _In_ ULONG LastWriteTimeLow,
    _In_ ULONG LastWriteTimeHigh,
    _In_ ULONG TimeoutMs
    );

ACTION_RESULT
PolicyEngineGetContentFailureAction(
    _In_ FILE_OPERATION_CHANNEL Channel
    );

ACTION_RESULT
PolicyEngineQueryNetAction(
    _In_ ULONG ProcessId,
    _In_ UINT8 Protocol,
    _In_ UINT16 RemotePort,
    _In_ PCWSTR Url,
    _In_ DLP_EVENT_TYPE EventType
);

BOOLEAN PolicyEngineShouldBlockRemoteAddressV4(_In_ ULONG ProcessId, _In_ UINT32 RemoteAddress);
BOOLEAN PolicyEngineShouldBlockRemoteAddressV6(_In_ ULONG ProcessId, _In_reads_(16) const UCHAR* RemoteAddress);
