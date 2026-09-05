/*
 * fltmgr.h - MiniFilter callbacks and quarantine view state
 */

#pragma once

#include <fltKernel.h>
#include <dontuse.h>
#include <suppress.h>
#include "../common/shared_types.h"

#define FILE_CREATE_OPERATION  0x0001
#define FILE_WRITE_OPERATION   0x0002
#define FILE_READ_OPERATION    0x0004
#define FILE_DELETE_OPERATION  0x0008
#define FILE_RENAME_OPERATION  0x0010

#define PS_OUTBOUND_METADATA_MAGIC 0x4D535350UL
#define PS_OUTBOUND_METADATA_VERSION 1
#define PS_OUTBOUND_METADATA_STREAM L":PersonalSafer.Outbound"

#pragma pack(push, 1)
typedef struct _PS_OUTBOUND_STAGING_METADATA {
    ULONG Magic;
    USHORT Version;
    USHORT Size;
    ULONG ProcessId;
    ULONG Channel;
    ULONGLONG Timestamp;
    USHORT ProcessNameLength;
    USHORT TargetPathLength;
    WCHAR ProcessName[260];
    WCHAR TargetPath[512];
} PS_OUTBOUND_STAGING_METADATA, *PPS_OUTBOUND_STAGING_METADATA;
#pragma pack(pop)

C_ASSERT(sizeof(PS_OUTBOUND_STAGING_METADATA) == 1572);

typedef struct _PS_QUARANTINE_WRITE_CONTEXT {
    HANDLE QuarantineHandle;
    PFILE_OBJECT QuarantineFileObject;
    BOOLEAN RedirectedByCreate;
    BOOLEAN MappingRegistered;
    BOOLEAN AppendWritesToEnd;
    BOOLEAN OutboundStaging;
    volatile LONG CompletionEventQueued;
    ULONG ProcessId;
    USHORT ProcessNameLength;
    WCHAR ProcessName[260];
    FILE_OPERATION_DIRECTION Direction;
    FILE_OPERATION_CHANNEL Channel;
    LARGE_INTEGER Timestamp;
    USHORT OriginalPathLength;
    WCHAR OriginalPath[512];
    USHORT QuarantinePathLength;
    WCHAR QuarantinePath[512];
} PS_QUARANTINE_WRITE_CONTEXT, *PPS_QUARANTINE_WRITE_CONTEXT;

typedef struct _PS_CREATE_REDIRECT_COMPLETION {
    BOOLEAN AppendWritesToEnd;
    BOOLEAN OutboundStaging;
    ULONG ProcessId;
    USHORT ProcessNameLength;
    WCHAR ProcessName[260];
    FILE_OPERATION_DIRECTION Direction;
    FILE_OPERATION_CHANNEL Channel;
    LARGE_INTEGER Timestamp;
    USHORT OriginalPathLength;
    WCHAR OriginalPath[512];
    USHORT QuarantinePathLength;
    WCHAR QuarantinePath[512];
} PS_CREATE_REDIRECT_COMPLETION, *PPS_CREATE_REDIRECT_COMPLETION;

FLT_PREOP_CALLBACK_STATUS
PreCleanup(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
);

VOID
QuarantineWriteContextCleanup(
    _In_ PFLT_CONTEXT Context,
    _In_ FLT_CONTEXT_TYPE ContextType
);

VOID
FltMgrCleanup(VOID);

FLT_PREOP_CALLBACK_STATUS
PreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
);

FLT_PREOP_CALLBACK_STATUS
PreAcquireForSectionSynchronization(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
);

FLT_POSTOP_CALLBACK_STATUS
PostCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
);

FLT_PREOP_CALLBACK_STATUS
PreRead(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
);

FLT_PREOP_CALLBACK_STATUS
PreWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
);

FLT_PREOP_CALLBACK_STATUS
PreQueryInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
);

FLT_PREOP_CALLBACK_STATUS
PreDirectoryControl(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
);

FLT_POSTOP_CALLBACK_STATUS
PostDirectoryControl(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
);

FLT_PREOP_CALLBACK_STATUS
PreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
);

FLT_PREOP_CALLBACK_STATUS
PreSetSecurity(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
);
