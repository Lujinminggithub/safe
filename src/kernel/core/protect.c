#include "protect.h"
#include "../policy/policy_engine.h"
#include "../common/shared_events.h"
#include "../edr/edr_event_queue.h"
#include "../edr/edr_record_builder.h"
#include "../filter/process_tracker.h"

#include <bcrypt.h>

#define PS_PROTECT_CHALLENGE_SECONDS 30ULL
#define PS_PROTECT_PROCESS_ALTITUDE L"379951"
#define PS_PROTECT_REGISTRY_ALTITUDE L"379952"
#define PS_PROTECT_MAX_DYNAMIC_PIDS 64
#define PS_PROTECT_MAX_SYSTEM_PIDS 256
#define PS_PROTECT_MAX_CREDENTIAL_PIDS 8
#define PS_PROCESS_TERMINATE         0x0001UL
#define PS_PROCESS_CREATE_THREAD     0x0002UL
#define PS_PROCESS_VM_OPERATION      0x0008UL
#define PS_PROCESS_VM_READ           0x0010UL
#define PS_PROCESS_VM_WRITE          0x0020UL
#define PS_PROCESS_DUP_HANDLE        0x0040UL
#define PS_PROCESS_SET_INFORMATION   0x0200UL
#define PS_PROCESS_SUSPEND_RESUME    0x0800UL
#define PS_THREAD_DIRECT_IMPERSONATION 0x0200UL
#define PS_PROTECT_DENIED_PROCESS_ACCESS \
    (PS_PROCESS_TERMINATE | PS_PROCESS_VM_WRITE | PS_PROCESS_VM_OPERATION | \
     PS_PROCESS_CREATE_THREAD | PS_PROCESS_SUSPEND_RESUME | \
     PS_PROCESS_SET_INFORMATION | PS_PROCESS_DUP_HANDLE)
#define PS_EDR_AUDITED_PROCESS_ACCESS \
    (PS_PROTECT_DENIED_PROCESS_ACCESS | PS_PROCESS_VM_READ)
#define PS_EDR_AUDITED_THREAD_ACCESS \
    (THREAD_TERMINATE | THREAD_SUSPEND_RESUME | THREAD_SET_CONTEXT | \
     PS_THREAD_DIRECT_IMPERSONATION)
#define PS_EDR_REGISTRY_DIGEST_LIMIT 256
#define PS_EDR_CREDENTIAL_DENIED_PROCESS_ACCESS \
    (PS_PROCESS_VM_READ | PS_PROCESS_VM_WRITE | PS_PROCESS_VM_OPERATION | \
     PS_PROCESS_CREATE_THREAD | PS_PROCESS_DUP_HANDLE)
#define PS_EDR_CREDENTIAL_DENIED_THREAD_ACCESS \
    (THREAD_TERMINATE | THREAD_SUSPEND_RESUME | THREAD_SET_CONTEXT | \
     PS_THREAD_DIRECT_IMPERSONATION)

NTKERNELAPI PUCHAR NTAPI PsGetProcessImageFileName(_In_ PEPROCESS Process);

typedef struct _PS_PROTECT_CONTEXT {
    FAST_MUTEX ControlMutex;
    KSPIN_LOCK ListLock;
    KTIMER RelockTimer;
    KDPC RelockDpc;
    volatile LONG Enabled;
    volatile LONG Mode;
    volatile LONG64 UnlockExpire;
    volatile LONG UnloadAuthorized;
    volatile LONG FailedUnlocks;
    BOOLEAN ChallengeActive;
    PS_PROTECT_TICKET Challenge;
    UCHAR BootId[PS_PROTECT_BOOT_ID_LEN];
    ULONG PathCount;
    WCHAR Paths[PS_PROTECT_MAX_PATHS][PS_PROTECT_PATH_LEN];
    ULONG PidCount;
    ULONG Pids[PS_PROTECT_MAX_PIDS];
    ULONG ProcessImageCount;
    WCHAR ProcessImages[PS_PROTECT_MAX_PROCESS_IMAGES][PS_PROTECT_PATH_LEN];
    ULONG DynamicPidCount;
    ULONG DynamicPids[PS_PROTECT_MAX_DYNAMIC_PIDS];
    ULONG SystemPidCount;
    ULONG SystemPids[PS_PROTECT_MAX_SYSTEM_PIDS];
    ULONG CredentialPidCount;
    ULONG CredentialPids[PS_PROTECT_MAX_CREDENTIAL_PIDS];
    PVOID ObRegistrationHandle;
    LARGE_INTEGER RegistryCookie;
    volatile LONG RegistryRegistered;
    volatile LONG Initialized;
    volatile LONG BootstrapComplete;
} PS_PROTECT_CONTEXT;

static PS_PROTECT_CONTEXT gProtect;
static NPAGED_LOOKASIDE_LIST gRegistryEventPayloadLookaside;
static BOOLEAN gRegistryEventPayloadLookasideInitialized;
static const UCHAR gProtectControlToken[PS_PROTECT_CONTROL_TOKEN_LEN] = {
    0x50,0x53,0x2D,0x42,0x4F,0x4F,0x54,0x2D,0x32,0x30,0x32,0x36,0x2D,0x56,0x31,0x2D,
    0x71,0x37,0x4B,0x39,0x6D,0x32,0x52,0x34,0x78,0x38,0x54,0x33,0x63,0x35,0x4E,0x21
};

static ULONGLONG
ProtectMaintenanceTargetDigest(VOID)
{
    static const UCHAR target[] = "personalsafer";
    ULONGLONG hash = 1469598103934665603ULL;
    ULONG index;
    for (index = 0; index < RTL_NUMBER_OF(target) - 1; ++index) {
        hash = (hash ^ target[index]) * 1099511628211ULL;
    }
    return hash;
}

static __forceinline WCHAR
ProtectFoldPathChar(_In_ WCHAR Character)
{
    return Character >= L'a' && Character <= L'z'
        ? (WCHAR)(Character - (L'a' - L'A'))
        : Character;
}

static BOOLEAN
ProtectFixedPathEquals(_In_z_ const WCHAR* Left, _In_z_ const WCHAR* Right)
{
    SIZE_T i;
    for (i = 0; i < PS_PROTECT_PATH_LEN; ++i) {
        if (ProtectFoldPathChar(Left[i]) != ProtectFoldPathChar(Right[i])) return FALSE;
        if (Left[i] == L'\0') return TRUE;
    }
    return FALSE;
}

/* BCRYPT_RSAPUBLIC_BLOB for the product maintenance verification key. */
static const UCHAR gProtectPublicKey[] = {
    0x52,0x53,0x41,0x31,0x00,0x08,0x00,0x00,0x03,0x00,0x00,0x00,0x00,0x01,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x01,0xC4,0x47,0xE4,0xEC,0x9F,
    0x94,0x5C,0x36,0xE9,0xE2,0x2E,0xAD,0x1D,0x3A,0x2C,0xDE,0x9B,0x69,0xF3,0x70,0x63,
    0xAC,0x9F,0xFE,0xA4,0x4B,0xB7,0xDC,0xD2,0x60,0x5A,0x60,0xA2,0x51,0xAC,0x09,0x73,
    0xC6,0xBD,0xC0,0x3D,0xE5,0x68,0xC8,0xE4,0x1A,0x71,0x21,0x5B,0x25,0xA5,0x04,0x03,
    0x69,0x16,0x70,0x36,0x79,0x4D,0xB5,0x65,0xFA,0x63,0x6F,0x1A,0xCD,0xD9,0x8E,0x72,
    0xE8,0xEE,0x50,0xE7,0xC5,0x38,0xEF,0xB3,0xB4,0xDF,0x64,0xEB,0xFA,0xE6,0x3B,0x98,
    0x67,0x0C,0xB0,0xF5,0xDF,0xDD,0xEC,0xD3,0xBF,0x36,0xB0,0xF8,0x36,0xCE,0xB9,0x99,
    0xEB,0x2D,0xB6,0x92,0x4F,0x32,0xA9,0x9B,0x5D,0x7A,0x64,0xDC,0x98,0xA1,0x26,0xE4,
    0xEF,0x86,0xDC,0xED,0x28,0x2A,0xC4,0x53,0x69,0x76,0x59,0x6E,0x0E,0xAD,0x85,0x6D,
    0xEF,0xAF,0x45,0xFB,0x0D,0x2D,0x30,0x4B,0x94,0xB0,0xCE,0xDE,0x49,0xE0,0x5B,0xDC,
    0x02,0x17,0x45,0x02,0xE8,0xDC,0xFA,0x4A,0xDC,0x91,0xD7,0xCA,0x4D,0x4A,0x35,0x42,
    0x98,0x35,0xEA,0x9E,0x6D,0x54,0xD8,0x2B,0xAC,0x30,0xDC,0xBF,0xD1,0xC0,0x40,0x41,
    0xD9,0x8F,0x45,0x8B,0x45,0xD7,0x94,0x4E,0x0E,0xB8,0x2E,0xF1,0xFC,0x15,0xA4,0x08,
    0x49,0xF3,0x27,0x21,0xE3,0xCF,0xB6,0x27,0x7C,0x46,0x35,0x6F,0x96,0x9D,0x1B,0xE0,
    0x5A,0xB8,0xF3,0xB5,0xEF,0xF0,0xB0,0x8D,0x3F,0x09,0x6F,0x88,0xEA,0xAC,0x85,0x77,
    0x02,0xD4,0x52,0xA6,0x88,0xBB,0x10,0xA2,0xBD,0xC0,0x96,0x53,0x75,0x22,0xB9,0xD3,
    0x5D,0x4F,0x71,0xD0,0x99,0xF4,0x04,0x44,0x69,0xDD,0x83
};

static BOOLEAN
ProtectPathPrefixMatches(_In_z_ const WCHAR* Path, _In_z_ const WCHAR* Prefix)
{
    SIZE_T i;

    for (i = 0; Prefix[i] != L'\0'; ++i) {
        if (Path[i] == L'\0' || ProtectFoldPathChar(Path[i]) != ProtectFoldPathChar(Prefix[i])) {
            return FALSE;
        }
    }

    return i > 0 &&
        (Prefix[i - 1] == L'\\' || Path[i] == L'\0' || Path[i] == L'\\');
}

static BOOLEAN
ProtectUnicodePathMatches(_In_ PCUNICODE_STRING Path, _In_z_ const WCHAR* Prefix)
{
    USHORT prefixChars = 0;
    USHORT pathChars;
    USHORT i;

    if (Path == NULL || Path->Buffer == NULL) return FALSE;
    while (Prefix[prefixChars] != L'\0') ++prefixChars;
    pathChars = Path->Length / sizeof(WCHAR);
    if (pathChars < prefixChars) return FALSE;
    for (i = 0; i < prefixChars; ++i) {
        if (ProtectFoldPathChar(Path->Buffer[i]) != ProtectFoldPathChar(Prefix[i])) return FALSE;
    }
    return pathChars == prefixChars || Prefix[prefixChars - 1] == L'\\' ||
        Path->Buffer[prefixChars] == L'\\';
}

static BOOLEAN
ProtectUnicodeContainsAt(
    _In_ PCUNICODE_STRING Path,
    _In_ USHORT OffsetChars,
    _In_z_ const WCHAR* Value,
    _Out_ PUSHORT EndChars
    )
{
    USHORT pathChars = Path->Length / sizeof(WCHAR);
    USHORT i = 0;

    while (Value[i] != L'\0') {
        if ((USHORT)(OffsetChars + i) >= pathChars ||
            ProtectFoldPathChar(Path->Buffer[OffsetChars + i]) != ProtectFoldPathChar(Value[i])) {
            return FALSE;
        }
        ++i;
    }
    *EndChars = (USHORT)(OffsetChars + i);
    return TRUE;
}

static BOOLEAN
ProtectImageIsOperatingSystem(_In_ PCUNICODE_STRING ImagePath)
{
    static const WCHAR systemRoot[] = L"\\SystemRoot\\";
    static const WCHAR windowsSegment[] = L"\\Windows\\";
    USHORT pathChars;
    USHORT offset;

    if (ImagePath == NULL || ImagePath->Buffer == NULL) return FALSE;
    if (ProtectUnicodePathMatches(ImagePath, systemRoot)) return TRUE;
    pathChars = ImagePath->Length / sizeof(WCHAR);
    for (offset = 0; offset < pathChars; ++offset) {
        USHORT endChars;
        if (ProtectUnicodeContainsAt(ImagePath, offset, windowsSegment, &endChars)) return TRUE;
    }
    return FALSE;
}

static BOOLEAN
ProtectUnicodeEndsWith(_In_ PCUNICODE_STRING Value, _In_z_ const WCHAR* Suffix)
{
    USHORT valueChars;
    USHORT suffixChars = 0;
    USHORT offset;
    USHORT index;

    if (Value == NULL || Value->Buffer == NULL) return FALSE;
    while (Suffix[suffixChars] != L'\0') ++suffixChars;
    valueChars = Value->Length / sizeof(WCHAR);
    if (valueChars < suffixChars) return FALSE;
    offset = valueChars - suffixChars;
    for (index = 0; index < suffixChars; ++index) {
        if (ProtectFoldPathChar(Value->Buffer[offset + index]) != ProtectFoldPathChar(Suffix[index])) return FALSE;
    }
    return TRUE;
}

static BOOLEAN
ProtectImageIsCredentialTarget(_In_ PCUNICODE_STRING ImagePath)
{
    return ProtectImageIsOperatingSystem(ImagePath) &&
        (ProtectUnicodeEndsWith(ImagePath, L"\\System32\\lsass.exe") ||
         ProtectUnicodeEndsWith(ImagePath, L"\\System32\\winlogon.exe"));
}

static BOOLEAN
ProtectRegistryObjectMatches(_In_ PVOID Object)
{
    static const WCHAR systemRoot[] = L"\\REGISTRY\\MACHINE\\SYSTEM\\";
    static const WCHAR serviceSuffix[] = L"\\Services\\PersonalSafer";
    PCUNICODE_STRING objectName = NULL;
    BOOLEAN matched = FALSE;
    USHORT rootChars = (USHORT)(RTL_NUMBER_OF(systemRoot) - 1);
    USHORT pathChars;
    USHORT offsetChars;

    if (Object == NULL ||
        !NT_SUCCESS(CmCallbackGetKeyObjectIDEx(
            &gProtect.RegistryCookie, Object, NULL, &objectName, 0))) {
        return FALSE;
    }
    pathChars = objectName->Length / sizeof(WCHAR);
    if (ProtectUnicodePathMatches(objectName, systemRoot)) {
        for (offsetChars = rootChars; offsetChars < pathChars; ++offsetChars) {
            USHORT endChars;
            if (ProtectUnicodeContainsAt(objectName, offsetChars, serviceSuffix, &endChars)) {
                matched = endChars == pathChars || objectName->Buffer[endChars] == L'\\';
                if (matched) break;
            }
        }
    }
    CmCallbackReleaseKeyObjectIDEx(objectName);
    return matched;
}

static
BOOLEAN
ProtectUnicodeContains(
    _In_opt_ PCUNICODE_STRING Value,
    _In_z_ const WCHAR* Pattern
    )
{
    USHORT offset;
    USHORT valueChars;

    if (Value == NULL || Value->Buffer == NULL) return FALSE;
    valueChars = Value->Length / sizeof(WCHAR);
    for (offset = 0; offset < valueChars; ++offset) {
        USHORT endChars;
        if (ProtectUnicodeContainsAt(Value, offset, Pattern, &endChars)) return TRUE;
    }
    return FALSE;
}

static BOOLEAN
ProtectUnicodeEqualsLiteral(_In_opt_ PCUNICODE_STRING Value, _In_z_ const WCHAR* Literal)
{
    USHORT literalChars = 0;
    USHORT index;
    if (Value == NULL || Value->Buffer == NULL) return FALSE;
    while (Literal[literalChars] != L'\0') ++literalChars;
    if (Value->Length / sizeof(WCHAR) != literalChars) return FALSE;
    for (index = 0; index < literalChars; ++index) {
        if (ProtectFoldPathChar(Value->Buffer[index]) != ProtectFoldPathChar(Literal[index])) return FALSE;
    }
    return TRUE;
}

static BOOLEAN
ProtectRegistryStringIsUserWritable(_In_opt_ PCUNICODE_STRING Value)
{
    return ProtectUnicodeContains(Value, L"\\Users\\") ||
        ProtectUnicodeContains(Value, L"\\AppData\\") ||
        ProtectUnicodeContains(Value, L"\\Downloads\\") ||
        ProtectUnicodeContains(Value, L"%TEMP%") ||
        ProtectUnicodeContains(Value, L"\\Windows\\Temp\\");
}

static ULONG
ProtectClassifyHighRiskPersistenceRule(
    _In_opt_ PCUNICODE_STRING KeyName,
    _In_opt_ PCUNICODE_STRING ValueName,
    _In_opt_ PCUNICODE_STRING StringData
    )
{
    if (KeyName == NULL || ValueName == NULL) return 0;
    if (ProtectUnicodeContains(KeyName, L"\\Services\\") &&
        ProtectUnicodeEqualsLiteral(ValueName, L"ImagePath") &&
        ProtectRegistryStringIsUserWritable(StringData)) {
        return PS_EDR_KERNEL_RULE_PERSIST_SERVICE;
    }
    if ((ProtectUnicodeContains(KeyName, L"\\Image File Execution Options\\") &&
         ProtectUnicodeEqualsLiteral(ValueName, L"Debugger")) ||
        (ProtectUnicodeContains(KeyName, L"\\SilentProcessExit\\") &&
         ProtectUnicodeEqualsLiteral(ValueName, L"MonitorProcess")) ||
        (ProtectUnicodeEndsWith(KeyName, L"\\Windows NT\\CurrentVersion\\Winlogon") &&
         (ProtectUnicodeEqualsLiteral(ValueName, L"Shell") ||
          ProtectUnicodeEqualsLiteral(ValueName, L"Userinit"))) ||
        (ProtectUnicodeEndsWith(KeyName, L"\\Windows NT\\CurrentVersion\\Windows") &&
         ProtectUnicodeEqualsLiteral(ValueName, L"AppInit_DLLs")) ||
        ProtectUnicodeEndsWith(KeyName, L"\\Session Manager\\AppCertDlls") ||
        (ProtectUnicodeEndsWith(KeyName, L"\\Control\\Lsa") &&
         (ProtectUnicodeEqualsLiteral(ValueName, L"Authentication Packages") ||
          ProtectUnicodeEqualsLiteral(ValueName, L"Security Packages") ||
          ProtectUnicodeEqualsLiteral(ValueName, L"Notification Packages")))) {
        return PS_EDR_KERNEL_RULE_PERSIST_LOGON;
    }
    if ((ProtectUnicodeContains(KeyName, L"\\CLSID\\") &&
         (ProtectUnicodeEndsWith(KeyName, L"\\InprocServer32") ||
          ProtectUnicodeEndsWith(KeyName, L"\\LocalServer32"))) ||
        ProtectUnicodeEndsWith(KeyName, L"\\shell\\open\\command")) {
        return ProtectRegistryStringIsUserWritable(StringData)
            ? PS_EDR_KERNEL_RULE_PERSIST_HIJACK
            : 0;
    }
    return 0;
}

static ULONG
ProtectClassifyRecoveryInhibitRule(
    _In_opt_ PCUNICODE_STRING KeyName,
    _In_opt_ PCUNICODE_STRING ValueName,
    _In_ ULONGLONG NumericValue,
    _In_ BOOLEAN NumericValuePresent
    )
{
    if (!NumericValuePresent || KeyName == NULL || ValueName == NULL) return 0;
    if (ProtectUnicodeEqualsLiteral(ValueName, L"Start") && NumericValue == 4 &&
        (ProtectUnicodeEndsWith(KeyName, L"\\Services\\VSS") ||
         ProtectUnicodeEndsWith(KeyName, L"\\Services\\SWPRV") ||
         ProtectUnicodeEndsWith(KeyName, L"\\Services\\SDRSVC") ||
         ProtectUnicodeEndsWith(KeyName, L"\\Services\\wbengine"))) {
        return PS_EDR_KERNEL_RULE_RECOVERY_INHIBIT;
    }
    if (ProtectUnicodeEndsWith(KeyName, L"\\Windows NT\\CurrentVersion\\SystemRestore") &&
        NumericValue == 1 &&
        (ProtectUnicodeEqualsLiteral(ValueName, L"DisableSR") ||
         ProtectUnicodeEqualsLiteral(ValueName, L"DisableConfig"))) {
        return PS_EDR_KERNEL_RULE_RECOVERY_INHIBIT;
    }
    return 0;
}

static
USHORT
ProtectClassifyRegistryTarget(
    _In_opt_ PCUNICODE_STRING KeyName
    )
{
    if (ProtectUnicodeContains(KeyName, L"\\Services\\PersonalSafer")) {
        return PS_EDR_REGISTRY_FAMILY_PRODUCT;
    }
    if (ProtectUnicodeContains(KeyName, L"\\REGISTRY\\MACHINE\\SAM") ||
        ProtectUnicodeContains(KeyName, L"\\REGISTRY\\MACHINE\\SECURITY") ||
        ProtectUnicodeContains(KeyName, L"\\Control\\Lsa")) {
        return PS_EDR_REGISTRY_FAMILY_CREDENTIAL;
    }
    if (ProtectUnicodeContains(KeyName, L"\\VSS") ||
        ProtectUnicodeContains(KeyName, L"\\VolSnap") ||
        ProtectUnicodeContains(KeyName, L"\\WindowsBackup") ||
        ProtectUnicodeContains(KeyName, L"\\Services\\SWPRV") ||
        ProtectUnicodeContains(KeyName, L"\\Services\\SDRSVC") ||
        ProtectUnicodeContains(KeyName, L"\\Services\\wbengine") ||
        ProtectUnicodeContains(KeyName, L"\\SystemRestore")) {
        return PS_EDR_REGISTRY_FAMILY_RECOVERY;
    }
    if (ProtectUnicodeContains(KeyName, L"\\FirewallPolicy")) {
        return PS_EDR_REGISTRY_FAMILY_FIREWALL;
    }
    if (ProtectUnicodeContains(KeyName, L"\\SAM\\Domains\\Account") ||
        ProtectUnicodeContains(KeyName, L"\\Terminal Server")) {
        return PS_EDR_REGISTRY_FAMILY_ACCOUNT;
    }
    if (ProtectUnicodeContains(KeyName, L"\\CurrentVersion\\Run") ||
        ProtectUnicodeContains(KeyName, L"\\Winlogon") ||
        ProtectUnicodeContains(KeyName, L"\\Image File Execution Options") ||
        ProtectUnicodeContains(KeyName, L"\\SilentProcessExit") ||
        ProtectUnicodeContains(KeyName, L"\\AppInit_DLLs") ||
        ProtectUnicodeContains(KeyName, L"\\AppCertDlls") ||
        ProtectUnicodeContains(KeyName, L"\\Services\\") ||
        ProtectUnicodeContains(KeyName, L"\\CLSID\\")) {
        return PS_EDR_REGISTRY_FAMILY_PERSISTENCE;
    }
    return PS_EDR_REGISTRY_FAMILY_OTHER;
}

static
ULONGLONG
ProtectRegistryValueDigest(
    _In_reads_bytes_opt_(DataSize) const VOID* Data,
    _In_ ULONG DataSize
    )
{
    const UCHAR* bytes = (const UCHAR*)Data;
    ULONG boundedSize = DataSize > PS_EDR_REGISTRY_DIGEST_LIMIT
        ? PS_EDR_REGISTRY_DIGEST_LIMIT
        : DataSize;
    ULONGLONG hash = 1469598103934665603ULL;
    ULONG index;

    if (Data == NULL) return 0;
    for (index = 0; index < boundedSize; ++index) {
        hash = (hash ^ bytes[index]) * 1099511628211ULL;
    }
    return hash;
}

static
VOID
ProtectEmitRegistryEvent(
    _In_ USHORT Operation,
    _In_ USHORT TargetFamily,
    _In_ ULONG ValueType,
    _In_ ULONG ValueSize,
    _In_ ULONGLONG ValueDigest,
    _In_ ULONGLONG NumericValue,
    _In_ BOOLEAN NumericValuePresent,
    _In_opt_ PCUNICODE_STRING KeyName,
    _In_opt_ PCUNICODE_STRING ValueName,
    _In_opt_ PCUNICODE_STRING StringData,
    _In_ ULONG ProcessId,
    _In_ BOOLEAN Blocked
    )
{
    PUCHAR payload;
    EDR_RECORD_BUILDER builder;
    PS_EDR_ACTOR_RECORD actor;
    PS_EDR_REGISTRY_RECORD registry;
    PS_EDR_EVENT_CONTEXT context;
    LARGE_INTEGER wallTime;
    LONGLONG createTime = 0;
    ULONG parentProcessId = 0;
    NTSTATUS status;

    if (!gRegistryEventPayloadLookasideInitialized) return;
    payload = (PUCHAR)ExAllocateFromNPagedLookasideList(&gRegistryEventPayloadLookaside);
    if (payload == NULL) return;
    status = EdrRecordBuilderInitialize(&builder, payload, PS_EDR_MAX_PAYLOAD_SIZE);
    if (!NT_SUCCESS(status)) goto Exit;

    (VOID)ProcessTrackerGetInstanceById(
        (HANDLE)(ULONG_PTR)ProcessId,
        &createTime,
        &parentProcessId);
    RtlZeroMemory(&actor, sizeof(actor));
    actor.ProcessId = ProcessId;
    actor.ParentProcessId = parentProcessId;
    actor.ProcessCreateTime100ns = (ULONGLONG)createTime;
    status = EdrRecordBuilderAppend(&builder, PsEdrRecordActor, 0, &actor, sizeof(actor));
    if (!NT_SUCCESS(status)) goto Exit;

    RtlZeroMemory(&registry, sizeof(registry));
    registry.Operation = Operation;
    registry.TargetFamily = TargetFamily;
    registry.ValueType = ValueType;
    registry.ValueSize = ValueSize;
    registry.ValueDigest = ValueDigest;
    registry.NumericValue = NumericValue;
    registry.NumericValuePresent = NumericValuePresent ? 1 : 0;
    status = EdrRecordBuilderAppend(
        &builder, PsEdrRecordRegistry, 0, &registry, sizeof(registry));
    if (!NT_SUCCESS(status)) goto Exit;

    RtlZeroMemory(&context, sizeof(context));
    context.MonotonicTime100ns = KeQueryInterruptTime();
    KeQuerySystemTimePrecise(&wallTime);
    context.WallClockTime100ns = (ULONGLONG)wallTime.QuadPart;
    context.ProcessCreateTime100ns = (ULONGLONG)createTime;
    context.ProcessId = ProcessId;
    context.ParentProcessId = parentProcessId;
    context.Outcome = Blocked ? PsEdrOutcomeBlocked : PsEdrOutcomeObserved;

    if (KeyName != NULL) {
        status = EdrRecordBuilderAppendUtf16(
            &builder, PsEdrRecordTargetPath, 0, KeyName, PS_EDR_MAX_STRING_BYTES);
        if (!NT_SUCCESS(status)) context.Flags |= PS_EDR_EVENT_FLAG_OPTIONAL_DATA_MISSING;
    } else {
        context.Flags |= PS_EDR_EVENT_FLAG_OPTIONAL_DATA_MISSING;
    }
    if (ValueName != NULL && ValueName->Length != 0) {
        status = EdrRecordBuilderAppendUtf16(
            &builder,
            PsEdrRecordRegistryValueName,
            0,
            ValueName,
            PS_EDR_MAX_REGISTRY_VALUE_NAME_BYTES);
        if (!NT_SUCCESS(status)) context.Flags |= PS_EDR_EVENT_FLAG_OPTIONAL_DATA_MISSING;
    }
    if (StringData != NULL && StringData->Length != 0) {
        status = EdrRecordBuilderAppendUtf16(
            &builder,
            PsEdrRecordRegistryStringData,
            0,
            StringData,
            PS_EDR_MAX_REGISTRY_STRING_DATA_BYTES);
        if (!NT_SUCCESS(status)) context.Flags |= PS_EDR_EVENT_FLAG_OPTIONAL_DATA_MISSING;
    }

    (VOID)EdrEventQueueEnqueue(
        TargetFamily == PS_EDR_REGISTRY_FAMILY_OTHER
            ? PsEdrPriorityNormal
            : PsEdrPriorityCritical,
        PsEdrEventRegistry,
        payload,
        EdrRecordBuilderLength(&builder),
        &context);

Exit:
    ExFreeToNPagedLookasideList(&gRegistryEventPayloadLookaside, payload);
}

static NTSTATUS
ProtectRegistryCallback(_In_ PVOID Context, _In_opt_ PVOID Argument1, _In_opt_ PVOID Argument2)
{
    REG_NOTIFY_CLASS notifyClass = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    PVOID keyObject = NULL;
    PCUNICODE_STRING valueName = NULL;
    PCUNICODE_STRING keyName = NULL;
    UNICODE_STRING emptyValueName;
    UNICODE_STRING stringData;
    PCUNICODE_STRING registryStringData = NULL;
    USHORT operation = PsEdrRegistryUnknown;
    USHORT targetFamily;
    ULONG valueType = 0;
    ULONG valueSize = 0;
    ULONGLONG valueDigest = 0;
    ULONGLONG numericValue = 0;
    BOOLEAN numericValuePresent = FALSE;
    ULONG policyAction = 0;
    ULONG edrRuleId = 0;
    ULONG edrPolicyAction = 0;
    ULONG processId = HandleToULong(PsGetCurrentProcessId());
    BOOLEAN keyNameAcquired = FALSE;
    BOOLEAN productBlocked = FALSE;
    BOOLEAN blocked;

    UNREFERENCED_PARAMETER(Context);
    if (Argument2 == NULL) return STATUS_SUCCESS;

    switch (notifyClass) {
        case RegNtPreCreateKeyEx:
            keyName = ((PREG_CREATE_KEY_INFORMATION)Argument2)->CompleteName;
            operation = PsEdrRegistryCreateKey;
            break;
        case RegNtPreDeleteKey:
            keyObject = ((PREG_DELETE_KEY_INFORMATION)Argument2)->Object;
            operation = PsEdrRegistryDeleteKey;
            break;
        case RegNtPreSetValueKey:
            keyObject = ((PREG_SET_VALUE_KEY_INFORMATION)Argument2)->Object;
            valueName = ((PREG_SET_VALUE_KEY_INFORMATION)Argument2)->ValueName;
            valueType = ((PREG_SET_VALUE_KEY_INFORMATION)Argument2)->Type;
            valueSize = ((PREG_SET_VALUE_KEY_INFORMATION)Argument2)->DataSize;
            valueDigest = ProtectRegistryValueDigest(
                ((PREG_SET_VALUE_KEY_INFORMATION)Argument2)->Data,
                valueSize);
            operation = PsEdrRegistrySetValue;
            break;
        case RegNtPreDeleteValueKey:
            keyObject = ((PREG_DELETE_VALUE_KEY_INFORMATION)Argument2)->Object;
            valueName = ((PREG_DELETE_VALUE_KEY_INFORMATION)Argument2)->ValueName;
            operation = PsEdrRegistryDeleteValue;
            break;
        case RegNtPreRenameKey:
            keyObject = ((PREG_RENAME_KEY_INFORMATION)Argument2)->Object;
            valueName = ((PREG_RENAME_KEY_INFORMATION)Argument2)->NewName;
            operation = PsEdrRegistryRenameKey;
            break;
        case RegNtPreSaveKey:
            keyObject = ((PREG_SAVE_KEY_INFORMATION)Argument2)->Object;
            operation = PsEdrRegistrySaveHive;
            break;
        case RegNtPreSetInformationKey:
            keyObject = ((PREG_SET_INFORMATION_KEY_INFORMATION)Argument2)->Object;
            operation = PsEdrRegistrySetInformation;
            break;
        case RegNtPreSetKeySecurity:
            keyObject = ((PREG_SET_KEY_SECURITY_INFORMATION)Argument2)->Object;
            operation = PsEdrRegistrySetSecurity;
            break;
        default:
            return STATUS_SUCCESS;
    }

    if (keyObject != NULL) {
        (VOID)ProtectShouldEnforce();
        productBlocked = ProtectRegistryObjectMatches(keyObject) &&
            !ProtectIsMaintenanceProcess(processId);
        if (NT_SUCCESS(CmCallbackGetKeyObjectIDEx(
                &gProtect.RegistryCookie, keyObject, NULL, &keyName, 0))) {
            keyNameAcquired = TRUE;
        }
    }
    RtlInitUnicodeString(&emptyValueName, L"");
    if (valueName == NULL) valueName = &emptyValueName;
    if (keyName != NULL &&
        (notifyClass == RegNtPreSetValueKey || notifyClass == RegNtPreDeleteValueKey)) {
        policyAction = PolicyEngineQueryRegistryAction(keyName, valueName);
    }
    if (policyAction != 0) {
        DLP_LOG_MODULE(policyAction == 2 ? DLP_DEBUG_WARN : DLP_DEBUG_INFO, "regmgr",
            "registry %s pid=%lu key=%wZ value=%wZ",
            policyAction == 2 ? "block" : "audit", processId, keyName, valueName);
    }
    targetFamily = ProtectClassifyRegistryTarget(keyName);
    if ((targetFamily == PS_EDR_REGISTRY_FAMILY_PERSISTENCE ||
         targetFamily == PS_EDR_REGISTRY_FAMILY_PRODUCT ||
         targetFamily == PS_EDR_REGISTRY_FAMILY_RECOVERY) &&
        notifyClass == RegNtPreSetValueKey &&
        (valueType == REG_SZ || valueType == REG_EXPAND_SZ) &&
        ((PREG_SET_VALUE_KEY_INFORMATION)Argument2)->Data != NULL && valueSize >= sizeof(WCHAR)) {
        ULONG bounded = min(valueSize, PS_EDR_MAX_REGISTRY_STRING_DATA_BYTES);
        bounded &= ~(ULONG)(sizeof(WCHAR) - 1);
        stringData.Buffer = (PWCHAR)((PREG_SET_VALUE_KEY_INFORMATION)Argument2)->Data;
        stringData.Length = (USHORT)bounded;
        stringData.MaximumLength = (USHORT)bounded;
        while (stringData.Length >= sizeof(WCHAR) &&
            stringData.Buffer[stringData.Length / sizeof(WCHAR) - 1] == L'\0') {
            stringData.Length -= sizeof(WCHAR);
        }
        registryStringData = &stringData;
    }
    if ((targetFamily == PS_EDR_REGISTRY_FAMILY_PERSISTENCE ||
         targetFamily == PS_EDR_REGISTRY_FAMILY_PRODUCT) &&
        notifyClass == RegNtPreSetValueKey &&
        ((valueType == REG_DWORD && valueSize == sizeof(ULONG)) ||
         (valueType == REG_QWORD && valueSize == sizeof(ULONGLONG))) &&
        ((PREG_SET_VALUE_KEY_INFORMATION)Argument2)->Data != NULL) {
        RtlCopyMemory(&numericValue,
            ((PREG_SET_VALUE_KEY_INFORMATION)Argument2)->Data,
            valueType == REG_DWORD ? sizeof(ULONG) : sizeof(ULONGLONG));
        numericValuePresent = TRUE;
    }
    if (notifyClass == RegNtPreSetValueKey) {
        edrRuleId = ProtectClassifyRecoveryInhibitRule(
            keyName, valueName, numericValue, numericValuePresent);
        if (edrRuleId == 0) {
            edrRuleId = ProtectClassifyHighRiskPersistenceRule(keyName, valueName, registryStringData);
        }
        if (edrRuleId != 0) edrPolicyAction = PolicyEngineQueryEdrRuleAction(edrRuleId);
    }
    blocked = productBlocked ||
        (policyAction == 2 && !ProtectShouldBypassDlp(processId)) ||
        (edrPolicyAction == FileActionBlock && !ProtectShouldBypassDlp(processId)) ||
        (targetFamily == PS_EDR_REGISTRY_FAMILY_CREDENTIAL &&
         PolicyEngineQueryEdrCredentialStoreAction() == FileActionBlock &&
         !ProtectShouldBypassDlp(processId));
    ProtectEmitRegistryEvent(
        operation,
        targetFamily,
        valueType,
        valueSize,
        valueDigest,
        numericValue,
        numericValuePresent,
        keyName,
        valueName,
        registryStringData,
        processId,
        blocked);
    if (keyNameAcquired) CmCallbackReleaseKeyObjectIDEx(keyName);
    return blocked ? STATUS_ACCESS_DENIED : STATUS_SUCCESS;
}

static VOID
ProtectRelockDpc(
    _In_ PKDPC Dpc,
    _In_opt_ PVOID DeferredContext,
    _In_opt_ PVOID SystemArgument1,
    _In_opt_ PVOID SystemArgument2
    )
{
    LARGE_INTEGER now;
    LONG64 expiry;

    UNREFERENCED_PARAMETER(Dpc);
    UNREFERENCED_PARAMETER(DeferredContext);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);
    KeQuerySystemTime(&now);
    expiry = InterlockedCompareExchange64(&gProtect.UnlockExpire, 0, 0);
    if (expiry != 0 && expiry <= now.QuadPart) {
        InterlockedExchange(&gProtect.Mode, PS_PROTECT_MODE_LOCKED);
        InterlockedExchange64(&gProtect.UnlockExpire, 0);
        InterlockedExchange(&gProtect.UnloadAuthorized, FALSE);
    }
}

static BOOLEAN
ProtectVerifySignature(_In_ const PS_PROTECT_UNLOCK_REQUEST* Request)
{
    BCRYPT_ALG_HANDLE rsaAlgorithm = NULL;
    BCRYPT_ALG_HANDLE hashAlgorithm = NULL;
    BCRYPT_KEY_HANDLE publicKey = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    BCRYPT_PKCS1_PADDING_INFO paddingInfo;
    PUCHAR hashObject = NULL;
    ULONG hashObjectLength = 0;
    ULONG resultLength = 0;
    UCHAR digest[32];
    NTSTATUS status;

    status = BCryptOpenAlgorithmProvider(&rsaAlgorithm, BCRYPT_RSA_ALGORITHM, NULL, 0);
    if (!NT_SUCCESS(status)) goto Cleanup;
    status = BCryptImportKeyPair(rsaAlgorithm, NULL, BCRYPT_RSAPUBLIC_BLOB, &publicKey,
        (PUCHAR)gProtectPublicKey, sizeof(gProtectPublicKey), 0);
    if (!NT_SUCCESS(status)) goto Cleanup;
    status = BCryptOpenAlgorithmProvider(&hashAlgorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (!NT_SUCCESS(status)) goto Cleanup;
    status = BCryptGetProperty(hashAlgorithm, BCRYPT_OBJECT_LENGTH,
        (PUCHAR)&hashObjectLength, sizeof(hashObjectLength), &resultLength, 0);
    if (!NT_SUCCESS(status) || hashObjectLength == 0) goto Cleanup;
    hashObject = (PUCHAR)ExAllocatePoolZero(NonPagedPoolNx, hashObjectLength, 'hspS');
    if (hashObject == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto Cleanup;
    }
    status = BCryptCreateHash(hashAlgorithm, &hash, hashObject, hashObjectLength, NULL, 0, 0);
    if (!NT_SUCCESS(status)) goto Cleanup;
    status = BCryptHashData(hash, (PUCHAR)&Request->Ticket, sizeof(Request->Ticket), 0);
    if (!NT_SUCCESS(status)) goto Cleanup;
    status = BCryptFinishHash(hash, digest, sizeof(digest), 0);
    if (!NT_SUCCESS(status)) goto Cleanup;

    paddingInfo.pszAlgId = BCRYPT_SHA256_ALGORITHM;
    status = BCryptVerifySignature(publicKey, &paddingInfo, digest, sizeof(digest),
        (PUCHAR)Request->Signature, Request->SignatureLength, BCRYPT_PAD_PKCS1);

Cleanup:
    if (hash != NULL) BCryptDestroyHash(hash);
    if (hashObject != NULL) ExFreePoolWithTag(hashObject, 'hspS');
    if (hashAlgorithm != NULL) BCryptCloseAlgorithmProvider(hashAlgorithm, 0);
    if (publicKey != NULL) BCryptDestroyKey(publicKey);
    if (rsaAlgorithm != NULL) BCryptCloseAlgorithmProvider(rsaAlgorithm, 0);
    RtlSecureZeroMemory(digest, sizeof(digest));
    return NT_SUCCESS(status);
}

static
BOOLEAN
ProtectIsCredentialTarget(
    _In_ PEPROCESS Process
    )
{
    KIRQL oldIrql;
    ULONG processId = HandleToULong(PsGetProcessId(Process));
    ULONG index;
    BOOLEAN matched = FALSE;

    KeAcquireSpinLock(&gProtect.ListLock, &oldIrql);
    for (index = 0; index < gProtect.CredentialPidCount; ++index) {
        if (gProtect.CredentialPids[index] == processId) {
            matched = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&gProtect.ListLock, oldIrql);
    return matched;
}

static
VOID
ProtectEmitHandleAccessEvent(
    _In_ ULONG SourceProcessId,
    _In_ ULONG TargetProcessId,
    _In_ ACCESS_MASK RequestedAccess,
    _In_ ACCESS_MASK GrantedAccess,
    _In_ UCHAR ObjectType,
    _In_ UCHAR Operation,
    _In_ BOOLEAN CredentialTarget,
    _In_ BOOLEAN ProtectedTarget
    )
{
    UCHAR payload[128];
    EDR_RECORD_BUILDER builder;
    PS_EDR_ACTOR_RECORD actor;
    PS_EDR_HANDLE_ACCESS_RECORD handleAccess;
    PS_EDR_EVENT_CONTEXT context;
    LARGE_INTEGER wallTime;
    LONGLONG sourceCreateTime = 0;
    LONGLONG targetCreateTime = 0;
    ULONG sourceParentProcessId = 0;
    ACCESS_MASK removedAccess = RequestedAccess & ~GrantedAccess;
    UCHAR priority;

    if (!NT_SUCCESS(EdrRecordBuilderInitialize(&builder, payload, sizeof(payload)))) return;
    (VOID)ProcessTrackerGetInstanceById(
        (HANDLE)(ULONG_PTR)SourceProcessId,
        &sourceCreateTime,
        &sourceParentProcessId);
    (VOID)ProcessTrackerGetInstanceById(
        (HANDLE)(ULONG_PTR)TargetProcessId,
        &targetCreateTime,
        NULL);

    RtlZeroMemory(&actor, sizeof(actor));
    actor.ProcessId = SourceProcessId;
    actor.ParentProcessId = sourceParentProcessId;
    actor.ProcessCreateTime100ns = (ULONGLONG)sourceCreateTime;
    if (!NT_SUCCESS(EdrRecordBuilderAppend(
            &builder, PsEdrRecordActor, 0, &actor, sizeof(actor)))) return;

    RtlZeroMemory(&handleAccess, sizeof(handleAccess));
    handleAccess.SourceProcessId = SourceProcessId;
    handleAccess.TargetProcessId = TargetProcessId;
    handleAccess.RequestedAccess = RequestedAccess;
    handleAccess.GrantedAccess = GrantedAccess;
    handleAccess.RemovedAccess = removedAccess;
    handleAccess.SourceCreateTime100ns = (ULONGLONG)sourceCreateTime;
    handleAccess.TargetCreateTime100ns = (ULONGLONG)targetCreateTime;
    handleAccess.ObjectType = ObjectType;
    handleAccess.Operation = Operation;
    handleAccess.Decision = removedAccess != 0
        ? PS_EDR_HANDLE_DECISION_RIGHTS_REMOVED
        : PS_EDR_HANDLE_DECISION_OBSERVED;
    handleAccess.TargetFlags = (CredentialTarget ? PS_EDR_HANDLE_TARGET_CREDENTIAL : 0) |
        (ProtectedTarget ? PS_EDR_HANDLE_TARGET_PRODUCT : 0);
    if (!NT_SUCCESS(EdrRecordBuilderAppend(
            &builder,
            PsEdrRecordHandleAccess,
            0,
            &handleAccess,
            sizeof(handleAccess)))) return;

    RtlZeroMemory(&context, sizeof(context));
    context.MonotonicTime100ns = KeQueryInterruptTime();
    KeQuerySystemTimePrecise(&wallTime);
    context.WallClockTime100ns = (ULONGLONG)wallTime.QuadPart;
    context.ProcessCreateTime100ns = (ULONGLONG)sourceCreateTime;
    context.ProcessId = SourceProcessId;
    context.ParentProcessId = sourceParentProcessId;
    context.Outcome = removedAccess != 0
        ? PsEdrOutcomeBlocked
        : PsEdrOutcomeObserved;
    priority = CredentialTarget || ProtectedTarget || removedAccess != 0
        ? PsEdrPriorityCritical
        : PsEdrPriorityNormal;
    (VOID)EdrEventQueueEnqueue(
        priority,
        PsEdrEventHandleAccess,
        payload,
        EdrRecordBuilderLength(&builder),
        &context);
}

static OB_PREOP_CALLBACK_STATUS
ProtectHandlePreOperation(_In_ PVOID RegistrationContext, _Inout_ POB_PRE_OPERATION_INFORMATION Info)
{
    PEPROCESS targetProcess;
    ULONG sourcePid;
    ULONG targetPid;
    ACCESS_MASK* desiredAccess;
    ACCESS_MASK requestedAccess;
    ACCESS_MASK auditedAccess;
    UCHAR objectType;
    UCHAR operation;
    BOOLEAN protectedTarget;
    BOOLEAN credentialTarget;
    ULONG credentialAction;

    UNREFERENCED_PARAMETER(RegistrationContext);
    if (Info->KernelHandle ||
        (Info->ObjectType != *PsProcessType && Info->ObjectType != *PsThreadType)) {
        return OB_PREOP_SUCCESS;
    }

    objectType = Info->ObjectType == *PsProcessType
        ? PS_EDR_HANDLE_OBJECT_PROCESS
        : PS_EDR_HANDLE_OBJECT_THREAD;
    targetProcess = objectType == PS_EDR_HANDLE_OBJECT_PROCESS
        ? (PEPROCESS)Info->Object
        : IoThreadToProcess((PETHREAD)Info->Object);
    sourcePid = HandleToULong(PsGetCurrentProcessId());
    targetPid = HandleToULong(PsGetProcessId(targetProcess));
    if (targetPid == sourcePid) return OB_PREOP_SUCCESS;

    operation = Info->Operation == OB_OPERATION_HANDLE_CREATE
        ? PS_EDR_HANDLE_OPERATION_CREATE
        : PS_EDR_HANDLE_OPERATION_DUPLICATE;

    desiredAccess = Info->Operation == OB_OPERATION_HANDLE_CREATE
        ? &Info->Parameters->CreateHandleInformation.DesiredAccess
        : &Info->Parameters->DuplicateHandleInformation.DesiredAccess;
    requestedAccess = *desiredAccess;
    auditedAccess = objectType == PS_EDR_HANDLE_OBJECT_PROCESS
        ? PS_EDR_AUDITED_PROCESS_ACCESS
        : PS_EDR_AUDITED_THREAD_ACCESS;
    if ((requestedAccess & auditedAccess) == 0) return OB_PREOP_SUCCESS;

    protectedTarget = ProtectIsProcessProtected(targetPid);
    credentialTarget = ProtectIsCredentialTarget(targetProcess);
    credentialAction = credentialTarget
        ? PolicyEngineQueryEdrCredentialProcessAction()
        : FileActionNone;
    if (protectedTarget && !ProtectIsMaintenanceProcess(sourcePid)) {
        *desiredAccess &= objectType == PS_EDR_HANDLE_OBJECT_PROCESS
            ? ~PS_PROTECT_DENIED_PROCESS_ACCESS
            : ~PS_EDR_AUDITED_THREAD_ACCESS;
    }
    if (credentialAction == FileActionBlock && !ProtectShouldBypassDlp(sourcePid)) {
        *desiredAccess &= objectType == PS_EDR_HANDLE_OBJECT_PROCESS
            ? ~PS_EDR_CREDENTIAL_DENIED_PROCESS_ACCESS
            : ~PS_EDR_CREDENTIAL_DENIED_THREAD_ACCESS;
    }
    ProtectEmitHandleAccessEvent(
        sourcePid,
        targetPid,
        requestedAccess,
        *desiredAccess,
        objectType,
        operation,
        credentialTarget,
        protectedTarget);
    return OB_PREOP_SUCCESS;
}

NTSTATUS
ProtectInitialize(_In_ PDRIVER_OBJECT DriverObject)
{
    OB_CALLBACK_REGISTRATION registration;
    OB_OPERATION_REGISTRATION operations[2];
    UNICODE_STRING altitude;
    NTSTATUS status;

    RtlZeroMemory(&gProtect, sizeof(gProtect));
    ExInitializeFastMutex(&gProtect.ControlMutex);
    KeInitializeSpinLock(&gProtect.ListLock);
    KeInitializeTimer(&gProtect.RelockTimer);
    KeInitializeDpc(&gProtect.RelockDpc, ProtectRelockDpc, NULL);
    gProtect.Enabled = TRUE;
    gProtect.Mode = PS_PROTECT_MODE_LOCKED;

    ExInitializeNPagedLookasideList(
        &gRegistryEventPayloadLookaside,
        NULL,
        NULL,
        POOL_NX_ALLOCATION,
        PS_EDR_MAX_PAYLOAD_SIZE,
        'rEdP',
        0);
    gRegistryEventPayloadLookasideInitialized = TRUE;

    status = BCryptGenRandom(NULL, gProtect.BootId, sizeof(gProtect.BootId), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (!NT_SUCCESS(status)) {
        gRegistryEventPayloadLookasideInitialized = FALSE;
        ExDeleteNPagedLookasideList(&gRegistryEventPayloadLookaside);
        return status;
    }

    RtlZeroMemory(operations, sizeof(operations));
    operations[0].ObjectType = PsProcessType;
    operations[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operations[0].PreOperation = ProtectHandlePreOperation;
    operations[1].ObjectType = PsThreadType;
    operations[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operations[1].PreOperation = ProtectHandlePreOperation;

    RtlInitUnicodeString(&altitude, PS_PROTECT_PROCESS_ALTITUDE);
    RtlZeroMemory(&registration, sizeof(registration));
    registration.Version = OB_FLT_REGISTRATION_VERSION;
    registration.OperationRegistrationCount = RTL_NUMBER_OF(operations);
    registration.Altitude = altitude;
    registration.OperationRegistration = operations;
    status = ObRegisterCallbacks(&registration, &gProtect.ObRegistrationHandle);
    if (!NT_SUCCESS(status)) {
        gRegistryEventPayloadLookasideInitialized = FALSE;
        ExDeleteNPagedLookasideList(&gRegistryEventPayloadLookaside);
        RtlSecureZeroMemory(&gProtect, sizeof(gProtect));
        return status;
    }

    RtlInitUnicodeString(&altitude, PS_PROTECT_REGISTRY_ALTITUDE);
    status = CmRegisterCallbackEx(
        ProtectRegistryCallback,
        &altitude,
        DriverObject,
        NULL,
        &gProtect.RegistryCookie,
        NULL);
    if (!NT_SUCCESS(status)) {
        ObUnRegisterCallbacks(gProtect.ObRegistrationHandle);
        gProtect.ObRegistrationHandle = NULL;
        gRegistryEventPayloadLookasideInitialized = FALSE;
        ExDeleteNPagedLookasideList(&gRegistryEventPayloadLookaside);
        RtlSecureZeroMemory(&gProtect, sizeof(gProtect));
        return status;
    }
    gProtect.RegistryRegistered = TRUE;
    InterlockedExchange(&gProtect.Initialized, TRUE);
    return STATUS_SUCCESS;
}

VOID
ProtectCleanup(VOID)
{
    InterlockedExchange(&gProtect.Initialized, FALSE);
    if (InterlockedExchange(&gProtect.RegistryRegistered, FALSE)) {
        CmUnRegisterCallback(gProtect.RegistryCookie);
    }
    if (gProtect.ObRegistrationHandle != NULL) {
        ObUnRegisterCallbacks(gProtect.ObRegistrationHandle);
        gProtect.ObRegistrationHandle = NULL;
    }
    if (gRegistryEventPayloadLookasideInitialized) {
        gRegistryEventPayloadLookasideInitialized = FALSE;
        ExDeleteNPagedLookasideList(&gRegistryEventPayloadLookaside);
    }
    KeCancelTimer(&gProtect.RelockTimer);
    KeFlushQueuedDpcs();
    RtlSecureZeroMemory(&gProtect, sizeof(gProtect));
}

BOOLEAN
ProtectShouldEnforce(VOID)
{
    LARGE_INTEGER now;
    LONG64 expiry;

    if (InterlockedCompareExchange(&gProtect.Enabled, 0, 0) == 0) return FALSE;
    if (InterlockedCompareExchange(&gProtect.Mode, 0, 0) == PS_PROTECT_MODE_LOCKED) return TRUE;
    expiry = InterlockedCompareExchange64(&gProtect.UnlockExpire, 0, 0);
    KeQuerySystemTime(&now);
    if (expiry <= now.QuadPart) {
        InterlockedExchange(&gProtect.Mode, PS_PROTECT_MODE_LOCKED);
        InterlockedExchange64(&gProtect.UnlockExpire, 0);
        InterlockedExchange(&gProtect.UnloadAuthorized, FALSE);
        return TRUE;
    }
    return FALSE;
}

BOOLEAN ProtectCanUnload(VOID)
{
    if (ProtectShouldEnforce()) return FALSE;
    return InterlockedCompareExchange(&gProtect.UnloadAuthorized, 0, 1) == 1;
}

BOOLEAN
ProtectIsPathProtected(_In_z_ const WCHAR* Path, _In_ ULONG ProcessId)
{
    KIRQL oldIrql;
    ULONG i;
    BOOLEAN matched = FALSE;

    if (Path == NULL) return FALSE;
    (VOID)ProtectShouldEnforce();
    if (ProtectIsMaintenanceProcess(ProcessId)) return FALSE;
    KeAcquireSpinLock(&gProtect.ListLock, &oldIrql);
    for (i = 0; i < gProtect.PathCount; ++i) {
        if (ProtectPathPrefixMatches(Path, gProtect.Paths[i])) {
            matched = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&gProtect.ListLock, oldIrql);
    return matched;
}

BOOLEAN
ProtectIsUnicodePathProtected(_In_ PCUNICODE_STRING Path, _In_ ULONG ProcessId)
{
    KIRQL oldIrql;
    ULONG i;
    BOOLEAN matched = FALSE;

    if (Path == NULL || Path->Buffer == NULL) return FALSE;
    (VOID)ProtectShouldEnforce();
    if (ProtectIsMaintenanceProcess(ProcessId)) return FALSE;
    KeAcquireSpinLock(&gProtect.ListLock, &oldIrql);
    for (i = 0; i < gProtect.PathCount; ++i) {
        if (ProtectUnicodePathMatches(Path, gProtect.Paths[i])) {
            matched = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&gProtect.ListLock, oldIrql);
    return matched;
}

BOOLEAN
ProtectIsProcessProtected(_In_ ULONG ProcessId)
{
    KIRQL oldIrql;
    ULONG i;
    BOOLEAN matched = FALSE;

    KeAcquireSpinLock(&gProtect.ListLock, &oldIrql);
    for (i = 0; i < gProtect.PidCount; ++i) {
        if (gProtect.Pids[i] == ProcessId) {
            matched = TRUE;
            break;
        }
    }
    if (!matched) {
        for (i = 0; i < gProtect.DynamicPidCount; ++i) {
            if (gProtect.DynamicPids[i] == ProcessId) {
                matched = TRUE;
                break;
            }
        }
    }
    KeReleaseSpinLock(&gProtect.ListLock, oldIrql);
    return matched;
}

BOOLEAN
ProtectIsMaintenanceProcess(_In_ ULONG ProcessId)
{
    if (ProtectShouldEnforce()) return FALSE;
    return ProtectIsProcessProtected(ProcessId);
}

BOOLEAN
ProtectShouldBypassDlp(_In_ ULONG ProcessId)
{
    KIRQL oldIrql;
    ULONG i;
    BOOLEAN bypass = ProcessId == 0 || ProcessId == 4;

    if (bypass) return TRUE;
    KeAcquireSpinLock(&gProtect.ListLock, &oldIrql);
    for (i = 0; i < gProtect.PidCount && !bypass; ++i) bypass = gProtect.Pids[i] == ProcessId;
    for (i = 0; i < gProtect.DynamicPidCount && !bypass; ++i) bypass = gProtect.DynamicPids[i] == ProcessId;
    for (i = 0; i < gProtect.SystemPidCount && !bypass; ++i) bypass = gProtect.SystemPids[i] == ProcessId;
    KeReleaseSpinLock(&gProtect.ListLock, oldIrql);
    return bypass;
}

VOID
ProtectProcessStarted(_In_ ULONG ProcessId, _In_opt_ PCUNICODE_STRING ImagePath)
{
    KIRQL oldIrql;
    ULONG i;
    BOOLEAN matched = FALSE;
    BOOLEAN systemProcess;
    BOOLEAN credentialProcess;

    if (InterlockedCompareExchange(&gProtect.Initialized, 0, 0) == FALSE ||
        ProcessId == 0 || ImagePath == NULL || ImagePath->Buffer == NULL) return;

    systemProcess = ProtectImageIsOperatingSystem(ImagePath);
    credentialProcess = ProtectImageIsCredentialTarget(ImagePath);
    KeAcquireSpinLock(&gProtect.ListLock, &oldIrql);
    for (i = 0; i < gProtect.ProcessImageCount; ++i) {
        if (ProtectUnicodePathMatches(ImagePath, gProtect.ProcessImages[i])) {
            matched = TRUE;
            break;
        }
    }
    if (matched) {
        for (i = 0; i < gProtect.DynamicPidCount; ++i) {
            if (gProtect.DynamicPids[i] == ProcessId) {
                matched = FALSE;
                break;
            }
        }
        if (matched && gProtect.DynamicPidCount < PS_PROTECT_MAX_DYNAMIC_PIDS) {
            gProtect.DynamicPids[gProtect.DynamicPidCount++] = ProcessId;
        }
    }
    if (systemProcess) {
        for (i = 0; i < gProtect.SystemPidCount; ++i) {
            if (gProtect.SystemPids[i] == ProcessId) break;
        }
        if (i == gProtect.SystemPidCount && gProtect.SystemPidCount < PS_PROTECT_MAX_SYSTEM_PIDS) {
            gProtect.SystemPids[gProtect.SystemPidCount++] = ProcessId;
        }
    }
    if (credentialProcess) {
        for (i = 0; i < gProtect.CredentialPidCount; ++i) {
            if (gProtect.CredentialPids[i] == ProcessId) break;
        }
        if (i == gProtect.CredentialPidCount &&
            gProtect.CredentialPidCount < PS_PROTECT_MAX_CREDENTIAL_PIDS) {
            gProtect.CredentialPids[gProtect.CredentialPidCount++] = ProcessId;
        }
    }
    KeReleaseSpinLock(&gProtect.ListLock, oldIrql);
}

VOID
ProtectObserveProcess(_In_ PEPROCESS Process)
{
    PUNICODE_STRING imagePath = NULL;

    PAGED_CODE();
    if (Process == NULL || InterlockedCompareExchange(&gProtect.Initialized, 0, 0) == FALSE) return;
    if (NT_SUCCESS(SeLocateProcessImageName(Process, &imagePath)) && imagePath != NULL) {
        ProtectProcessStarted(HandleToULong(PsGetProcessId(Process)), imagePath);
        ExFreePool(imagePath);
    }
}

VOID
ProtectProcessStopped(_In_ ULONG ProcessId)
{
    KIRQL oldIrql;
    ULONG i;

    if (InterlockedCompareExchange(&gProtect.Initialized, 0, 0) == FALSE) return;
    KeAcquireSpinLock(&gProtect.ListLock, &oldIrql);
    for (i = 0; i < gProtect.PidCount; ++i) {
        if (gProtect.Pids[i] == ProcessId) {
            gProtect.Pids[i] = gProtect.Pids[gProtect.PidCount - 1];
            --gProtect.PidCount;
            break;
        }
    }
    for (i = 0; i < gProtect.DynamicPidCount; ++i) {
        if (gProtect.DynamicPids[i] == ProcessId) {
            gProtect.DynamicPids[i] = gProtect.DynamicPids[gProtect.DynamicPidCount - 1];
            --gProtect.DynamicPidCount;
            break;
        }
    }
    for (i = 0; i < gProtect.SystemPidCount; ++i) {
        if (gProtect.SystemPids[i] == ProcessId) {
            gProtect.SystemPids[i] = gProtect.SystemPids[gProtect.SystemPidCount - 1];
            --gProtect.SystemPidCount;
            break;
        }
    }
    for (i = 0; i < gProtect.CredentialPidCount; ++i) {
        if (gProtect.CredentialPids[i] == ProcessId) {
            gProtect.CredentialPids[i] = gProtect.CredentialPids[gProtect.CredentialPidCount - 1];
            --gProtect.CredentialPidCount;
            break;
        }
    }
    KeReleaseSpinLock(&gProtect.ListLock, oldIrql);
}

NTSTATUS
ProtectControl(_In_ const PS_PROTECT_CONTROL* Control)
{
    ULONG i;
    UCHAR difference = 0;
    KIRQL oldIrql;
    ULONG callerPid;
    LARGE_INTEGER now;
    LARGE_INTEGER dueTime;

    PAGED_CODE();
    if (Control == NULL || Control->Version != PS_PROTECT_VERSION) return STATUS_INVALID_PARAMETER;
    for (i = 0; i < PS_PROTECT_CONTROL_TOKEN_LEN; ++i) {
        difference |= Control->Token[i] ^ gProtectControlToken[i];
    }
    if (difference != 0) return STATUS_ACCESS_DENIED;

    callerPid = HandleToULong(PsGetCurrentProcessId());
    if (Control->Action == PS_PROTECT_CONTROL_UNLOCK ||
        Control->Action == PS_PROTECT_CONTROL_RELOCK) {
        if (!gProtect.BootstrapComplete || !ProtectIsProcessProtected(callerPid)) {
            return STATUS_ACCESS_DENIED;
        }
        if (Control->Action == PS_PROTECT_CONTROL_RELOCK) {
            ProtectRelock();
            return STATUS_SUCCESS;
        }
        KeQuerySystemTime(&now);
        InterlockedExchange64(
            &gProtect.UnlockExpire,
            now.QuadPart + 120LL * 10000000LL);
        InterlockedExchange(&gProtect.Mode, PS_PROTECT_MODE_UNLOCKED);
        InterlockedExchange(&gProtect.UnloadAuthorized, TRUE);
        dueTime.QuadPart = -120LL * 10000000LL;
        KeSetTimer(&gProtect.RelockTimer, dueTime, &gProtect.RelockDpc);
        return STATUS_SUCCESS;
    }

    if (Control->Action != PS_PROTECT_CONTROL_INITIALIZE || Control->ProcessId == 0 ||
        Control->InstallDirectory[0] != L'\\' || Control->ProcessImage[0] != L'\\' ||
        Control->DriverPath[0] != L'\\' ||
        Control->InstallDirectory[PS_PROTECT_PATH_LEN - 1] != L'\0' ||
        Control->ProcessImage[PS_PROTECT_PATH_LEN - 1] != L'\0' ||
        Control->DriverPath[PS_PROTECT_PATH_LEN - 1] != L'\0') {
        return STATUS_INVALID_PARAMETER;
    }

    KeAcquireSpinLock(&gProtect.ListLock, &oldIrql);
    if (gProtect.BootstrapComplete) {
        if (!ProtectFixedPathEquals(gProtect.Paths[0], Control->InstallDirectory) ||
            !ProtectFixedPathEquals(gProtect.Paths[1], Control->DriverPath) ||
            !ProtectFixedPathEquals(gProtect.ProcessImages[0], Control->ProcessImage)) {
            KeReleaseSpinLock(&gProtect.ListLock, oldIrql);
            return STATUS_ACCESS_DENIED;
        }
        for (i = 0; i < gProtect.DynamicPidCount; ++i) {
            if (gProtect.DynamicPids[i] == Control->ProcessId) break;
        }
        if (i == gProtect.DynamicPidCount &&
            gProtect.DynamicPidCount < PS_PROTECT_MAX_DYNAMIC_PIDS) {
            gProtect.DynamicPids[gProtect.DynamicPidCount++] = Control->ProcessId;
        }
        KeReleaseSpinLock(&gProtect.ListLock, oldIrql);
        ProtectRelock();
        return STATUS_SUCCESS;
    }
    RtlZeroMemory(gProtect.Paths, sizeof(gProtect.Paths));
    RtlZeroMemory(gProtect.Pids, sizeof(gProtect.Pids));
    RtlZeroMemory(gProtect.ProcessImages, sizeof(gProtect.ProcessImages));
    RtlZeroMemory(gProtect.DynamicPids, sizeof(gProtect.DynamicPids));
    RtlCopyMemory(gProtect.Paths[0], Control->InstallDirectory, sizeof(gProtect.Paths[0]));
    RtlCopyMemory(gProtect.Paths[1], Control->DriverPath, sizeof(gProtect.Paths[1]));
    RtlCopyMemory(gProtect.ProcessImages[0], Control->ProcessImage, sizeof(gProtect.ProcessImages[0]));
    gProtect.PathCount = 2;
    gProtect.PidCount = 1;
    gProtect.Pids[0] = Control->ProcessId;
    gProtect.ProcessImageCount = 1;
    gProtect.DynamicPidCount = 0;
    InterlockedExchange(&gProtect.Enabled, TRUE);
    InterlockedExchange(&gProtect.BootstrapComplete, TRUE);
    KeReleaseSpinLock(&gProtect.ListLock, oldIrql);
    ProtectRelock();
    return STATUS_SUCCESS;
}

NTSTATUS
ProtectSetList(_In_ const PS_PROTECT_LIST* List)
{
    KIRQL oldIrql;
    ULONG i;

    PAGED_CODE();
    if (List == NULL || List->PathCount > PS_PROTECT_MAX_PATHS ||
        List->PidCount > PS_PROTECT_MAX_PIDS ||
        List->ProcessImageCount > PS_PROTECT_MAX_PROCESS_IMAGES) {
        return STATUS_INVALID_PARAMETER;
    }
    if (ProtectShouldEnforce()) return STATUS_ACCESS_DENIED;
    for (i = 0; i < List->PathCount; ++i) {
        if (List->Paths[i][0] != L'\\' ||
            List->Paths[i][PS_PROTECT_PATH_LEN - 1] != L'\0') {
            return STATUS_INVALID_PARAMETER;
        }
    }
    for (i = 0; i < List->ProcessImageCount; ++i) {
        if (List->ProcessImages[i][0] != L'\\' ||
            List->ProcessImages[i][PS_PROTECT_PATH_LEN - 1] != L'\0') {
            return STATUS_INVALID_PARAMETER;
        }
    }

    KeAcquireSpinLock(&gProtect.ListLock, &oldIrql);
    RtlZeroMemory(gProtect.Paths, sizeof(gProtect.Paths));
    RtlZeroMemory(gProtect.Pids, sizeof(gProtect.Pids));
    RtlZeroMemory(gProtect.ProcessImages, sizeof(gProtect.ProcessImages));
    RtlZeroMemory(gProtect.DynamicPids, sizeof(gProtect.DynamicPids));
    gProtect.PathCount = List->PathCount;
    gProtect.PidCount = List->PidCount;
    gProtect.ProcessImageCount = List->ProcessImageCount;
    gProtect.DynamicPidCount = 0;
    RtlCopyMemory(gProtect.Paths, List->Paths, sizeof(gProtect.Paths));
    RtlCopyMemory(gProtect.Pids, List->Pids, sizeof(gProtect.Pids));
    RtlCopyMemory(gProtect.ProcessImages, List->ProcessImages, sizeof(gProtect.ProcessImages));
    InterlockedExchange(&gProtect.Enabled, List->Enabled != 0);
    KeReleaseSpinLock(&gProtect.ListLock, oldIrql);
    return STATUS_SUCCESS;
}

NTSTATUS
ProtectGetChallenge(
    _In_ const PS_PROTECT_CHALLENGE_REQUEST* Request,
    _Out_ PS_PROTECT_TICKET* Ticket
    )
{
    LARGE_INTEGER now;
    NTSTATUS status;

    PAGED_CODE();
    if (Request == NULL || Ticket == NULL || Request->Version != PS_PROTECT_VERSION ||
        Request->TtlSeconds == 0 || Request->TtlSeconds > PS_PROTECT_MAX_TTL_SECONDS ||
        (Request->Operation != PS_PROTECT_OPERATION_DRIVER_UNLOAD &&
         Request->Operation != PS_PROTECT_OPERATION_PRODUCT_UNINSTALL &&
         Request->Operation != PS_PROTECT_OPERATION_PRODUCT_REPAIR) ||
        Request->PolicyGeneration == 0 ||
        Request->PolicyGeneration != PolicyEngineGetPolicyGeneration() ||
        Request->TargetDigest != ProtectMaintenanceTargetDigest()) {
        return STATUS_INVALID_PARAMETER;
    }
    ExAcquireFastMutex(&gProtect.ControlMutex);
    RtlZeroMemory(&gProtect.Challenge, sizeof(gProtect.Challenge));
    gProtect.Challenge.Version = PS_PROTECT_VERSION;
    gProtect.Challenge.TtlSeconds = Request->TtlSeconds;
    gProtect.Challenge.RequestorPid = HandleToULong(PsGetCurrentProcessId());
    gProtect.Challenge.Operation = Request->Operation;
    gProtect.Challenge.PolicyGeneration = Request->PolicyGeneration;
    gProtect.Challenge.TargetDigest = Request->TargetDigest;
    KeQuerySystemTime(&now);
    gProtect.Challenge.ChallengeIssued = (ULONGLONG)now.QuadPart;
    RtlCopyMemory(gProtect.Challenge.BootId, gProtect.BootId, sizeof(gProtect.BootId));
    status = BCryptGenRandom(NULL, gProtect.Challenge.Nonce, sizeof(gProtect.Challenge.Nonce),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (NT_SUCCESS(status)) {
        gProtect.ChallengeActive = TRUE;
        RtlCopyMemory(Ticket, &gProtect.Challenge, sizeof(*Ticket));
    } else {
        gProtect.ChallengeActive = FALSE;
    }
    ExReleaseFastMutex(&gProtect.ControlMutex);
    return status;
}

NTSTATUS
ProtectUnlock(_In_ const PS_PROTECT_UNLOCK_REQUEST* Request)
{
    LARGE_INTEGER now;
    LARGE_INTEGER dueTime;
    ULONGLONG age;
    NTSTATUS status = STATUS_ACCESS_DENIED;

    PAGED_CODE();
    if (Request == NULL || Request->Ticket.Version != PS_PROTECT_VERSION ||
        Request->Ticket.TtlSeconds == 0 || Request->Ticket.TtlSeconds > PS_PROTECT_MAX_TTL_SECONDS ||
        Request->SignatureLength != PS_PROTECT_SIGNATURE_LEN) {
        return STATUS_INVALID_PARAMETER;
    }

    ExAcquireFastMutex(&gProtect.ControlMutex);
    KeQuerySystemTime(&now);
    age = now.QuadPart >= (LONGLONG)Request->Ticket.ChallengeIssued
        ? (ULONGLONG)(now.QuadPart - (LONGLONG)Request->Ticket.ChallengeIssued)
        : ~(ULONGLONG)0;
    if (!gProtect.ChallengeActive ||
        Request->Ticket.RequestorPid != HandleToULong(PsGetCurrentProcessId()) ||
        Request->Ticket.RequestorPid != gProtect.Challenge.RequestorPid ||
        Request->Ticket.Operation != gProtect.Challenge.Operation ||
        Request->Ticket.PolicyGeneration != gProtect.Challenge.PolicyGeneration ||
        Request->Ticket.TargetDigest != gProtect.Challenge.TargetDigest ||
        Request->Ticket.PolicyGeneration != PolicyEngineGetPolicyGeneration() ||
        Request->Ticket.TargetDigest != ProtectMaintenanceTargetDigest() ||
        Request->Ticket.ChallengeIssued != gProtect.Challenge.ChallengeIssued ||
        age > PS_PROTECT_CHALLENGE_SECONDS * 10000000ULL ||
        RtlCompareMemory(Request->Ticket.BootId, gProtect.Challenge.BootId, PS_PROTECT_BOOT_ID_LEN) != PS_PROTECT_BOOT_ID_LEN ||
        RtlCompareMemory(Request->Ticket.Nonce, gProtect.Challenge.Nonce, PS_PROTECT_NONCE_LEN) != PS_PROTECT_NONCE_LEN) {
        goto Cleanup;
    }

    gProtect.ChallengeActive = FALSE;
    if (!ProtectVerifySignature(Request)) goto Cleanup;

    InterlockedExchange64(&gProtect.UnlockExpire,
        now.QuadPart + (LONG64)Request->Ticket.TtlSeconds * 10000000LL);
    InterlockedExchange(&gProtect.Mode, PS_PROTECT_MODE_UNLOCKED);
    InterlockedExchange(&gProtect.UnloadAuthorized, TRUE);
    dueTime.QuadPart = -(LONG64)Request->Ticket.TtlSeconds * 10000000LL;
    KeSetTimer(&gProtect.RelockTimer, dueTime, &gProtect.RelockDpc);
    status = STATUS_SUCCESS;

Cleanup:
    if (!NT_SUCCESS(status)) InterlockedIncrement(&gProtect.FailedUnlocks);
    ExReleaseFastMutex(&gProtect.ControlMutex);
    return status;
}

VOID
ProtectRelock(VOID)
{
    KeCancelTimer(&gProtect.RelockTimer);
    InterlockedExchange(&gProtect.Mode, PS_PROTECT_MODE_LOCKED);
    InterlockedExchange64(&gProtect.UnlockExpire, 0);
    InterlockedExchange(&gProtect.UnloadAuthorized, FALSE);
}

VOID
ProtectQueryState(_Out_ PS_PROTECT_STATUS* Status)
{
    LARGE_INTEGER now;
    LONG64 expiry;
    KIRQL oldIrql;

    RtlZeroMemory(Status, sizeof(*Status));
    Status->Version = PS_PROTECT_VERSION;
    Status->Enabled = InterlockedCompareExchange(&gProtect.Enabled, 0, 0) != 0;
    Status->Mode = ProtectShouldEnforce() ? PS_PROTECT_MODE_LOCKED : PS_PROTECT_MODE_UNLOCKED;
    expiry = InterlockedCompareExchange64(&gProtect.UnlockExpire, 0, 0);
    KeQuerySystemTime(&now);
    if (Status->Mode == PS_PROTECT_MODE_UNLOCKED && expiry > now.QuadPart) {
        Status->RemainingTtlSeconds = (ULONG)((expiry - now.QuadPart + 9999999LL) / 10000000LL);
    }
    ExAcquireFastMutex(&gProtect.ControlMutex);
    Status->ChallengeActive = gProtect.ChallengeActive;
    ExReleaseFastMutex(&gProtect.ControlMutex);
    KeAcquireSpinLock(&gProtect.ListLock, &oldIrql);
    Status->PathCount = gProtect.PathCount;
    Status->PidCount = gProtect.PidCount;
    Status->ProcessImageCount = gProtect.ProcessImageCount;
    KeReleaseSpinLock(&gProtect.ListLock, oldIrql);
    Status->FailedUnlocks = (ULONG)InterlockedCompareExchange(&gProtect.FailedUnlocks, 0, 0);
}
