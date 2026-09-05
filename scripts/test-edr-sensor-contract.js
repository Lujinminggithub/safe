const { strict: assert } = require('assert')
const { existsSync, readFileSync } = require('fs')
const { resolve } = require('path')

const root = resolve(__dirname, '..')
const protocolPath = resolve(root, 'src/shared/edr_protocol.h')
const builderHeaderPath = resolve(root, 'src/kernel/edr/edr_record_builder.h')
const builderSourcePath = resolve(root, 'src/kernel/edr/edr_record_builder.c')
const nativeReaderPath = resolve(root, 'src/native/src/edr/event_reader.cpp')

assert(existsSync(protocolPath), 'EDR V2 protocol is missing')
assert(existsSync(builderHeaderPath), 'EDR record builder header is missing')
assert(existsSync(builderSourcePath), 'EDR record builder source is missing')

const protocol = readFileSync(protocolPath, 'utf8')
const header = readFileSync(builderHeaderPath, 'utf8')
const source = readFileSync(builderSourcePath, 'utf8')
const nativeReader = readFileSync(nativeReaderPath, 'utf8')
for (const token of [
  'PsEdrRecordActor = 1',
  'PsEdrRecordImagePath = 2',
  'PsEdrRecordCommandLine = 3',
  'PsEdrRecordTargetPath = 4',
  'PsEdrRecordRegistry = 5',
  'PsEdrRecordNetworkEndpoint = 6',
  'PsEdrRecordHandleAccess = 7',
  'PsEdrRecordImageLoad = 8',
  'PsEdrRecordFileIdentity = 9',
  'PsEdrRecordHealth = 10',
  'PsEdrRecordRegistryStringData = 13',
  '#define PS_EDR_MAX_STRING_BYTES 1024',
  '#define PS_EDR_MAX_COMMAND_LINE_BYTES 384',
  'PS_EDR_STRING_ENCODING_UTF16LE',
  'typedef struct _PS_EDR_UTF16_RECORD_PREFIX',
]) assert(protocol.includes(token), `sensor record ABI is missing ${token}`)
assert(nativeReader.includes('targetCredential'), 'native decoder drops credential target classification')
assert(nativeReader.includes('registry_string_data'), 'native decoder drops bounded registry string data')

for (const token of [
  'EdrRecordBuilderInitialize',
  'EdrRecordBuilderAppend',
  'EdrRecordBuilderAppendUtf16',
  'EdrRecordBuilderLength',
]) assert(header.includes(token), `record builder API is missing ${token}`)

assert(source.includes('STATUS_BUFFER_TOO_SMALL'), 'builder does not reject capacity overflow')
assert(source.includes('STATUS_NAME_TOO_LONG'), 'builder does not reject overlong strings')
assert(!source.includes('min('), 'builder must not silently truncate records')
assert(readFileSync(resolve(root, 'src/kernel/PersonalSafer.vcxproj'), 'utf8')
  .includes('edr\\edr_record_builder.c'), 'kernel project does not compile the record builder')

const processSource = readFileSync(resolve(root, 'src/kernel/filter/process_tracker.c'), 'utf8')
for (const token of [
  'PsGetProcessCreateTimeQuadPart',
  'PsEdrEventProcessCreate',
  'PsEdrEventProcessExit',
  'PsEdrRecordImagePath',
  'PsEdrRecordCommandLine',
  'EdrEventQueueEnqueue',
  'PsEdrPriorityCritical',
  'ProcessTrackerEmitLifecycleEvent',
]) assert(processSource.includes(token), `process lifecycle sensor is missing ${token}`)
for (const token of [
  'ProcessTrackerIsRecoveryInhibitionCommand',
  'PS_EDR_KERNEL_RULE_RECOVERY_INHIBIT',
  'CreateInfo->CreationStatus = STATUS_ACCESS_DENIED',
]) assert(processSource.includes(token), `recovery-inhibition process guard is missing ${token}`)
assert.equal(
  (processSource.match(/PsSetCreateProcessNotifyRoutineEx/g) || []).length,
  2,
  'process tracker must own exactly one notify registration and one unregister call',
)

const imageHeaderPath = resolve(root, 'src/kernel/edr/image_sensor.h')
const imageSourcePath = resolve(root, 'src/kernel/edr/image_sensor.c')
assert(existsSync(imageHeaderPath), 'image sensor header is missing')
assert(existsSync(imageSourcePath), 'image sensor source is missing')
const imageSource = readFileSync(imageSourcePath, 'utf8')
for (const token of [
  'PsSetLoadImageNotifyRoutine',
  'PsRemoveLoadImageNotifyRoutine',
  'PsEdrEventImageLoad',
  'PsEdrRecordImageLoad',
  'ImageSignatureLevel',
  'ImageSignatureType',
  'SystemModeImage',
  'PsEdrPriorityCritical',
  'PsEdrPriorityNormal',
]) assert(imageSource.includes(token), `image sensor is missing ${token}`)
assert.equal(
  (imageSource.match(/PsSetLoadImageNotifyRoutine/g) || []).length,
  1,
  'image sensor must register exactly one image callback',
)
const driverSource = readFileSync(resolve(root, 'src/kernel/driver.c'), 'utf8')
assert(driverSource.includes('ImageSensorInitialize'), 'DriverEntry does not initialize the image sensor')
assert(driverSource.includes('ImageSensorCleanup'), 'driver unload does not clean up the image sensor')
assert(readFileSync(resolve(root, 'src/kernel/PersonalSafer.vcxproj'), 'utf8')
  .includes('edr\\image_sensor.c'), 'kernel project does not compile the image sensor')
const filterHeader = readFileSync(resolve(root, 'src/kernel/filter/fltmgr.h'), 'utf8')
const filterSource = readFileSync(resolve(root, 'src/kernel/filter/fltmgr.c'), 'utf8')
for (const token of [
  'IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION',
  'PreAcquireForSectionSynchronization',
]) assert(driverSource.includes(token) || filterHeader.includes(token), `driver pre-map guard is missing ${token}`)
for (const token of [
  'SyncTypeCreateSection',
  'PAGE_EXECUTE',
  'PolicyEngineQueryEdrRuleAction(PS_EDR_KERNEL_RULE_DRIVER_LOAD)',
  'IsUserWritableDriverPath',
  'ImageSensorEmitBlockedLoad',
  'STATUS_ACCESS_DENIED',
]) assert(filterSource.includes(token), `driver pre-map guard is missing ${token}`)
assert(filterSource.includes('EdrContainmentShouldBlockFileMutation'),
  'MiniFilter does not enforce targeted ransomware write containment')
assert(imageSource.includes('PsEdrOutcomeBlocked'), 'blocked driver mapping does not emit a blocked image event')

const protectSource = readFileSync(resolve(root, 'src/kernel/core/protect.c'), 'utf8')
for (const token of [
  'PsThreadType',
  'PsEdrEventHandleAccess',
  'PsEdrRecordHandleAccess',
  'RequestedAccess',
  'GrantedAccess',
  'RemovedAccess',
  'TargetFlags',
  'PS_EDR_HANDLE_TARGET_CREDENTIAL',
  'OB_OPERATION_HANDLE_CREATE',
  'OB_OPERATION_HANDLE_DUPLICATE',
  'ProtectEmitHandleAccessEvent',
  'PolicyEngineQueryEdrCredentialProcessAction',
]) assert(protectSource.includes(token), `handle sensor is missing ${token}`)
assert.equal(
  (protectSource.match(/ObRegisterCallbacks/g) || []).length,
  1,
  'handle sensor must reuse the existing Ob registration',
)
for (const token of [
  'RegNtPreCreateKeyEx',
  'RegNtPreSetValueKey',
  'RegNtPreDeleteKey',
  'RegNtPreDeleteValueKey',
  'RegNtPreRenameKey',
  'RegNtPreSaveKey',
  'RegNtPreSetInformationKey',
  'RegNtPreSetKeySecurity',
  'PsEdrEventRegistry',
  'PsEdrRecordRegistry',
  'ProtectClassifyRegistryTarget',
  'PS_EDR_REGISTRY_DIGEST_LIMIT 256',
  'ProtectEmitRegistryEvent',
  'ProtectClassifyRecoveryInhibitRule',
  'PS_EDR_KERNEL_RULE_RECOVERY_INHIBIT',
]) assert(protectSource.includes(token), `registry sensor is missing ${token}`)
assert.equal(
  (protectSource.match(/CmRegisterCallbackEx/g) || []).length,
  1,
  'registry sensor must reuse the existing Cm registration',
)

for (const token of [
  'PROCESS_INSTANCE_CACHE_CAPACITY 4096',
  'KSPIN_LOCK gProcessInstanceCacheLock',
  'ProcessTrackerInstanceCacheSet',
  'ProcessTrackerInstanceCacheClear',
]) assert(processSource.includes(token), `IRQL-safe process instance cache is missing ${token}`)

const fileSource = readFileSync(resolve(root, 'src/kernel/filter/file_event.c'), 'utf8')
for (const token of [
  'FileEventEmitEdr',
  'PsEdrEventFile',
  'PsEdrRecordFileOperation',
  'PsEdrRecordFileIdentity',
  'ProcessTrackerGetInstanceById',
]) assert(fileSource.includes(token), `file sensor adapter is missing ${token}`)

const netSource = readFileSync(resolve(root, 'src/kernel/network/net_event.c'), 'utf8')
for (const token of [
  'NetEventEmitEdr',
  'PsEdrEventNetwork',
  'PsEdrRecordNetworkEndpoint',
  'ProcessTrackerGetInstanceById',
]) assert(netSource.includes(token), `network sensor adapter is missing ${token}`)

process.stdout.write('EDR sensor record contract passed.\n')
