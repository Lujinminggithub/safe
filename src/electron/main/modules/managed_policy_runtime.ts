import { EdrEngine } from './edr_engine'
import type { EdrPolicy } from './edr_types'
import {
  AGENT_COLLECTION_FIELDS,
  AGENT_NOTIFICATION_FIELDS,
  AGENT_RETENTION_FIELDS,
  AGENT_UPDATE_FIELDS,
  AGENT_UPLOAD_FIELDS,
  captureManagedPolicyEnvelope,
  cloneOwnJsonValue,
  compareManagedAgentVersions,
  formatManagedPolicyUnknownFieldError,
  MANAGEMENT_BYPASS_FIELDS,
  MANAGEMENT_CONNECTION_FIELDS,
  MANAGEMENT_ENDPOINT_FIELDS,
  MANAGEMENT_MIGRATION_FIELDS,
  MANAGEMENT_TLS_FIELDS,
  RESPONSE_DEFAULT_FIELDS,
  RESPONSE_RULE_FIELDS,
  type ManagedAgentPolicy,
  type ManagedManagementPolicy,
  type ManagedPolicyEnvelope,
  type ManagedResponseRulePolicy,
  type ManagedResponsesPolicy,
  ownDataValue,
  validateManagedPolicyEnvelope,
} from './managed_policy'
import { normalizePolicy, validatePolicy } from './policy_store'
import { collectControlPlaneOrigins } from './control_plane_access'

export interface ManagedPolicyRuntimeProjection {
  generation: number
  protectionPolicy: any
  edrPolicy: EdrPolicy
  management: ManagedManagementPolicy
  agent: ManagedAgentPolicy
  responses: ManagedResponsesPolicy
}

const PROTECTION_FIELDS = [
  'policyGeneration', 'fileFilterEnabled', 'networkFilterEnabled', 'auditEnabled', 'unifiedRules',
  'endpointControls', 'applicationControl', 'httpsInspection', 'fileActions', 'networkActions',
  'blockedPorts', 'fileContentInspection', 'fileExtensions', 'processBlacklist', 'processWhitelist',
  'blockedDomains', 'blockedUrls', 'blockedFtpCommands', 'blockedFtpPaths', 'blockedFtpContentPatterns',
  'blockedHttpHeaders', 'blockedHttpTrailers', 'blockedHttpBodyPatterns', 'blockedJsonKeys',
  'blockedJsonPaths', 'blockedJsonValues',
  'malwareProtection', 'webProtection',
] as const
const ENDPOINT_CONTROL_FIELDS = ['usb', 'print', 'clipboard', 'screenshot', 'registry'] as const
const USB_FIELDS = ['enabled', 'blockUnlisted', 'allowedInstanceIds', 'allowedVidPids', 'allowedSerialNumbers'] as const
const PRINT_FIELDS = ['enabled', 'blockedPrinterNames', 'blockedDocumentPatterns', 'inspectDocumentFiles', 'blockWhenContentUnavailable'] as const
const CLIPBOARD_FIELDS = ['enabled', 'blockedTextPatterns', 'inspectFiles', 'blockImages', 'blockFiles'] as const
const SCREENSHOT_FIELDS = ['enabled', 'block'] as const
const REGISTRY_FIELDS = ['enabled', 'targets'] as const
const REGISTRY_TARGET_FIELDS = ['path', 'valueName', 'action'] as const
const APPLICATION_CONTROL_FIELDS = [
  'enabled', 'imProcessNames', 'imTrustedPublishers', 'cloudProcessNames', 'cloudTrustedPublishers',
  'syncDirectories', 'autoDiscoverSyncDirectories', 'imNetworkFallbackBlock', 'cloudNetworkFallbackBlock',
  'imSendGesture',
] as const
const HTTPS_INSPECTION_FIELDS = ['compatibilityMode', 'bypassDomains', 'bypassProcessNames'] as const
const MALWARE_PROTECTION_FIELDS = ['enabled', 'realTime', 'quickScan', 'fullScan', 'incrementalScan', 'engine', 'schedules', 'resourceBudget'] as const
const MALWARE_REALTIME_FIELDS = ['enabled', 'failureMode', 'timeoutMs', 'maxFileBytes'] as const
const MALWARE_QUICK_SCAN_FIELDS = ['enabled', 'paths'] as const
const MALWARE_TOGGLE_FIELDS = ['enabled'] as const
const MALWARE_ENGINE_FIELDS = ['providers', 'oemProviderId', 'oemRequired', 'yaraX', 'clamAv'] as const
const MALWARE_YARA_X_FIELDS = ['executablePath', 'executableSha256', 'maxFileBytes'] as const
const MALWARE_CLAMAV_FIELDS = [
  'scannerPath', 'scannerSha256', 'updaterPath', 'updaterSha256', 'signaturesVersion', 'maxFileBytes',
] as const
const MALWARE_SCHEDULE_FIELDS = ['id', 'enabled', 'type', 'intervalMinutes', 'startMinuteOfDay'] as const
const MALWARE_RESOURCE_FIELDS = ['maxCpuPercent', 'maxIoMiBPerSecond', 'maxConcurrency', 'pauseOnBattery'] as const
const WEB_PROTECTION_FIELDS = ['enabled', 'blockedDomains', 'blockedIpPrefixes', 'reputationVersion', 'reputationExpiresAtMs', 'quicMode'] as const
const FILE_ACTION_FIELDS = ['create', 'write', 'read', 'delete', 'rename', 'vmwareInbound'] as const
const NETWORK_ACTION_FIELDS = ['http', 'https', 'ftp'] as const
const FILE_CONTENT_INSPECTION_FIELDS = [
  'enabled', 'maxBytes', 'timeoutMs', 'verdictTtlSeconds', 'failureMode', 'failureModeByChannel',
  'brokerTimeoutSeconds', 'matchAction', 'keywords', 'regexPatterns', 'limits', 'ocr', 'dictionaries',
  'edmRecords', 'idmHashes', 'labels',
] as const
const FAILURE_MODE_CHANNEL_FIELDS = ['local', 'vmware', 'networkShare', 'removable', 'im', 'cloudDrive'] as const
const CONTENT_LIMIT_FIELDS = [
  'maxSourceBytes', 'maxExpandedBytes', 'maxExtractedTextChars', 'maxArchiveEntries', 'maxArchiveDepth',
  'maxCompressionRatio', 'maxPdfPages', 'maxImageBytes',
] as const
const OCR_FIELDS = ['enabled', 'languages', 'minConfidence'] as const
const DICTIONARY_FIELDS = ['id', 'name', 'terms', 'minMatches'] as const
const EDM_RECORD_FIELDS = ['id', 'fields', 'minFieldMatches'] as const
const LABEL_FIELDS = ['id', 'name', 'level', 'patterns', 'minMatches'] as const
const UNIFIED_RULE_FIELDS = [
  'id', 'name', 'enabled', 'priority', 'subjects', 'channels', 'directions', 'classifications',
  'minimumClassificationLevel', 'action',
] as const
const SUBJECT_FIELDS = [
  'userSids', 'userNames', 'groupSids', 'groupNames', 'sessionIds', 'processNames', 'publishers',
  'processHashes', 'integrityLevels', 'signatureTrusted',
] as const

const EDR_POLICY_FIELDS = [
  'schemaVersion', 'policyGeneration', 'rulePackVersion', 'issuedAtMs', 'expiresAtMs', 'ransomwareWindowMs',
  'ransomwareDistinctFileThreshold', 'ransomwareDistinctDirectoryThreshold', 'scriptChainWindowMs',
  'archiveExfilWindowMs', 'lateralMovementWindowMs', 'c2ObservationWindowMs', 'incidentCooldownMs',
  'vulnerableDriverSha256', 'managementEndpoints', 'responseAuthorizations', 'rules',
] as const
const EDR_RULE_FIELDS = [
  'id', 'name', 'version', 'enabled', 'mode', 'severity', 'response', 'blockSupported',
  'requiredCapabilities', 'failureMode', 'authorizedActions', 'exceptions',
] as const
const EDR_EXCEPTION_FIELDS = [
  'id', 'expiresAtMs', 'processNames', 'imagePathPrefixes', 'publishers', 'sha256', 'parentProcessNames',
  'parentImagePathPrefixes', 'parentPublishers', 'userSids', 'sessionIds', 'commandLinePredicates', 'targetPrefixes',
] as const
const EDR_MANAGEMENT_ENDPOINT_FIELDS = [
  'id', 'purpose', 'family', 'address', 'prefixLength', 'protocol', 'port', 'expiresAtMs',
] as const
const EDR_RESPONSE_AUTHORIZATION_FIELDS = [
  'ruleId', 'actions', 'maxProcessTreeTargets', 'deadlineMs', 'requireManagementBypass',
] as const

function record(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : undefined
}

function assertKnownFields(
  value: unknown,
  fields: readonly string[],
  path: string,
  errorCode: string,
): void {
  const object = record(value)
  if (!object) return
  const known = new Set(fields)
  for (const field of Object.keys(object)) {
    if (!known.has(field)) throw new Error(formatManagedPolicyUnknownFieldError(errorCode, path, field))
  }
}

function arrayItems(value: unknown, visit: (item: unknown, index: number) => void): void {
  if (Array.isArray(value)) value.forEach(visit)
}

function assertProtectionSchema(policy: Record<string, unknown>): void {
  const code = 'MANAGED_POLICY_PROTECTION_FIELD_UNKNOWN'
  assertKnownFields(policy, PROTECTION_FIELDS, '', code)
  const endpointControls = record(policy.endpointControls)
  assertKnownFields(endpointControls, ENDPOINT_CONTROL_FIELDS, 'endpointControls', code)
  assertKnownFields(endpointControls?.usb, USB_FIELDS, 'endpointControls.usb', code)
  assertKnownFields(endpointControls?.print, PRINT_FIELDS, 'endpointControls.print', code)
  assertKnownFields(endpointControls?.clipboard, CLIPBOARD_FIELDS, 'endpointControls.clipboard', code)
  assertKnownFields(endpointControls?.screenshot, SCREENSHOT_FIELDS, 'endpointControls.screenshot', code)
  assertKnownFields(endpointControls?.registry, REGISTRY_FIELDS, 'endpointControls.registry', code)
  arrayItems(record(endpointControls?.registry)?.targets, (item, index) => {
    assertKnownFields(item, REGISTRY_TARGET_FIELDS, `endpointControls.registry.targets[${index}]`, code)
  })

  assertKnownFields(policy.applicationControl, APPLICATION_CONTROL_FIELDS, 'applicationControl', code)
  assertKnownFields(policy.httpsInspection, HTTPS_INSPECTION_FIELDS, 'httpsInspection', code)
  const malware = record(policy.malwareProtection)
  assertKnownFields(malware, MALWARE_PROTECTION_FIELDS, 'malwareProtection', code)
  assertKnownFields(malware?.realTime, MALWARE_REALTIME_FIELDS, 'malwareProtection.realTime', code)
  assertKnownFields(malware?.quickScan, MALWARE_QUICK_SCAN_FIELDS, 'malwareProtection.quickScan', code)
  assertKnownFields(malware?.fullScan, MALWARE_TOGGLE_FIELDS, 'malwareProtection.fullScan', code)
  assertKnownFields(malware?.incrementalScan, MALWARE_TOGGLE_FIELDS, 'malwareProtection.incrementalScan', code)
  assertKnownFields(malware?.engine, MALWARE_ENGINE_FIELDS, 'malwareProtection.engine', code)
  assertKnownFields(record(malware?.engine)?.yaraX, MALWARE_YARA_X_FIELDS, 'malwareProtection.engine.yaraX', code)
  assertKnownFields(record(malware?.engine)?.clamAv, MALWARE_CLAMAV_FIELDS, 'malwareProtection.engine.clamAv', code)
  assertKnownFields(malware?.resourceBudget, MALWARE_RESOURCE_FIELDS, 'malwareProtection.resourceBudget', code)
  arrayItems(malware?.schedules, (item, index) => {
    assertKnownFields(item, MALWARE_SCHEDULE_FIELDS, `malwareProtection.schedules[${index}]`, code)
  })
  assertKnownFields(policy.webProtection, WEB_PROTECTION_FIELDS, 'webProtection', code)
  assertKnownFields(policy.fileActions, FILE_ACTION_FIELDS, 'fileActions', code)
  assertKnownFields(policy.networkActions, NETWORK_ACTION_FIELDS, 'networkActions', code)

  const content = record(policy.fileContentInspection)
  assertKnownFields(content, FILE_CONTENT_INSPECTION_FIELDS, 'fileContentInspection', code)
  assertKnownFields(content?.failureModeByChannel, FAILURE_MODE_CHANNEL_FIELDS, 'fileContentInspection.failureModeByChannel', code)
  assertKnownFields(content?.limits, CONTENT_LIMIT_FIELDS, 'fileContentInspection.limits', code)
  assertKnownFields(content?.ocr, OCR_FIELDS, 'fileContentInspection.ocr', code)
  arrayItems(content?.dictionaries, (item, index) => {
    assertKnownFields(item, DICTIONARY_FIELDS, `fileContentInspection.dictionaries[${index}]`, code)
  })
  arrayItems(content?.edmRecords, (item, index) => {
    assertKnownFields(item, EDM_RECORD_FIELDS, `fileContentInspection.edmRecords[${index}]`, code)
  })
  arrayItems(content?.labels, (item, index) => {
    assertKnownFields(item, LABEL_FIELDS, `fileContentInspection.labels[${index}]`, code)
  })

  arrayItems(policy.unifiedRules, (item, index) => {
    const path = `unifiedRules[${index}]`
    assertKnownFields(item, UNIFIED_RULE_FIELDS, path, code)
    assertKnownFields(record(item)?.subjects, SUBJECT_FIELDS, `${path}.subjects`, code)
  })
}

function assertDetectionSchema(policy: Record<string, unknown>): void {
  const code = 'MANAGED_POLICY_DETECTIONS_FIELD_UNKNOWN'
  assertKnownFields(policy, EDR_POLICY_FIELDS, '', code)
  arrayItems(policy.rules, (item, index) => {
    const path = `rules[${index}]`
    assertKnownFields(item, EDR_RULE_FIELDS, path, code)
    arrayItems(record(item)?.exceptions, (exception, exceptionIndex) => {
      assertKnownFields(exception, EDR_EXCEPTION_FIELDS, `${path}.exceptions[${exceptionIndex}]`, code)
    })
  })
  arrayItems(policy.managementEndpoints, (item, index) => {
    assertKnownFields(item, EDR_MANAGEMENT_ENDPOINT_FIELDS, `managementEndpoints[${index}]`, code)
  })
  arrayItems(policy.responseAuthorizations, (item, index) => {
    assertKnownFields(item, EDR_RESPONSE_AUTHORIZATION_FIELDS, `responseAuthorizations[${index}]`, code)
  })
}

function externalError(code: string, cause: unknown): Error {
  return new Error(code, { cause: cause instanceof Error ? cause : new Error(code) })
}

function projectOwnDataFields(source: object, fields: readonly string[]): Record<string, unknown> {
  const projection: Record<string, unknown> = {}
  for (const field of fields) {
    const value = ownDataValue(source, field)
    if (value !== undefined) projection[field] = structuredClone(value)
  }
  return projection
}

function projectAgentPolicy(source: ManagedAgentPolicy): ManagedAgentPolicy {
  const projection: Record<string, unknown> = {}
  const collection = ownDataValue<NonNullable<ManagedAgentPolicy['collection']>>(source, 'collection')
  const retention = ownDataValue<NonNullable<ManagedAgentPolicy['retention']>>(source, 'retention')
  const upload = ownDataValue<NonNullable<ManagedAgentPolicy['upload']>>(source, 'upload')
  const update = ownDataValue<NonNullable<ManagedAgentPolicy['update']>>(source, 'update')
  const notifications = ownDataValue<NonNullable<ManagedAgentPolicy['notifications']>>(source, 'notifications')
  if (collection !== undefined) {
    projection.collection = projectOwnDataFields(collection, AGENT_COLLECTION_FIELDS)
  }
  if (retention !== undefined) projection.retention = projectOwnDataFields(retention, AGENT_RETENTION_FIELDS)
  if (upload !== undefined) projection.upload = projectOwnDataFields(upload, AGENT_UPLOAD_FIELDS)
  if (update !== undefined) projection.update = projectOwnDataFields(update, AGENT_UPDATE_FIELDS)
  if (notifications !== undefined) {
    projection.notifications = projectOwnDataFields(notifications, AGENT_NOTIFICATION_FIELDS)
  }
  return projection as ManagedAgentPolicy
}

function projectResponseRule(
  source: ManagedResponsesPolicy['defaults'] | ManagedResponseRulePolicy,
  includeRuleId: boolean,
): ManagedResponseRulePolicy {
  if (!source) return {}
  return projectOwnDataFields(source, includeRuleId ? RESPONSE_RULE_FIELDS : RESPONSE_DEFAULT_FIELDS)
}

function projectResponsesPolicy(source: ManagedResponsesPolicy): ManagedResponsesPolicy {
  const projection: Record<string, unknown> = {}
  const defaults = ownDataValue<ManagedResponsesPolicy['defaults']>(source, 'defaults')
  const rules = ownDataValue<ManagedResponsesPolicy['rules']>(source, 'rules')
  if (defaults !== undefined) projection.defaults = projectResponseRule(defaults, false)
  if (rules !== undefined) projection.rules = rules.map((rule) => projectResponseRule(rule, true))
  return projection as ManagedResponsesPolicy
}

function projectManagementPolicy(source: ManagedManagementPolicy): ManagedManagementPolicy {
  const projection: Record<string, unknown> = {}
  const endpoints = ownDataValue<ManagedManagementPolicy['endpoints']>(source, 'endpoints')
  const tls = ownDataValue<ManagedManagementPolicy['tls']>(source, 'tls')
  const connection = ownDataValue<ManagedManagementPolicy['connection']>(source, 'connection')
  const bypass = ownDataValue<ManagedManagementPolicy['bypass']>(source, 'bypass')
  const migration = ownDataValue<ManagedManagementPolicy['migration']>(source, 'migration')
  if (endpoints !== undefined) {
    projection.endpoints = endpoints.map((endpoint) =>
      projectOwnDataFields(endpoint, MANAGEMENT_ENDPOINT_FIELDS))
  }
  if (tls !== undefined) projection.tls = projectOwnDataFields(tls, MANAGEMENT_TLS_FIELDS)
  if (connection !== undefined) {
    projection.connection = projectOwnDataFields(connection, MANAGEMENT_CONNECTION_FIELDS)
  }
  if (bypass !== undefined) projection.bypass = projectOwnDataFields(bypass, MANAGEMENT_BYPASS_FIELDS)
  if (migration !== undefined) projection.migration = projectOwnDataFields(migration, MANAGEMENT_MIGRATION_FIELDS)
  return projection as ManagedManagementPolicy
}

export function projectManagedPolicyEnvelope(
  envelope: ManagedPolicyEnvelope,
  currentAgentVersion: string,
): ManagedPolicyRuntimeProjection {
  const captured = captureManagedPolicyEnvelope(envelope)
  const envelopeErrors = validateManagedPolicyEnvelope(envelope)
  if (envelopeErrors.length > 0) {
    const missingField = envelopeErrors.find((error) => error.startsWith('MANAGED_POLICY_FIELD_MISSING:'))
    if (missingField) throw new Error('MANAGED_POLICY_ENVELOPE_INVALID:' + missingField)
    throw new Error(`MANAGED_POLICY_ENVELOPE_INVALID:${envelopeErrors.join(',')}`)
  }

  const generation = captured.generation as number
  const minimumAgentVersion = captured.minimumAgentVersion as string
  const protection = cloneOwnJsonValue(captured.protection) as Record<string, unknown>
  const detections = cloneOwnJsonValue(captured.detections) as Record<string, unknown>
  const management = captured.management as ManagedManagementPolicy
  const agent = captured.agent as ManagedAgentPolicy
  const responses = captured.responses as ManagedResponsesPolicy

  const versionComparison = compareManagedAgentVersions(currentAgentVersion, minimumAgentVersion)
  if (versionComparison === null) throw new Error('MANAGED_POLICY_CURRENT_AGENT_VERSION_INVALID')
  if (versionComparison < 0) throw new Error('MANAGED_POLICY_AGENT_VERSION_UNSUPPORTED')

  if (ownDataValue(protection, 'policyGeneration') !== generation) {
    throw new Error('MANAGED_POLICY_PROTECTION_GENERATION_MISMATCH')
  }
  if (ownDataValue(detections, 'policyGeneration') !== generation) {
    throw new Error('MANAGED_POLICY_DETECTION_GENERATION_MISMATCH')
  }

  assertProtectionSchema(protection)

  const managedProtection = protection
  const applicationControl = record(ownDataValue(managedProtection, 'applicationControl'))
  managedProtection.applicationControl = {
    ...applicationControl,
    autoDiscoverSyncDirectories: false,
  }
  let protectionPolicy: any
  try {
    const protectionErrors = validatePolicy(managedProtection)
    if (protectionErrors.length > 0) throw new Error(protectionErrors.join(','))
    protectionPolicy = normalizePolicy(managedProtection)
    protectionPolicy.controlPlaneOrigins = collectControlPlaneOrigins(management)
  } catch (error) {
    throw externalError('MANAGED_POLICY_PROTECTION_INVALID', error)
  }

  assertDetectionSchema(detections)
  let normalizedDetections: EdrPolicy
  try {
    normalizedDetections = new EdrEngine({ policy: detections as unknown as EdrPolicy }).getPolicy()
  } catch (error) {
    throw externalError('MANAGED_POLICY_DETECTIONS_INVALID', error)
  }

  if (protectionPolicy.policyGeneration !== generation) {
    throw new Error('MANAGED_POLICY_PROTECTION_GENERATION_MISMATCH')
  }
  if (normalizedDetections.policyGeneration !== generation) {
    throw new Error('MANAGED_POLICY_DETECTION_GENERATION_MISMATCH')
  }

  return {
    generation,
    protectionPolicy,
    edrPolicy: normalizedDetections,
    management: projectManagementPolicy(management),
    agent: projectAgentPolicy(agent),
    responses: projectResponsesPolicy(responses),
  }
}
