import type { PolicyForm } from './policy_form.ts'
import type { PolicySigner, SignedPolicyEnvelope } from './policy_signer.ts'

const ENVELOPE_VALIDITY_MS = 29 * 24 * 60 * 60 * 1000

export interface EdrRulePackRule {
  id: string
  name: string
  version: number
  severity: string
  defaultMode: 'disabled' | 'audit' | 'block'
  defaultResponse: string
  defaultFailureMode: string
  blockSupported: boolean
  requiredCapabilities: string[]
  authorizedActions: string[]
}

export interface EdrRulePack {
  schemaVersion: number
  rulePackVersion: string
  defaults: {
    policyLifetimeMs: number
    ransomwareWindowMs: number
    ransomwareDistinctFileThreshold: number
    ransomwareDistinctDirectoryThreshold: number
    scriptChainWindowMs: number
    archiveExfilWindowMs: number
    lateralMovementWindowMs: number
    c2ObservationWindowMs: number
    incidentCooldownMs: number
    maxProcessTreeTargets: number
    responseDeadlineMs: number
  }
  rules: EdrRulePackRule[]
}

export interface CompiledPolicyEnvelope extends SignedPolicyEnvelope {
  schemaVersion: 1
  tenantId: string
  deviceId: string
  generation: number
  issuedAt: string
  expiresAt: string
  minimumAgentVersion: string
  agent: Record<string, any>
  protection: Record<string, any>
  detections: Record<string, any>
  responses: Record<string, any>
  management: Record<string, any>
}

export interface PolicyCompilerOptions {
  generation: number
  deviceId: string
  tenantId: string
  minimumAgentVersion: string
  issuedAt: Date
  rulePack: EdrRulePack
  signer: PolicySigner
  management?: Record<string, any>
}

function boundedId(value: string, code: string): void {
  if (!/^[A-Za-z0-9._:-]{1,128}$/u.test(value)) throw new Error(code)
}

function ruleMode(form: PolicyForm, rule: EdrRulePackRule): 'disabled' | 'audit' | 'block' {
  if (!form.edr.enabled) return 'disabled'
  if (form.edr.profile === 'monitor') return 'audit'
  if (form.edr.profile === 'strict') return rule.blockSupported ? 'block' : 'audit'
  return rule.defaultMode
}

function ruleResponse(mode: 'disabled' | 'audit' | 'block', rule: EdrRulePackRule): string {
  if (mode === 'disabled') return 'observe'
  if (mode === 'block') return 'block_operation'
  return rule.defaultResponse === 'observe' ? 'observe' : 'alert'
}

function validateRulePack(pack: EdrRulePack): void {
  if (pack.schemaVersion !== 1 || !/^\d+\.\d+\.\d+$/u.test(pack.rulePackVersion) ||
      !Array.isArray(pack.rules) || pack.rules.length > 4096) throw new Error('EDR_RULE_PACK_INVALID')
  const ids = new Set<string>()
  for (const rule of pack.rules) {
    boundedId(rule.id, 'EDR_RULE_PACK_RULE_INVALID')
    if (ids.has(rule.id) || typeof rule.name !== 'string' || rule.name.length < 1 || rule.name.length > 256 ||
        !Number.isInteger(rule.version) || rule.version < 1 || !Array.isArray(rule.requiredCapabilities) ||
        !Array.isArray(rule.authorizedActions) || rule.requiredCapabilities.length > 64 ||
        rule.authorizedActions.length > 32) throw new Error('EDR_RULE_PACK_RULE_INVALID')
    ids.add(rule.id)
  }
}

export async function compilePolicyEnvelope(form: PolicyForm, options: PolicyCompilerOptions): Promise<CompiledPolicyEnvelope> {
  boundedId(options.deviceId, 'POLICY_DEVICE_ID_INVALID')
  boundedId(options.tenantId, 'POLICY_TENANT_ID_INVALID')
  if (!Number.isSafeInteger(options.generation) || options.generation < 1 || options.generation > 0xffff_ffff) {
    throw new Error('POLICY_GENERATION_INVALID')
  }
  validateRulePack(options.rulePack)
  const issuedAtMs = options.issuedAt.getTime()
  if (!Number.isFinite(issuedAtMs)) throw new Error('POLICY_ISSUED_AT_INVALID')
  const expiresAtMs = issuedAtMs + ENVELOPE_VALIDITY_MS
  const dlpEnabled = form.dlp.enabled
  const rules = options.rulePack.rules.map((rule) => {
    const mode = ruleMode(form, rule)
    return {
      id: rule.id,
      name: rule.name,
      version: rule.version,
      enabled: mode !== 'disabled',
      mode,
      severity: rule.severity,
      response: ruleResponse(mode, rule),
      blockSupported: rule.blockSupported,
      requiredCapabilities: [...rule.requiredCapabilities],
      failureMode: mode === 'block' ? rule.defaultFailureMode : 'audit',
      authorizedActions: mode === 'disabled' ? [] : [...rule.authorizedActions],
      exceptions: [],
    }
  })
  const defaults = options.rulePack.defaults
  const envelope: CompiledPolicyEnvelope = {
    schemaVersion: 1,
    tenantId: options.tenantId,
    deviceId: options.deviceId,
    generation: options.generation,
    issuedAt: options.issuedAt.toISOString(),
    expiresAt: new Date(expiresAtMs).toISOString(),
    minimumAgentVersion: options.minimumAgentVersion,
    agent: {
      collection: {
        processes: form.edr.enabled || form.audit.enabled,
        files: dlpEnabled || form.edr.enabled || form.audit.enabled,
        network: dlpEnabled || form.edr.enabled || form.audit.enabled,
        securityEvents: form.audit.enabled,
      },
      retention: { eventDays: form.audit.retentionDays, maxBytes: 512 * 1024 * 1024 },
      upload: { enabled: form.audit.enabled, batchSize: 128, intervalSeconds: 30 },
      update: { channel: 'stable', automatic: true },
      notifications: { enabled: true, minimumSeverity: 'medium', displaySeconds: 30 },
    },
    protection: {
      policyGeneration: options.generation,
      fileFilterEnabled: dlpEnabled,
      networkFilterEnabled: dlpEnabled,
      auditEnabled: form.audit.enabled,
      endpointControls: {
        usb: { enabled: false, blockUnlisted: false, allowedInstanceIds: [], allowedVidPids: [], allowedSerialNumbers: [] },
        print: { enabled: false, blockedPrinterNames: [], blockedDocumentPatterns: [], inspectDocumentFiles: false,
          blockWhenContentUnavailable: false },
        clipboard: { enabled: dlpEnabled, blockedTextPatterns: [...form.dlp.keywords], inspectFiles: dlpEnabled,
          blockImages: false, blockFiles: false },
        screenshot: { enabled: false, block: false },
        registry: { enabled: false, targets: [] },
      },
      fileContentInspection: {
        enabled: dlpEnabled,
        maxBytes: 64 * 1024 * 1024,
        timeoutMs: 30_000,
        verdictTtlSeconds: 3600,
        failureMode: 'allow',
        matchAction: form.dlp.mode === 'block' ? 'block' : 'log',
        keywords: [...form.dlp.keywords],
        regexPatterns: [],
        ocr: { enabled: dlpEnabled, languages: ['chi_sim', 'eng'], minConfidence: 0.65 },
      },
      blockedDomains: dlpEnabled ? [...form.dlp.blockedDomains] : [],
      blockedPorts: [],
      processBlacklist: [],
      processWhitelist: [],
    },
    detections: {
      schemaVersion: options.rulePack.schemaVersion,
      policyGeneration: options.generation,
      rulePackVersion: options.rulePack.rulePackVersion,
      issuedAtMs,
      expiresAtMs,
      ransomwareWindowMs: defaults.ransomwareWindowMs,
      ransomwareDistinctFileThreshold: defaults.ransomwareDistinctFileThreshold,
      ransomwareDistinctDirectoryThreshold: defaults.ransomwareDistinctDirectoryThreshold,
      scriptChainWindowMs: defaults.scriptChainWindowMs,
      archiveExfilWindowMs: defaults.archiveExfilWindowMs,
      lateralMovementWindowMs: defaults.lateralMovementWindowMs,
      c2ObservationWindowMs: defaults.c2ObservationWindowMs,
      incidentCooldownMs: defaults.incidentCooldownMs,
      vulnerableDriverSha256: [],
      managementEndpoints: [],
      responseAuthorizations: rules.map((rule) => ({
        ruleId: rule.id,
        actions: [...rule.authorizedActions],
        maxProcessTreeTargets: defaults.maxProcessTreeTargets,
        deadlineMs: defaults.responseDeadlineMs,
        requireManagementBypass: rule.authorizedActions.includes('isolate_network'),
      })),
      rules,
    },
    responses: {
      defaults: { actions: [], maxTargets: defaults.maxProcessTreeTargets,
        timeoutMs: defaults.responseDeadlineMs, failureMode: 'audit' },
      rules: [],
    },
    management: options.management ?? {
      endpoints: [],
      tls: { minimumVersion: '1.2', requireMutualTls: true, trustAnchorIds: [] },
      connection: { heartbeatSeconds: 30, pollIntervalSeconds: 300, requestTimeoutMs: 15_000, maxBackoffSeconds: 300 },
      bypass: { addresses: [], ports: [] },
    },
    signature: { algorithm: 'ed25519', keyId: options.signer.keyId, value: '' },
  }
  return options.signer.signEnvelope(envelope)
}
