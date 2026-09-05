import { createHash } from 'node:crypto'
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeSync } from 'node:fs'
import { dirname, join } from 'node:path'
import type { EdrFinding, EdrPolicy } from './edr_types'
import { createDefaultEdrPolicy, EdrEngine } from './edr_engine'

const LEGACY_RULE_IDS = new Set([
  'EDR-PROC-001', 'EDR-PROC-002', 'EDR-DEF-001', 'EDR-RANSOM-001', 'EDR-EXFIL-001', 'EDR-NET-001',
])

export class EdrStore {
  private readonly journalPath: string
  private readonly findingPath: string
  private readonly findingBackupPath: string
  private readonly policyPath: string
  private readonly policyBackupPath: string
  private findings: EdrFinding[] = []
  private findingLoadWarning = ''
  private policyLoadWarning = ''

  constructor(rootDirectory: string, private readonly maxFindings = 5000) {
    this.journalPath = join(rootDirectory, 'findings.jsonl')
    this.findingPath = join(rootDirectory, 'findings.json')
    this.findingBackupPath = join(rootDirectory, 'findings.backup.json')
    this.policyPath = join(rootDirectory, 'policy.json')
    this.policyBackupPath = join(rootDirectory, 'policy.backup.json')
    mkdirSync(rootDirectory, { recursive: true })
    this.findings = this.loadFindings()
  }

  loadFindings(): EdrFinding[] {
    this.findingLoadWarning = ''
    const existing = [this.findingPath, this.findingBackupPath].filter(existsSync)
    if (existing.length) {
      const valid = existing.map((path) => ({ path, value: this.readFindings(path) }))
        .filter((item): item is { path: string; value: { updatedAtMs: number; findings: EdrFinding[] } } => item.value !== null)
        .sort((left, right) => right.value.updatedAtMs - left.value.updatedAtMs)
      if (!valid.length) throw new Error('EDR_FINDING_STORE_CORRUPT')
      if (valid.length !== existing.length || valid[0].path !== this.findingPath) {
        this.findingLoadWarning = 'Recovered EDR findings from a valid redundant copy'
      }
      this.findings = valid[0].value.findings.slice(-this.maxFindings)
      return structuredClone(this.findings)
    }
    if (!existsSync(this.journalPath)) return []
    const findings: EdrFinding[] = []
    for (const line of readFileSync(this.journalPath, 'utf8').split(/\r?\n/)) {
      if (!line.trim()) continue
      try {
        const finding = JSON.parse(line)
        if (finding && typeof finding.id === 'string' && typeof finding.ruleId === 'string') findings.push(finding)
      } catch {}
    }
    this.findings = findings.slice(-this.maxFindings)
    if (this.findings.length) {
      this.findingLoadWarning = 'Migrated legacy finding journal to redundant storage'
      this.rewriteFindings(this.findings)
    }
    return structuredClone(this.findings)
  }

  appendFindings(findings: EdrFinding[]): void {
    if (!findings.length) return
    const valid = findings.filter((item) => item?.schemaVersion === 1 && typeof item.id === 'string' && typeof item.ruleId === 'string')
    this.findings = [...this.findings, ...structuredClone(valid)].slice(-this.maxFindings)
    this.rewriteFindings(this.findings)
  }

  clearFindings(): void {
    this.rewriteFindings([])
  }

  loadPolicy(): EdrPolicy | undefined {
    this.policyLoadWarning = ''
    const paths = [this.policyPath, this.policyBackupPath]
    const existing = paths.filter(existsSync)
    if (!existing.length) return undefined
    const valid: Array<{ path: string; policy: EdrPolicy; migrated: boolean }> = []
    for (const path of existing) {
      try {
        const normalized = this.migrateLegacyPolicy(JSON.parse(readFileSync(path, 'utf8')))
        const policy = new EdrEngine({ policy: normalized.policy }).getPolicy()
        valid.push({ path, policy, migrated: normalized.migrated })
      } catch {}
    }
    if (!valid.length) throw new Error('EDR_POLICY_CORRUPT')
    valid.sort((left, right) => right.policy.policyGeneration - left.policy.policyGeneration)
    if (valid[0].migrated) {
      this.policyLoadWarning = 'Migrated legacy EDR policy to the signed response contract'
      this.savePolicy(valid[0].policy)
    } else if (valid[0].path !== this.policyPath || valid.length !== existing.length) {
      this.policyLoadWarning = 'Recovered EDR policy from a valid redundant copy'
    }
    return valid[0].policy
  }

  savePolicy(policy: EdrPolicy): void {
    const content = `${JSON.stringify(policy, null, 2)}\n`
    this.atomicWrite(this.policyBackupPath, content)
    this.atomicWrite(this.policyPath, content)
  }

  getPolicyLoadWarning(): string {
    return this.policyLoadWarning
  }

  getFindingLoadWarning(): string {
    return this.findingLoadWarning
  }

  private rewriteFindings(findings: EdrFinding[]): void {
    const bounded = findings.slice(-this.maxFindings)
    const unsigned = { schemaVersion: 1, updatedAtMs: Date.now(), findings: bounded }
    const value = { ...unsigned, checksum: this.digest(unsigned) }
    const content = `${JSON.stringify(value)}\n`
    this.atomicWrite(this.findingBackupPath, content)
    this.atomicWrite(this.findingPath, content)
    this.findings = structuredClone(bounded)
  }

  private atomicWrite(path: string, content: string): void {
    mkdirSync(dirname(path), { recursive: true })
    const temporary = `${path}.${process.pid}.${Date.now()}.tmp`
    const fd = openSync(temporary, 'w')
    try {
      writeSync(fd, content, undefined, 'utf8')
      fsyncSync(fd)
    } finally {
      closeSync(fd)
    }
    rmSync(path, { force: true })
    renameSync(temporary, path)
  }

  private readFindings(path: string): { updatedAtMs: number; findings: EdrFinding[] } | null {
    try {
      const value = JSON.parse(readFileSync(path, 'utf8'))
      if (value?.schemaVersion !== 1 || !Number.isFinite(value.updatedAtMs) || !Array.isArray(value.findings) || typeof value.checksum !== 'string') return null
      const unsigned = { schemaVersion: value.schemaVersion, updatedAtMs: value.updatedAtMs, findings: value.findings }
      if (this.digest(unsigned) !== value.checksum) return null
      const findings = value.findings.filter((item: EdrFinding) => item?.schemaVersion === 1 && typeof item.id === 'string' && typeof item.ruleId === 'string')
      if (findings.length !== value.findings.length) return null
      return { updatedAtMs: value.updatedAtMs, findings }
    } catch {
      return null
    }
  }

  private digest(value: unknown): string {
    return createHash('sha256').update(JSON.stringify(value), 'utf8').digest('hex')
  }

  private migrateLegacyPolicy(value: any): { policy: EdrPolicy; migrated: boolean } {
    const defaults = createDefaultEdrPolicy()
    const common = value?.schemaVersion === 1 && Number.isInteger(value?.policyGeneration) && value.policyGeneration > 0 &&
      Number.isFinite(value?.ransomwareWindowMs) && Number.isFinite(value?.ransomwareDistinctFileThreshold) &&
      Number.isFinite(value?.incidentCooldownMs) && Array.isArray(value?.rules) && value.rules.length === LEGACY_RULE_IDS.size &&
      value.rules.every((rule: any) => rule && LEGACY_RULE_IDS.has(rule.id) && typeof rule.name === 'string' &&
        typeof rule.enabled === 'boolean' && typeof rule.mode === 'string' && typeof rule.severity === 'string' &&
        typeof rule.response === 'string' && Array.isArray(rule.exceptions)) &&
      new Set(value.rules.map((rule: any) => rule.id)).size === LEGACY_RULE_IDS.size
    const legacyV0 = common &&
      value.rulePackVersion === undefined && value.issuedAtMs === undefined && value.expiresAtMs === undefined &&
      value.managementEndpoints === undefined && value.responseAuthorizations === undefined &&
      value.rules.every((rule: any) => rule.version === undefined &&
        rule.requiredCapabilities === undefined && rule.failureMode === undefined && rule.authorizedActions === undefined) &&
      value.ransomwareDistinctDirectoryThreshold === undefined && value.scriptChainWindowMs === undefined &&
      value.archiveExfilWindowMs === undefined && value.lateralMovementWindowMs === undefined && value.c2ObservationWindowMs === undefined
    const legacyV1 = common && value.rulePackVersion === '1.0.0' && Number.isFinite(value.issuedAtMs) &&
      Number.isFinite(value.expiresAtMs) && value.expiresAtMs > Date.now() && Array.isArray(value.managementEndpoints) &&
      Array.isArray(value.responseAuthorizations) && value.rules.every((rule: any) => Number.isInteger(rule.version) &&
        Array.isArray(rule.requiredCapabilities) && typeof rule.failureMode === 'string' && Array.isArray(rule.authorizedActions)) &&
      value.ransomwareDistinctDirectoryThreshold === undefined && value.scriptChainWindowMs === undefined &&
      value.archiveExfilWindowMs === undefined && value.lateralMovementWindowMs === undefined && value.c2ObservationWindowMs === undefined
    if (!legacyV0 && !legacyV1) return { policy: value as EdrPolicy, migrated: false }

    const legacyRules = new Map(value.rules.map((rule: any) => [rule.id, rule]))
    const rules = defaults.rules.map((fallback) => ({
      ...fallback,
      ...(legacyRules.get(fallback.id) || {}),
      version: fallback.version,
      blockSupported: fallback.blockSupported,
      requiredCapabilities: fallback.requiredCapabilities,
      failureMode: fallback.failureMode,
      authorizedActions: fallback.authorizedActions,
    }))
    return {
      migrated: true,
      policy: {
        ...defaults,
        ...value,
        rulePackVersion: defaults.rulePackVersion,
        issuedAtMs: legacyV1 ? value.issuedAtMs : defaults.issuedAtMs,
        expiresAtMs: legacyV1 ? value.expiresAtMs : defaults.expiresAtMs,
        ransomwareDistinctDirectoryThreshold: defaults.ransomwareDistinctDirectoryThreshold,
        scriptChainWindowMs: defaults.scriptChainWindowMs,
        archiveExfilWindowMs: defaults.archiveExfilWindowMs,
        lateralMovementWindowMs: defaults.lateralMovementWindowMs,
        c2ObservationWindowMs: defaults.c2ObservationWindowMs,
        managementEndpoints: legacyV1 ? structuredClone(value.managementEndpoints) : [],
        responseAuthorizations: rules.map((rule) => ({
          ruleId: rule.id,
          actions: [...rule.authorizedActions],
          maxProcessTreeTargets: 256,
          deadlineMs: 30_000,
          requireManagementBypass: rule.authorizedActions.includes('isolate_network'),
        })),
        rules,
      },
    }
  }
}
