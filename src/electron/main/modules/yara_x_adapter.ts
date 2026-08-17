import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { lstatSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join, resolve } from 'node:path'
import type { MalwareEngineAdapter, MalwareEngineHealth, MalwareScanOptions, MalwareScanResult, MalwareSignatureUpdateResult } from './malware_types'

type ExecuteFile = typeof execFile

export interface YaraXProcessOptions {
  executable: string
  executableSha256: string
  rulesPath: string
  signaturesVersion: string
  maxFileBytes: number
  maxOutputBytes?: number
}

interface YaraXRuleResult {
  identifier?: unknown
  namespace?: unknown
  metadata?: unknown
  meta?: unknown
}

function ruleMetadata(rule: YaraXRuleResult): Record<string, unknown> {
  const value = rule.metadata ?? rule.meta
  if (value && typeof value === 'object' && !Array.isArray(value)) return value as Record<string, unknown>
  if (!Array.isArray(value)) return {}
  const entries = value.filter((item): item is [string, unknown] =>
    Array.isArray(item) && item.length === 2 && typeof item[0] === 'string')
  return Object.fromEntries(entries)
}

function regularFile(path: string): string | null {
  try {
    const requested = resolve(path)
    const metadata = lstatSync(requested)
    if (!metadata.isFile() || metadata.isSymbolicLink()) return null
    return realpathSync(requested)
  } catch {
    return null
  }
}

function parseMatch(output: string): { verdict: 'clean' | 'suspicious' | 'malicious'; threatName: string; details: string } {
  let selected: YaraXRuleResult | null = null
  for (const line of output.split(/\r?\n/)) {
    if (!line.trim()) continue
    let document: any
    try { document = JSON.parse(line) } catch { throw new Error('MALWARE_YARA_X_OUTPUT_INVALID') }
    if (!document || !Array.isArray(document.rules)) throw new Error('MALWARE_YARA_X_OUTPUT_INVALID')
    for (const rule of document.rules) {
      if (rule && typeof rule === 'object' && typeof rule.identifier === 'string') {
        selected = rule
        break
      }
    }
    if (selected) break
  }
  if (!selected) return { verdict: 'clean', threatName: '', details: '' }
  const identifier = String(selected.identifier).slice(0, 256)
  const metadata = ruleMetadata(selected)
  const severity = Number(metadata.severity ?? metadata.score ?? 0)
  const malicious = /^(MAL|WEBSHELL|EXPLOIT|VULN)_/i.test(identifier) || severity >= 80
  return {
    verdict: malicious ? 'malicious' : 'suspicious',
    threatName: identifier,
    details: `YARA-X rule=${identifier}${typeof selected.namespace === 'string' ? ` namespace=${selected.namespace.slice(0, 128)}` : ''}`,
  }
}

export class YaraXProcessMalwareEngine implements MalwareEngineAdapter {
  readonly id = 'yara_x'
  private readonly executable: string | null
  private readonly rulesPath: string | null
  private readonly maxFileBytes: number
  private readonly maxOutputBytes: number
  private readonly unavailableDetails: string

  constructor(private readonly options: YaraXProcessOptions, private readonly executeFile: ExecuteFile = execFile) {
    const executable = regularFile(options.executable)
    const namedExecutable = executable && ['yr.exe', 'yr'].includes(basename(executable).toLowerCase()) ? executable : null
    const expectedDigest = options.executableSha256.toLowerCase()
    const digestValid = !!namedExecutable && /^[a-f0-9]{64}$/.test(expectedDigest) &&
      createHash('sha256').update(readFileSync(namedExecutable)).digest('hex') === expectedDigest
    this.executable = digestValid ? namedExecutable : null
    this.rulesPath = regularFile(options.rulesPath)
    this.maxFileBytes = Math.min(Math.max(Math.trunc(options.maxFileBytes), 1), 1024 * 1024 * 1024)
    this.maxOutputBytes = Math.min(Math.max(Math.trunc(options.maxOutputBytes || 256 * 1024), 4096), 4 * 1024 * 1024)
    this.unavailableDetails = namedExecutable && !digestValid
      ? 'MALWARE_YARA_X_EXECUTABLE_HASH_MISMATCH'
      : 'MALWARE_YARA_X_UNAVAILABLE'
  }

  health(): MalwareEngineHealth {
    const available = !!this.executable && !!this.rulesPath
    return {
      available,
      provider: this.id,
      version: '',
      signaturesVersion: available ? this.options.signaturesVersion : '',
      details: available ? '' : this.unavailableDetails,
    }
  }

  async scanFile(path: string, options: MalwareScanOptions): Promise<MalwareScanResult> {
    if (!this.executable || !this.rulesPath) return this.result('unsupported', '', 'MALWARE_YARA_X_UNAVAILABLE')
    const target = regularFile(path)
    if (!target) return this.result('error', '', 'MALWARE_YARA_X_TARGET_INVALID')
    if (statSync(target).size > this.maxFileBytes) return this.result('unsupported', '', 'MALWARE_YARA_X_FILE_SIZE_LIMIT')
    const execution = await this.run(target, options)
    if (execution.timedOut) return this.result('timeout', '', 'MALWARE_YARA_X_TIMEOUT')
    if (execution.error) return this.result('error', '', execution.output || 'MALWARE_YARA_X_EXECUTION_FAILED')
    try {
      const match = parseMatch(execution.output)
      return this.result(match.verdict, match.threatName, match.details)
    } catch (error: any) {
      return this.result('error', '', error?.message || 'MALWARE_YARA_X_OUTPUT_INVALID')
    }
  }

  async scanBuffer(buffer: Buffer, contentName: string, options: MalwareScanOptions): Promise<MalwareScanResult> {
    if (buffer.length > this.maxFileBytes) return this.result('unsupported', '', 'MALWARE_YARA_X_FILE_SIZE_LIMIT')
    const directory = mkdtempSync(join(tmpdir(), 'personalsafer-yara-x-'))
    const extension = /\.[a-z0-9]{1,12}$/i.exec(basename(contentName))?.[0] || '.bin'
    const target = join(directory, `content${extension}`)
    try {
      writeFileSync(target, buffer, { flag: 'wx' })
      return await this.scanFile(target, options)
    } finally {
      rmSync(directory, { recursive: true, force: true })
    }
  }

  async updateSignatures(): Promise<MalwareSignatureUpdateResult> {
    const health = this.health()
    return { success: health.available, version: health.signaturesVersion, details: health.available ? 'MALWARE_YARA_X_RULES_READY' : health.details || '' }
  }

  async shutdown(): Promise<void> {}

  private run(target: string, options: MalwareScanOptions): Promise<{ output: string; error: boolean; timedOut: boolean }> {
    return new Promise((resolveResult) => {
      const child = this.executeFile(this.executable!, ['scan', '--output-format=ndjson', '--print-meta', this.rulesPath!, target], {
        windowsHide: true,
        shell: false,
        timeout: Math.min(Math.max(options.timeoutMs, 100), 10 * 60_000),
        maxBuffer: this.maxOutputBytes,
      }, (error: any, stdout, stderr) => {
        const output = `${stdout || ''}${stderr || ''}`.trim().slice(0, this.maxOutputBytes)
        resolveResult({ output, error: !!error, timedOut: error?.killed === true && !options.signal?.aborted })
      })
      child.once('error', () => {})
      options.signal?.addEventListener('abort', () => child.kill(), { once: true })
    })
  }

  private result(verdict: MalwareScanResult['verdict'], threatName: string, details: string): MalwareScanResult {
    return { verdict, engine: this.id, threatName, details, scannedAtMs: Date.now(), signaturesVersion: this.options.signaturesVersion }
  }
}
