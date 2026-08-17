import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { lstatSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join, resolve } from 'node:path'
import type { MalwareEngineAdapter, MalwareEngineHealth, MalwareScanOptions, MalwareScanResult, MalwareSignatureUpdateResult } from './malware_types'

type ExecuteFile = typeof execFile

export interface ClamAvProcessOptions {
  scannerPath: string
  scannerSha256: string
  updaterPath: string
  updaterSha256: string
  signaturesVersion: string
  databasePath: string
  updaterConfigPath: string
  maxFileBytes: number
  maxOutputBytes?: number
}

function verifiedExecutable(path: string, expectedSha256: string, expectedName: string): { path: string | null; hashMismatch: boolean } {
  try {
    const requested = resolve(path)
    const metadata = lstatSync(requested)
    if (!metadata.isFile() || metadata.isSymbolicLink()) return { path: null, hashMismatch: false }
    const resolved = realpathSync(requested)
    if (basename(resolved).toLowerCase() !== expectedName) return { path: null, hashMismatch: false }
    const expected = expectedSha256.toLowerCase()
    if (!/^[a-f0-9]{64}$/.test(expected)) return { path: null, hashMismatch: true }
    const actual = createHash('sha256').update(readFileSync(resolved)).digest('hex')
    return { path: actual === expected ? resolved : null, hashMismatch: actual !== expected }
  } catch {
    return { path: null, hashMismatch: false }
  }
}

function regularFile(path: string): string | null {
  try {
    const requested = resolve(path)
    const metadata = lstatSync(requested)
    return metadata.isFile() && !metadata.isSymbolicLink() ? realpathSync(requested) : null
  } catch { return null }
}

function regularDirectory(path: string): string | null {
  try {
    const requested = resolve(path)
    const metadata = lstatSync(requested)
    return metadata.isDirectory() && !metadata.isSymbolicLink() ? realpathSync(requested) : null
  } catch { return null }
}

export class ClamAvProcessMalwareEngine implements MalwareEngineAdapter {
  readonly id = 'clamav'
  private readonly scanner: string | null
  private readonly updater: string | null
  private readonly scannerHashMismatch: boolean
  private readonly databasePath: string | null
  private readonly updaterConfigPath: string | null
  private readonly maxFileBytes: number
  private readonly maxOutputBytes: number

  constructor(private readonly options: ClamAvProcessOptions, private readonly executeFile: ExecuteFile = execFile) {
    const scanner = verifiedExecutable(options.scannerPath, options.scannerSha256, 'clamscan.exe')
    const updater = verifiedExecutable(options.updaterPath, options.updaterSha256, 'freshclam.exe')
    this.scanner = scanner.path
    this.updater = updater.path
    this.scannerHashMismatch = scanner.hashMismatch
    this.databasePath = regularDirectory(options.databasePath)
    this.updaterConfigPath = regularFile(options.updaterConfigPath)
    this.maxFileBytes = Math.min(Math.max(Math.trunc(options.maxFileBytes), 1), 1024 * 1024 * 1024)
    this.maxOutputBytes = Math.min(Math.max(Math.trunc(options.maxOutputBytes || 256 * 1024), 4096), 4 * 1024 * 1024)
  }

  health(): MalwareEngineHealth {
    const databaseAvailable = this.databasePath !== null && this.hasSignatureDatabase(this.databasePath)
    return {
      available: !!this.scanner && databaseAvailable,
      provider: this.id,
      version: '',
      signaturesVersion: this.scanner && databaseAvailable ? this.options.signaturesVersion : '',
      details: !this.scanner
        ? this.scannerHashMismatch ? 'MALWARE_CLAMAV_SCANNER_HASH_MISMATCH' : 'MALWARE_CLAMAV_UNAVAILABLE'
        : databaseAvailable ? '' : 'MALWARE_CLAMAV_DATABASE_UNAVAILABLE',
    }
  }

  async scanFile(path: string, options: MalwareScanOptions): Promise<MalwareScanResult> {
    const health = this.health()
    if (!health.available || !this.scanner) return this.result('unsupported', '', health.details || 'MALWARE_CLAMAV_UNAVAILABLE')
    const target = regularFile(path)
    if (!target) return this.result('error', '', 'MALWARE_CLAMAV_TARGET_INVALID')
    if (statSync(target).size > this.maxFileBytes) return this.result('unsupported', '', 'MALWARE_CLAMAV_FILE_SIZE_LIMIT')
    const database = this.databasePath ? [`--database=${this.databasePath}`] : []
    const run = await this.execute(this.scanner, ['--no-summary', '--stdout', ...database, target], options.timeoutMs, options.signal)
    if (run.timedOut) return this.result('timeout', '', 'MALWARE_CLAMAV_TIMEOUT')
    if (run.exitCode === 0) return this.result('clean', '', run.output)
    if (run.exitCode === 1) {
      const threat = /:\s+([^\r\n]+?)\s+FOUND(?:\r?$)/mi.exec(run.output)?.[1]?.trim().slice(0, 256) || 'ClamAV detection'
      return this.result('malicious', threat, run.output)
    }
    return this.result('error', '', run.output || 'MALWARE_CLAMAV_EXECUTION_FAILED')
  }

  async scanBuffer(buffer: Buffer, contentName: string, options: MalwareScanOptions): Promise<MalwareScanResult> {
    if (buffer.length > this.maxFileBytes) return this.result('unsupported', '', 'MALWARE_CLAMAV_FILE_SIZE_LIMIT')
    const directory = mkdtempSync(join(tmpdir(), 'personalsafer-clamav-'))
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
    if (!this.updater) return { success: false, version: this.options.signaturesVersion, details: 'MALWARE_CLAMAV_UPDATER_UNAVAILABLE' }
    const args = ['--stdout']
    if (this.databasePath) args.push(`--datadir=${this.databasePath}`)
    if (this.updaterConfigPath) args.push(`--config-file=${this.updaterConfigPath}`)
    const run = await this.execute(this.updater, args, 10 * 60_000)
    return { success: run.exitCode === 0, version: this.options.signaturesVersion, details: run.output }
  }

  async shutdown(): Promise<void> {}

  private hasSignatureDatabase(path: string): boolean {
    try {
      return readdirSync(path, { withFileTypes: true }).some((entry) =>
        entry.isFile() && /\.(?:cvd|cld)$/i.test(entry.name) && statSync(join(path, entry.name)).size > 0)
    } catch {
      return false
    }
  }

  private execute(executable: string, args: string[], timeoutMs: number, signal?: AbortSignal): Promise<{ exitCode: number; output: string; timedOut: boolean }> {
    return new Promise((resolveResult) => {
      const child = this.executeFile(executable, args, {
        windowsHide: true,
        shell: false,
        timeout: Math.min(Math.max(timeoutMs, 100), 10 * 60_000),
        maxBuffer: this.maxOutputBytes,
      }, (error: any, stdout, stderr) => {
        resolveResult({
          exitCode: Number.isInteger(error?.code) ? Number(error.code) : error ? -1 : 0,
          output: `${stdout || ''}${stderr || ''}`.trim().slice(0, this.maxOutputBytes),
          timedOut: error?.killed === true && !signal?.aborted,
        })
      })
      child.once('error', () => {})
      signal?.addEventListener('abort', () => child.kill(), { once: true })
    })
  }

  private result(verdict: MalwareScanResult['verdict'], threatName: string, details: string): MalwareScanResult {
    return { verdict, engine: this.id, threatName, details, scannedAtMs: Date.now(), signaturesVersion: this.options.signaturesVersion }
  }
}
