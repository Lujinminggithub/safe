import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process'

const LIMIT = 1024 * 1024
const FINGERPRINT = /^[a-fA-F0-9]{64}$/u

export interface AuthenticodeRunResult {
  code: number | null
  signal?: NodeJS.Signals | null
  stdout: string
  stderr: string
  timedOut: boolean
  overflow: boolean
}

export type AuthenticodeRunner = (executable: string, args: readonly string[]) => Promise<AuthenticodeRunResult>
export interface SpawnRunnerOptions {
  spawn?: (executable: string, args: readonly string[], options: {
    shell: false; windowsHide: true; env: NodeJS.ProcessEnv; stdio: ['ignore', 'pipe', 'pipe']
  }) => ChildProcessWithoutNullStreams
  timeoutMs?: number
  killGraceMs?: number
}

export interface AuthenticodeVerifier { verify(path: string): Promise<string> }

export function validateAuthenticodeOutput(output: string): void {
  const verified = [...output.matchAll(/^\s*Number of verified signatures:\s*(\d+)\s*$/gimu)]
  if (verified.length !== 1 || verified[0]?.[1] !== '1') throw new Error('AUTHENTICODE_SIGNER_COUNT_INVALID')
  const leafMatches = output.match(/^\s*Leaf hash match:\s*ok\s*$/gimu) ?? []
  if (leafMatches.length !== 1) throw new Error('AUTHENTICODE_LEAF_HASH_MISMATCH')
  const nested = [...output.matchAll(/^\s*Nested signatures:\s*(\d+)\s*$/gimu)]
  if (nested.some((match) => match[1] !== '0')) throw new Error('AUTHENTICODE_NESTED_SIGNATURE_INVALID')
}

export function spawnAuthenticodeRunner(executable: string, args: readonly string[],
    options: SpawnRunnerOptions = {}): Promise<AuthenticodeRunResult> {
  return new Promise((resolve, reject) => {
    const child = (options.spawn ?? spawn)(executable, [...args], {
      shell: false,
      windowsHide: true,
      env: { ...process.env, LC_ALL: 'C', LANG: 'C' },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    const stdout: Buffer[] = []; const stderr: Buffer[] = []
    let stdoutBytes = 0; let stderrBytes = 0; let retainedBytes = 0
    let timedOut = false; let overflow = false; let settled = false; let graceTimer: NodeJS.Timeout | undefined
    const cleanup = () => {
      clearTimeout(timer); if (graceTimer) clearTimeout(graceTimer)
      child.stdout.removeAllListeners(); child.stderr.removeAllListeners()
      child.removeListener('error', onError); child.removeListener('close', finish)
    }
    const finish = (code: number | null, signal: NodeJS.Signals | null = null) => {
      if (settled) return
      settled = true; cleanup()
      resolve({ code, signal, stdout: Buffer.concat(stdout).toString('utf8'),
        stderr: Buffer.concat(stderr).toString('utf8'), timedOut, overflow })
    }
    const capture = (target: Buffer[], chunk: Buffer, stream: 'stdout' | 'stderr') => {
      if (settled) return
      const streamBefore = stream === 'stdout' ? stdoutBytes : stderrBytes
      const retained = chunk.subarray(0, Math.max(0, Math.min(LIMIT - retainedBytes, LIMIT - streamBefore)))
      if (retained.length > 0) { target.push(retained); retainedBytes += retained.length }
      if (stream === 'stdout') stdoutBytes += chunk.length; else stderrBytes += chunk.length
      const streamBytes = stream === 'stdout' ? stdoutBytes : stderrBytes
      if (streamBytes > LIMIT || stdoutBytes + stderrBytes > LIMIT) { overflow = true; terminate() }
    }
    const terminate = () => {
      if (graceTimer || settled) return
      child.stdout.destroy(); child.stderr.destroy(); child.kill('SIGKILL')
      graceTimer = setTimeout(() => finish(null), options.killGraceMs ?? 2_000); graceTimer.unref()
    }
    const onError = (error: Error) => { if (!settled) { settled = true; cleanup(); reject(error) } }
    child.stdout.on('data', (chunk: Buffer) => capture(stdout, chunk, 'stdout'))
    child.stderr.on('data', (chunk: Buffer) => capture(stderr, chunk, 'stderr'))
    child.once('error', onError)
    child.once('close', finish)
    const timer = setTimeout(() => { timedOut = true; terminate() }, options.timeoutMs ?? 60_000)
    timer.unref()
  })
}

export class OsslsigncodeVerifier implements AuthenticodeVerifier {
  private readonly expectedFingerprint: string
  private readonly executable: string
  private readonly runner: AuthenticodeRunner
  constructor(executable: string, expectedFingerprint: string, runner: AuthenticodeRunner = spawnAuthenticodeRunner) {
    if (!executable || /[\u0000-\u001f\u007f]/u.test(executable)) throw new Error('AUTHENTICODE_TOOL_INVALID')
    if (!FINGERPRINT.test(expectedFingerprint)) throw new Error('AUTHENTICODE_FINGERPRINT_INVALID')
    this.executable = executable
    this.runner = runner
    this.expectedFingerprint = expectedFingerprint.toLowerCase()
  }

  async verify(path: string): Promise<string> {
    const result = await this.runner(this.executable,
      ['verify', '-require-leaf-hash', `sha256:${this.expectedFingerprint}`, '-in', path])
    if (result.timedOut) throw new Error('AUTHENTICODE_TIMEOUT')
    if (result.overflow) throw new Error('AUTHENTICODE_OUTPUT_LIMIT')
    if (result.code !== 0) throw new Error('AUTHENTICODE_VERIFY_FAILED')
    validateAuthenticodeOutput(`${result.stdout}\n${result.stderr}`)
    return this.expectedFingerprint
  }
}
