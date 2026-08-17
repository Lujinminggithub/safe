import { execFile as nodeExecFile } from 'node:child_process'
import type { EdrLocalSensorSnapshot } from './edr_local_sensors'

const WORKER_TIMEOUT_MS = 45_000
const WORKER_MAX_BUFFER_BYTES = 8 * 1024 * 1024
const WORKER_MAX_STDERR_BYTES = 256 * 1024

interface WorkerError extends Error {
  code?: string | number | null
  killed?: boolean
  signal?: string | null
}

interface WorkerOptions {
  windowsHide: boolean
  shell: false
  timeout: number
  maxBuffer: number
  encoding: 'utf8'
  env: NodeJS.ProcessEnv
}

type ExecFileLike = (
  file: string,
  args: string[],
  options: WorkerOptions,
  callback: (error: WorkerError | null, stdout: string, stderr: string) => void,
) => unknown

export interface EdrLocalSensorProcessOptions {
  executablePath: string
  brokerEntryPath: string
  execFile?: ExecFileLike
  onDiagnostic?: (message: string) => void
}

function validSection(value: any): boolean {
  return value && typeof value === 'object' &&
    ['active', 'degraded', 'unsupported'].includes(value.state) &&
    typeof value.details === 'string' && Array.isArray(value.items)
}

function parseSnapshot(stdout: string): EdrLocalSensorSnapshot {
  let value: any
  try {
    value = JSON.parse(stdout)
  } catch {
    throw new Error('EDR_LOCAL_SENSOR_WORKER_INVALID_JSON')
  }
  if (!value || typeof value !== 'object' ||
      !validSection(value.tasks) || !validSection(value.wmi) ||
      !validSection(value.accounts) || !validSection(value.persistence)) {
    throw new Error('EDR_LOCAL_SENSOR_WORKER_INVALID_SNAPSHOT')
  }
  return value as EdrLocalSensorSnapshot
}

function workerFailure(error: WorkerError, stderr: string): Error {
  if (error.killed || error.signal) return new Error('EDR_LOCAL_SENSOR_WORKER_TIMEOUT')
  if (error.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER') {
    return new Error('EDR_LOCAL_SENSOR_WORKER_OUTPUT_LIMIT')
  }
  const detail = stderr.trim().slice(0, 1024).replace(/[\r\n]+/g, ' ')
  return new Error(`EDR_LOCAL_SENSOR_WORKER_EXIT:${error.code ?? 'unknown'}${detail ? `:${detail}` : ''}`)
}

export class EdrLocalSensorProcess {
  private inFlight: Promise<EdrLocalSensorSnapshot> | null = null
  private readonly execFile: ExecFileLike

  constructor(private readonly options: EdrLocalSensorProcessOptions) {
    this.execFile = options.execFile || (nodeExecFile as unknown as ExecFileLike)
  }

  capture(includeRecoveryBlobs: boolean): Promise<EdrLocalSensorSnapshot> {
    if (this.inFlight) return this.inFlight
    const startedAt = Date.now()
    this.inFlight = new Promise<EdrLocalSensorSnapshot>((resolve, reject) => {
      const args = [
        this.options.brokerEntryPath,
        '--edr-local-snapshot-worker',
        includeRecoveryBlobs ? '1' : '0',
      ]
      const child: any = this.execFile(this.options.executablePath, args, {
        windowsHide: true,
        shell: false,
        timeout: WORKER_TIMEOUT_MS,
        maxBuffer: WORKER_MAX_BUFFER_BYTES,
        encoding: 'utf8',
        env: { ...process.env, ELECTRON_RUN_AS_NODE: '1' },
      }, (error, stdout, stderr) => {
        if (Buffer.byteLength(stderr, 'utf8') > WORKER_MAX_STDERR_BYTES) {
          reject(new Error('EDR_LOCAL_SENSOR_WORKER_OUTPUT_LIMIT'))
          return
        }
        if (error) {
          reject(workerFailure(error, stderr))
          return
        }
        try {
          const snapshot = parseSnapshot(stdout.trim())
          this.options.onDiagnostic?.(
            `local sensor worker completed pid=${child?.pid || 0} durationMs=${Date.now() - startedAt} stdoutBytes=${Buffer.byteLength(stdout, 'utf8')}`,
          )
          resolve(snapshot)
        } catch (parseError) {
          reject(parseError)
        }
      })
      this.options.onDiagnostic?.(`local sensor worker started pid=${child?.pid || 0}`)
    }).finally(() => {
      this.inFlight = null
    })
    return this.inFlight
  }
}
