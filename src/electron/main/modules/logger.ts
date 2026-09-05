import { closeSync, mkdirSync, openSync } from 'node:fs'
import { join } from 'node:path'
import { appendBoundedFile, enforceDirectoryBudget } from './bounded_storage'
import { isPackagedRuntime, runtimePath } from './runtime'

const MAX_LOG_FILE_BYTES = 16 * 1024 * 1024
const MAX_LOG_ARCHIVES = 3
const MAX_LOG_DIRECTORY_BYTES = 128 * 1024 * 1024

let loggingReady = false
let activeLogDir = ''
let writesSinceRetention = 0

function candidateDirs(): string[] {
  const dirs: string[] = []
  try {
    if (isPackagedRuntime()) dirs.push(join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer', 'log'))
  } catch {}
  try { dirs.push(join(runtimePath('userData'), 'log')) } catch {}
  try { dirs.push(join(runtimePath('temp'), 'PersonalSafer', 'log')) } catch {}
  return dirs
}

export function getLogDir(): string {
  return activeLogDir
}

function pad(value: number): string {
  return value < 10 ? `0${value}` : String(value)
}

function timestamp(): string {
  const value = new Date()
  return `${value.getFullYear()}-${pad(value.getMonth() + 1)}-${pad(value.getDate())} ` +
    `${pad(value.getHours())}:${pad(value.getMinutes())}:${pad(value.getSeconds())}`
}

function dateStamp(): string {
  const value = new Date()
  return `${value.getFullYear()}-${pad(value.getMonth() + 1)}-${pad(value.getDate())}`
}

function writeLine(level: string, args: any[]): void {
  if (!loggingReady) return
  const text = args.map((value) => {
    if (typeof value === 'string') return value
    try { return JSON.stringify(value) } catch { return String(value) }
  }).join(' ')
  try {
    appendBoundedFile(join(activeLogDir, `personalsafer-${dateStamp()}.log`),
      `[${timestamp()}] [${level}] ${text}\n`, {
        maxFileBytes: MAX_LOG_FILE_BYTES,
        maxArchives: MAX_LOG_ARCHIVES,
      })
    writesSinceRetention++
    if (writesSinceRetention >= 1024) {
      enforceDirectoryBudget(activeLogDir, /^personalsafer-.*\.log(?:\.\d+)?$/, MAX_LOG_DIRECTORY_BYTES)
      writesSinceRetention = 0
    }
  } catch {}
}

export function initLogger(): void {
  const originalLog = console.log.bind(console)
  const originalWarn = console.warn.bind(console)
  const originalError = console.error.bind(console)
  let lastError: any = null

  for (const directory of candidateDirs()) {
    try {
      mkdirSync(directory, { recursive: true })
      const file = join(directory, `personalsafer-${dateStamp()}.log`)
      const handle = openSync(file, 'a')
      closeSync(handle)
      activeLogDir = directory
      enforceDirectoryBudget(directory, /^personalsafer-.*\.log(?:\.\d+)?$/, MAX_LOG_DIRECTORY_BYTES)
      loggingReady = true
      break
    } catch (error) {
      lastError = error
      loggingReady = false
    }
  }

  console.log = (...args: any[]) => { writeLine('INFO', args); originalLog(...args) }
  console.warn = (...args: any[]) => { writeLine('WARN', args); originalWarn(...args) }
  console.error = (...args: any[]) => { writeLine('ERROR', args); originalError(...args) }

  if (loggingReady) console.log(`[Logger] log directory: ${activeLogDir}`)
  else originalWarn('[Logger] unable to create log file:', lastError?.message || lastError)
}
