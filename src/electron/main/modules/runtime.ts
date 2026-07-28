import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'

let electronApp: any = null
try {
  const electron = require('electron')
  if (electron && typeof electron === 'object') electronApp = electron.app || null
} catch {
  electronApp = null
}

export function isPackagedRuntime(): boolean {
  return process.env.PS_SYSTEM_BROKER_PACKAGED === '1' || electronApp?.isPackaged === true
}

export function runtimeResourcesPath(): string {
  return process.env.PS_RESOURCES_PATH ||
    (typeof (process as any).resourcesPath === 'string' ? (process as any).resourcesPath : '') ||
    join(dirname(runtimeExecutablePath()), 'resources')
}

export function runtimeExecutablePath(): string {
  return process.env.PS_EXECUTABLE_PATH || electronApp?.getPath?.('exe') || process.execPath
}

export function runtimePath(name: 'userData' | 'temp' | 'exe'): string {
  if (name === 'exe') return runtimeExecutablePath()
  if (name === 'userData' && process.env.PS_USER_DATA_PATH) return process.env.PS_USER_DATA_PATH
  const electronPath = electronApp?.getPath?.(name)
  if (electronPath) return electronPath
  if (name === 'temp') return tmpdir()
  return join(process.env.ProgramData || 'C:\\ProgramData', 'PersonalSafer')
}

export function quitRuntime(exitCode = 0): void {
  if (electronApp?.exit) {
    electronApp.exit(exitCode)
    return
  }
  process.exitCode = exitCode
  setImmediate(() => process.exit(exitCode))
}
