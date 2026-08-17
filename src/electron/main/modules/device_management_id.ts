import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { closeSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeSync } from 'node:fs'
import { dirname, join } from 'node:path'

import { readNetworkAdapterIdentities, type NetworkAdapterIdentity } from './computer_information'

const TENANT_ID = /^[A-Za-z0-9._:-]{1,128}$/u
const DEVICE_ID = /^[A-Za-z0-9_-]{43}$/u
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-5][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u
const VIRTUAL_ADAPTER = /(?:virtual|hyper-v|vmware|vbox|loopback|tunnel|tap|vpn|bluetooth|wan miniport|wsl)/iu

export interface DeviceManagementIdentityInput {
  tenantId: string
  smbiosUuid: string
  adapters: NetworkAdapterIdentity[]
}

export interface DeviceManagementIdStorage {
  read(path: string): string | null
  write(path: string, value: string): void
}

function normalizeSmbiosUuid(value: string): string {
  const normalized = String(value).trim().toLowerCase()
  if (!UUID.test(normalized) || normalized === '00000000-0000-0000-0000-000000000000' ||
      normalized === 'ffffffff-ffff-ffff-ffff-ffffffffffff') {
    throw new Error('DEVICE_MANAGEMENT_SMBIOS_UUID_INVALID')
  }
  return normalized
}

function physicalMacs(adapters: NetworkAdapterIdentity[]): string[] {
  const values = new Set<string>()
  for (const adapter of adapters.slice(0, 256)) {
    if (!adapter || adapter.internal || typeof adapter.name !== 'string' || VIRTUAL_ADAPTER.test(adapter.name)) continue
    const mac = String(adapter.mac).replace(/[^a-fA-F0-9]/gu, '').toLowerCase()
    if (!/^[a-f0-9]{12}$/u.test(mac) || mac === '000000000000' || mac === 'ffffffffffff') continue
    const first = Number.parseInt(mac.slice(0, 2), 16)
    if ((first & 0x01) !== 0 || (first & 0x02) !== 0) continue
    values.add(mac)
  }
  const sorted = [...values].sort()
  if (sorted.length < 1) throw new Error('DEVICE_MANAGEMENT_MAC_REQUIRED')
  return sorted
}

export function deriveDeviceManagementId(input: DeviceManagementIdentityInput): string {
  if (!TENANT_ID.test(input.tenantId)) throw new Error('DEVICE_MANAGEMENT_TENANT_INVALID')
  if (!Array.isArray(input.adapters)) throw new Error('DEVICE_MANAGEMENT_MAC_REQUIRED')
  const payload = [
    'PersonalSafer/device-management-id/v1',
    input.tenantId,
    normalizeSmbiosUuid(input.smbiosUuid),
    physicalMacs(input.adapters).join(','),
  ].join('\0')
  return createHash('sha256').update(payload, 'utf8').digest('base64url')
}

function applySystemAcl(path: string): void {
  const icacls = join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'icacls.exe')
  execFileSync(icacls, [path, '/inheritance:r', '/grant:r', '*S-1-5-18:F', '*S-1-5-32-544:F', '/C', '/Q'],
    { windowsHide: true, stdio: 'ignore', timeout: 10_000 })
}

const defaultStorage: DeviceManagementIdStorage = {
  read(path) {
    try { return readFileSync(path, 'utf8') }
    catch (error: any) {
      if (error?.code === 'ENOENT') return null
      throw new Error('DEVICE_MANAGEMENT_ID_STATE_INVALID')
    }
  },
  write(path, value) {
    mkdirSync(dirname(path), { recursive: true })
    const temporary = `${path}.tmp-${process.pid}-${Date.now()}`
    try {
      const descriptor = openSync(temporary, 'wx', 0o600)
      try { writeSync(descriptor, value, undefined, 'utf8'); fsyncSync(descriptor) }
      finally { closeSync(descriptor) }
      applySystemAcl(temporary)
      renameSync(temporary, path)
    } finally { rmSync(temporary, { force: true }) }
  },
}

export function loadOrCreateDeviceManagementId(path: string, identity: DeviceManagementIdentityInput,
    storage: DeviceManagementIdStorage = defaultStorage): string {
  const serialized = storage.read(path)
  if (serialized !== null) {
    let value: unknown
    try { value = JSON.parse(serialized) } catch { throw new Error('DEVICE_MANAGEMENT_ID_STATE_INVALID') }
    if (!value || typeof value !== 'object' || Array.isArray(value) ||
        Object.keys(value).sort().join(',') !== 'deviceId,version' ||
        (value as { version?: unknown }).version !== 1 ||
        !DEVICE_ID.test(String((value as { deviceId?: unknown }).deviceId))) {
      throw new Error('DEVICE_MANAGEMENT_ID_STATE_INVALID')
    }
    return (value as { deviceId: string }).deviceId
  }
  const deviceId = deriveDeviceManagementId(identity)
  storage.write(path, JSON.stringify({ version: 1, deviceId }))
  return deviceId
}

export function collectDeviceManagementIdentity(tenantId: string): DeviceManagementIdentityInput {
  if (process.platform !== 'win32') throw new Error('DEVICE_MANAGEMENT_PLATFORM_UNSUPPORTED')
  const powershell = join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0',
    'powershell.exe')
  let smbiosUuid = ''
  try {
    smbiosUuid = execFileSync(powershell, ['-NoProfile', '-NonInteractive', '-Command',
      '(Get-CimInstance -ClassName Win32_ComputerSystemProduct).UUID'], {
      encoding: 'utf8', windowsHide: true, timeout: 10_000, stdio: ['ignore', 'pipe', 'ignore'],
    }).trim()
  } catch { throw new Error('DEVICE_MANAGEMENT_SMBIOS_UUID_INVALID') }
  return { tenantId, smbiosUuid, adapters: readNetworkAdapterIdentities() }
}
