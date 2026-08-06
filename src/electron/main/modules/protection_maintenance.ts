import { app } from 'electron'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { getAddon, isAddonLoaded } from './native_loader'
import { requestBroker } from './broker_client'
import { trustedUnlock } from './trusted_unlock'

export interface ProtectionMaintenanceArgs {
  enabled: boolean
  action: 'status' | 'unlock' | 'relock'
  outDir: string
}

function values(name: string): string[] {
  const prefix = `--${name}=`
  return process.argv.filter((arg) => arg.startsWith(prefix)).map((arg) => arg.slice(prefix.length))
}

function value(name: string, fallback = ''): string {
  return values(name)[0] || fallback
}

export function parseProtectionMaintenanceArgs(): ProtectionMaintenanceArgs {
  const rawAction = value('ps-maintenance-action')
  const allowed = ['status', 'unlock', 'relock']
  const action = (allowed.includes(rawAction) ? rawAction : 'status') as ProtectionMaintenanceArgs['action']
  const outDir = value(
    'ps-maintenance-out',
    join(app.getPath('temp'), `PersonalSafer-maintenance-${Date.now()}`),
  )

  return {
    enabled: process.argv.some((arg) => arg.startsWith('--ps-maintenance-action=')),
    action,
    outDir: resolve(outDir),
  }
}

function writeResult(outDir: string, name: string, value: unknown): void {
  mkdirSync(outDir, { recursive: true })
  writeFileSync(join(outDir, name), JSON.stringify(value, null, 2), 'utf8')
}

export async function runProtectionMaintenance(args: ProtectionMaintenanceArgs): Promise<number> {
  const summary: Record<string, unknown> = {
    action: args.action,
    timestamp: new Date().toISOString(),
  }

  try {
    if (app.isPackaged) {
      const method = args.action === 'status'
        ? 'protection.status'
        : args.action === 'unlock'
          ? 'protection.unlock'
          : 'protection.relock'
      try {
        summary.state = await requestBroker(method, { ttlSeconds: 120 }, 3_000)
        summary.success = true
        summary.transport = 'broker'
        writeResult(args.outDir, 'protection-maintenance-summary.json', summary)
        return 0
      } catch (error: any) {
        summary.brokerError = error?.message || String(error)
      }
    }
    const addon = getAddon()
    if (!addon || !isAddonLoaded()) throw new Error('native addon not loaded')
    if (!addon.dlp.driver_loader.isLoaded()) {
      summary.success = true
      summary.transport = 'direct'
      summary.state = { loaded: false }
      writeResult(args.outDir, 'protection-maintenance-summary.json', summary)
      return 0
    }
    if (!addon.dlp.kernel_comm.connect()) throw new Error('kernel device connection failed')

    const kernel = addon.dlp.kernel_comm
    try {
      if (args.action === 'unlock') {
        if (!kernel.setProtectionMaintenanceMode(true)) trustedUnlock(kernel, {
          ttlSeconds: 120,
          operation: 'product_uninstall',
          target: 'PersonalSafer',
          policyGeneration: Number(addon.dlp.policy_manager.getPolicy?.()?.policyGeneration) || 1,
        })
      } else if (args.action === 'relock' && !kernel.relockProtection()) {
        throw new Error('relock protection control failed')
      }
      summary.success = true
      summary.transport = 'direct'
      summary.state = kernel.getProtectionState()
    } finally {
      kernel.disconnect()
    }
  } catch (error: any) {
    summary.success = false
    summary.error = error?.stack || error?.message || String(error)
  }

  writeResult(args.outDir, 'protection-maintenance-summary.json', summary)
  return summary.success ? 0 : 1
}
