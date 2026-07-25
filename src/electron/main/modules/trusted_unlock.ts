import { constants, sign } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

function maintenanceKeyPath(): string {
  return join(
    process.env.ProgramData || 'C:\\ProgramData',
    'PersonalSafer',
    'keys',
    'maintenance-private.pem',
  )
}

export function trustedUnlock(kernel: any, ttlSeconds = 120): void {
  const keyPath = maintenanceKeyPath()
  if (!existsSync(keyPath)) {
    if (process.env.USERNAME?.toUpperCase() !== 'SYSTEM' ||
        !kernel?.setProtectionMaintenanceMode?.(true)) {
      throw new Error('TRUSTED_UNLOCK_KEY_UNAVAILABLE')
    }
    return
  }
  const challenge = kernel?.getProtectionChallenge?.(ttlSeconds)
  if (!challenge?.ticket || !Buffer.isBuffer(challenge.ticket)) {
    throw new Error('PROTECTION_CHALLENGE_UNAVAILABLE')
  }
  const signature = sign('RSA-SHA256', challenge.ticket, {
    key: readFileSync(keyPath),
    padding: constants.RSA_PKCS1_PADDING,
  })
  if (!kernel.unlockProtection(challenge.ticket, signature)) {
    throw new Error('TRUSTED_UNLOCK_REJECTED')
  }
}

export function getTrustedUnlockInfo(): { provisioned: boolean; path: string; systemIdentityFallback: boolean } {
  const path = maintenanceKeyPath()
  return {
    provisioned: existsSync(path),
    path,
    systemIdentityFallback: process.env.USERNAME?.toUpperCase() === 'SYSTEM',
  }
}
