import { hkdfSync } from 'node:crypto'

const TENANT_IDENTIFIER = /^[A-Za-z0-9._:-]{1,128}$/u
const UNINSTALL_CODE_KEY_INFO = Buffer.from('personalsafer:uninstall-code-hmac-key:v1', 'utf8')

export function deriveUninstallCodeHmacKey(masterKey: Buffer, tenantId: string): Buffer {
  if (!Buffer.isBuffer(masterKey) || masterKey.length !== 32) throw new Error('UNINSTALL_CODE_MASTER_KEY_INVALID')
  if (typeof tenantId !== 'string' || !TENANT_IDENTIFIER.test(tenantId)) throw new Error('UNINSTALL_TENANT_ID_INVALID')
  const salt = Buffer.from(`personalsafer:tenant:${tenantId}`, 'utf8')
  return Buffer.from(hkdfSync('sha256', masterKey, salt, UNINSTALL_CODE_KEY_INFO, 32))
}
