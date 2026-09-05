import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import { mkdtemp, readFile, stat } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

import { canonicalJson } from '../src/policy/canonical_json.ts'

import {
  MAX_OFFLINE_RECOVERY_TTL_MS,
  parseOfflineRecoveryToken,
  verifyOfflineRecoveryToken,
} from '../src/uninstall/offline_recovery.ts'
import { createOfflineRecoveryToken } from '../offline-tool-src/offline_recovery_signer.ts'
import {
  loadEncryptedOfflinePrivateKey,
  loadEncryptedOfflinePrivateKeyFile,
  editPassphraseBytes,
  parseOfflineRecoveryCliArguments,
  requireSecureTerminal,
  writePrivateFileAtomic,
} from '../offline-tool-src/create_offline_uninstall_token.ts'

const ISSUED_AT = '2026-08-12T00:00:00.000Z'
const EXPIRES_AT = '2026-08-13T00:00:00.000Z'

function fixture() {
  const keys = generateKeyPairSync('ed25519')
  const token = createOfflineRecoveryToken({
    tenantId: 'tenant-1',
    deviceId: 'device-1',
    installationId: 'install-1',
    reason: 'Retire lost endpoint',
    issuedAt: ISSUED_AT,
    expiresAt: EXPIRES_AT,
    nonce: 'bm9uY2UtMTIzNDU2Nzg5MDEyMzQ1Ng',
    keyId: 'offline-uninstall-key-1',
    privateKey: keys.privateKey,
  })
  return { ...keys, token }
}

test('creates a canonical version 1 offline uninstall token with a bounded payload', () => {
  const { token, publicKey } = fixture()
  const parsed = parseOfflineRecoveryToken(token)

  assert.equal(token, canonicalJson(JSON.parse(token)))
  assert.deepEqual(parsed, {
    version: 1,
    tenantId: 'tenant-1',
    deviceId: 'device-1',
    installationId: 'install-1',
    scope: 'product_uninstall',
    issuedAt: ISSUED_AT,
    expiresAt: EXPIRES_AT,
    nonce: 'bm9uY2UtMTIzNDU2Nzg5MDEyMzQ1Ng',
    reasonDigest: 'AMsiuOF2UvS8d7ybo_1f7aj1y5rUNYVATiDLAMq5mQI',
    signature: {
      algorithm: 'ed25519',
      keyId: 'offline-uninstall-key-1',
      value: parsed.signature.value,
    },
  })
  assert.match(parsed.signature.value, /^[A-Za-z0-9_-]{86}$/u)
  assert.equal(verifyOfflineRecoveryToken(token, publicKey, new Date('2026-08-12T12:00:00.000Z')), true)
})

test('cryptographically rejects a changed signed field', () => {
  const { token, publicKey } = fixture()
  const changed = JSON.parse(token) as Record<string, unknown>
  changed.deviceId = 'device-2'
  assert.equal(verifyOfflineRecoveryToken(JSON.stringify(changed), publicKey), false)
})

test('verification rejects tokens outside their signed time window', () => {
  const { token, publicKey } = fixture()
  assert.equal(verifyOfflineRecoveryToken(token, publicKey, new Date('2026-08-11T23:59:59.999Z')), false)
  assert.equal(verifyOfflineRecoveryToken(token, publicKey, new Date('2026-08-12T12:00:00.000Z')), true)
  assert.equal(verifyOfflineRecoveryToken(token, publicKey, new Date(EXPIRES_AT)), false)
})

test('strictly rejects non-canonical, extra, malformed, and overlong token data', () => {
  const { token } = fixture()
  const parsed = JSON.parse(token) as Record<string, unknown>
  assert.throws(() => parseOfflineRecoveryToken(` ${token}`), /OFFLINE_RECOVERY_TOKEN_NON_CANONICAL/)
  assert.throws(() => parseOfflineRecoveryToken(JSON.stringify({ ...parsed, extra: true })),
    /OFFLINE_RECOVERY_TOKEN_INVALID/)
  assert.throws(() => parseOfflineRecoveryToken(JSON.stringify({ ...parsed, scope: 'product_repair' })),
    /OFFLINE_RECOVERY_TOKEN_INVALID/)
  assert.throws(() => parseOfflineRecoveryToken('x'.repeat(16_385)), /OFFLINE_RECOVERY_TOKEN_TOO_LARGE/)
})

test('enforces an exact positive lifetime no longer than 24 hours', () => {
  const keys = generateKeyPairSync('ed25519')
  const base = {
    tenantId: 'tenant-1', deviceId: 'device-1', installationId: 'install-1', reason: 'retire',
    issuedAt: ISSUED_AT,
    nonce: 'bm9uY2UtMTIzNDU2Nzg5MDEyMzQ1Ng', keyId: 'offline-key-1', privateKey: keys.privateKey,
  }
  assert.equal(MAX_OFFLINE_RECOVERY_TTL_MS, 24 * 60 * 60_000)
  assert.throws(() => createOfflineRecoveryToken({ ...base, expiresAt: ISSUED_AT }),
    /OFFLINE_RECOVERY_TTL_INVALID/)
  assert.throws(() => createOfflineRecoveryToken({ ...base,
    expiresAt: new Date(Date.parse(ISSUED_AT) + MAX_OFFLINE_RECOVERY_TTL_MS + 1).toISOString() }),
  /OFFLINE_RECOVERY_TTL_INVALID/)
})

test('CLI rejects secret arguments, requires a real terminal, and wipes the passphrase buffer', () => {
  assert.throws(() => parseOfflineRecoveryCliArguments(['--passphrase', 'secret']),
    /OFFLINE_RECOVERY_SECRET_ARGUMENT_FORBIDDEN/)
  assert.throws(() => requireSecureTerminal({ inputIsTTY: false, outputIsTTY: true }),
    /OFFLINE_RECOVERY_TTY_REQUIRED/)

  const keys = generateKeyPairSync('ed25519')
  const encryptedPem = keys.privateKey.export({
    type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'correct horse battery staple',
  }).toString()
  const passphrase = Buffer.from('correct horse battery staple')
  const loaded = loadEncryptedOfflinePrivateKey(encryptedPem, passphrase)
  assert.equal(loaded.asymmetricKeyType, 'ed25519')
  assert.deepEqual([...passphrase], Array.from({ length: passphrase.length }, () => 0))
  assert.throws(() => loadEncryptedOfflinePrivateKey(
    keys.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(), Buffer.from('unused')),
  /OFFLINE_RECOVERY_KEY_NOT_ENCRYPTED/)
})

test('CLI wipes the passphrase even when the encrypted key file cannot be read', async () => {
  const passphrase = Buffer.from('must disappear')
  await assert.rejects(loadEncryptedOfflinePrivateKeyFile('missing-offline-key.pem', passphrase), /ENOENT/u)
  assert.deepEqual([...passphrase], Array.from({ length: passphrase.length }, () => 0))
})

test('CLI accepts a UTF-8 passphrase and backspace removes one code point', () => {
  const keys = generateKeyPairSync('ed25519')
  const text = '密钥口令'
  const encryptedPem = keys.privateKey.export({
    type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: text,
  }).toString()
  const passphrase = Buffer.from(text)
  assert.equal(loadEncryptedOfflinePrivateKey(encryptedPem, passphrase).asymmetricKeyType, 'ed25519')

  const bytes: number[] = []
  assert.deepEqual(editPassphraseBytes(bytes, Buffer.from('密钥错')), { done: false, cancelled: false })
  assert.deepEqual(editPassphraseBytes(bytes, Buffer.from([127])), { done: false, cancelled: false })
  assert.deepEqual(editPassphraseBytes(bytes, Buffer.from('口令\r')), { done: true, cancelled: false })
  assert.equal(Buffer.from(bytes).toString('utf8'), text)
})

test('Windows output applies a numeric-SID DACL before publication and fails closed', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'psua-acl-test-'))
  const output = join(directory, 'authorization.psua')
  const calls: Array<{ file: string; args: string[] }> = []
  const execute = async (file: string, args: string[]) => {
    calls.push({ file, args })
    if (file.endsWith('\\System32\\whoami.exe')) {
      return { stdout: '"DESKTOP\\admin","S-1-5-21-1-2-3-1001"\r\n' }
    }
    return { stdout: '' }
  }
  await writePrivateFileAtomic(output, 'token', {
    platform: 'win32', arch: 'x64', systemRoot: 'C:\\Windows', execute,
  })
  assert.equal(await readFile(output, 'utf8'), 'token')
  assert.deepEqual(calls[0], { file: 'C:\\Windows\\System32\\whoami.exe', args: ['/user', '/fo', 'csv', '/nh'] })
  assert.equal(calls[1]?.file, 'C:\\Windows\\System32\\icacls.exe')
  assert.deepEqual(calls[1]?.args.slice(1), ['/inheritance:r', '/grant:r',
    '*S-1-5-21-1-2-3-1001:(F)', '*S-1-5-18:(F)', '*S-1-5-32-544:(F)'])

  const rejected = join(directory, 'rejected.psua')
  await assert.rejects(writePrivateFileAtomic(rejected, 'token', {
    platform: 'win32', arch: 'x64', systemRoot: 'C:\\Windows',
    execute: async () => { throw new Error('ACL_FAILED') },
  }), /ACL_FAILED/u)
  await assert.rejects(readFile(rejected), /ENOENT/u)
})

test('Windows output rejects missing or suspicious SystemRoot values without publishing', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'psua-root-test-'))
  for (const [index, systemRoot] of [undefined, 'Windows', 'C:\\Windows\\..\\Temp'].entries()) {
    const output = join(directory, `rejected-${index}.psua`)
    await assert.rejects(writePrivateFileAtomic(output, 'token', {
      platform: 'win32', arch: 'x64', systemRoot,
      execute: async () => { throw new Error('EXECUTION_MUST_NOT_RUN') },
    }), /OFFLINE_RECOVERY_WINDOWS_SYSTEM_ROOT_INVALID/u)
    await assert.rejects(readFile(output), /ENOENT/u)
  }
})

test('publishes a complete private output atomically and refuses overwrite', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'psua-test-'))
  const output = join(directory, 'authorization.psua')
  await writePrivateFileAtomic(output, '{"token":true}')
  assert.equal(await readFile(output, 'utf8'), '{"token":true}')
  if (process.platform !== 'win32') assert.equal((await stat(output)).mode & 0o777, 0o600)
  await assert.rejects(writePrivateFileAtomic(output, 'replacement'), /OFFLINE_RECOVERY_OUTPUT_EXISTS/)
  assert.equal(await readFile(output, 'utf8'), '{"token":true}')
})
