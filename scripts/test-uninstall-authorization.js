const assert = require('node:assert/strict')
const { generateKeyPairSync, randomBytes, sign } = require('node:crypto')
const { mkdtempSync, rmSync, writeFileSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const output = join(electronRoot, '.uninstall-authorization-test-build')
const sources = ['uninstall_authorization.ts', 'uninstall_replay_store.ts']
  .map((name) => join(electronRoot, 'main', 'modules', name))
const typescriptCompiler = join(root, 'src', 'electron', 'node_modules', '.pnpm',
  'typescript@5.9.3', 'node_modules', 'typescript', 'bin', 'tsc')
const typeRoots = join(root, 'src', 'electron', 'node_modules', '.pnpm', '@types+node@20.19.43',
  'node_modules', '@types')

rmSync(output, { recursive: true, force: true })
const compile = spawnSync(process.execPath, [typescriptCompiler,
  '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node', '--strict', '--skipLibCheck',
  '--types', 'node', '--typeRoots', typeRoots, '--rootDir', electronRoot, '--outDir', output, ...sources],
{ cwd: electronRoot, encoding: 'utf8' })
if (compile.status !== 0) throw new Error(`${compile.stdout}${compile.stderr}`)

function canonical(value) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value)
  if (typeof value === 'number' && Number.isFinite(value)) return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`
}

function signOnline(privateKey, keyId, fields) {
  const ticket = { ...fields, signature: { algorithm: 'ed25519', keyId, value: '' } }
  const unsigned = structuredClone(ticket)
  delete unsigned.signature.value
  ticket.signature.value = sign(null, Buffer.from(canonical(unsigned)), privateKey).toString('base64')
  return ticket
}

function signOffline(privateKey, keyId, fields) {
  const token = { ...fields, signature: { algorithm: 'ed25519', keyId, value: '' } }
  const unsigned = { ...token, signature: { algorithm: 'ed25519', keyId } }
  token.signature.value = sign(null, Buffer.from(canonical(unsigned)), privateKey).toString('base64url')
  return canonical(token)
}

const directory = mkdtempSync(join(tmpdir(), 'personalsafer-uninstall-authorization-'))
try {
  const resolveModule = createCompiledModuleResolver(output, electronRoot)
  const { UninstallAuthorizationVerifier, loadTrustedOfflineUninstallKeys, redeemOnlineWithPreflight } =
    require(resolveModule('main/modules/uninstall_authorization.ts'))
  const { UninstallReplayStore } = require(resolveModule('main/modules/uninstall_replay_store.ts'))
  const online = generateKeyPairSync('ed25519')
  const offline = generateKeyPairSync('ed25519')
  const other = generateKeyPairSync('ed25519')
  const offlineKeyPath = join(directory, 'offline-public-keys.json')
  writeFileSync(offlineKeyPath, canonical({ version: 1, keys: [{ usage: 'offline_uninstall', algorithm: 'ed25519',
    keyId: 'offline-1', publicKeyPem: offline.publicKey.export({ format: 'pem', type: 'spki' }).toString() }] }))
  const loadedOfflineKeys = loadTrustedOfflineUninstallKeys(offlineKeyPath)
  assert.deepEqual(loadedOfflineKeys.map((key) => key.keyId), ['offline-1'])
  let now = Date.parse('2026-08-12T01:00:00.000Z')
  const replayStore = new UninstallReplayStore({
    path: join(directory, 'used-authorizations.json'), now: () => now, applyAcl: () => {},
  })
  const verifier = new UninstallAuthorizationVerifier({
    identity: { tenantId: 'tenant-1', deviceId: 'device-1', installationId: 'install-1' },
    onlineKeys: [{ usage: 'uninstall', algorithm: 'ed25519', keyId: 'uninstall-1',
      publicKeyPem: online.publicKey.export({ format: 'pem', type: 'spki' }).toString() }],
    offlineKeys: loadedOfflineKeys,
    replayStore,
    now: () => now,
    maximumPendingAuthorizations: 2,
    maximumMaintenanceAuthorizations: 1,
  })
  const base = {
    version: 1, authorizationId: 'auth-1', tenantId: 'tenant-1', deviceId: 'device-1',
    installationId: 'install-1', scope: 'product_uninstall', issuedAt: '2026-08-12T00:59:00.000Z',
    expiresAt: '2026-08-12T01:09:00.000Z', nonce: randomBytes(32).toString('base64url'),
  }
  const ticket = signOnline(online.privateKey, 'uninstall-1', base)
  const pending = verifier.verifyOnline(ticket)
  assert.deepEqual(verifier.verifyOnline(ticket), pending,
    're-verifying one nonce must not allocate another pending handle')
  assert.match(pending.pendingHandle, /^[A-Za-z0-9_-]{43}$/)
  assert.equal(pending.expiresAt, base.expiresAt)
  const consumed = verifier.consume(pending.pendingHandle)
  assert.match(consumed.maintenanceHandle, /^[A-Za-z0-9_-]{43}$/)
  assert.equal(verifier.takeMaintenanceHandle(consumed.maintenanceHandle).authorizationId, 'auth-1')
  assert.throws(() => verifier.takeMaintenanceHandle(consumed.maintenanceHandle), /UNINSTALL_MAINTENANCE_HANDLE_INVALID/)
  assert.throws(() => verifier.consume(pending.pendingHandle), /UNINSTALL_PENDING_HANDLE_INVALID/)

  const capacityVerifier = new UninstallAuthorizationVerifier({
    identity: { tenantId: 'tenant-1', deviceId: 'device-1', installationId: 'install-1' },
    onlineKeys: [{ usage: 'uninstall', algorithm: 'ed25519', keyId: 'uninstall-1',
      publicKeyPem: online.publicKey.export({ format: 'pem', type: 'spki' }).toString() }],
    offlineKeys: [], replayStore, now: () => now,
    maximumPendingAuthorizations: 2, maximumMaintenanceAuthorizations: 1,
  })
  const capacityTickets = [0, 1, 2].map((index) => signOnline(online.privateKey, 'uninstall-1', {
    ...base, authorizationId: `capacity-${index}`, nonce: randomBytes(32).toString('base64url'),
  }))
  const firstCapacityPending = capacityVerifier.verifyOnline(capacityTickets[0])
  const secondCapacityPending = capacityVerifier.verifyOnline(capacityTickets[1])
  assert.throws(() => capacityVerifier.verifyOnline(capacityTickets[2]), /UNINSTALL_PENDING_CAPACITY_EXCEEDED/)
  const firstCapacityConsumed = capacityVerifier.consume(firstCapacityPending.pendingHandle)
  assert.throws(() => capacityVerifier.consume(secondCapacityPending.pendingHandle),
    /UNINSTALL_MAINTENANCE_CAPACITY_EXCEEDED/)
  assert.equal(capacityVerifier.takeMaintenanceHandle(firstCapacityConsumed.maintenanceHandle).authorizationId,
    'capacity-0')
  assert.equal(capacityVerifier.consume(secondCapacityPending.pendingHandle).source, 'online',
    'maintenance capacity failure must leave pending authorization available')

  const expiringTicket = signOnline(online.privateKey, 'uninstall-1', {
    ...base, authorizationId: 'expiring', expiresAt: '2026-08-12T01:00:01.000Z',
    nonce: randomBytes(32).toString('base64url'),
  })
  const expiryVerifier = new UninstallAuthorizationVerifier({
    identity: { tenantId: 'tenant-1', deviceId: 'device-1', installationId: 'install-1' },
    onlineKeys: [{ usage: 'uninstall', algorithm: 'ed25519', keyId: 'uninstall-1',
      publicKeyPem: online.publicKey.export({ format: 'pem', type: 'spki' }).toString() }],
    offlineKeys: [], replayStore, now: () => now,
    maximumPendingAuthorizations: 1, maximumMaintenanceAuthorizations: 1,
  })
  const expiringPending = expiryVerifier.verifyOnline(expiringTicket)
  now += 2_000
  assert.throws(() => expiryVerifier.consume(expiringPending.pendingHandle), /UNINSTALL_PENDING_HANDLE_INVALID/,
    'expired pending handle was not removed before use')
  const currentTicket = signOnline(online.privateKey, 'uninstall-1', {
    ...base, authorizationId: 'current-after-expiry', issuedAt: new Date(now - 1_000).toISOString(),
    expiresAt: new Date(now + 60_000).toISOString(), nonce: randomBytes(32).toString('base64url'),
  })
  assert.doesNotThrow(() => expiryVerifier.verifyOnline(currentTicket),
    'expired pending authorization still occupied capacity')
  now -= 2_000

  for (const [field, value, code] of [
    ['tenantId', 'tenant-2', 'UNINSTALL_TENANT_MISMATCH'],
    ['deviceId', 'device-2', 'UNINSTALL_DEVICE_MISMATCH'],
    ['installationId', 'install-2', 'UNINSTALL_INSTALLATION_MISMATCH'],
    ['scope', 'product_repair', 'UNINSTALL_SCOPE_INVALID'],
  ]) {
    const changed = signOnline(online.privateKey, 'uninstall-1', { ...base, nonce: randomBytes(32).toString('base64url'), [field]: value })
    assert.throws(() => verifier.verifyOnline(changed), new RegExp(code))
  }
  assert.throws(() => verifier.verifyOnline(signOnline(other.privateKey, 'unknown-key', {
    ...base, nonce: randomBytes(32).toString('base64url'),
  })), /UNINSTALL_SIGNING_KEY_UNKNOWN/)
  assert.throws(() => verifier.verifyOnline(signOnline(offline.privateKey, 'offline-1', {
    ...base, nonce: randomBytes(32).toString('base64url'),
  })), /UNINSTALL_SIGNING_KEY_UNKNOWN/)
  assert.throws(() => verifier.verifyOnline(signOnline(online.privateKey, 'uninstall-1', {
    ...base, issuedAt: '2026-08-12T01:00:01.000Z', nonce: randomBytes(32).toString('base64url'),
  })), /UNINSTALL_NOT_YET_VALID/)
  assert.throws(() => verifier.verifyOnline(signOnline(online.privateKey, 'uninstall-1', {
    ...base, expiresAt: '2026-08-12T01:00:00.000Z', nonce: randomBytes(32).toString('base64url'),
  })), /UNINSTALL_EXPIRED/)

  const offlineFields = {
    version: 1, tenantId: 'tenant-1', deviceId: 'device-1', installationId: 'install-1',
    scope: 'product_uninstall', issuedAt: '2026-08-12T00:59:00.000Z', expiresAt: '2026-08-12T02:00:00.000Z',
    nonce: randomBytes(32).toString('base64url'), reasonDigest: randomBytes(32).toString('base64url'),
  }
  const serialized = signOffline(offline.privateKey, 'offline-1', offlineFields)
  const offlinePending = verifier.verifyOffline(serialized)
  assert.equal(verifier.consume(offlinePending.pendingHandle).source, 'offline')
  assert.throws(() => verifier.verifyOffline(`${serialized} `), /OFFLINE_RECOVERY_TOKEN_NON_CANONICAL/)
  assert.throws(() => verifier.verifyOffline(signOffline(other.privateKey, 'offline-unknown', {
    ...offlineFields, nonce: randomBytes(32).toString('base64url'),
  })), /UNINSTALL_SIGNING_KEY_UNKNOWN/)
  assert.throws(() => verifier.verifyOffline(signOffline(online.privateKey, 'uninstall-1', {
    ...offlineFields, nonce: randomBytes(32).toString('base64url'),
  })), /UNINSTALL_SIGNING_KEY_UNKNOWN/)
  assert.throws(() => new UninstallAuthorizationVerifier({
    identity: { deviceId: 'device-1', installationId: 'install-1' }, onlineKeys: [], offlineKeys: [], replayStore,
  }), /UNINSTALL_TENANT_ID_REQUIRED/)
  assert.throws(() => new UninstallAuthorizationVerifier({
    identity: { tenantId: 'tenant-1', deviceId: 'device-1', installationId: 'install-1' },
    onlineKeys: [], offlineKeys: [], replayStore,
  }), /UNINSTALL_ONLINE_KEY_REQUIRED/)

  const preflightDirectory = mkdtempSync(join(tmpdir(), 'personalsafer-uninstall-preflight-'))
  try {
    let redeemCalls = 0
    const failingReplayStore = new UninstallReplayStore({
      path: join(preflightDirectory, 'used-authorizations.json'), now: () => now,
      applyAcl: () => { throw new Error('ACL_DENIED') },
    })
    const preflightVerifier = new UninstallAuthorizationVerifier({
      identity: { tenantId: 'tenant-1', deviceId: 'device-1', installationId: 'install-1' },
      onlineKeys: [{ usage: 'uninstall', algorithm: 'ed25519', keyId: 'uninstall-1',
        publicKeyPem: online.publicKey.export({ format: 'pem', type: 'spki' }).toString() }],
      offlineKeys: [], replayStore: failingReplayStore, now: () => now,
    })
    assert.throws(() => redeemOnlineWithPreflight(preflightVerifier, async () => {
      redeemCalls += 1
      return ticket
    }), /ACL_DENIED/)
    assert.equal(redeemCalls, 0, 'remote one-time code was redeemed before local preflight succeeded')
  } finally {
    rmSync(preflightDirectory, { recursive: true, force: true })
  }

  const fullPreflightDirectory = mkdtempSync(join(tmpdir(), 'personalsafer-uninstall-full-preflight-'))
  try {
    let redeemCalls = 0
    const fullReplayStore = new UninstallReplayStore({
      path: join(fullPreflightDirectory, 'used-authorizations.json'), now: () => now,
      applyAcl: () => {}, maximumEntries: 1,
    })
    fullReplayStore.consume(randomBytes(32).toString('base64url'), '2026-12-01T00:00:00.000Z')
    const fullPreflightVerifier = new UninstallAuthorizationVerifier({
      identity: { tenantId: 'tenant-1', deviceId: 'device-1', installationId: 'install-1' },
      onlineKeys: [{ usage: 'uninstall', algorithm: 'ed25519', keyId: 'uninstall-1',
        publicKeyPem: online.publicKey.export({ format: 'pem', type: 'spki' }).toString() }],
      offlineKeys: [], replayStore: fullReplayStore, now: () => now,
    })
    assert.throws(() => redeemOnlineWithPreflight(fullPreflightVerifier, async () => {
      redeemCalls += 1
      return ticket
    }), /UNINSTALL_REPLAY_STORE_CAPACITY/)
    assert.equal(redeemCalls, 0, 'full replay store redeemed a remote one-time code')
  } finally {
    rmSync(fullPreflightDirectory, { recursive: true, force: true })
  }
  writeFileSync(offlineKeyPath, JSON.stringify({ version: 1, keys: [{ ...loadedOfflineKeys[0], keyId: 'offline-2' }] }))
  assert.throws(() => loadTrustedOfflineUninstallKeys(offlineKeyPath), /UNINSTALL_OFFLINE_KEY_DOCUMENT_NON_CANONICAL/)
  process.stdout.write('Uninstall authorization verification tests passed.\n')
} finally {
  rmSync(directory, { recursive: true, force: true })
  rmSync(output, { recursive: true, force: true })
}
