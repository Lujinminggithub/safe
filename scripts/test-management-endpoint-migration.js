const assert = require('node:assert/strict')
const { generateKeyPairSync, sign, X509Certificate } = require('node:crypto')
const { rootCertificates } = require('node:tls')
const { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { buildSync } = require('../src/electron/node_modules/esbuild')

const root = resolve(__dirname, '..')
const outputRoot = mkdtempSync(join(tmpdir(), 'personalsafer-endpoint-migration-'))

function validEnvelope() {
  return {
    schemaVersion: 1, tenantId: 'tenant-1', deviceId: 'device-1', generation: 12,
    issuedAt: '2026-08-14T00:00:00.000Z', expiresAt: '2026-08-20T00:00:00.000Z', minimumAgentVersion: '1.0.0.1',
    agent: {}, protection: {}, detections: {}, responses: {},
    management: { migration: { fromOrigin: 'https://old.example.test', toOrigin: 'https://new.example.test',
      trustAnchorSha256: 'b'.repeat(64), effectiveAt: '2026-08-14T00:00:00.000Z',
      rollbackUntil: '2026-08-15T00:00:00.000Z' } },
    signature: { algorithm: 'ed25519', keyId: 'policy-key', value: Buffer.alloc(64).toString('base64') },
  }
}

function registration(publicKeyPem) {
  const key = (usage) => ({ usage, algorithm: 'ed25519', keyId: `${usage}-key`, publicKeyPem })
  const certificatePem = rootCertificates[0]
  const fingerprint = new X509Certificate(certificatePem).fingerprint256.replaceAll(':', '').toLowerCase()
  return { version: 1, tenantId: 'tenant-1', installId: 'install-1', deviceId: 'device-1', keyId: 'device-key',
    certificatePem, caCertificatePem: certificatePem, certificateFingerprintSha256: fingerprint,
    certificateExpiresAt: '2030-01-01T00:00:00.000Z', managementUrl: 'https://old.example.test',
    enrolledAt: '2026-01-01T00:00:00.000Z', serverTrustAnchorSha256: 'a'.repeat(64),
    managementEndpointGeneration: 4, signingKeys: [key('policy'), key('task'), key('uninstall')] }
}

;(async () => { try {
  const outfile = join(outputRoot, 'migration.cjs')
  const policyOutfile = join(outputRoot, 'policy.cjs')
  buildSync({ entryPoints: [join(root, 'src/electron/main/modules/management_agent_runtime.ts')], outfile,
    bundle: true, platform: 'node', format: 'cjs', external: ['electron'], logLevel: 'silent' })
  buildSync({ entryPoints: [join(root, 'src/electron/main/modules/managed_policy.ts')], outfile: policyOutfile,
    bundle: true, platform: 'node', format: 'cjs', logLevel: 'silent' })
  const api = require(outfile)
  const policyApi = require(policyOutfile)
  assert.equal(typeof api.validateManagementEndpointMigration, 'function')
  assert.equal(typeof api.migrateManagementEndpoint, 'function')
  assert.equal(typeof api.rollbackManagementEndpoint, 'function')

  const valid = validEnvelope()
  assert.deepEqual(api.validateManagementEndpointMigration(valid.management.migration,
    valid.generation, 'https://old.example.test', Date.parse('2026-08-14T01:00:00.000Z'), 4), valid.management.migration)
  for (const mutate of [
    (v) => { v.extra = true },
    (v) => { v.toOrigin = 'http://new.example.test' },
    (v) => { v.toOrigin = 'https://new.example.test/path' },
    (v) => { v.fromOrigin = 'https://other.example.test' },
    (v) => { v.trustAnchorSha256 = 'A'.repeat(64) },
  ]) {
    const value = structuredClone(valid.management.migration); mutate(value)
    assert.throws(() => api.validateManagementEndpointMigration(value, 12, 'https://old.example.test',
      Date.parse('2026-08-14T01:00:00.000Z'), 4), /MANAGEMENT_ENDPOINT_MIGRATION_/)
  }
  assert.throws(() => api.validateManagementEndpointMigration(valid.management.migration, 4,
    'https://old.example.test', Date.parse('2026-08-14T01:00:00.000Z'), 4), /GENERATION_REPLAY/)
  assert.throws(() => api.validateManagementEndpointMigration(valid.management.migration, 12,
    'https://old.example.test', Date.parse('2026-08-16T00:00:00.000Z'), 4), /WINDOW_INVALID/)

  const keys = generateKeyPairSync('ed25519')
  const publicKeyPem = keys.publicKey.export({ format: 'pem', type: 'spki' })
  const state = registration(publicKeyPem)
  const writes = []
  const enrollment = { updateManagementEndpoint: (update) => { writes.push(update); return { ...state, ...update } } }
  const probeEnvelope = validEnvelope()
  probeEnvelope.generation = 13
  probeEnvelope.signature.value = sign(null, policyApi.canonicalManagedPolicyPayload(probeEnvelope), keys.privateKey).toString('base64')
  const requests = []
  const transport = { request: async (input) => {
    requests.push(input)
    return { statusCode: 200, headers: {}, body: Buffer.from(JSON.stringify(probeEnvelope)) }
  } }
  const migrated = await api.migrateManagementEndpoint({ registration: state, enrollment, transport,
    envelope: valid, nowMs: Date.parse('2026-08-14T01:00:00.000Z') })
  assert.equal(requests[0].url, 'https://new.example.test/api/v1/agent/policy')
  assert.equal(requests[0].serverTrustAnchorSha256, 'b'.repeat(64))
  assert.equal(writes.length, 1)
  assert.equal(migrated.managementUrl, 'https://new.example.test')
  assert.equal(migrated.lastKnownGoodManagement.managementUrl, 'https://old.example.test')
  assert.equal(migrated.managementEndpointGeneration, 13)

  writes.length = 0
  transport.request = async () => { throw new Error('probe failed') }
  await assert.rejects(api.migrateManagementEndpoint({ registration: state, enrollment, transport,
    envelope: valid, nowMs: Date.parse('2026-08-14T01:00:00.000Z') }), /probe failed/)
  assert.equal(writes.length, 0, 'failed probe must preserve the active registration')

  const rollbackWrites = []
  const rollbackState = { ...migrated, managementRollbackUntil: '2026-08-15T00:00:00.000Z' }
  transport.request = async (input) => {
    assert.equal(input.url, 'https://old.example.test/api/v1/agent/policy')
    return { statusCode: 200, headers: { etag: 'old-etag' }, body: Buffer.from(JSON.stringify(probeEnvelope)) }
  }
  const rolledBack = await api.rollbackManagementEndpoint({ registration: rollbackState,
    enrollment: { updateManagementEndpoint: (update) => { rollbackWrites.push(update); return { ...rollbackState, ...update } } },
    transport, nowMs: Date.parse('2026-08-14T02:00:00.000Z') })
  assert.equal(rolledBack.managementUrl, 'https://old.example.test')
  assert.equal(rollbackWrites.length, 1)
  const staleProbe = structuredClone(probeEnvelope)
  staleProbe.generation = 12
  staleProbe.signature.value = sign(null, policyApi.canonicalManagedPolicyPayload(staleProbe), keys.privateKey).toString('base64')
  transport.request = async () => ({ statusCode: 200, headers: {}, body: Buffer.from(JSON.stringify(staleProbe)) })
  let staleWrites = 0
  await assert.rejects(api.rollbackManagementEndpoint({ registration: rollbackState,
    enrollment: { updateManagementEndpoint: () => { staleWrites++; return rollbackState } }, transport,
    nowMs: Date.parse('2026-08-14T02:00:00.000Z') }), /ROLLBACK_PROBE_INVALID/)
  assert.equal(staleWrites, 0, 'a stale signed rollback policy must not replace registration')
  await assert.rejects(api.rollbackManagementEndpoint({ registration: rollbackState,
    enrollment: { updateManagementEndpoint: () => assert.fail('expired rollback wrote state') }, transport,
    nowMs: Date.parse('2026-08-16T00:00:00.000Z') }), /ROLLBACK_WINDOW_EXPIRED/)

  const enrollmentOutfile = join(outputRoot, 'enrollment.cjs')
  buildSync({ entryPoints: [join(root, 'src/electron/main/modules/agent_enrollment.ts')], outfile: enrollmentOutfile,
    bundle: true, platform: 'node', format: 'cjs', external: ['electron'], logLevel: 'silent' })
  const enrollmentApi = require(enrollmentOutfile)
  const storage = join(outputRoot, 'storage')
  const validRegistration = { ...rollbackState, managementRollbackUntil: '2026-08-15T00:00:00.000Z' }
  const store = new enrollmentApi.AgentEnrollment(storage, {}, { applyAcl: () => {} })
  store.writeRegistration(validRegistration)
  assert.deepEqual(store.loadRegistration(), validRegistration)
  const corruptions = [
    (v) => { v.tenantId = '' }, (v) => { v.installId = 7 }, (v) => { v.deviceId = ' ' },
    (v) => { v.keyId = 'bad key' }, (v) => { v.certificatePem = '' }, (v) => { v.caCertificatePem = 1 },
    (v) => { v.certificatePem = `-----BEGIN CERTIFICATE-----\n${'A'.repeat(80)}\n-----END CERTIFICATE-----` },
    (v) => { v.certificateFingerprintSha256 = 'f'.repeat(64) },
    (v) => { v.signingKeys[0].publicKeyPem = '-----BEGIN PUBLIC KEY-----\n' + 'A'.repeat(80) + '\n-----END PUBLIC KEY-----' },
    (v) => { v.signingKeys[0].algorithm = 'rsa' }, (v) => { v.signingKeys[0].unknown = true },
    (v) => { v.signingKeys[1].keyId = v.signingKeys[0].keyId },
    (v) => { v.signingKeys = v.signingKeys.filter((key) => key.usage !== 'task') },
    (v) => { v.unknown = true },
  ]
  for (const corrupt of corruptions) {
    const changed = structuredClone(validRegistration); corrupt(changed)
    writeFileSync(store.registrationPath(), JSON.stringify(changed))
    assert.throws(() => store.loadRegistration(), /MANAGEMENT_REGISTRATION_INVALID/)
  }
  writeFileSync(store.registrationPath(), JSON.stringify({ ...validRegistration, managementUrl: 'http://tampered.test' }))
  assert.throws(() => store.loadRegistration(), /MANAGEMENT_REGISTRATION_INVALID/)
  const original = JSON.stringify(validRegistration)
  writeFileSync(store.registrationPath(), original)
  const failingAcl = new enrollmentApi.AgentEnrollment(storage, {}, { applyAcl: () => { throw new Error('ACL_DENIED') } })
  assert.throws(() => failingAcl.writeRegistration({ ...validRegistration, managementEndpointGeneration: 99 }), /ACL_DENIED/)
  assert.equal(readFileSync(store.registrationPath(), 'utf8'), original)
  const failingFsync = new enrollmentApi.AgentEnrollment(storage, {}, { applyAcl: () => {},
    syncFile: () => { throw new Error('FSYNC_DENIED') } })
  assert.throws(() => failingFsync.writeRegistration({ ...validRegistration, managementEndpointGeneration: 99 }), /FSYNC_DENIED/)
  assert.equal(readFileSync(store.registrationPath(), 'utf8'), original)

  const source = readFileSync(join(root, 'src/electron/main/modules/management_agent_runtime.ts'), 'utf8')
  assert.match(source, /await migrateManagementEndpoint/u)
  assert.match(source, /this\.client = new ManagementHttpClient\(this\.registration/u)
  assert.match(source, /client = this\.client/u, 'the current synchronization must immediately use the migrated client')
  assert.match(source, /sourceClient\.acknowledgePolicy\(\)/u, 'policy ETag must be acknowledged on the source client')
  console.log('Management endpoint migration contract passed.')
} finally { rmSync(outputRoot, { recursive: true, force: true }) } })().catch((error) => {
  console.error(error); process.exitCode = 1
})
