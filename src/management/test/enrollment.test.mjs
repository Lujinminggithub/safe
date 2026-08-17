import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import Fastify from 'fastify'
import 'reflect-metadata'
import {
  BasicConstraintsExtension,
  KeyUsageFlags,
  KeyUsagesExtension,
  Pkcs10CertificateRequestGenerator,
  X509Certificate,
  X509CertificateGenerator,
} from '@peculiar/x509'

import { PersistentCertificateAuthority, exportPkcs8Pem } from '../src/pki/certificate_authority.ts'
import { deriveEnrollmentTokenHmacKey, enrollmentTokenFingerprint } from '../src/enrollment/enrollment_token_key.ts'
import { EnrollmentService } from '../src/pki/enrollment.ts'
import { runMigrations } from '../src/database.ts'
import { registerAgentEnrollmentRoutes } from '../src/routes/agent_enrollment.ts'
import { registerManagementErrorHandler } from '../src/error_handler.ts'
import { newPostgresTestDb } from './pg_mem.ts'

const here = dirname(fileURLToPath(import.meta.url))
const migrationDirectory = join(here, '..', 'src', 'migrations')
const now = new Date('2026-08-10T00:00:00.000Z')
const tokenHmacKey = deriveEnrollmentTokenHmacKey(Buffer.alloc(32, 0x42), 'tenant-test')

async function fixture() {
  const memory = newPostgresTestDb()
  const adapter = memory.adapters.createPg()
  const pool = new adapter.Pool()
  await runMigrations(pool, migrationDirectory)
  const algorithm = { name: 'ECDSA', namedCurve: 'P-384', hash: 'SHA-384' }
  const caKeys = await crypto.subtle.generateKey(algorithm, true, ['sign', 'verify'])
  const caCertificate = await X509CertificateGenerator.createSelfSigned({
    serialNumber: '01',
    name: 'CN=PersonalSafer Device CA',
    notBefore: new Date('2026-08-09T00:00:00.000Z'),
    notAfter: new Date('2036-08-09T00:00:00.000Z'),
    signingAlgorithm: algorithm,
    keys: caKeys,
    extensions: [
      new BasicConstraintsExtension(true, 0, true),
      new KeyUsagesExtension(KeyUsageFlags.keyCertSign | KeyUsageFlags.cRLSign, true),
    ],
  })
  const caOptions = {
    certificatePem: caCertificate.toString('pem'),
    privateKeyPkcs8Pem: await exportPkcs8Pem(caKeys.privateKey),
    now: () => new Date(now),
  }
  const authority = await PersistentCertificateAuthority.create(caOptions)
  const service = new EnrollmentService(pool, authority, tokenHmacKey,
    { now: () => new Date(now), tenantId: 'tenant-test' })
  return { pool, service, caOptions }
}

test('persists only the keyed HMAC fingerprint of an enrollment token', async () => {
  const { pool, service } = await fixture()
  const created = await service.createToken({ expiresAt: '2026-08-10T00:05:00.000Z', actorId: null })
  const stored = await pool.query('select token_hash from enrollment_tokens where id = $1', [created.id])

  assert.equal(stored.rows[0].token_hash, enrollmentTokenFingerprint(tokenHmacKey, created.token))
  assert.notEqual(stored.rows[0].token_hash, created.token)
  assert.notEqual(stored.rows[0].token_hash, createHash('sha256').update(created.token, 'utf8').digest('hex'))
  await pool.end()
})

async function csr(installId, curve = 'P-384') {
  const algorithm = { name: 'ECDSA', namedCurve: curve, hash: curve === 'P-384' ? 'SHA-384' : 'SHA-256' }
  const keys = await crypto.subtle.generateKey(algorithm, false, ['sign', 'verify'])
  const request = await Pkcs10CertificateRequestGenerator.create({
    name: `CN=${installId}`,
    keys,
    signingAlgorithm: algorithm,
  })
  return request.toString('pem')
}

test('an enrollment token can be consumed exactly once under concurrency', async () => {
  const { pool, service } = await fixture()
  const created = await service.createToken({ expiresAt: '2026-08-10T00:05:00.000Z', actorId: null })
  const request = { token: created.token, csrPem: await csr('install-001'), installId: 'install-001',
    deviceName: 'WIN-CLIENT', agentVersion: '1.0.0.1' }
  const results = await Promise.allSettled([service.enroll(request), service.enroll(request)])
  assert.equal(results.filter((result) => result.status === 'fulfilled').length, 1)
  assert.equal(results.filter((result) => result.status === 'rejected').length, 1)
  assert.match(String(results.find((result) => result.status === 'rejected')?.reason), /ENROLLMENT_TOKEN_USED/)
  await pool.end()
})

test('direct enrollment immediately activates a deterministic device and is idempotent per installation key', async () => {
  const { pool, service } = await fixture()
  const deviceId = Buffer.alloc(32, 1).toString('base64url')
  const installationId = '11111111-1111-4111-8111-111111111111'
  const request = { deviceId, csrPem: await csr(installationId), installationId,
    deviceName: 'WIN-DIRECT', agentVersion: '2.0.0.1', publicKeySha256: 'a'.repeat(64) }
  const first = await service.enrollDirect(request)
  const retried = await service.enrollDirect(request)
  assert.equal(first.deviceId, deviceId)
  assert.equal(retried.deviceId, deviceId)
  assert.equal(retried.fingerprintSha256, first.fingerprintSha256)
  assert.equal(await service.isCertificateActive(first.fingerprintSha256), true)
  const device = await pool.query('select state, name, agent_version from devices where id = $1', [deviceId])
  assert.deepEqual(device.rows[0], { state: 'attention', name: 'WIN-DIRECT', agent_version: '2.0.0.1' })
  assert.equal((await pool.query('select id from device_installations where device_id = $1', [deviceId])).rowCount, 1)
  assert.equal((await pool.query('select id from device_certificates where device_id = $1', [deviceId])).rowCount, 1)
  await pool.end()
})

test('direct enrollment separates reinstallations and rejects a changed key for an existing installation', async () => {
  const { pool, service } = await fixture()
  const deviceId = Buffer.alloc(32, 2).toString('base64url')
  const first = { deviceId, csrPem: await csr('11111111-1111-4111-8111-111111111111'),
    installationId: '11111111-1111-4111-8111-111111111111', deviceName: 'WIN-DIRECT',
    agentVersion: '2.0.0.1', publicKeySha256: 'a'.repeat(64) }
  await service.enrollDirect(first)
  await assert.rejects(() => service.enrollDirect({ ...first, publicKeySha256: 'b'.repeat(64) }),
    /ENROLLMENT_INSTALLATION_KEY_CONFLICT/)
  await service.enrollDirect({ ...first, csrPem: await csr('22222222-2222-4222-8222-222222222222'),
    installationId: '22222222-2222-4222-8222-222222222222', publicKeySha256: 'b'.repeat(64) })
  assert.equal((await pool.query('select id from device_installations where device_id = $1', [deviceId])).rowCount, 2)
  await pool.end()
})

test('agent enrollment route accepts exact tokenless fields and rejects legacy tokens or unknown fields', async () => {
  const { pool, service } = await fixture()
  const app = Fastify()
  registerManagementErrorHandler(app)
  registerAgentEnrollmentRoutes(app, service)
  const deviceId = Buffer.alloc(32, 3).toString('base64url')
  const body = { deviceId, csrPem: await csr('33333333-3333-4333-8333-333333333333'),
    installationId: '33333333-3333-4333-8333-333333333333', deviceName: 'WIN-ROUTE',
    agentVersion: '2.0.0.1', publicKeySha256: 'c'.repeat(64) }
  const enrolled = await app.inject({ method: 'POST', url: '/api/v1/agent/enroll', payload: body })
  assert.equal(enrolled.statusCode, 201)
  assert.equal(enrolled.json().deviceId, deviceId)
  for (const invalid of [{ ...body, token: 'legacy-token' }, (({ deviceId: _deviceId, ...rest }) => rest)(body)]) {
    const response = await app.inject({ method: 'POST', url: '/api/v1/agent/enroll', payload: invalid })
    assert.equal(response.statusCode, 400)
    assert.deepEqual(response.json(), { error: 'AGENT_REQUEST_INVALID' })
  }
  await app.close()
  await pool.end()
})

test('a revoked enrollment token is unavailable without consuming it or creating a device', async () => {
  const { pool, service } = await fixture()
  const created = await service.createToken({ expiresAt: '2026-08-10T00:05:00.000Z', actorId: null })
  await pool.query('update enrollment_tokens set revoked_at = $1 where id = $2', [now.toISOString(), created.id])

  await assert.rejects(() => service.enroll({ token: created.token, csrPem: 'unused-after-token-rejection',
    installId: 'install-revoked', deviceName: 'WIN-REVOKED', agentVersion: '1.0.0.1' }),
  /ENROLLMENT_TOKEN_REVOKED/)
  const tokenState = await pool.query('select use_count, consumed_at from enrollment_tokens where id = $1', [created.id])
  const devices = await pool.query('select count(*)::int as count from devices')
  assert.equal(tokenState.rows[0].use_count, 0)
  assert.equal(tokenState.rows[0].consumed_at, null)
  assert.equal(devices.rows[0].count, 0)
  await pool.end()
})

test('expired and used enrollment tokens have stable terminal errors', async () => {
  const { pool, service } = await fixture()
  const expired = await service.createToken({ expiresAt: '2026-08-10T00:05:00.000Z', actorId: null })
  await pool.query('update enrollment_tokens set expires_at = $1 where id = $2',
    ['2026-08-09T23:59:59.000Z', expired.id])
  await assert.rejects(() => service.enroll({ token: expired.token, csrPem: 'not-reached',
    installId: 'install-expired', deviceName: 'WIN-EXPIRED', agentVersion: '1.0.0.1' }),
  /ENROLLMENT_TOKEN_EXPIRED/)

  const used = await service.createToken({ expiresAt: '2026-08-10T00:05:00.000Z', actorId: null })
  await pool.query('update enrollment_tokens set use_count = max_uses, consumed_at = $1 where id = $2',
    [now.toISOString(), used.id])
  await assert.rejects(() => service.enroll({ token: used.token, csrPem: 'not-reached',
    installId: 'install-used', deviceName: 'WIN-USED', agentVersion: '1.0.0.1' }),
  /ENROLLMENT_TOKEN_USED/)
  await pool.end()
})

test('retired token enrollment requests are rejected before token state is inspected', async () => {
  const { pool, service } = await fixture()
  const created = await service.createToken({ expiresAt: '2026-08-10T00:05:00.000Z', actorId: null })
  await pool.query('update enrollment_tokens set revoked_at = $1 where id = $2', [now.toISOString(), created.id])
  const app = Fastify()
  registerManagementErrorHandler(app)
  registerAgentEnrollmentRoutes(app, service)
  const response = await app.inject({ method: 'POST', url: '/api/v1/agent/enroll', payload: {
    token: created.token, csrPem: 'not-reached', installId: 'install-http-terminal',
    deviceName: 'WIN-HTTP', agentVersion: '1.0.0.1',
  } })
  assert.equal(response.statusCode, 400)
  assert.deepEqual(response.json(), { error: 'AGENT_REQUEST_INVALID' })
  await app.close()
  await pool.end()
})

test('release-bound enrollment rejects agent version mismatch and rolls back token consumption', async () => {
  const { pool, service } = await fixture()
  const releaseId = '00000000-0000-4000-8000-000000000001'
  const tokenId = '00000000-0000-4000-8000-000000000002'
  const token = randomBytes(32).toString('base64url')
  await pool.query(`insert into client_releases(id, tenant_id, version, executable_name, executable_sha256,
    executable_size, executable_object_key, sidecar_name, sidecar_sha256, sidecar_size, sidecar_object_key,
    signer_fingerprint_sha256, sidecar_metadata, status) values($1,$2,$3,$4,$5,1,$6,$7,$8,1,$9,$10,$11,'published')`,
  [releaseId, 'tenant-test', '1.0.0.1', 'PersonalSafer Setup 1.0.0.1.exe', 'a'.repeat(64), 'objects/a',
    'PersonalSafer Setup 1.0.0.1.psup', 'b'.repeat(64), 'objects/b', 'c'.repeat(64), '{}'])
  await pool.query(`insert into enrollment_tokens(id, token_hash, expires_at, max_uses, client_release_id)
    values($1,$2,$3,1,$4)`, [tokenId, enrollmentTokenFingerprint(tokenHmacKey, token),
    '2026-08-10T00:05:00.000Z', releaseId])

  await assert.rejects(() => service.enroll({ token, csrPem: 'not-reached', installId: 'install-version',
    deviceName: 'WIN-VERSION', agentVersion: '1.0.0.2' }), /ENROLLMENT_RELEASE_VERSION_MISMATCH/)
  const tokenState = await pool.query('select use_count, consumed_at from enrollment_tokens where id = $1', [tokenId])
  const devices = await pool.query('select count(*)::int as count from devices')
  assert.equal(tokenState.rows[0].use_count, 0)
  assert.equal(tokenState.rows[0].consumed_at, null)
  assert.equal(devices.rows[0].count, 0)
  await pool.end()
})

test('release-bound enrollment fails closed when release tenant does not match', async () => {
  const { pool, service } = await fixture()
  const releaseId = '00000000-0000-4000-8000-000000000011'
  const tokenId = '00000000-0000-4000-8000-000000000012'
  const token = randomBytes(32).toString('base64url')
  await pool.query(`insert into client_releases(id, tenant_id, version, executable_name, executable_sha256,
    executable_size, executable_object_key, sidecar_name, sidecar_sha256, sidecar_size, sidecar_object_key,
    signer_fingerprint_sha256, sidecar_metadata, status) values($1,$2,$3,$4,$5,1,$6,$7,$8,1,$9,$10,$11,'published')`,
  [releaseId, 'tenant-other', '1.0.0.1', 'PersonalSafer Setup 1.0.0.1.exe', 'd'.repeat(64), 'objects/d',
    'PersonalSafer Setup 1.0.0.1.psup', 'e'.repeat(64), 'objects/e', 'f'.repeat(64), '{}'])
  await pool.query(`insert into enrollment_tokens(id, token_hash, expires_at, max_uses, client_release_id)
    values($1,$2,$3,1,$4)`, [tokenId, enrollmentTokenFingerprint(tokenHmacKey, token),
    '2026-08-10T00:05:00.000Z', releaseId])

  await assert.rejects(() => service.enroll({ token, csrPem: 'not-reached', installId: 'install-tenant',
    deviceName: 'WIN-TENANT', agentVersion: '1.0.0.1' }), /ENROLLMENT_RELEASE_VERSION_MISMATCH/)
  const state = await pool.query('select use_count, consumed_at from enrollment_tokens where id = $1', [tokenId])
  assert.equal(state.rows[0].use_count, 0)
  assert.equal(state.rows[0].consumed_at, null)
  await pool.end()
})

test('issued identity is bound to server device id and survives CA restart', async () => {
  const { pool, service, caOptions } = await fixture()
  const token = await service.createToken({ expiresAt: '2026-08-10T00:05:00.000Z', actorId: null })
  const first = await service.enroll({ token: token.token, csrPem: await csr('install-002'), installId: 'install-002',
    deviceName: 'WIN-CLIENT', agentVersion: '1.0.0.1' })
  assert.equal(new X509Certificate(first.certificatePem).subject, `CN=${first.deviceId}`)
  assert.match(first.certificatePem, /BEGIN CERTIFICATE/)
  const restarted = await PersistentCertificateAuthority.create(caOptions)
  assert.equal(restarted.caCertificatePem, first.caCertificatePem)
  await pool.end()
})

test('rejects a CSR with the wrong install subject', async () => {
  const { pool, service } = await fixture()
  const token = await service.createToken({ expiresAt: '2026-08-10T00:05:00.000Z', actorId: null })
  const wrongCsr = await csr('different-install')
  await assert.rejects(() => service.enroll({ token: token.token, csrPem: wrongCsr,
    installId: 'install-003', deviceName: 'WIN-CLIENT', agentVersion: '1.0.0.1' }), /CSR_SUBJECT_INVALID/)
  await pool.end()
})

test('rotation overlaps until activation and revocation invalidates identity', async () => {
  const { pool, service } = await fixture()
  const token = await service.createToken({ expiresAt: '2026-08-10T00:05:00.000Z', actorId: null })
  const enrolled = await service.enroll({ token: token.token, csrPem: await csr('install-004'), installId: 'install-004',
    deviceName: 'WIN-CLIENT', agentVersion: '1.0.0.1' })
  const rotated = await service.rotate({ deviceId: enrolled.deviceId, currentFingerprintSha256: enrolled.fingerprintSha256,
    csrPem: await csr('install-004'), installId: 'install-004' })
  assert.equal(await service.isCertificateActive(enrolled.fingerprintSha256), true)
  assert.equal(await service.isCertificateActive(rotated.fingerprintSha256), true)
  await service.activateRotation(enrolled.deviceId, rotated.fingerprintSha256)
  assert.equal(await service.isCertificateActive(enrolled.fingerprintSha256), false)
  await service.revoke(rotated.fingerprintSha256)
  assert.equal(await service.isCertificateActive(rotated.fingerprintSha256), false)
  await pool.end()
})

test('agent enrollment route rejects the retired token-based request shape', async () => {
  const { pool, service } = await fixture()
  const token = await service.createToken({ expiresAt: '2026-08-10T00:05:00.000Z', actorId: null })
  const app = Fastify()
  registerManagementErrorHandler(app)
  registerAgentEnrollmentRoutes(app, service)
  const response = await app.inject({
    method: 'POST',
    url: '/api/v1/agent/enroll',
    payload: {
      token: token.token,
      csrPem: await csr('install-route'),
      installId: 'install-route',
      deviceName: 'WIN-ROUTE',
      agentVersion: '1.0.0.1',
      deviceId: 'attacker-selected',
    },
  })
  assert.equal(response.statusCode, 400)
  await app.close()
  await pool.end()
})
