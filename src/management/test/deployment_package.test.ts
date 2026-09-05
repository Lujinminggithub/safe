import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

import { newPostgresTestDb } from './pg_mem.ts'
import { ClientReleaseStore } from '../src/client_release/client_release_store.ts'
import { DeploymentPackageService, deploymentContentDisposition } from '../src/client_release/deployment_package_service.ts'
import { EnrollmentService } from '../src/pki/enrollment.ts'

const RELEASE_ID = '123e4567-e89b-42d3-a456-426614174000'
const NOW = new Date('2026-08-13T00:00:00.000Z')
const EXE_NAME = 'PersonalSafer Setup 1.0.0.1.exe'
const SIDECAR_NAME = 'PersonalSafer Setup 1.0.0.1.psup'
const EXE = Buffer.from('signed-installer-fixture')
const SIDECAR = Buffer.from('{"fixture":true}')

function sha256(value: Buffer): string { return createHash('sha256').update(value).digest('hex') }

function crc32(value: Buffer): number {
  let crc = 0xffffffff
  for (const byte of value) {
    crc ^= byte
    for (let bit = 0; bit < 8; bit += 1) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1))
  }
  return (crc ^ 0xffffffff) >>> 0
}

function unzipStored(buffer: Buffer): Map<string, Buffer> {
  const result = new Map<string, Buffer>()
  let cursor = buffer.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]))
  assert.notEqual(cursor, -1, 'ZIP end record missing')
  const count = buffer.readUInt16LE(cursor + 10)
  cursor = buffer.readUInt32LE(cursor + 16)
  for (let index = 0; index < count; index += 1) {
    assert.equal(buffer.readUInt32LE(cursor), 0x02014b50)
    const method = buffer.readUInt16LE(cursor + 10)
    const expectedCrc = buffer.readUInt32LE(cursor + 16)
    const compressed = buffer.readUInt32LE(cursor + 20)
    const nameLength = buffer.readUInt16LE(cursor + 28)
    const extraLength = buffer.readUInt16LE(cursor + 30)
    const commentLength = buffer.readUInt16LE(cursor + 32)
    const localOffset = buffer.readUInt32LE(cursor + 42)
    const name = buffer.subarray(cursor + 46, cursor + 46 + nameLength).toString('utf8')
    assert.equal(method, 0, `${name} must use ZIP store mode`)
    assert.equal(buffer.readUInt32LE(localOffset), 0x04034b50)
    const localNameLength = buffer.readUInt16LE(localOffset + 26)
    const localExtraLength = buffer.readUInt16LE(localOffset + 28)
    const start = localOffset + 30 + localNameLength + localExtraLength
    const value = buffer.subarray(start, start + compressed)
    assert.equal(crc32(value), expectedCrc, `${name} CRC mismatch`)
    result.set(name, Buffer.from(value))
    cursor += 46 + nameLength + extraLength + commentLength
  }
  return result
}

async function fixture(status: 'published' | 'disabled' = 'published') {
  const root = await mkdtemp(join(tmpdir(), 'ps-deployment-'))
  const memory = newPostgresTestDb()
  for (const migration of ['001_initial.sql', '005_client_releases.sql', '006_deployment_audit_outbox.sql']) {
    await memory.public.none(await readFile(new URL(`../src/migrations/${migration}`, import.meta.url), 'utf8'))
  }
  const adapter = memory.adapters.createPg(); const pool = new adapter.Pool()
  await pool.query(`insert into admin_users(id, username, password_hash, role) values('admin-1','admin','x','system_admin')`)
  const store = new ClientReleaseStore(root); await store.initialize()
  const storeObject = async (contents: Buffer) => {
    const temp = store.createTempName(); await writeFile(store.tempPath(temp), contents)
    return store.adopt(temp, sha256(contents), contents.length)
  }
  const executable = await storeObject(EXE); const sidecar = await storeObject(SIDECAR)
  await pool.query(`insert into client_releases(id, tenant_id, version, executable_name, executable_sha256,
    executable_size, executable_object_key, sidecar_name, sidecar_sha256, sidecar_size, sidecar_object_key,
    signer_fingerprint_sha256, sidecar_metadata, status, created_by, published_at, disabled_at)
    values($1,'tenant-a','1.0.0.1',$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12,'admin-1',$13,$14)`,
  [RELEASE_ID, EXE_NAME, sha256(EXE), EXE.length, executable.objectKey, SIDECAR_NAME, sha256(SIDECAR),
    SIDECAR.length, sidecar.objectKey, 'c'.repeat(64), '{}', status, NOW.toISOString(),
    status === 'disabled' ? NOW.toISOString() : null])
  const service = new DeploymentPackageService(pool, store, {
    tenantId: 'tenant-a', tokenHmacKey: Buffer.alloc(32, 7), managementUrl: 'https://console.example.com',
    trustAnchorSha256: 'a'.repeat(64), signingKeys: [
      { usage: 'policy', algorithm: 'ed25519', keyId: 'policy-1', publicKeyPem: 'POLICY' },
      { usage: 'task', algorithm: 'ed25519', keyId: 'task-1', publicKeyPem: 'TASK' },
      { usage: 'uninstall', algorithm: 'ed25519', keyId: 'uninstall-1', publicKeyPem: 'UNINSTALL' },
    ], now: () => new Date(NOW), maxArchiveBytes: 1100 * 1024 * 1024,
  })
  return { root, pool, service, cleanup: async () => { await pool.end(); await rm(root, { recursive: true, force: true }) } }
}

test('creates a bounded stored ZIP with exactly the release pair and strict enrollment JSON', async () => {
  const f = await fixture()
  try {
    const deployment = await f.service.createDeployment(RELEASE_ID, { actorId: 'admin-1', sourceIp: '192.0.2.10' })
    assert.equal(deployment.filename.startsWith('PersonalSafer-1.0.0.1-deployment-'), true)
    assert.equal(deployment.filename.endsWith('.zip'), true)
    assert.equal(deployment.expiresAt, '2026-08-14T00:00:00.000Z')
    assert.equal(JSON.stringify(deployment).includes('token'), false)
    assert.equal(JSON.stringify(deployment).includes(f.root), false)
    const chunks: Buffer[] = []
    for await (const chunk of f.service.openStream(deployment)) chunks.push(chunk as Buffer)
    const archive = Buffer.concat(chunks)
    const entries = unzipStored(archive)
    assert.deepEqual([...entries.keys()].sort(), [EXE_NAME, SIDECAR_NAME, 'PersonalSafer-enrollment.json'].sort())
    assert.deepEqual(entries.get(EXE_NAME), EXE)
    assert.deepEqual(entries.get(SIDECAR_NAME), SIDECAR)
    const enrollment = JSON.parse(entries.get('PersonalSafer-enrollment.json')!.toString('utf8'))
    assert.deepEqual(Object.keys(enrollment).sort(),
      ['enrollmentToken', 'managementUrl', 'signingKeys', 'tenantId', 'trustAnchorSha256', 'version'].sort())
    assert.equal(enrollment.version, 1)
    assert.equal(enrollment.managementUrl, 'https://console.example.com')
    assert.equal(enrollment.tenantId, 'tenant-a')
    assert.match(enrollment.enrollmentToken, /^[A-Za-z0-9_-]{43}$/u)
    assert.equal(enrollment.enrollmentToken.includes('='), false)
    assert.equal(Buffer.from(enrollment.enrollmentToken, 'base64url').length, 32)

    const tokens = await f.pool.query(`select id, token_hash, client_release_id, max_uses, expires_at, revoked_at
      from enrollment_tokens`)
    assert.equal(tokens.rowCount, 1)
    assert.equal(tokens.rows[0].client_release_id, RELEASE_ID)
    assert.equal(tokens.rows[0].max_uses, 1)
    assert.equal(new Date(tokens.rows[0].expires_at).toISOString(), '2026-08-14T00:00:00.000Z')
    assert.match(tokens.rows[0].token_hash, /^[a-f0-9]{64}$/u)
    assert.equal(JSON.stringify(tokens.rows[0]).includes(enrollment.enrollmentToken), false)
    const audit = await f.pool.query("select action, target_id, details::text as details, ip_address from audit_log")
    assert.equal(audit.rowCount, 1)
    assert.equal(audit.rows[0].action, 'deployment_package.create')
    assert.equal(audit.rows[0].target_id, deployment.id)
    assert.equal(audit.rows[0].ip_address, '192.0.2.10')
    assert.equal(audit.rows[0].details.includes(enrollment.enrollmentToken), false)
    assert.equal(audit.rows[0].details.includes(f.root), false)
    const createDetails = JSON.parse(audit.rows[0].details)
    assert.equal(createDetails.tokenFingerprint, tokens.rows[0].token_hash)
    assert.notEqual(createDetails.tokenFingerprint, deployment.id)
  } finally { await f.cleanup() }
})

test('deployment ZIP token is tenant and release bound, enrolls once, and rejects its second use', async () => {
  const f = await fixture()
  try {
    const deployment = await f.service.createDeployment(RELEASE_ID, { actorId: 'admin-1', sourceIp: null })
    const ticket = f.service.createDownloadTicket(deployment, { actorId: 'admin-1', sessionId: 'session-e2e' })
    const download = f.service.consumeDownloadTicket(ticket.ticket, { actorId: 'admin-1', sessionId: 'session-e2e' })
    await f.service.activateDownload(download.deployment, { actorId: 'admin-1', sourceIp: null })
    const chunks: Buffer[] = []
    for await (const chunk of f.service.openStream(download.deployment)) chunks.push(chunk as Buffer)
    const archive = Buffer.concat(chunks)
    assert.match(sha256(archive), /^[a-f0-9]{64}$/u)
    const entries = unzipStored(archive)
    const bootstrap = JSON.parse(entries.get('PersonalSafer-enrollment.json')!.toString('utf8'))
    assert.equal(bootstrap.tenantId, 'tenant-a')
    const authority = {
      caCertificatePem: 'fixture-ca', caFingerprintSha256: 'a'.repeat(64),
      async issueDeviceCertificate() { return { certificatePem: 'fixture-certificate', serialNumber: '01',
        fingerprintSha256: 'd'.repeat(64), issuedAt: NOW.toISOString(),
        expiresAt: '2027-08-13T00:00:00.000Z' } },
    }
    const enrollment = new EnrollmentService(f.pool, authority, Buffer.alloc(32, 7),
      { tenantId: bootstrap.tenantId, now: () => new Date(NOW) })
    const request = { token: bootstrap.enrollmentToken, csrPem: 'fixture-csr', installId: 'install-e2e',
      deviceName: 'WIN-E2E', agentVersion: '1.0.0.1' }
    const first = await enrollment.enroll(request)
    assert.match(first.deviceId, /^device-/u)
    await assert.rejects(enrollment.enroll(request), /ENROLLMENT_TOKEN_USED/u)
    await assert.rejects(enrollment.enroll({ ...request, token: bootstrap.enrollmentToken,
      installId: 'install-other', agentVersion: '1.0.0.2' }), /ENROLLMENT_TOKEN_USED/u)
    const stored = await f.pool.query(`select t.use_count, t.consumed_at, r.tenant_id, r.version
      from enrollment_tokens t join client_releases r on r.id = t.client_release_id where t.id = $1`, [deployment.id])
    assert.equal(stored.rows[0].use_count, 1)
    assert.notEqual(stored.rows[0].consumed_at, null)
    assert.equal(stored.rows[0].tenant_id, bootstrap.tenantId)
    assert.equal(stored.rows[0].version, request.agentVersion)
    await f.service.finishDownload(download.deployment, 'success', { actorId: 'admin-1', sourceIp: null })
  } finally { await f.cleanup() }
})

test('rejects disabled releases before creating token or ZIP', async () => {
  const f = await fixture('disabled')
  try {
    await assert.rejects(f.service.createDeployment(RELEASE_ID, { actorId: 'admin-1', sourceIp: null }), /RELEASE_STATE_INVALID/u)
    assert.equal((await f.pool.query('select id from enrollment_tokens')).rowCount, 0)
    assert.deepEqual(await readdir(join(f.root, 'tmp')), [])
  } finally { await f.cleanup() }
})

test('archive failure removes the temporary package and never persists a usable token', async () => {
  const f = await fixture()
  try {
    f.service.setArchiveFailureForTest(new Error('ZIP_WRITE_FAILED'))
    await assert.rejects(f.service.createDeployment(RELEASE_ID, { actorId: 'admin-1', sourceIp: null }), /ZIP_WRITE_FAILED/u)
    assert.equal((await f.pool.query('select id from enrollment_tokens')).rowCount, 0)
    assert.deepEqual(await readdir(join(f.root, 'tmp')), [])
  } finally { await f.cleanup() }
})

test('create audit failure cannot leave a consumable token and removes the completed ZIP', async () => {
  const f = await fixture()
  try {
    f.service.setAuditFailureForTest(new Error('AUDIT_WRITE_FAILED'))
    await assert.rejects(f.service.createDeployment(RELEASE_ID, { actorId: 'admin-1', sourceIp: null }),
      /AUDIT_WRITE_FAILED/u)
    const tokens = await f.pool.query('select revoked_at, use_count from enrollment_tokens')
    assert.equal(tokens.rows.every((row: any) => row.revoked_at !== null || row.use_count >= 1), true)
    assert.equal((await f.pool.query('select id from audit_log')).rowCount, 0)
    assert.deepEqual(await readdir(join(f.root, 'tmp')), [])
  } finally { await f.cleanup() }
})

test('opaque package handle is one-shot and cleanup removes server-side ZIP', async () => {
  const f = await fixture()
  try {
    const deployment = await f.service.createDeployment(RELEASE_ID, { actorId: 'admin-1', sourceIp: null })
    const stream = f.service.openStream(deployment)
    for await (const _chunk of stream) { /* drain */ }
    await f.service.cleanup(deployment)
    await assert.rejects(async () => { f.service.openStream(deployment) }, /DEPLOYMENT_PACKAGE_INVALID/u)
    assert.deepEqual(await readdir(join(f.root, 'tmp')), [])
  } finally { await f.cleanup() }
})

test('revocation only succeeds once for an unused unexpired deployment token', async () => {
  const f = await fixture()
  try {
    const deployment = await f.service.createDeployment(RELEASE_ID, { actorId: 'admin-1', sourceIp: null })
    await f.service.revokeToken(deployment.id, { actorId: 'admin-1', sourceIp: '198.51.100.7' })
    const row = await f.pool.query('select revoked_at from enrollment_tokens where id = $1', [deployment.id])
    assert.equal(new Date(row.rows[0].revoked_at).toISOString(), NOW.toISOString())
    await assert.rejects(f.service.revokeToken(deployment.id, { actorId: 'admin-1', sourceIp: null }),
      /ENROLLMENT_TOKEN_UNAVAILABLE/u)
    await f.service.cleanup(deployment)
  } finally { await f.cleanup() }
})

test('download outcome is audited before package cleanup and contains no path or token', async () => {
  const f = await fixture()
  try {
    const deployment = await f.service.createDeployment(RELEASE_ID, { actorId: 'admin-1', sourceIp: null })
    await f.service.finishDownload(deployment, 'success', { actorId: 'admin-1', sourceIp: '203.0.113.9' })
    assert.throws(() => f.service.openStream(deployment), /DEPLOYMENT_PACKAGE_INVALID/u)
    const audit = await f.pool.query("select action, outcome, details::text as details, ip_address from audit_log where action = 'deployment_package.download'")
    assert.equal(audit.rowCount, 1); assert.equal(audit.rows[0].outcome, 'success')
    assert.equal(audit.rows[0].ip_address, '203.0.113.9'); assert.equal(audit.rows[0].details.includes(f.root), false)
    assert.equal(audit.rows[0].details.includes(RELEASE_ID), true)
    assert.match(JSON.parse(audit.rows[0].details).tokenFingerprint, /^[a-f0-9]{64}$/u)
  } finally { await f.cleanup() }
})

test('interrupted download is audited once as failed', async () => {
  const f = await fixture()
  try {
    const deployment = await f.service.createDeployment(RELEASE_ID, { actorId: 'admin-1', sourceIp: null })
    await f.service.finishDownload(deployment, 'interrupted', { actorId: 'admin-1', sourceIp: '203.0.113.10' })
    const audit = await f.pool.query("select outcome, details::text as details from audit_log where action = 'deployment_package.download'")
    assert.equal(audit.rowCount, 1); assert.equal(audit.rows[0].outcome, 'failed')
    assert.equal(audit.rows[0].details.includes('interrupted'), true)
  } finally { await f.cleanup() }
})

test('download audit failure persists a recoverable outbox record and always removes the ZIP', async () => {
  const f = await fixture()
  try {
    const deployment = await f.service.createDeployment(RELEASE_ID, { actorId: 'admin-1', sourceIp: null })
    f.service.setDownloadAuditFailureForTest(new Error('AUDIT_UNAVAILABLE'))
    await f.service.finishDownload(deployment, 'success', { actorId: 'admin-1', sourceIp: null })
    assert.throws(() => f.service.openStream(deployment), /DEPLOYMENT_PACKAGE_INVALID/u)
    assert.deepEqual(await readdir(join(f.root, 'tmp')), [])
    const outbox = await f.pool.query('select action, target_id, details::text as details from deployment_audit_outbox')
    assert.equal(outbox.rowCount, 1); assert.equal(outbox.rows[0].action, 'deployment_package.download')
    assert.equal(outbox.rows[0].target_id, deployment.id)
    assert.match(JSON.parse(outbox.rows[0].details).tokenFingerprint, /^[a-f0-9]{64}$/u)
  } finally { await f.cleanup() }
})

test('outbox write failure is surfaced but still removes the ZIP', async () => {
  const f = await fixture()
  try {
    const deployment = await f.service.createDeployment(RELEASE_ID, { actorId: 'admin-1', sourceIp: null })
    f.service.setDownloadAuditFailureForTest(new Error('AUDIT_UNAVAILABLE'))
    await f.pool.query('drop table deployment_audit_outbox')
    await assert.rejects(f.service.finishDownload(deployment, 'success', { actorId: 'admin-1', sourceIp: null }))
    assert.throws(() => f.service.openStream(deployment), /DEPLOYMENT_PACKAGE_INVALID/u)
    assert.deepEqual(await readdir(join(f.root, 'tmp')), [])
  } finally { await f.cleanup() }
})

test('content disposition has safe ASCII fallback and RFC 5987 UTF-8 filename', () => {
  const value = deploymentContentDisposition('PersonalSafer-1.0.0.1-deployment-abcd1234.zip')
  assert.equal(value, `attachment; filename="PersonalSafer-1.0.0.1-deployment-abcd1234.zip"; filename*=UTF-8''PersonalSafer-1.0.0.1-deployment-abcd1234.zip`)
})

test('lists path-free deployment records and derives used, expired, revoked, and unused states', async () => {
  const f = await fixture()
  try {
    const unused = await f.service.createDeployment(RELEASE_ID, { actorId: 'admin-1', sourceIp: null })
    await f.pool.query(`insert into enrollment_tokens(id, token_hash, expires_at, max_uses, use_count, consumed_at,
      created_by, client_release_id, revoked_at) values
      ('00000000-0000-4000-8000-000000000001',$1,$2,1,1,$3,'admin-1',$4,null),
      ('00000000-0000-4000-8000-000000000002',$5,$6,1,0,null,'admin-1',$4,null),
      ('00000000-0000-4000-8000-000000000003',$7,$2,1,0,null,'admin-1',$4,$3)`,
    ['d'.repeat(64), '2026-08-14T00:00:00.000Z', NOW.toISOString(), RELEASE_ID,
      'e'.repeat(64), '2026-08-12T00:00:00.000Z', 'f'.repeat(64)])
    const records = await f.service.listDeployments()
    assert.deepEqual(new Set(records.map((item) => item.status)), new Set(['unused', 'used', 'expired', 'revoked']))
    assert.equal(records.find((item) => item.id === unused.id)?.version, '1.0.0.1')
    assert.equal(records.find((item) => item.status === 'used')?.usedAt, NOW.toISOString())
    assert.equal(records.find((item) => item.status === 'revoked')?.revokedAt, NOW.toISOString())
    const serialized = JSON.stringify(records)
    assert.equal(serialized.includes('tokenHash'), false)
    assert.equal(serialized.includes('tokenFingerprint'), false)
    assert.equal(serialized.includes(f.root), false)
    await f.service.cleanup(unused)
  } finally { await f.cleanup() }
})

test('download tickets are session-bound, expire, and are consumed exactly once', async () => {
  const f = await fixture()
  try {
    const deployment = await f.service.createDeployment(RELEASE_ID, { actorId: 'admin-1', sourceIp: null })
    const ticket = f.service.createDownloadTicket(deployment, { actorId: 'admin-1', sessionId: 'session-1' })
    assert.match(ticket.downloadUrl, /^\/api\/v1\/deployment-downloads\/[A-Za-z0-9_-]{43}$/u)
    assert.equal(JSON.stringify(ticket).includes(f.root), false)
    assert.throws(() => f.service.consumeDownloadTicket(ticket.ticket, { actorId: 'admin-2', sessionId: 'session-1' }),
      /DEPLOYMENT_DOWNLOAD_TICKET_INVALID/u)
    const consumed = f.service.consumeDownloadTicket(ticket.ticket, { actorId: 'admin-1', sessionId: 'session-1' })
    assert.equal(consumed.deployment.id, deployment.id)
    assert.throws(() => f.service.consumeDownloadTicket(ticket.ticket, { actorId: 'admin-1', sessionId: 'session-1' }),
      /DEPLOYMENT_DOWNLOAD_TICKET_INVALID/u)
    await f.service.finishDownload(consumed.deployment, 'success', { actorId: 'admin-1', sourceIp: null })

    const second = await f.service.createDeployment(RELEASE_ID, { actorId: 'admin-1', sourceIp: null })
    const expired = f.service.createDownloadTicket(second, { actorId: 'admin-1', sessionId: 'session-1' }, -1)
    assert.throws(() => f.service.consumeDownloadTicket(expired.ticket, { actorId: 'admin-1', sessionId: 'session-1' }),
      /DEPLOYMENT_DOWNLOAD_TICKET_INVALID/u)
    await f.service.cleanupExpiredDownloadTickets()
    assert.equal((await f.service.listDeployments()).find((item) => item.id === second.id)?.status, 'revoked')
  } finally { await f.cleanup() }
})

test('runtime sweep revokes expired ticket tokens, audits safely, and stop clears scheduling', async () => {
  const f = await fixture()
  try {
    const first = await f.service.createDeployment(RELEASE_ID, { actorId: 'admin-1', sourceIp: null })
    f.service.createDownloadTicket(first, { actorId: 'admin-1', sessionId: 'session-1' }, -1)
    f.service.start(5)
    for (let attempt = 0; attempt < 40; attempt += 1) {
      const row = await f.pool.query("select id from audit_log where action = 'deployment_package.expire'")
      if (row.rowCount) break
      await new Promise((resolve) => setTimeout(resolve, 5))
    }
    const token = await f.pool.query('select revoked_at from enrollment_tokens where id = $1', [first.id])
    assert.notEqual(token.rows[0]?.revoked_at, null)
    const audit = await f.pool.query("select details::text as details from audit_log where action = 'deployment_package.expire'")
    assert.equal(audit.rowCount, 1)
    const details = JSON.parse(audit.rows[0].details)
    assert.equal(details.reason, 'ticket_expired'); assert.equal(details.clientReleaseId, RELEASE_ID)
    assert.match(details.tokenFingerprint, /^[a-f0-9]{64}$/u)
    assert.equal(audit.rows[0].details.includes(f.root), false)
    f.service.stop()

    const second = await f.service.createDeployment(RELEASE_ID, { actorId: 'admin-1', sourceIp: null })
    f.service.createDownloadTicket(second, { actorId: 'admin-1', sessionId: 'session-1' }, -1)
    await new Promise((resolve) => setTimeout(resolve, 20))
    const untouched = await f.pool.query("select id from audit_log where action = 'deployment_package.expire'")
    assert.equal(untouched.rowCount, 1)
    await f.service.cleanupExpiredDownloadTickets()
  } finally { f.service.stop(); await f.cleanup() }
})
