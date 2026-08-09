import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import { newDb } from 'pg-mem'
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
import { EnrollmentService } from '../src/pki/enrollment.ts'
import { runMigrations } from '../src/database.ts'
import { registerAgentEnrollmentRoutes } from '../src/routes/agent_enrollment.ts'

const here = dirname(fileURLToPath(import.meta.url))
const migrationDirectory = join(here, '..', 'src', 'migrations')
const now = new Date('2026-08-10T00:00:00.000Z')

async function fixture() {
  const memory = newDb({ autoCreateForeignKeyIndices: true })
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
  const service = new EnrollmentService(pool, authority, { now: () => new Date(now) })
  return { pool, service, caOptions }
}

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
  assert.match(String(results.find((result) => result.status === 'rejected')?.reason), /ENROLLMENT_TOKEN_UNAVAILABLE/)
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

test('agent enrollment route returns a managed certificate without accepting a device id', async () => {
  const { pool, service } = await fixture()
  const token = await service.createToken({ expiresAt: '2026-08-10T00:05:00.000Z', actorId: null })
  const app = Fastify()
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
  assert.equal(response.statusCode, 201)
  assert.notEqual(response.json().deviceId, 'attacker-selected')
  await app.close()
  await pool.end()
})
