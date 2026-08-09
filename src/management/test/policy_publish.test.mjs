import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import Fastify from 'fastify'
import { newDb } from 'pg-mem'

import { runMigrations } from '../src/database.ts'
import { canonicalJson } from '../src/policy/canonical_json.ts'
import { compilePolicyEnvelope } from '../src/policy/policy_compiler.ts'
import { parsePolicyForm } from '../src/policy/policy_form.ts'
import { PolicyService } from '../src/policy/policy_service.ts'
import { PolicySigner } from '../src/policy/policy_signer.ts'
import { PolicyRepository } from '../src/repositories/policy_repository.ts'
import { registerAgentPolicyRoutes } from '../src/routes/agent_policy.ts'

const here = dirname(fileURLToPath(import.meta.url))
const migrationDirectory = join(here, '..', 'src', 'migrations')
const now = new Date('2026-08-10T00:00:00.000Z')
const rulePack = {
  schemaVersion: 1,
  rulePackVersion: '2.0.0',
  defaults: {
    policyLifetimeMs: 31_622_400_000,
    ransomwareWindowMs: 10_000,
    ransomwareDistinctFileThreshold: 20,
    ransomwareDistinctDirectoryThreshold: 3,
    scriptChainWindowMs: 60_000,
    archiveExfilWindowMs: 600_000,
    lateralMovementWindowMs: 300_000,
    c2ObservationWindowMs: 1_800_000,
    incidentCooldownMs: 30_000,
    maxProcessTreeTargets: 256,
    responseDeadlineMs: 30_000,
  },
  rules: [
    { id: 'EDR-CRED-001', name: 'Credential access', version: 1, severity: 'critical', defaultMode: 'block',
      defaultResponse: 'block_operation', defaultFailureMode: 'fail_closed', blockSupported: true,
      requiredCapabilities: ['process_handle_sensor'], authorizedActions: ['suspend_process_tree'] },
    { id: 'EDR-PROC-001', name: 'Suspicious process', version: 1, severity: 'high', defaultMode: 'audit',
      defaultResponse: 'alert', defaultFailureMode: 'audit', blockSupported: false,
      requiredCapabilities: ['process_snapshot'], authorizedActions: ['quarantine_file'] },
  ],
}

const form = {
  name: 'Default endpoint protection',
  dlp: { enabled: false, mode: 'block', keywords: [], blockedDomains: [] },
  edr: { enabled: true, profile: 'balanced' },
  audit: { enabled: true, retentionDays: 30 },
}

async function fixture() {
  const memory = newDb({ autoCreateForeignKeyIndices: true })
  const adapter = memory.adapters.createPg()
  const pool = new adapter.Pool()
  await runMigrations(pool, migrationDirectory)
  const signer = await PolicySigner.generate('policy-key-test')
  const repository = new PolicyRepository(pool)
  const service = new PolicyService(repository, signer, {
    tenantId: 'tenant-local',
    minimumAgentVersion: '1.0.0.1',
    rulePack,
    now: () => new Date(now),
  })
  return { pool, signer, service }
}

test('form parser rejects unknown and unbounded fields', () => {
  assert.throws(() => parsePolicyForm({ ...form, rawKernelRule: true }), /POLICY_FORM_FIELD_UNKNOWN/)
  assert.throws(() => parsePolicyForm({ ...form, dlp: { ...form.dlp, keywords: ['x'.repeat(600)] } }),
    /POLICY_FORM_KEYWORD_INVALID/)
})

test('compiler explicitly disables DLP and maps the EDR rule pack', async () => {
  const signer = await PolicySigner.generate('compile-key')
  const envelope = await compilePolicyEnvelope(parsePolicyForm(form), {
    generation: 4,
    deviceId: 'device-1',
    tenantId: 'tenant-local',
    minimumAgentVersion: '1.0.0.1',
    issuedAt: now,
    rulePack,
    signer,
  })
  assert.equal(envelope.protection.fileFilterEnabled, false)
  assert.equal(envelope.protection.networkFilterEnabled, false)
  assert.equal(envelope.protection.auditEnabled, true)
  assert.equal(envelope.detections.rules.length, 2)
  assert.equal(envelope.detections.rules[0].mode, 'block')
  assert.equal(await signer.verifyEnvelope(envelope), true)
  assert.equal(canonicalJson({ b: 2, a: 1 }), '{"a":1,"b":2}')
})

test('compiler accepts the shipped JSON EDR rule pack without compiled rule duplication', async () => {
  const shipped = JSON.parse(await readFile(join(here, '..', '..', 'electron', 'rules', 'edr-rule-pack.v2.json'), 'utf8'))
  const signer = await PolicySigner.generate('shipped-pack-key')
  const envelope = await compilePolicyEnvelope(parsePolicyForm(form), {
    generation: 5,
    deviceId: 'device-shipped',
    tenantId: 'tenant-local',
    minimumAgentVersion: '1.0.0.1',
    issuedAt: now,
    rulePack: shipped,
    signer,
  })
  assert.equal(envelope.detections.rules.length, shipped.rules.length)
  assert.equal(envelope.detections.rulePackVersion, shipped.rulePackVersion)
})

test('rollback creates a new higher generation and never mutates history', async () => {
  const { pool, service } = await fixture()
  const first = await service.publish(form, null)
  const second = await service.publish({ ...form, dlp: { ...form.dlp, enabled: true } }, null)
  const rollback = await service.rollback(first.id, null)
  assert.ok(rollback.generation > second.generation)
  const envelope = await service.currentEnvelope('device-1')
  assert.equal(envelope.envelope.protection.fileFilterEnabled, false)
  await pool.end()
})

test('agent policy retrieval uses ETag and emits a device-bound signed envelope', async () => {
  const { pool, service, signer } = await fixture()
  await service.publish(form, null)
  const app = Fastify()
  registerAgentPolicyRoutes(app, service, async () => 'device-route')
  const first = await app.inject({ method: 'GET', url: '/api/v1/agent/policy' })
  assert.equal(first.statusCode, 200)
  assert.equal(first.json().deviceId, 'device-route')
  assert.equal(await signer.verifyEnvelope(first.json()), true)
  const second = await app.inject({ method: 'GET', url: '/api/v1/agent/policy',
    headers: { 'if-none-match': first.headers.etag } })
  assert.equal(second.statusCode, 304)
  await app.close()
  await pool.end()
})
