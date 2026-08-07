const { strict: assert } = require('node:assert')
const { mkdtempSync, rmSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const moduleRoot = join(electronRoot, 'main', 'modules')
const sources = [
  'managed_policy.ts',
  'managed_policy_runtime.ts',
  'mock_data.ts',
  'policy_matrix.ts',
  'runtime.ts',
  'policy_store.ts',
  'edr_types.ts',
  'edr_rule_catalog.ts',
  'edr_engine.ts',
].map((name) => join(moduleRoot, name))
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const nowMs = Date.parse('2026-08-07T12:00:00.000Z')

function compile(outputRoot) {
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node',
    '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, ...sources], { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`managed policy contract compilation failed:\n${result.stdout}${result.stderr}`)
}

function validEnvelope() {
  return {
    schemaVersion: 1,
    tenantId: 'tenant-1',
    deviceId: 'device-1',
    generation: 7,
    issuedAt: '2026-08-07T11:59:00.000Z',
    expiresAt: '2026-08-14T12:00:00.000Z',
    minimumAgentVersion: '2.4.0-rc.1+managed',
    agent: { nested: { z: 1, a: 2, value: 'must-remain' }, channels: ['stable', 'preview'] },
    protection: { enabled: true },
    detections: { rules: ['one', 'two'] },
    responses: { isolate: false },
    management: { intervalSeconds: 300 },
    signature: { algorithm: 'ed25519', keyId: 'key-2026-08', value: Buffer.from('signature').toString('base64') },
  }
}

function assertRejected(validate, mutate, expectedCode) {
  const envelope = validEnvelope()
  mutate(envelope)
  const errors = validate(envelope, nowMs)
  assert(errors.includes(expectedCode), `${expectedCode} missing from ${JSON.stringify(errors)}`)
  assert.equal(new Set(errors).size, errors.length, 'validation errors must be deduplicated')
}

function assertNonJsonRejected(validate, canonicalize, invalidValue) {
  const envelope = validEnvelope()
  envelope.agent.invalidValue = invalidValue
  assert(validate(envelope, nowMs).includes('MANAGED_POLICY_NON_JSON_VALUE'))
  assert.throws(() => canonicalize(envelope), /MANAGED_POLICY_NON_JSON_VALUE/)
}

function captureError(operation, label = 'operation') {
  try {
    operation()
  } catch (error) {
    return error
  }
  assert.fail(`expected ${label} to throw`)
}

function main() {
  const outputRoot = mkdtempSync(join(tmpdir(), 'personalsafer-managed-policy-'))
  const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)
  try {
    compile(outputRoot)
    const { canonicalManagedPolicyPayload, validateManagedPolicyEnvelope } = require(compiledModule('main/modules/managed_policy.ts'))
    const { projectManagedPolicyEnvelope } = require(compiledModule('main/modules/managed_policy_runtime.ts'))
    const { getDefaultPolicy } = require(compiledModule('main/modules/mock_data.ts'))
    const { createDefaultEdrPolicy } = require(compiledModule('main/modules/edr_engine.ts'))

    assert.deepEqual(validateManagedPolicyEnvelope(validEnvelope(), nowMs), [])

    const reordered = Object.fromEntries(Object.entries(validEnvelope()).reverse())
    reordered.agent = { channels: ['stable', 'preview'], nested: { a: 2, value: 'must-remain', z: 1 } }
    assert.deepEqual(canonicalManagedPolicyPayload(validEnvelope()), canonicalManagedPolicyPayload(reordered),
      'object key order changed the canonical payload')

    const reversedArray = validEnvelope()
    reversedArray.agent.channels.reverse()
    assert.notDeepEqual(canonicalManagedPolicyPayload(validEnvelope()), canonicalManagedPolicyPayload(reversedArray),
      'array order did not change the canonical payload')

    const firstPayload = canonicalManagedPolicyPayload(validEnvelope()).toString('utf8')
    const changedSignature = validEnvelope()
    changedSignature.signature.value = Buffer.from('different-signature').toString('base64')
    assert.equal(canonicalManagedPolicyPayload(changedSignature).toString('utf8'), firstPayload,
      'signature.value was included in the canonical payload')
    const parsedPayload = JSON.parse(firstPayload)
    assert.deepEqual(parsedPayload.signature, { algorithm: 'ed25519', keyId: 'key-2026-08' })
    assert.equal(parsedPayload.agent.nested.value, 'must-remain',
      'nested properties named value must remain in the payload')

    assertRejected(validateManagedPolicyEnvelope, (value) => { value.schemaVersion = 2 }, 'MANAGED_POLICY_SCHEMA_VERSION_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.tenantId = '   ' }, 'MANAGED_POLICY_TENANT_ID_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.deviceId = '' }, 'MANAGED_POLICY_DEVICE_ID_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.tenantId = 'x'.repeat(129) }, 'MANAGED_POLICY_TENANT_ID_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.generation = 0 }, 'MANAGED_POLICY_GENERATION_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.generation = 0x1_0000_0000 }, 'MANAGED_POLICY_GENERATION_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.generation = 1.5 }, 'MANAGED_POLICY_GENERATION_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.issuedAt = 'not-a-date' }, 'MANAGED_POLICY_ISSUED_AT_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.issuedAt = '2026-08-07' }, 'MANAGED_POLICY_ISSUED_AT_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.issuedAt = '2026-02-30T12:00:00.000Z' }, 'MANAGED_POLICY_ISSUED_AT_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.issuedAt = '2026-08-07t12:00:00.000z' }, 'MANAGED_POLICY_ISSUED_AT_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.issuedAt = '2026-08-07T12:05:00.001Z' }, 'MANAGED_POLICY_ISSUED_AT_IN_FUTURE')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.expiresAt = 'not-a-date' }, 'MANAGED_POLICY_EXPIRES_AT_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.expiresAt = '2026-08-07T11:59:30.000Z' }, 'MANAGED_POLICY_EXPIRED')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.expiresAt = value.issuedAt }, 'MANAGED_POLICY_VALIDITY_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.expiresAt = '2026-09-06T11:59:00.001Z' }, 'MANAGED_POLICY_VALIDITY_TOO_LONG')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.minimumAgentVersion = '2.4.0_rc1' }, 'MANAGED_POLICY_MINIMUM_AGENT_VERSION_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.minimumAgentVersion = 'v'.repeat(65) }, 'MANAGED_POLICY_MINIMUM_AGENT_VERSION_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.agent = [] }, 'MANAGED_POLICY_AGENT_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.protection = null }, 'MANAGED_POLICY_PROTECTION_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.detections = 'rules' }, 'MANAGED_POLICY_DETECTIONS_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.responses = [] }, 'MANAGED_POLICY_RESPONSES_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.management = null }, 'MANAGED_POLICY_MANAGEMENT_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.signature.algorithm = 'hmac-sha256' }, 'MANAGED_POLICY_SIGNATURE_ALGORITHM_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.signature.keyId = '  ' }, 'MANAGED_POLICY_SIGNATURE_KEY_ID_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.signature.keyId = 'k'.repeat(129) }, 'MANAGED_POLICY_SIGNATURE_KEY_ID_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.signature.value = '' }, 'MANAGED_POLICY_SIGNATURE_VALUE_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.signature.value = 'not base64!' }, 'MANAGED_POLICY_SIGNATURE_VALUE_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.signature.value = 'YQ' }, 'MANAGED_POLICY_SIGNATURE_VALUE_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.signature.value = 'YQ=' }, 'MANAGED_POLICY_SIGNATURE_VALUE_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.signature.value = 'YQ==garbage' }, 'MANAGED_POLICY_SIGNATURE_VALUE_INVALID')
    assertRejected(validateManagedPolicyEnvelope, (value) => { value.signature.value = Buffer.alloc(8193).toString('base64') }, 'MANAGED_POLICY_SIGNATURE_VALUE_TOO_LARGE')

    const belowLimit = validEnvelope()
    belowLimit.agent.payload = '界'.repeat(1_300_000)
    assert(Buffer.byteLength(JSON.stringify(belowLimit), 'utf8') < 4 * 1024 * 1024)
    assert.deepEqual(validateManagedPolicyEnvelope(belowLimit, nowMs), [])
    const aboveLimit = validEnvelope()
    aboveLimit.agent.payload = '界'.repeat(1_400_000)
    assert(Buffer.byteLength(JSON.stringify(aboveLimit), 'utf8') > 4 * 1024 * 1024)
    assert(validateManagedPolicyEnvelope(aboveLimit, nowMs).includes('MANAGED_POLICY_ENVELOPE_TOO_LARGE'))

    for (const invalidValue of [undefined, NaN, Infinity, -Infinity, 1n, () => {}, Symbol('invalid'),
      new Date(), new Map(), new Set(), Buffer.from('invalid'), new (class Invalid {})()]) {
      assertNonJsonRejected(validateManagedPolicyEnvelope, canonicalManagedPolicyPayload, invalidValue)
    }
    assertNonJsonRejected(validateManagedPolicyEnvelope, canonicalManagedPolicyPayload, { toJSON: () => 'hidden' })
    assertNonJsonRejected(validateManagedPolicyEnvelope, canonicalManagedPolicyPayload, Object.create({ inherited: true }))

    const throwingGetter = validEnvelope()
    Object.defineProperty(throwingGetter.agent, 'invalidValue', {
      enumerable: true,
      get() { throw new Error('getter must not escape validation') },
    })
    assert.deepEqual(validateManagedPolicyEnvelope(throwingGetter, nowMs), ['MANAGED_POLICY_NON_JSON_VALUE'])
    assert.throws(() => canonicalManagedPolicyPayload(throwingGetter), /MANAGED_POLICY_NON_JSON_VALUE/)

    assert.doesNotThrow(() => validateManagedPolicyEnvelope(null, nowMs))
    const cyclic = validEnvelope()
    cyclic.agent.self = cyclic.agent
    assert.doesNotThrow(() => validateManagedPolicyEnvelope(cyclic, nowMs))
    assert(validateManagedPolicyEnvelope(cyclic, nowMs).includes('MANAGED_POLICY_NON_JSON_VALUE'))
    assert.throws(() => canonicalManagedPolicyPayload(cyclic), /MANAGED_POLICY_NON_JSON_VALUE/)

    const multipleErrors = validEnvelope()
    Object.assign(multipleErrors, {
      schemaVersion: 2,
      tenantId: ' ',
      deviceId: '',
      generation: 0,
      issuedAt: 'invalid',
      expiresAt: 'invalid',
      minimumAgentVersion: 'bad_version',
      agent: [],
    })
    multipleErrors.signature = { algorithm: 'unknown', keyId: '', value: 'garbage!' }
    assert.deepEqual(validateManagedPolicyEnvelope(multipleErrors, nowMs), [
      'MANAGED_POLICY_SCHEMA_VERSION_INVALID',
      'MANAGED_POLICY_TENANT_ID_INVALID',
      'MANAGED_POLICY_DEVICE_ID_INVALID',
      'MANAGED_POLICY_GENERATION_INVALID',
      'MANAGED_POLICY_ISSUED_AT_INVALID',
      'MANAGED_POLICY_EXPIRES_AT_INVALID',
      'MANAGED_POLICY_MINIMUM_AGENT_VERSION_INVALID',
      'MANAGED_POLICY_AGENT_INVALID',
      'MANAGED_POLICY_SIGNATURE_ALGORITHM_INVALID',
      'MANAGED_POLICY_SIGNATURE_KEY_ID_INVALID',
      'MANAGED_POLICY_SIGNATURE_VALUE_INVALID',
    ])

    const runtimeEnvelope = () => {
      const envelope = validEnvelope()
      const currentTime = Date.now()
      envelope.issuedAt = new Date(currentTime - 60_000).toISOString()
      envelope.expiresAt = new Date(currentTime + 7 * 24 * 60 * 60_000).toISOString()
      envelope.protection = { ...getDefaultPolicy(), policyGeneration: envelope.generation }
      envelope.detections = { ...createDefaultEdrPolicy(), policyGeneration: envelope.generation }
      envelope.management = { intervalSeconds: 300, nested: { enabled: true } }
      envelope.agent = { channel: 'stable', nested: { enabled: true } }
      return envelope
    }
    const envelope = runtimeEnvelope()
    const originalEnvelope = structuredClone(envelope)
    const projection = projectManagedPolicyEnvelope(envelope)
    assert.deepEqual(Object.keys(projection).sort(), [
      'agent', 'edrPolicy', 'generation', 'management', 'protectionPolicy',
    ])
    assert.equal(projection.generation, envelope.generation)
    assert.equal(projection.protectionPolicy.policyGeneration, envelope.generation)
    assert.equal(projection.edrPolicy.policyGeneration, envelope.generation)
    assert.equal(envelope.protection.applicationControl.autoDiscoverSyncDirectories, true)
    assert.equal(projection.protectionPolicy.applicationControl.autoDiscoverSyncDirectories, false)
    for (const policy of [projection.protectionPolicy, projection.edrPolicy]) {
      assert.equal('signature' in policy, false)
      assert.equal('tenantId' in policy, false)
      assert.equal('deviceId' in policy, false)
    }
    projection.management.nested.enabled = false
    projection.agent.nested.enabled = false
    assert.equal(envelope.management.nested.enabled, true)
    assert.equal(envelope.agent.nested.enabled, true)
    assert.deepEqual(envelope, originalEnvelope, 'projection modified the managed envelope')

    const invalidEnvelope = runtimeEnvelope()
    invalidEnvelope.schemaVersion = 2
    assert.throws(() => projectManagedPolicyEnvelope(invalidEnvelope),
      /MANAGED_POLICY_ENVELOPE_INVALID:MANAGED_POLICY_SCHEMA_VERSION_INVALID/)

    const protectionUnknownFields = [
      ['futureField', (value) => { value.protection.futureField = true }],
      ['fileActions.futureAction', (value) => { value.protection.fileActions.futureAction = 'block' }],
      ['applicationControl.__proto__', (value) => {
        Object.defineProperty(value.protection.applicationControl, '__proto__', {
          value: 'private', enumerable: true, configurable: true, writable: true,
        })
      }],
      ['fileContentInspection.ocr.apiToken', (value) => { value.protection.fileContentInspection.ocr.apiToken = 'private' }],
      ['endpointControls.usb.apiToken', (value) => { value.protection.endpointControls.usb.apiToken = 'private' }],
      ['unifiedRules[0].apiToken', (value) => {
        value.protection.unifiedRules.push({ id: 'rule-1', action: 'audit', subjects: {}, apiToken: 'private' })
      }],
      ['unifiedRules[0].subjects.apiToken', (value) => {
        value.protection.unifiedRules.push({ id: 'rule-1', action: 'audit', subjects: { apiToken: 'private' } })
      }],
      ['endpointControls.registry.targets[0].apiToken', (value) => {
        value.protection.endpointControls.registry.targets.push({ path: 'HKLM\\Software', action: 'audit', apiToken: 'private' })
      }],
      ['fileContentInspection.dictionaries[0].apiToken', (value) => {
        value.protection.fileContentInspection.dictionaries.push({ id: 'd1', terms: ['one'], apiToken: 'private' })
      }],
      ['fileContentInspection.edmRecords[0].apiToken', (value) => {
        value.protection.fileContentInspection.edmRecords.push({ id: 'e1', fields: ['one', 'two'], apiToken: 'private' })
      }],
      ['fileContentInspection.labels[0].apiToken', (value) => {
        value.protection.fileContentInspection.labels.push({ id: 'l1', patterns: ['one'], apiToken: 'private' })
      }],
    ]
    for (const [path, mutate] of protectionUnknownFields) {
      const value = runtimeEnvelope()
      mutate(value)
      assert.equal(captureError(() => projectManagedPolicyEnvelope(value), path).message,
        `MANAGED_POLICY_PROTECTION_FIELD_UNKNOWN:${path}`)
    }

    const invalidProtection = runtimeEnvelope()
    invalidProtection.protection.fileActions.create = 'invalid'
    const protectionError = captureError(() => projectManagedPolicyEnvelope(invalidProtection))
    assert.equal(protectionError.message, 'MANAGED_POLICY_PROTECTION_INVALID')
    assert(protectionError.cause instanceof Error)
    assert.match(protectionError.cause.message, /Invalid file action: create/)

    const protectionBeforeDetections = runtimeEnvelope()
    protectionBeforeDetections.protection.fileActions.create = 'invalid'
    protectionBeforeDetections.detections.apiToken = 'private'
    assert.equal(captureError(() => projectManagedPolicyEnvelope(protectionBeforeDetections)).message,
      'MANAGED_POLICY_PROTECTION_INVALID')

    const detectionUnknownFields = [
      ['apiToken', (value) => { value.detections.apiToken = 'private' }],
      ['management', (value) => { value.detections.management = { token: 'private' } }],
      ['rules[0].apiToken', (value) => { value.detections.rules[0].apiToken = 'private' }],
      ['rules[0].exceptions[0].apiToken', (value) => {
        value.detections.rules[0].exceptions.push({
          id: 'exception-1', processNames: ['cmd.exe'], publishers: ['Example'], apiToken: 'private',
        })
      }],
      ['managementEndpoints[0].apiToken', (value) => {
        value.detections.managementEndpoints.push({
          id: 'management-1', purpose: 'management', family: 'ipv4', address: '127.0.0.1', prefixLength: 32,
          protocol: 'tcp', port: 443, expiresAtMs: value.detections.issuedAtMs + 60_000, apiToken: 'private',
        })
      }],
      ['responseAuthorizations[0].apiToken', (value) => {
        value.detections.responseAuthorizations[0].apiToken = 'private'
      }],
    ]
    for (const [path, mutate] of detectionUnknownFields) {
      const value = runtimeEnvelope()
      mutate(value)
      assert.equal(captureError(() => projectManagedPolicyEnvelope(value), path).message,
        `MANAGED_POLICY_DETECTIONS_FIELD_UNKNOWN:${path}`)
    }

    const missingRulePack = runtimeEnvelope()
    delete missingRulePack.detections.rules
    const missingRulePackError = captureError(() => projectManagedPolicyEnvelope(missingRulePack))
    assert.equal(missingRulePackError.message, 'MANAGED_POLICY_DETECTIONS_INVALID')
    assert.equal(missingRulePackError.cause.message, 'EDR_POLICY_INVALID')
    const incompleteRulePack = runtimeEnvelope()
    incompleteRulePack.detections.rules.pop()
    const incompleteRulePackError = captureError(() => projectManagedPolicyEnvelope(incompleteRulePack))
    assert.equal(incompleteRulePackError.message, 'MANAGED_POLICY_DETECTIONS_INVALID')
    assert.equal(incompleteRulePackError.cause.message, 'EDR_POLICY_INVALID')

    const protectionMismatch = runtimeEnvelope()
    protectionMismatch.protection.policyGeneration--
    assert.throws(() => projectManagedPolicyEnvelope(protectionMismatch),
      /MANAGED_POLICY_PROTECTION_GENERATION_MISMATCH/)
    const missingProtectionGeneration = runtimeEnvelope()
    delete missingProtectionGeneration.protection.policyGeneration
    assert.throws(() => projectManagedPolicyEnvelope(missingProtectionGeneration),
      /MANAGED_POLICY_PROTECTION_GENERATION_MISMATCH/)
    const detectionMismatch = runtimeEnvelope()
    detectionMismatch.detections.policyGeneration--
    assert.throws(() => projectManagedPolicyEnvelope(detectionMismatch),
      /MANAGED_POLICY_DETECTION_GENERATION_MISMATCH/)
    const missingDetectionGeneration = runtimeEnvelope()
    delete missingDetectionGeneration.detections.policyGeneration
    assert.throws(() => projectManagedPolicyEnvelope(missingDetectionGeneration),
      /MANAGED_POLICY_DETECTION_GENERATION_MISMATCH/)

    for (const field of ['management', 'agent']) {
      const inheritedValue = runtimeEnvelope()
      inheritedValue[field] = Object.create({ polluted: true })
      assert.throws(() => projectManagedPolicyEnvelope(inheritedValue),
        /MANAGED_POLICY_ENVELOPE_INVALID:MANAGED_POLICY_NON_JSON_VALUE/)
      const nonJsonValue = runtimeEnvelope()
      nonJsonValue[field].invalid = undefined
      assert.throws(() => projectManagedPolicyEnvelope(nonJsonValue),
        /MANAGED_POLICY_ENVELOPE_INVALID:MANAGED_POLICY_NON_JSON_VALUE/)
    }

    process.stdout.write('Managed policy contract passed.\n')
  } finally {
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
