const { strict: assert } = require('node:assert')
const { existsSync, mkdtempSync, rmSync } = require('node:fs')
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
const compiler = [
  join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc'),
  join(electronRoot, 'node_modules', '.ignored', 'typescript', 'bin', 'tsc'),
].find(existsSync)
const nowMs = Date.parse('2026-08-07T12:00:00.000Z')

function compile(outputRoot) {
  assert(compiler, 'TypeScript compiler is unavailable')
  const compilerArgs = [compiler, '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node',
    '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot]
  if (!existsSync(join(electronRoot, 'node_modules', '@types', 'node'))) {
    compilerArgs.push('--typeRoots', join(electronRoot, 'node_modules', '.ignored', '@types'))
  }
  const result = spawnSync(process.execPath, [...compilerArgs, ...sources], { cwd: electronRoot, encoding: 'utf8' })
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
    minimumAgentVersion: '1.0.0.1',
    agent: {
      collection: { processes: true, files: true, network: true, securityEvents: true },
      retention: { eventDays: 30, maxBytes: 1048576 },
      upload: { enabled: true, batchSize: 100, intervalSeconds: 300 },
      update: { channel: 'stable', automatic: true },
      notifications: { enabled: true, minimumSeverity: 'warning', displaySeconds: 30 },
    },
    protection: { enabled: true, value: 'must-remain' },
    detections: { rules: ['one', 'two'] },
    responses: {
      defaults: { actions: ['terminate_process'], maxTargets: 10, timeoutMs: 30000, failureMode: 'audit' },
      rules: [{ ruleId: 'rule-1', actions: ['isolate_network'], maxTargets: 1, timeoutMs: 10000, failureMode: 'deny' }],
    },
    management: {
      endpoints: [{ id: 'primary', httpsUrl: 'https://console.example', websocketUrl: 'wss://console.example/agent/v1/control', priority: 1 }],
      tls: { minimumVersion: '1.2', requireMutualTls: true, trustAnchorIds: ['root-1', 'root-2'] },
      connection: { heartbeatSeconds: 30, pollIntervalSeconds: 300, requestTimeoutMs: 15000, maxBackoffSeconds: 300 },
      bypass: { addresses: ['10.0.0.1'], ports: [443] },
    },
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

    const unknownEnvelopeFields = [
      ['privateKey', (value) => { value.privateKey = 'private' }],
      ['signature.privateKey', (value) => { value.signature.privateKey = 'private' }],
      ['agent.secret', (value) => { value.agent.secret = 'private' }],
      ['agent.notifications.secret', (value) => { value.agent.notifications.secret = 'private' }],
      ['responses.defaults.secret', (value) => { value.responses.defaults.secret = 'private' }],
      ['responses.rules[0].secret', (value) => { value.responses.rules[0].secret = 'private' }],
      ['management.apiToken', (value) => { value.management.apiToken = 'private' }],
      ['management.connection.secret', (value) => { value.management.connection.secret = 'private' }],
      ['agent.prototype', (value) => {
        Object.defineProperty(value.agent, 'prototype', {
          value: 'private', enumerable: true, configurable: true, writable: true,
        })
      }],
      ['agent.constructor', (value) => {
        Object.defineProperty(value.agent, 'constructor', {
          value: 'private', enumerable: true, configurable: true, writable: true,
        })
      }],
      ['management.__proto__', (value) => {
        Object.defineProperty(value.management, '__proto__', {
          value: 'private', enumerable: true, configurable: true, writable: true,
        })
      }],
    ]
    for (const [path, mutate] of unknownEnvelopeFields) {
      const value = validEnvelope()
      mutate(value)
      assert(validateManagedPolicyEnvelope(value, nowMs).includes('MANAGED_POLICY_FIELD_UNKNOWN:' + path),
        'unknown managed field was accepted: ' + path)
    }
    const unboundedUnknown = validEnvelope()
    unboundedUnknown.agent['x'.repeat(1000) + '\nprivate'] = true
    const unboundedError = validateManagedPolicyEnvelope(unboundedUnknown, nowMs)
      .find((error) => error.startsWith('MANAGED_POLICY_FIELD_UNKNOWN:'))
    assert(unboundedError)
    assert(unboundedError.length <= 256)
    assert.equal(unboundedError.includes('\n'), false)

    for (const field of ['agent', 'management', 'responses', 'signature']) {
      const inheritedEnvelope = validEnvelope()
      const inheritedValue = inheritedEnvelope[field]
      delete inheritedEnvelope[field]
      try {
        Object.defineProperty(Object.prototype, field, {
          value: inheritedValue, enumerable: false, configurable: true, writable: true,
        })
        assert(validateManagedPolicyEnvelope(inheritedEnvelope, nowMs)
          .includes('MANAGED_POLICY_FIELD_MISSING:' + field))
        const unsignedInheritedPayload = JSON.parse(canonicalManagedPolicyPayload(inheritedEnvelope).toString('utf8'))
        assert.equal(Object.hasOwn(unsignedInheritedPayload, field), false)
      } finally {
        delete Object.prototype[field]
      }
    }
    const inheritedPolicyIdEnvelope = validEnvelope()
    delete inheritedPolicyIdEnvelope.generation
    try {
      Object.defineProperty(Object.prototype, 'policyId', {
        value: 'inherited-policy', enumerable: false, configurable: true,
      })
      assert(validateManagedPolicyEnvelope(inheritedPolicyIdEnvelope, nowMs)
        .includes('MANAGED_POLICY_FIELD_MISSING:generation'))
      const payload = JSON.parse(canonicalManagedPolicyPayload(inheritedPolicyIdEnvelope).toString('utf8'))
      assert.equal(Object.hasOwn(payload, 'policyId'), false)
      assert.equal(Object.hasOwn(payload, 'generation'), false)
    } finally {
      delete Object.prototype.policyId
    }

    assertRejected(validateManagedPolicyEnvelope,
      (value) => { value.agent.notifications = [] }, 'MANAGED_POLICY_AGENT_INVALID')
    assertRejected(validateManagedPolicyEnvelope,
      (value) => { value.agent.upload.batchSize = '100' }, 'MANAGED_POLICY_AGENT_INVALID')
    assertRejected(validateManagedPolicyEnvelope,
      (value) => { value.responses.rules = {} }, 'MANAGED_POLICY_RESPONSES_INVALID')
    assertRejected(validateManagedPolicyEnvelope,
      (value) => { value.responses.rules[0].actions = 'isolate_network' }, 'MANAGED_POLICY_RESPONSES_INVALID')
    assertRejected(validateManagedPolicyEnvelope,
      (value) => { value.management.endpoints = {} }, 'MANAGED_POLICY_MANAGEMENT_INVALID')
    assertRejected(validateManagedPolicyEnvelope,
      (value) => { value.management.connection.heartbeatSeconds = '30' }, 'MANAGED_POLICY_MANAGEMENT_INVALID')
    assertRejected(validateManagedPolicyEnvelope,
      (value) => { value.minimumAgentVersion = '999999999999999999999.0.0.0' },
      'MANAGED_POLICY_MINIMUM_AGENT_VERSION_INVALID')

    const reordered = Object.fromEntries(Object.entries(validEnvelope()).reverse())
    reordered.agent = structuredClone(validEnvelope().agent)
    assert.deepEqual(canonicalManagedPolicyPayload(validEnvelope()), canonicalManagedPolicyPayload(reordered),
      'object key order changed the canonical payload')

    const reversedArray = validEnvelope()
    reversedArray.management.tls.trustAnchorIds.reverse()
    assert.notDeepEqual(canonicalManagedPolicyPayload(validEnvelope()), canonicalManagedPolicyPayload(reversedArray),
      'array order did not change the canonical payload')

    const firstPayload = canonicalManagedPolicyPayload(validEnvelope()).toString('utf8')
    const changedSignature = validEnvelope()
    changedSignature.signature.value = Buffer.from('different-signature').toString('base64')
    assert.equal(canonicalManagedPolicyPayload(changedSignature).toString('utf8'), firstPayload,
      'signature.value was included in the canonical payload')
    const parsedPayload = JSON.parse(firstPayload)
    assert.deepEqual(parsedPayload.signature, { algorithm: 'ed25519', keyId: 'key-2026-08' })
    assert.equal(parsedPayload.protection.value, 'must-remain',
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
    belowLimit.agent.update.channel = '界'.repeat(1_300_000)
    assert(Buffer.byteLength(JSON.stringify(belowLimit), 'utf8') < 4 * 1024 * 1024)
    assert.deepEqual(validateManagedPolicyEnvelope(belowLimit, nowMs), [])
    const aboveLimit = validEnvelope()
    aboveLimit.agent.update.channel = '界'.repeat(1_400_000)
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
      envelope.minimumAgentVersion = '1.0.0.1'
      return envelope
    }
    const envelope = runtimeEnvelope()
    const originalEnvelope = structuredClone(envelope)
    const projection = projectManagedPolicyEnvelope(envelope, '1.0.0.1')
    assert.deepEqual(Object.keys(projection).sort(), [
      'agent', 'edrPolicy', 'generation', 'management', 'protectionPolicy', 'responses',
    ])
    assert.equal(projection.generation, envelope.generation)
    assert.equal(projection.protectionPolicy.policyGeneration, envelope.generation)
    assert.deepEqual(projection.protectionPolicy.controlPlaneOrigins, [
      'https://console.example', 'wss://console.example',
    ])
    assert.equal(projection.edrPolicy.policyGeneration, envelope.generation)
    assert.equal(envelope.protection.applicationControl.autoDiscoverSyncDirectories, true)
    assert.equal(projection.protectionPolicy.applicationControl.autoDiscoverSyncDirectories, false)
    for (const policy of [projection.protectionPolicy, projection.edrPolicy]) {
      assert.equal('signature' in policy, false)
      assert.equal('tenantId' in policy, false)
      assert.equal('deviceId' in policy, false)
    }
    projection.management.connection.heartbeatSeconds = 60
    projection.agent.notifications.enabled = false
    assert.equal(envelope.management.connection.heartbeatSeconds, 30)
    assert.equal(envelope.agent.notifications.enabled, true)
    assert.deepEqual(envelope, originalEnvelope, 'projection modified the managed envelope')
    assert.equal(/apiToken|privateKey|secret/.test(JSON.stringify(projection)), false)

    const pollutedEnvelope = runtimeEnvelope()
    delete pollutedEnvelope.responses.rules[0].ruleId
    delete pollutedEnvelope.agent.update.automatic
    delete pollutedEnvelope.management.connection.heartbeatSeconds
    let pollutedProjection
    try {
      Object.defineProperties(Object.prototype, {
        ruleId: { value: 'prototype-rule', enumerable: false, configurable: true },
        automatic: { value: false, enumerable: false, configurable: true },
        heartbeatSeconds: { value: 999, enumerable: false, configurable: true },
      })
      pollutedProjection = projectManagedPolicyEnvelope(pollutedEnvelope, '1.0.0.1')
    } finally {
      delete Object.prototype.ruleId
      delete Object.prototype.automatic
      delete Object.prototype.heartbeatSeconds
    }
    assert.equal(Object.hasOwn(pollutedProjection.responses.defaults, 'ruleId'), false)
    assert.equal(Object.hasOwn(pollutedProjection.responses.rules[0], 'ruleId'), false)
    assert.equal(Object.hasOwn(pollutedProjection.agent.update, 'automatic'), false)
    assert.equal(Object.hasOwn(pollutedProjection.management.connection, 'heartbeatSeconds'), false)
    assert.deepEqual(pollutedEnvelope.responses.rules[0], {
      actions: ['isolate_network'], maxTargets: 1, timeoutMs: 10000, failureMode: 'deny',
    })

    for (const field of ['agent', 'management', 'responses']) {
      const inheritedRuntimeEnvelope = runtimeEnvelope()
      const inheritedValue = inheritedRuntimeEnvelope[field]
      delete inheritedRuntimeEnvelope[field]
      try {
        Object.defineProperty(Object.prototype, field, {
          value: inheritedValue, enumerable: false, configurable: true, writable: true,
        })
        assert.equal(captureError(
          () => projectManagedPolicyEnvelope(inheritedRuntimeEnvelope, '1.0.0.1')).message,
        'MANAGED_POLICY_ENVELOPE_INVALID:MANAGED_POLICY_FIELD_MISSING:' + field)
      } finally {
        delete Object.prototype[field]
      }
    }

    for (const field of ['rules', 'managementEndpoints', 'responseAuthorizations']) {
      const inheritedDetectionsEnvelope = runtimeEnvelope()
      const inheritedValue = inheritedDetectionsEnvelope.detections[field]
      delete inheritedDetectionsEnvelope.detections[field]
      try {
        Object.defineProperty(Object.prototype, field, {
          value: inheritedValue, enumerable: false, configurable: true, writable: true,
        })
        const payload = JSON.parse(canonicalManagedPolicyPayload(inheritedDetectionsEnvelope).toString('utf8'))
        assert.equal(Object.hasOwn(payload.detections, field), false)
        assert.equal(captureError(
          () => projectManagedPolicyEnvelope(inheritedDetectionsEnvelope, '1.0.0.1')).message,
        'MANAGED_POLICY_DETECTIONS_INVALID')
      } finally {
        delete Object.prototype[field]
      }
    }

    const inheritedNestedDetectionCases = [
      ['requiredCapabilities', (value) => value.detections.rules[0]],
      ['actions', (value) => value.detections.responseAuthorizations[0]],
    ]
    for (const [field, selectTarget] of inheritedNestedDetectionCases) {
      const inheritedNestedEnvelope = runtimeEnvelope()
      const target = selectTarget(inheritedNestedEnvelope)
      const inheritedValue = target[field]
      delete target[field]
      try {
        Object.defineProperty(Object.prototype, field, {
          value: inheritedValue, enumerable: false, configurable: true, writable: true,
        })
        assert.equal(captureError(
          () => projectManagedPolicyEnvelope(inheritedNestedEnvelope, '1.0.0.1')).message,
        'MANAGED_POLICY_DETECTIONS_INVALID')
      } finally {
        delete Object.prototype[field]
      }
    }

    const inheritedEndpointEnvelope = runtimeEnvelope()
    inheritedEndpointEnvelope.detections.managementEndpoints.push({
      id: 'management-1',
      purpose: 'management',
      family: 'ipv4',
      address: '127.0.0.1',
      prefixLength: 32,
      protocol: 'tcp',
      port: 443,
      expiresAtMs: inheritedEndpointEnvelope.detections.issuedAtMs + 60_000,
    })
    const inheritedEndpoint = inheritedEndpointEnvelope.detections.managementEndpoints[0]
    delete inheritedEndpoint.address
    try {
      Object.defineProperty(Object.prototype, 'address', {
        value: '127.0.0.1', enumerable: false, configurable: true, writable: true,
      })
      assert.equal(captureError(
        () => projectManagedPolicyEnvelope(inheritedEndpointEnvelope, '1.0.0.1')).message,
      'MANAGED_POLICY_DETECTIONS_INVALID')
    } finally {
      delete Object.prototype.address
    }

    const inheritedProtectionCases = [
      ['fileActions', { create: 'block' }, (projected) => {
        assert.notEqual(projected.fileActions.create, 'block')
      }],
      ['networkActions', { https: 'block' }, (projected) => {
        assert.notEqual(projected.networkActions.https, 'block')
      }],
      ['applicationControl', {
        enabled: false, imProcessNames: ['PrototypeInjected.exe'], autoDiscoverSyncDirectories: false,
      }, (projected) => {
        assert.equal(projected.applicationControl.enabled, true)
        assert.equal(projected.applicationControl.imProcessNames.includes('PrototypeInjected.exe'), false)
      }],
    ]
    for (const [field, inheritedValue, verify] of inheritedProtectionCases) {
      const inheritedProtectionEnvelope = runtimeEnvelope()
      delete inheritedProtectionEnvelope.protection[field]
      try {
        Object.defineProperty(Object.prototype, field, {
          value: inheritedValue, enumerable: false, configurable: true, writable: true,
        })
        const payload = JSON.parse(canonicalManagedPolicyPayload(inheritedProtectionEnvelope).toString('utf8'))
        assert.equal(Object.hasOwn(payload.protection, field), false)
        const inheritedProtectionProjection = projectManagedPolicyEnvelope(inheritedProtectionEnvelope, '1.0.0.1')
        verify(inheritedProtectionProjection.protectionPolicy)
      } finally {
        delete Object.prototype[field]
      }
    }

    assert.doesNotThrow(() => projectManagedPolicyEnvelope(runtimeEnvelope(), '1.0.0.2'))
    assert.doesNotThrow(() => projectManagedPolicyEnvelope(runtimeEnvelope(), '1.0.1'))
    assert.equal(captureError(() => projectManagedPolicyEnvelope(runtimeEnvelope(), '1.0.0.0')).message,
      'MANAGED_POLICY_AGENT_VERSION_UNSUPPORTED')
    assert.equal(captureError(() => projectManagedPolicyEnvelope(runtimeEnvelope(), '1.0.0-beta')).message,
      'MANAGED_POLICY_CURRENT_AGENT_VERSION_INVALID')
    assert.equal(captureError(() => projectManagedPolicyEnvelope(runtimeEnvelope(), '1.0.0.1extra')).message,
      'MANAGED_POLICY_CURRENT_AGENT_VERSION_INVALID')

    const invalidEnvelope = runtimeEnvelope()
    invalidEnvelope.schemaVersion = 2
    assert.throws(() => projectManagedPolicyEnvelope(invalidEnvelope, '1.0.0.1'),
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
      assert.equal(captureError(() => projectManagedPolicyEnvelope(value, '1.0.0.1'), path).message,
        `MANAGED_POLICY_PROTECTION_FIELD_UNKNOWN:${path}`)
    }
    const maliciousProtection = runtimeEnvelope()
    const maliciousProtectionKey = 'x'.repeat(1000) + '\nprivate\u0001'
    maliciousProtection.protection[maliciousProtectionKey] = true
    const maliciousProtectionBefore = structuredClone(maliciousProtection)
    const maliciousProtectionError = captureError(
      () => projectManagedPolicyEnvelope(maliciousProtection, '1.0.0.1'))
    assert(maliciousProtectionError.message.startsWith('MANAGED_POLICY_PROTECTION_FIELD_UNKNOWN:'))
    assert(maliciousProtectionError.message.length <= 256)
    assert.equal(/[\r\n\u0000-\u001f]|private/.test(maliciousProtectionError.message), false)
    assert.deepEqual(maliciousProtection, maliciousProtectionBefore)

    const invalidProtection = runtimeEnvelope()
    invalidProtection.protection.fileActions.create = 'invalid'
    const protectionError = captureError(() => projectManagedPolicyEnvelope(invalidProtection, '1.0.0.1'))
    assert.equal(protectionError.message, 'MANAGED_POLICY_PROTECTION_INVALID')
    assert(protectionError.cause instanceof Error)
    assert.match(protectionError.cause.message, /Invalid file action: create/)

    const protectionBeforeDetections = runtimeEnvelope()
    protectionBeforeDetections.protection.fileActions.create = 'invalid'
    protectionBeforeDetections.detections.apiToken = 'private'
    assert.equal(captureError(() => projectManagedPolicyEnvelope(protectionBeforeDetections, '1.0.0.1')).message,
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
      assert.equal(captureError(() => projectManagedPolicyEnvelope(value, '1.0.0.1'), path).message,
        `MANAGED_POLICY_DETECTIONS_FIELD_UNKNOWN:${path}`)
    }
    const maliciousDetection = runtimeEnvelope()
    const maliciousDetectionKey = 'y'.repeat(1000) + '\r\nsecret\u0000'
    maliciousDetection.detections[maliciousDetectionKey] = true
    const maliciousDetectionBefore = structuredClone(maliciousDetection)
    const maliciousDetectionError = captureError(
      () => projectManagedPolicyEnvelope(maliciousDetection, '1.0.0.1'))
    assert(maliciousDetectionError.message.startsWith('MANAGED_POLICY_DETECTIONS_FIELD_UNKNOWN:'))
    assert(maliciousDetectionError.message.length <= 256)
    assert.equal(/[\r\n\u0000-\u001f]|secret/.test(maliciousDetectionError.message), false)
    assert.deepEqual(maliciousDetection, maliciousDetectionBefore)

    const missingRulePack = runtimeEnvelope()
    delete missingRulePack.detections.rules
    const missingRulePackError = captureError(() => projectManagedPolicyEnvelope(missingRulePack, '1.0.0.1'))
    assert.equal(missingRulePackError.message, 'MANAGED_POLICY_DETECTIONS_INVALID')
    assert.equal(missingRulePackError.cause.message, 'EDR_POLICY_INVALID')
    const incompleteRulePack = runtimeEnvelope()
    incompleteRulePack.detections.rules.pop()
    const incompleteRulePackError = captureError(() => projectManagedPolicyEnvelope(incompleteRulePack, '1.0.0.1'))
    assert.equal(incompleteRulePackError.message, 'MANAGED_POLICY_DETECTIONS_INVALID')
    assert.equal(incompleteRulePackError.cause.message, 'EDR_POLICY_INVALID')

    const protectionMismatch = runtimeEnvelope()
    protectionMismatch.protection.policyGeneration--
    assert.throws(() => projectManagedPolicyEnvelope(protectionMismatch, '1.0.0.1'),
      /MANAGED_POLICY_PROTECTION_GENERATION_MISMATCH/)
    const missingProtectionGeneration = runtimeEnvelope()
    delete missingProtectionGeneration.protection.policyGeneration
    assert.throws(() => projectManagedPolicyEnvelope(missingProtectionGeneration, '1.0.0.1'),
      /MANAGED_POLICY_PROTECTION_GENERATION_MISMATCH/)
    const detectionMismatch = runtimeEnvelope()
    detectionMismatch.detections.policyGeneration--
    assert.throws(() => projectManagedPolicyEnvelope(detectionMismatch, '1.0.0.1'),
      /MANAGED_POLICY_DETECTION_GENERATION_MISMATCH/)
    const missingDetectionGeneration = runtimeEnvelope()
    delete missingDetectionGeneration.detections.policyGeneration
    assert.throws(() => projectManagedPolicyEnvelope(missingDetectionGeneration, '1.0.0.1'),
      /MANAGED_POLICY_DETECTION_GENERATION_MISMATCH/)

    for (const field of ['management', 'agent']) {
      const inheritedValue = runtimeEnvelope()
      inheritedValue[field] = Object.create({ polluted: true })
      assert.throws(() => projectManagedPolicyEnvelope(inheritedValue, '1.0.0.1'),
        /MANAGED_POLICY_ENVELOPE_INVALID:MANAGED_POLICY_NON_JSON_VALUE/)
      const nonJsonValue = runtimeEnvelope()
      nonJsonValue[field].invalid = undefined
      assert.throws(() => projectManagedPolicyEnvelope(nonJsonValue, '1.0.0.1'),
        /MANAGED_POLICY_ENVELOPE_INVALID:MANAGED_POLICY_NON_JSON_VALUE/)
    }

    process.stdout.write('Managed policy contract passed.\n')
  } finally {
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
