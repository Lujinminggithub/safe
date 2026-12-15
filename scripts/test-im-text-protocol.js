const assert = require('node:assert/strict')
const { buildSync } = require('../src/electron/node_modules/esbuild')
const { mkdtempSync, rmSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { tmpdir } = require('node:os')

const root = resolve(__dirname, '..')
const output = mkdtempSync(join(tmpdir(), 'ps-im-protocol-'))

function validDescriptor() {
  return {
    schemaVersion: 1,
    adapterId: 'test-win32-chat',
    process: {
      names: ['PersonalSaferImTestChat.exe'],
      publishers: ['PersonalSafer Test'],
      architectures: ['x64'],
    },
    windows: { topLevelClasses: ['PersonalSaferImTestChat'], titlePatterns: [] },
    editor: {
      automationIds: ['compose'],
      controlTypes: ['Edit'],
      patterns: ['ValuePattern'],
      allowStandardEditFallback: true,
    },
    send: {
      automationIds: ['send'],
      names: ['Send'],
      keyboardGestures: ['Enter'],
      newlineGestures: ['Ctrl+Enter'],
    },
    capabilityProbe: { requireReadableEditor: true, requireCancelableSend: true },
  }
}

function validPolicy() {
  return {
    schemaVersion: 1,
    enabled: true,
    failureMode: 'audit',
    keywords: ['secret'],
    regexPatterns: ['SECRET-[0-9]+'],
    dictionaries: [{ id: 'customer', terms: ['account'], minMatches: 1 }],
    labels: [{ id: 'confidential', name: 'Confidential', level: 3, patterns: ['internal'], minMatches: 1 }],
    maximumCharacters: 32768,
    verdictTtlMs: 3000,
  }
}

function validVerdict() {
  return {
    schemaVersion: 1,
    sessionId: 1,
    processId: 100,
    processCreateTimeMs: 123456,
    topLevelWindow: '0x1001',
    editorRuntimeId: 'uia:1.2.3',
    contentRevision: 1,
    contentSha256: 'a'.repeat(64),
    policyGeneration: 7,
    action: 'block',
    ruleIds: ['keyword:secret'],
    classification: { label: 'Confidential', level: 3 },
    createdAtMonotonicMs: 100,
    expiresAtMonotonicMs: 3100,
  }
}

try {
  const outfile = join(output, 'protocol.cjs')
  buildSync({
    entryPoints: [join(root, 'src/electron/main/modules/im_text_protocol.ts')],
    outfile,
    bundle: true,
    platform: 'node',
    format: 'cjs',
    logLevel: 'silent',
  })
  const api = require(outfile)

  const descriptor = validDescriptor()
  assert.deepEqual(api.parseImApplicationDescriptor(descriptor), descriptor)
  assert.throws(() => api.parseImApplicationDescriptor({ ...descriptor, unknown: true }),
    /IM_DESCRIPTOR_FIELDS_INVALID/)
  assert.throws(() => api.parseImApplicationDescriptor({ ...descriptor,
    process: { ...descriptor.process, names: ['*'] } }), /IM_DESCRIPTOR_PROCESS_INVALID/)
  assert.throws(() => api.parseImApplicationDescriptor({ ...descriptor,
    process: { ...descriptor.process, names: [descriptor.process.names[0], descriptor.process.names[0]] } }),
  /IM_DESCRIPTOR_PROCESS_INVALID/)
  assert.throws(() => api.parseImApplicationDescriptor({ ...descriptor,
    process: { ...descriptor.process, architectures: ['arm64'] } }), /IM_DESCRIPTOR_PROCESS_INVALID/)
  assert.throws(() => api.parseImApplicationDescriptor({ ...descriptor,
    send: { ...descriptor.send, keyboardGestures: ['Alt+F4'] } }), /IM_DESCRIPTOR_SEND_INVALID/)
  assert.throws(() => api.parseImApplicationDescriptor({ ...descriptor,
    editor: { ...descriptor.editor, automationIds: ['x'.repeat(257)] } }), /IM_DESCRIPTOR_EDITOR_INVALID/)

  const policy = validPolicy()
  assert.deepEqual(api.parseImTextPolicy(policy), policy)
  assert.throws(() => api.parseImTextPolicy({ ...policy, failureMode: 'allow' }), /IM_POLICY_INVALID/)
  assert.throws(() => api.parseImTextPolicy({ ...policy, maximumCharacters: 32769 }), /IM_POLICY_INVALID/)
  assert.throws(() => api.parseImTextPolicy({ ...policy, verdictTtlMs: 0 }), /IM_POLICY_INVALID/)
  assert.throws(() => api.parseImTextPolicy({ ...policy,
    dictionaries: [{ id: 'x', terms: [], minMatches: 1 }] }), /IM_POLICY_INVALID/)

  const verdict = validVerdict()
  assert.deepEqual(api.parseImTextVerdict(verdict), verdict)
  for (const invalid of [
    { ...verdict, contentSha256: 'A'.repeat(64) },
    { ...verdict, contentRevision: -1 },
    { ...verdict, policyGeneration: 0 },
    { ...verdict, expiresAtMonotonicMs: verdict.createdAtMonotonicMs },
    { ...verdict, action: 'quarantine' },
    { ...verdict, ruleIds: Array.from({ length: 33 }, (_, index) => `rule:${index}`) },
  ]) assert.throws(() => api.parseImTextVerdict(invalid), /IM_VERDICT_INVALID/)

  assert.deepEqual(api.parseImAdapterHealth({
    schemaVersion: 1,
    adapterId: descriptor.adapterId,
    state: 'active',
    architecture: 'x64',
    processId: 100,
    processCreateTimeMs: 123456,
    policyGeneration: 7,
    lastProbeAt: '2026-11-30T00:00:00.000Z',
    lastErrorCode: null,
  }).state, 'active')
  assert.throws(() => api.parseImAdapterHealth({
    schemaVersion: 1, adapterId: descriptor.adapterId, state: 'healthy', architecture: 'x64',
    processId: 100, processCreateTimeMs: 123456, policyGeneration: 7,
    lastProbeAt: '2026-11-30T00:00:00.000Z', lastErrorCode: null,
  }), /IM_HEALTH_INVALID/)

  process.stdout.write('IM text protocol tests passed.\n')
} finally {
  rmSync(output, { recursive: true, force: true })
}
