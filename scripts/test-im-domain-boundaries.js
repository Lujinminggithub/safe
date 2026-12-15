const assert = require('node:assert/strict')
const { buildSync } = require('../src/electron/node_modules/esbuild')
const { mkdtempSync, readFileSync, rmSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { tmpdir } = require('node:os')

const root = resolve(__dirname, '..')
const domain = join(root, 'src/electron/main/im_text/domain')
const output = mkdtempSync(join(tmpdir(), 'ps-im-domain-'))

function bundle(name) {
  const outfile = join(output, `${name}.cjs`)
  buildSync({ entryPoints: [join(domain, `${name}.ts`)], outfile, bundle: true,
    platform: 'node', format: 'cjs', logLevel: 'silent' })
  return require(outfile)
}

try {
  const protocol = bundle('protocol')
  const policy = bundle('policy')
  const profile = protocol.parseImApplicationProfile({
    schemaVersion: 1,
    adapterId: 'test-chat',
    platforms: ['windows', 'linux', 'macos'],
    process: { names: ['chat'], publishers: ['Trusted'], architectures: ['x64', 'arm64'] },
    capabilityProbe: { requireReadableEditor: true, requireCancelableSend: true },
  })
  assert.deepEqual(profile.platforms, ['windows', 'linux', 'macos'])
  assert.deepEqual(profile.process.architectures, ['x64', 'arm64'])

  const result = policy.evaluateImText({
    text: 'SECRET-7', policyGeneration: 3,
    policy: { schemaVersion: 1, enabled: true, failureMode: 'audit', keywords: [],
      regexPatterns: ['SECRET-[0-9]+'], dictionaries: [], labels: [], maximumCharacters: 32768, verdictTtlMs: 3000 },
    identity: { platform: 'windows', processId: 10, processInstanceId: 'created:123',
      targetId: 'target-1', surfaceId: 'surface-1', editorId: 'editor-1', contentRevision: 1 },
    nowMonotonicMs: 100,
  })
  assert.equal(result.action, 'block')
  assert.equal(result.expiresAtMonotonicMs, 3100)
  assert.equal(JSON.stringify(result).includes('SECRET-7'), false)

  const forbidden = /(?:electron|native_loader|process\.platform|\bHWND\b|\bSID\b|\bUIA\b|hookDll|mappingName|sendCommandId|win32Error)/u
  for (const file of ['types.ts', 'protocol.ts', 'policy.ts']) {
    assert.doesNotMatch(readFileSync(join(domain, file), 'utf8'), forbidden, `${file} contains platform coupling`)
  }
  process.stdout.write('IM domain boundary tests passed.\n')
} finally {
  rmSync(output, { recursive: true, force: true })
}
