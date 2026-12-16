const assert = require('node:assert/strict')
const { createHash } = require('node:crypto')
const { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { tmpdir } = require('node:os')

const root = resolve(__dirname, '..')
const temp = mkdtempSync(join(tmpdir(), 'ps-im-package-'))
try {
  const api = require(join(root, 'src/electron/scripts/im-packaging.js'))
  const source = join(temp, 'source'); const destination = join(temp, 'destination')
  for (const [relative, content] of [
    ['im-hook/x86/PersonalSaferImHook.dll', 'x86-hook'],
    ['im-hook/x86/PersonalSaferImHookHost.exe', 'x86-host'],
    ['im-hook/x64/PersonalSaferImHook.dll', 'x64-hook'],
    ['im-runtime/im_agent_entry.js', 'agent-entry'],
  ]) { const file = join(source, relative); mkdirSync(join(file, '..'), { recursive: true }); writeFileSync(file, content) }
  const manifest = api.stageImArtifacts(source, destination)
  assert.deepEqual(manifest.map(item => item.path), [
    'im-hook/x86/PersonalSaferImHook.dll', 'im-hook/x86/PersonalSaferImHookHost.exe', 'im-hook/x64/PersonalSaferImHook.dll',
    'im-runtime/im_agent_entry.js',
  ])
  for (const item of manifest) {
    const bytes = readFileSync(join(destination, item.path))
    assert.equal(createHash('sha256').update(bytes).digest('hex'), item.sha256)
  }
  rmSync(join(source, 'im-hook/x86/PersonalSaferImHook.dll'))
  assert.throws(() => api.stageImArtifacts(source, destination), /IM_PACKAGE_SOURCE_MISSING/)
  process.stdout.write('IM packaging tests passed.\n')
} finally { rmSync(temp, { recursive: true, force: true }) }
