const assert = require('node:assert/strict')
const { mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const output = join(electronRoot, '.uninstall-replay-test-build')
const source = join(electronRoot, 'main', 'modules', 'uninstall_replay_store.ts')
const typescriptCompiler = join(root, 'src', 'electron', 'node_modules', '.pnpm',
  'typescript@5.9.3', 'node_modules', 'typescript', 'bin', 'tsc')
const typeRoots = join(root, 'src', 'electron', 'node_modules', '.pnpm', '@types+node@20.19.43',
  'node_modules', '@types')
rmSync(output, { recursive: true, force: true })
const compile = spawnSync(process.execPath, [typescriptCompiler,
  '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node', '--strict', '--skipLibCheck',
  '--types', 'node', '--typeRoots', typeRoots, '--rootDir', electronRoot, '--outDir', output, source],
{ cwd: electronRoot, encoding: 'utf8' })
if (compile.status !== 0) throw new Error(`${compile.stdout}${compile.stderr}`)

const directory = mkdtempSync(join(tmpdir(), 'personalsafer-uninstall-replay-'))
try {
  const resolveModule = createCompiledModuleResolver(output, electronRoot)
  const { UninstallReplayStore } = require(resolveModule('main/modules/uninstall_replay_store.ts'))
  const primary = join(directory, 'used-authorizations.json')
  const backup = join(directory, 'used-authorizations.backup.json')
  let now = Date.parse('2026-08-12T01:00:00.000Z')
  const aclCalls = []
  const options = { path: primary, now: () => now, applyAcl: (path) => aclCalls.push(path), maximumEntries: 3 }
  const store = new UninstallReplayStore(options)
  store.prepare()
  assert.doesNotThrow(() => JSON.parse(readFileSync(primary, 'utf8')))
  assert.doesNotThrow(() => JSON.parse(readFileSync(backup, 'utf8')))
  const expiresAt = '2026-08-12T01:10:00.000Z'
  assert.equal(store.consume('a'.repeat(43), expiresAt), true)
  assert.equal(store.has('a'.repeat(43)), true)
  assert.throws(() => store.consume('a'.repeat(43), expiresAt), /UNINSTALL_AUTHORIZATION_REPLAY/)
  assert.equal(aclCalls.includes(primary), true)
  assert.equal(aclCalls.includes(backup), true)

  writeFileSync(primary, '{broken', 'utf8')
  const recovered = new UninstallReplayStore(options)
  assert.equal(recovered.has('a'.repeat(43)), true, 'valid backup did not recover corrupt primary')
  assert.doesNotThrow(() => JSON.parse(readFileSync(primary, 'utf8')), 'primary was not repaired from backup')

  writeFileSync(primary, '{broken', 'utf8')
  writeFileSync(backup, '{broken', 'utf8')
  assert.throws(() => new UninstallReplayStore(options), /UNINSTALL_REPLAY_STORE_CORRUPT/)

  rmSync(primary, { force: true }); rmSync(backup, { force: true })
  const bounded = new UninstallReplayStore(options)
  const futureExpiry = '2026-12-01T00:00:00.000Z'
  const nonces = [0, 1, 2, 3].map((index) => index.toString(36).padStart(43, '0'))
  nonces.slice(0, 3).forEach((nonce) => bounded.consume(nonce, futureExpiry))
  assert.throws(() => bounded.consume(nonces[3], futureExpiry), /UNINSTALL_REPLAY_STORE_CAPACITY/,
    'full store evicted an unexpired nonce')
  assert.equal(bounded.has(nonces[0]), true, 'first unexpired nonce was evicted')
  assert.equal(bounded.has(nonces[3]), false, 'failed capacity write polluted in-memory replay state')
  assert.throws(() => bounded.consume(nonces[0], futureExpiry), /UNINSTALL_AUTHORIZATION_REPLAY/)

  now += 91 * 24 * 60 * 60_000
  assert.equal(new UninstallReplayStore(options).size(), 3,
    '90-day retention incorrectly removed entries that are still unexpired')
  now = Date.parse('2027-01-01T00:00:00.000Z')
  assert.equal(new UninstallReplayStore(options).size(), 0,
    'entries past both retention and authorization expiry were retained')

  const aclFailureDirectory = mkdtempSync(join(tmpdir(), 'personalsafer-uninstall-replay-acl-'))
  try {
    const aclFailureStore = new UninstallReplayStore({
      path: join(aclFailureDirectory, 'used-authorizations.json'), now: () => now,
      applyAcl: () => { throw new Error('ACL_DENIED') }, maximumEntries: 3,
    })
    assert.throws(() => aclFailureStore.prepare(), /ACL_DENIED/,
      'replay preflight ignored ACL failure')
  } finally {
    rmSync(aclFailureDirectory, { recursive: true, force: true })
  }

  const sourceText = readFileSync(source, 'utf8')
  assert(sourceText.includes('const MAX_REPLAY_ENTRIES = 10_000'), 'production replay bound is not 10,000 entries')
  assert(sourceText.includes("'System32', 'icacls.exe'"), 'ACL helper does not use the absolute System32 icacls path')
  assert(sourceText.includes("'*S-1-5-18:F'"), 'SYSTEM full-control ACL is missing')
  assert(sourceText.includes("'*S-1-5-32-544:F'"), 'Administrators full-control ACL is missing')
  process.stdout.write('Uninstall replay store tests passed.\n')
} finally {
  rmSync(directory, { recursive: true, force: true })
  rmSync(output, { recursive: true, force: true })
}
