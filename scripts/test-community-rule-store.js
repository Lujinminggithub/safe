const { strict: assert } = require('node:assert')
const { createHash } = require('node:crypto')
const { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')
const { createCompiledModuleResolver } = require('./lib/compiled-module-path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.community-rule-store-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const source = join(electronRoot, 'main', 'modules', 'community_rule_store.ts')
const compiledModule = createCompiledModuleResolver(outputRoot, electronRoot)

function compile() {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs', '--moduleResolution', 'node',
    '--strict', '--skipLibCheck', '--rootDir', electronRoot, '--outDir', outputRoot, source],
  { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`community rule store compilation failed:\n${result.stdout}${result.stderr}`)
}

function stagedPack(storeRoot, mutate = () => {}) {
  const staged = join(storeRoot, 'incoming', `stage-${Math.random().toString(16).slice(2)}`)
  const rules = join(staged, 'rules')
  mkdirSync(rules, { recursive: true })
  const content = 'rule PersonalSafer_Test { condition: false }\n'
  writeFileSync(join(rules, 'main.yar'), content, 'utf8')
  const manifest = {
    schemaVersion: 1,
    kind: 'yara-x',
    version: '2026.08.09.1',
    issuedAtMs: 1786233600000,
    entrypoint: 'rules/main.yar',
    license: { id: 'DRL-1.1', authors: ['PersonalSafer Test'], sourceUrl: 'https://example.invalid/rules' },
    files: [{ path: 'rules/main.yar', bytes: Buffer.byteLength(content), sha256: createHash('sha256').update(content).digest('hex') }],
  }
  mutate(manifest, staged)
  writeFileSync(join(staged, 'manifest.json'), `${JSON.stringify(manifest)}\n`, 'utf8')
  return staged
}

function main() {
  assert(existsSync(source), 'community_rule_store.ts is missing')
  compile()
  const { CommunityRuleStore } = require(compiledModule('main/modules/community_rule_store.ts'))
  const storeRoot = mkdtempSync(join(tmpdir(), 'ps-community-rules-'))
  try {
    const store = new CommunityRuleStore(storeRoot)
    const active = store.activate(stagedPack(storeRoot))
    assert.equal(active.kind, 'yara-x')
    assert.equal(active.version, '2026.08.09.1')
    assert.equal(readFileSync(active.entrypoint, 'utf8'), 'rule PersonalSafer_Test { condition: false }\n')
    assert.equal(store.getActive('yara-x').version, active.version)

    const upgraded = store.activate(stagedPack(storeRoot, (manifest) => { manifest.version = '2026.08.09.5' }))
    assert.equal(upgraded.version, '2026.08.09.5')
    assert.equal(store.getActive('yara-x').version, upgraded.version)

    assert.throws(() => store.activate(stagedPack(storeRoot, (manifest) => {
      manifest.version = '2026.08.09.6'
    }), () => { throw new Error('RULE_SEMANTICS_INVALID') }), /RULE_SEMANTICS_INVALID/)
    assert.equal(store.getActive('yara-x').version, upgraded.version, 'failed semantic validation changed the active pointer')

    assert.throws(() => store.activate(stagedPack(storeRoot, (manifest) => {
      manifest.version = '2026.08.09.2'
      manifest.entrypoint = '../outside.yar'
    })), /COMMUNITY_RULE_PATH_INVALID/)

    assert.throws(() => store.activate(stagedPack(storeRoot, (manifest) => {
      manifest.version = '2026.08.09.3'
      manifest.files[0].sha256 = '0'.repeat(64)
    })), /COMMUNITY_RULE_HASH_MISMATCH/)

    assert.throws(() => store.activate(stagedPack(storeRoot, (manifest) => {
      manifest.version = '2026.08.09.4'
      manifest.unexpected = true
    })), /COMMUNITY_RULE_FIELD_UNKNOWN/)
    process.stdout.write('Community rule store tests passed.\n')
  } finally {
    rmSync(storeRoot, { recursive: true, force: true })
    rmSync(outputRoot, { recursive: true, force: true })
  }
}

main()
