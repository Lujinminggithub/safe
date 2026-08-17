const { strict: assert } = require('node:assert')
const { createHash } = require('node:crypto')
const { existsSync, readFileSync } = require('node:fs')
const { join, resolve } = require('node:path')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const builderPath = join(electronRoot, 'electron-builder.yml')
const loaderPath = join(electronRoot, 'main', 'modules', 'edr_rule_pack.ts')
const packPath = join(electronRoot, 'rules', 'edr-rule-pack.v2.json')

function main() {
  assert(existsSync(packPath), 'source EDR rule pack is missing')
  const builder = JSON.parse(readFileSync(builderPath, 'utf8'))
  const resource = builder.extraResources.find((item) => item.from === 'rules' && item.to === 'rules')
  assert(resource, 'electron-builder does not publish the EDR rules directory')
  assert.deepEqual(resource.filter, ['*.json'], 'packaging rule exposes unexpected executable content')

  const malwareRuntime = builder.extraResources.find((item) => item.from === 'malware-runtime' && item.to === 'malware-runtime')
  assert(malwareRuntime, 'local malware runtime is not packaged')
  const runtimeRoot = join(electronRoot, 'malware-runtime')
  const manifest = JSON.parse(readFileSync(join(runtimeRoot, 'manifest.json'), 'utf8'))
  assert.equal(manifest.schemaVersion, 1)
  assert(existsSync(join(runtimeRoot, 'THIRD-PARTY-NOTICES.txt')), 'malware runtime notices are missing')
  for (const component of Object.values(manifest.components)) {
    for (const [pathField, hashField] of [['executable', 'executableSha256'], ['rules', 'rulesSha256'],
      ['scanner', 'scannerSha256'], ['updater', 'updaterSha256']]) {
      if (!component[pathField]) continue
      const target = join(runtimeRoot, ...component[pathField].split('/'))
      assert(existsSync(target), `malware runtime file is missing: ${component[pathField]}`)
      assert.equal(createHash('sha256').update(readFileSync(target)).digest('hex'), component[hashField],
        `malware runtime hash mismatch: ${component[pathField]}`)
    }
  }

  const loader = readFileSync(loaderPath, 'utf8')
  const packagedBranch = loader.slice(loader.indexOf('const candidates = packaged'), loader.indexOf('const selected ='))
  assert(loader.includes("import { isPackagedRuntime, runtimeResourcesPath } from './runtime'"),
    'rule-pack loader does not share packaged-runtime detection with the Electron client and service host')
  assert(loader.includes('const packaged = isPackagedRuntime()'),
    'rule-pack loader does not recognize Electron app.isPackaged')
  assert(packagedBranch.includes("join(runtimeResourcesPath(), 'rules', 'edr-rule-pack.v2.json')"),
    'packaged loader does not resolve the shared Electron/service resource root')
  assert(!packagedBranch.split(': [', 1)[0].includes('PS_EDR_RULE_PACK_PATH'),
    'packaged service permits an environment rule-pack path override')
  assert(loader.includes('BUILTIN_RULE_PACK_SHA256'), 'built-in rule pack has no compiled integrity anchor')
  process.stdout.write('Packaged EDR JSON rule pack contract passed.\n')
}

main()
