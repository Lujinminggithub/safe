const { strict: assert } = require('node:assert')
const { existsSync, mkdirSync, mkdtempSync, rmSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { spawnSync } = require('node:child_process')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const source = join(electronRoot, 'main', 'modules', 'control_plane_access.ts')
const compiler = [
  join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc'),
  join(electronRoot, 'node_modules', '.ignored', 'typescript', 'bin', 'tsc'),
].find(existsSync)
const temporaryRoot = join(root, '.test-tmp')
mkdirSync(temporaryRoot, { recursive: true })
const outputRoot = mkdtempSync(join(temporaryRoot, 'ps-control-plane-'))

try {
  assert(compiler, 'TypeScript compiler is unavailable')
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs',
    '--moduleResolution', 'node', '--strict', '--skipLibCheck', '--outDir', outputRoot, source], {
    cwd: electronRoot,
    encoding: 'utf8',
  })
  assert.equal(result.status, 0, `control-plane helper compilation failed:\n${result.stdout}${result.stderr}`)

  const { collectControlPlaneOrigins, isControlPlaneTarget } = require(join(outputRoot, 'control_plane_access.js'))
  const origins = collectControlPlaneOrigins({ endpoints: [{
    id: 'primary',
    httpsUrl: 'https://106.75.169.83:8443',
    websocketUrl: 'wss://106.75.169.83:8443/api/v1/agent/events',
    priority: 1,
  }] })

  assert.deepEqual(origins, ['https://106.75.169.83:8443', 'wss://106.75.169.83:8443'])
  assert.equal(isControlPlaneTarget('https://106.75.169.83:8443/api/v1/agent/policy', origins), true)
  assert.equal(isControlPlaneTarget('wss://106.75.169.83:8443/api/v1/agent/events', origins), true)
  assert.equal(isControlPlaneTarget('https://106.75.169.83/api/v1/agent/policy', origins), false)
  assert.equal(isControlPlaneTarget('https://evil-106.75.169.83:8443/', origins), false)
  assert.equal(isControlPlaneTarget('http://106.75.169.83:8443/', origins), false)

  const proxySource = require('node:fs').readFileSync(
    join(electronRoot, 'main', 'modules', 'local_proxy.ts'), 'utf8')
  const managedPolicySource = require('node:fs').readFileSync(
    join(electronRoot, 'main', 'modules', 'managed_policy_runtime.ts'), 'utf8')
  for (const marker of ['isControlPlaneTarget(targetUrl', 'isControlPlaneAuthority(host, port)']) {
    assert(proxySource.includes(marker), `local proxy is missing ${marker}`)
  }
  assert(managedPolicySource.includes('collectControlPlaneOrigins(management)'),
    'signed management endpoints are not projected into the local proxy policy')
  console.log('control-plane access contract passed')
} finally {
  rmSync(outputRoot, { recursive: true, force: true })
  try { rmSync(temporaryRoot) } catch {}
}
