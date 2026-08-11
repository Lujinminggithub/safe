import assert from 'node:assert/strict'
import { existsSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import test, { before } from 'node:test'

const root = process.cwd()

before(() => {
  rmSync(join(root, 'dist'), { recursive: true, force: true })
  rmSync(join(root, 'offline-tool-dist'), { recursive: true, force: true })
  for (const script of ['build:server', 'build:offline-tool']) {
    const result = process.platform === 'win32'
      ? spawnSync(process.env.ComSpec ?? 'cmd.exe', ['/d', '/s', '/c', `pnpm ${script}`], { cwd: root, encoding: 'utf8' })
      : spawnSync('pnpm', [script], { cwd: root, encoding: 'utf8' })
    assert.equal(result.status, 0, `${script} failed:\n${result.stdout}\n${result.stderr}`)
  }
})

function filesBelow(path) {
  if (!existsSync(path)) return []
  return readdirSync(path, { withFileTypes: true }).flatMap((entry) => {
    const child = join(path, entry.name)
    return entry.isDirectory() ? filesBelow(child) : [child]
  })
}

test('offline signer and CLI have an independent build and runnable command', () => {
  const packageJson = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
  assert.equal(packageJson.scripts['build:offline-tool'], 'pnpm clean:offline-tool && tsc -p offline-tool-tsconfig.json')
  assert.equal(packageJson.scripts['create-offline-uninstall-token'],
    'node offline-tool-dist/offline-tool-src/create_offline_uninstall_token.js')
  assert.equal(existsSync(join(root, 'offline-tool-tsconfig.json')), true)
  assert.equal(existsSync(join(root, 'offline-tool-dist', 'offline-tool-src', 'create_offline_uninstall_token.js')), true)
  const artifactPackage = JSON.parse(readFileSync(join(root, 'offline-tool-dist', 'package.json'), 'utf8'))
  assert.equal(artifactPackage.type, 'module')
  assert.equal(artifactPackage.bin['create-offline-uninstall-token'],
    './offline-tool-src/create_offline_uninstall_token.js')
  const command = spawnSync(process.execPath,
    [join(root, 'offline-tool-dist', artifactPackage.bin['create-offline-uninstall-token'])],
    { encoding: 'utf8' })
  assert.equal(command.status, 1)
  assert.match(command.stderr, /OFFLINE_RECOVERY_ARGUMENTS_INVALID/u)
})

test('online server build and Docker runtime exclude the offline signer and CLI', () => {
  const serverFiles = filesBelow(join(root, 'dist')).map((path) => path.replaceAll('\\', '/'))
  assert.equal(serverFiles.some((path) => /offline_recovery_signer|create_offline_uninstall_token/u.test(path)), false)
  const dockerfile = readFileSync(join(root, 'Dockerfile'), 'utf8')
  assert.match(dockerfile, /RUN pnpm build:server && pnpm build:web/u)
  assert.doesNotMatch(dockerfile, /COPY[^\n]*offline-tool-dist/u)
})
