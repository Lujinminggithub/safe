import assert from 'node:assert/strict'
import { mkdtemp, mkdir, readdir, rm, utimes, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { ClientReleaseStore } from '../src/client_release/client_release_store.ts'
import { verifyOsslsigncodeRuntime } from '../src/client_release/release_runtime.ts'

test('startup cleanup removes only expired controlled temp names and never objects', async () => {
  const root = await mkdtemp(join(tmpdir(), 'release-cleanup-'))
  try {
    const store = new ClientReleaseStore(root); await store.initialize()
    const expired = store.createTempName(); const fresh = store.createTempName()
    await writeFile(store.tempPath(expired), 'old'); await writeFile(store.tempPath(fresh), 'fresh')
    await writeFile(join(root, 'tmp', 'uncontrolled.txt'), 'keep')
    await mkdir(join(root, 'objects', 'sha256', 'aa'), { recursive: true })
    await writeFile(join(root, 'objects', 'sha256', 'aa', 'object'), 'immutable')
    await utimes(store.tempPath(expired), new Date(0), new Date(0))
    assert.equal(await store.cleanupTemporary(60_000, new Date()), 1)
    assert.deepEqual((await readdir(join(root, 'tmp'))).sort(), [fresh, 'uncontrolled.txt'].sort())
    assert.deepEqual(await readdir(join(root, 'objects', 'sha256', 'aa')), ['object'])
  } finally { await rm(root, { recursive: true, force: true }) }
})

test('capacity gate fails closed below requested bytes', async () => {
  const root = await mkdtemp(join(tmpdir(), 'release-capacity-'))
  try {
    const store = new ClientReleaseStore(root, { availableBytes: async () => 99 }); await store.initialize()
    await assert.rejects(store.assertCapacity(100), /CLIENT_RELEASE_STORAGE_LOW/u)
    await store.assertCapacity(99)
  } finally { await rm(root, { recursive: true, force: true }) }
})

test('runtime validation requires a real executable with an allowed version', async () => {
  await verifyOsslsigncodeRuntime(process.execPath, process.version)
  await assert.rejects(verifyOsslsigncodeRuntime(process.execPath, '0.0.0-never'),
    /OSSLSIGNCODE_VERSION_UNSUPPORTED/u)
  await assert.rejects(verifyOsslsigncodeRuntime(join(tmpdir(), 'missing-osslsigncode'), process.version),
    /OSSLSIGNCODE_RUNTIME_INVALID/u)
})

test('runtime validation rejects a matching version from a failed or signalled process', async () => {
  const root = await mkdtemp(join(tmpdir(), 'release-runtime-')); const executable = join(root, 'tool')
  try {
    await writeFile(executable, 'fixture'); if (process.platform !== 'win32') {
      const { chmod } = await import('node:fs/promises'); await chmod(executable, 0o700)
    }
    const result = { stdout: 'osslsigncode 2.5', stderr: '', timedOut: false, overflow: false }
    await assert.rejects(verifyOsslsigncodeRuntime(executable, '2.5', async () => ({ ...result, code: 1, signal: null })),
      /OSSLSIGNCODE_RUNTIME_INVALID/u)
    await assert.rejects(verifyOsslsigncodeRuntime(executable, '2.5', async () =>
      ({ ...result, code: 0, signal: 'SIGKILL' })), /OSSLSIGNCODE_RUNTIME_INVALID/u)
    await assert.rejects(verifyOsslsigncodeRuntime(executable, '2.5', async () =>
      ({ ...result, code: null, signal: null, timedOut: true })), /CONFIG_OSSLSIGNCODE_TIMEOUT/u)
  } finally { await rm(root, { recursive: true, force: true }) }
})
