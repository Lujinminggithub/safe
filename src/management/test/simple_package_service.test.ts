import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

import { ClientReleaseStore } from '../src/client_release/client_release_store.ts'
import { SimplePackageService } from '../src/client_release/simple_package_service.ts'
import { runMigrations } from '../src/database.ts'
import { newPostgresTestDb } from './pg_mem.ts'

const EXECUTABLE = Buffer.from('unsigned-vm-installer-fixture')
const migrationDirectory = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'migrations')

function crc32(value: Buffer): number {
  let crc = 0xffffffff
  for (const byte of value) {
    crc ^= byte
    for (let bit = 0; bit < 8; bit += 1) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1))
  }
  return (crc ^ 0xffffffff) >>> 0
}

function unzipStored(buffer: Buffer): Map<string, Buffer> {
  const result = new Map<string, Buffer>()
  let cursor = buffer.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]))
  assert.notEqual(cursor, -1, 'ZIP end record missing')
  const count = buffer.readUInt16LE(cursor + 10)
  cursor = buffer.readUInt32LE(cursor + 16)
  for (let index = 0; index < count; index += 1) {
    assert.equal(buffer.readUInt32LE(cursor), 0x02014b50)
    const method = buffer.readUInt16LE(cursor + 10)
    const expectedCrc = buffer.readUInt32LE(cursor + 16)
    const compressed = buffer.readUInt32LE(cursor + 20)
    const nameLength = buffer.readUInt16LE(cursor + 28)
    const extraLength = buffer.readUInt16LE(cursor + 30)
    const commentLength = buffer.readUInt16LE(cursor + 32)
    const localOffset = buffer.readUInt32LE(cursor + 42)
    const name = buffer.subarray(cursor + 46, cursor + 46 + nameLength).toString('utf8')
    assert.equal(method, 0, `${name} must use ZIP store mode`)
    const localNameLength = buffer.readUInt16LE(localOffset + 26)
    const localExtraLength = buffer.readUInt16LE(localOffset + 28)
    const start = localOffset + 30 + localNameLength + localExtraLength
    const value = buffer.subarray(start, start + compressed)
    assert.equal(crc32(value), expectedCrc, `${name} CRC mismatch`)
    result.set(name, Buffer.from(value))
    cursor += 46 + nameLength + extraLength + commentLength
  }
  return result
}

async function fixture() {
  const root = await mkdtemp(join(tmpdir(), 'ps-simple-package-'))
  const memory = newPostgresTestDb()
  const adapter = memory.adapters.createPg()
  const pool = new adapter.Pool()
  await runMigrations(pool, migrationDirectory)
  await pool.query(`
    insert into admin_users(id, username, password_hash, role)
    values('admin-1', 'admin', 'hash', 'system_admin')
  `)
  const store = new ClientReleaseStore(root)
  await store.initialize()
  const service = new SimplePackageService(pool, store, {
    tenantId: 'tenant-a',
    managementUrl: 'https://management.example.test',
    trustAnchorSha256: 'a'.repeat(64),
    signingKeys: [
      { usage: 'policy', algorithm: 'ed25519', keyId: 'policy-1', publicKeyPem: 'POLICY' },
      { usage: 'task', algorithm: 'ed25519', keyId: 'task-1', publicKeyPem: 'TASK' },
      { usage: 'uninstall', algorithm: 'ed25519', keyId: 'uninstall-1', publicKeyPem: 'UNINSTALL' },
    ],
    maxExecutableBytes: 1024 * 1024,
    maxArchiveBytes: 2 * 1024 * 1024,
  })
  return { pool, root, store, service, cleanup: async () => {
    await pool.end()
    await rm(root, { recursive: true, force: true })
  } }
}

async function upload(f: Awaited<ReturnType<typeof fixture>>, version: string) {
  const tempName = f.store.createTempName()
  await writeFile(f.store.tempPath(tempName), Buffer.concat([EXECUTABLE, Buffer.from(version)]))
  return f.service.publish({
    tempName,
    executableName: `PersonalSafer Setup ${version}.exe`,
    actorId: 'admin-1',
    sourceIp: '192.0.2.10',
  })
}

test('publishes one EXE as an immutable two-entry ZIP and immediately makes it current', async () => {
  const f = await fixture()
  try {
    const published = await upload(f, '2.0.0.1')
    assert.equal(published.current, true)
    assert.equal(published.version, '2.0.0.1')
    assert.match(published.executableSha256, /^[a-f0-9]{64}$/u)
    assert.match(published.zipSha256, /^[a-f0-9]{64}$/u)
    const opened = await f.service.openCurrent()
    const chunks: Buffer[] = []
    for await (const chunk of opened.stream) chunks.push(chunk as Buffer)
    const entries = unzipStored(Buffer.concat(chunks))
    assert.deepEqual([...entries.keys()].sort(), [
      'PersonalSafer Setup 2.0.0.1.exe', 'PersonalSafer-bootstrap.json',
    ])
    assert.deepEqual(entries.get('PersonalSafer Setup 2.0.0.1.exe'), Buffer.concat([
      EXECUTABLE, Buffer.from('2.0.0.1'),
    ]))
    const bootstrap = JSON.parse(entries.get('PersonalSafer-bootstrap.json')!.toString('utf8'))
    assert.deepEqual(Object.keys(bootstrap).sort(), [
      'managementUrl', 'signingKeys', 'tenantId', 'trustAnchorSha256', 'version',
    ].sort())
    assert.equal(bootstrap.managementUrl, 'https://management.example.test')
    assert.equal(bootstrap.tenantId, 'tenant-a')
    const serialized = JSON.stringify(bootstrap)
    assert.equal(serialized.includes('enrollmentToken'), false)
    assert.equal(serialized.includes('psup'), false)
    assert.equal(serialized.includes('signerFingerprint'), false)
  } finally { await f.cleanup() }
})

test('a later upload switches the current pointer and a historical release can be reactivated', async () => {
  const f = await fixture()
  try {
    const first = await upload(f, '2.0.0.1')
    const second = await upload(f, '2.0.0.2')
    assert.equal((await f.service.current())?.id, second.id)
    const activated = await f.service.activate(first.id, { actorId: 'admin-1', sourceIp: null })
    assert.equal(activated.current, true)
    assert.equal((await f.service.current())?.id, first.id)
    const records = await f.pool.query(`select action, target_id from audit_log
      where action in ('client_package.publish', 'client_package.activate') order by id`)
    assert.deepEqual(records.rows.map((row: { action: string }) => row.action), [
      'client_package.publish', 'client_package.publish', 'client_package.activate',
    ])
  } finally { await f.cleanup() }
})

test('only the newest three package releases remain available for audit and rollback', async () => {
  const f = await fixture()
  try {
    for (const version of ['2.0.0.1', '2.0.0.2', '2.0.0.3', '2.0.0.4']) await upload(f, version)
    const releases = await f.service.list()
    assert.deepEqual(releases.map((release) => release.version), ['2.0.0.4', '2.0.0.3', '2.0.0.2'])
    assert.equal(releases.filter((release) => release.current).length, 1)
  } finally { await f.cleanup() }
})

test('invalid installer names and archive failures never replace the existing current release', async () => {
  const f = await fixture()
  try {
    const current = await upload(f, '2.0.0.1')
    const tempName = f.store.createTempName()
    await writeFile(f.store.tempPath(tempName), EXECUTABLE)
    await assert.rejects(() => f.service.publish({ tempName, executableName: 'client.exe', actorId: 'admin-1',
      sourceIp: null }), /CLIENT_PACKAGE_FILENAME_INVALID/u)
    assert.equal((await f.service.current())?.id, current.id)
    f.service.setArchiveFailureForTest(new Error('ZIP_WRITE_FAILED'))
    await assert.rejects(() => upload(f, '2.0.0.2'), /ZIP_WRITE_FAILED/u)
    assert.equal((await f.service.current())?.id, current.id)
    assert.equal((await f.service.list()).length, 1)
  } finally { await f.cleanup() }
})
