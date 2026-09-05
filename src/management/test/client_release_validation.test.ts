import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, sign } from 'node:crypto'
import { lstat, mkdir, mkdtemp, readFile, readdir, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { EventEmitter } from 'node:events'
import { PassThrough } from 'node:stream'
import test from 'node:test'
import type { ChildProcessWithoutNullStreams } from 'node:child_process'

import { canonicalJson } from '../src/policy/canonical_json.ts'
import { OsslsigncodeVerifier, spawnAuthenticodeRunner,
  validateAuthenticodeOutput } from '../src/client_release/authenticode_verifier.ts'
import { ClientReleaseStore } from '../src/client_release/client_release_store.ts'
import { ClientReleaseService } from '../src/client_release/client_release_service.ts'
import { SidecarVerifier, type TrustedUpgradeKey } from '../src/client_release/sidecar_verifier.ts'
import { loadConfig } from '../src/config.ts'

const NOW = Date.parse('2026-08-13T00:00:00.000Z')
const EXE = Buffer.from('signed installer fixture')
const EXE_HASH = createHash('sha256').update(EXE).digest('hex')
const FINGERPRINT = 'a'.repeat(64)
const { privateKey, publicKey } = generateKeyPairSync('ed25519')
const KEY: TrustedUpgradeKey = { algorithm: 'ed25519', keyId: 'upgrade-test',
  publicKeyPem: publicKey.export({ format: 'pem', type: 'spki' }).toString(), usage: 'product_upgrade' }

function sidecar(overrides: Record<string, unknown> = {}): string {
  const unsigned = {
    contentSha256: 'b'.repeat(64),
    expiresAt: '2026-08-20T00:00:00.000Z',
    installerSha256: EXE_HASH,
    issuedAt: '2026-08-12T00:00:00.000Z',
    keyId: KEY.keyId,
    manifestSha256: 'c'.repeat(64),
    version: '1.2.3.4',
    ...overrides,
  }
  const signature = sign(null, Buffer.from(canonicalJson(unsigned)), privateKey).toString('base64')
  return canonicalJson({ ...unsigned, signature })
}

test('sidecar verifier accepts exactly the canonical eight-field signed document', () => {
  const verifier = new SidecarVerifier([KEY], () => NOW)
  assert.equal(verifier.verify(sidecar(), EXE_HASH, '1.2.3.4').version, '1.2.3.4')
})

test('sidecar verifier rejects noncanonical JSON, unknown fields, and duplicate keys', () => {
  const verifier = new SidecarVerifier([KEY], () => NOW)
  const valid = sidecar()
  assert.throws(() => verifier.verify(`${valid}\n`, EXE_HASH, '1.2.3.4'), /SIDECAR_NON_CANONICAL/)
  assert.throws(() => verifier.verify(sidecar({ surprise: true }), EXE_HASH, '1.2.3.4'), /SIDECAR_FIELDS_INVALID/)
  const duplicate = valid.replace('{', `{"version":"1.2.3.4",`)
  assert.throws(() => verifier.verify(duplicate, EXE_HASH, '1.2.3.4'), /SIDECAR_DUPLICATE_KEY/)
})

test('sidecar verifier rejects hashes, unknown keys, signatures, versions, and validity windows', () => {
  const verifier = new SidecarVerifier([KEY], () => NOW)
  assert.throws(() => verifier.verify(sidecar(), 'd'.repeat(64), '1.2.3.4'), /INSTALLER_HASH_MISMATCH/)
  assert.throws(() => verifier.verify(sidecar({ keyId: 'upgrade-unknown' }), EXE_HASH, '1.2.3.4'), /SIGNING_KEY_UNKNOWN/)
  const badSignature = JSON.parse(sidecar()) as Record<string, unknown>
  badSignature.signature = Buffer.alloc(64).toString('base64')
  assert.throws(() => verifier.verify(canonicalJson(badSignature), EXE_HASH, '1.2.3.4'), /SIGNATURE_INVALID/)
  assert.throws(() => verifier.verify(sidecar(), EXE_HASH, '../1'), /VERSION_INVALID/)
  assert.throws(() => verifier.verify(sidecar(), EXE_HASH, '1.2.3.5'), /VERSION_MISMATCH/)
  assert.throws(() => verifier.verify(sidecar({ issuedAt: '2026-08-01T00:00:00.000Z',
    expiresAt: '2026-08-12T00:00:00.000Z' }), EXE_HASH, '1.2.3.4'), /SIDECAR_EXPIRED/)
  assert.throws(() => verifier.verify(sidecar({ expiresAt: '2026-09-20T00:00:00.000Z' }), EXE_HASH, '1.2.3.4'), /SIDECAR_VALIDITY_INVALID/)
})

const OSSLSIGNCODE_SUCCESS = `Succeeded\n\nNumber of verified signatures: 1\n\nLeaf hash match: ok\n`

test('Authenticode output validator accepts target osslsigncode single-signature output only', () => {
  assert.doesNotThrow(() => validateAuthenticodeOutput(OSSLSIGNCODE_SUCCESS))
  assert.throws(() => validateAuthenticodeOutput(OSSLSIGNCODE_SUCCESS.replace('1', '2')),
    /AUTHENTICODE_SIGNER_COUNT_INVALID/)
  assert.throws(() => validateAuthenticodeOutput(`${OSSLSIGNCODE_SUCCESS}\nNested signatures: 1\n`),
    /AUTHENTICODE_NESTED_SIGNATURE_INVALID/)
  assert.throws(() => validateAuthenticodeOutput(OSSLSIGNCODE_SUCCESS.replace('ok', 'failed')),
    /AUTHENTICODE_LEAF_HASH_MISMATCH/)
})

test('Osslsigncode verifier binds the expected leaf hash in exact spawn arguments and requires exit zero', async () => {
  let invocation: { executable: string; args: readonly string[] } | undefined
  const expected = new OsslsigncodeVerifier('osslsigncode', FINGERPRINT,
    async (executable, args) => { invocation = { executable, args }; return {
      code: 0, stdout: OSSLSIGNCODE_SUCCESS, stderr: '', timedOut: false, overflow: false } })
  assert.equal(await expected.verify('fixture.exe'), FINGERPRINT)
  assert.deepEqual(invocation, { executable: 'osslsigncode', args: ['verify', '-require-leaf-hash',
    `sha256:${FINGERPRINT}`, '-in', 'fixture.exe'] })
  for (const result of [
    { code: 1, stdout: OSSLSIGNCODE_SUCCESS, stderr: '', timedOut: false, overflow: false },
    { code: null, stdout: '', stderr: '', timedOut: true, overflow: false },
    { code: null, stdout: '', stderr: '', timedOut: false, overflow: true },
  ]) {
    const verifier = new OsslsigncodeVerifier('osslsigncode', FINGERPRINT, async () => result)
    await assert.rejects(() => verifier.verify('fixture.exe'), /AUTHENTICODE_(VERIFY_FAILED|TIMEOUT|OUTPUT_LIMIT)/)
  }
})

test('spawn runner fixes the C locale, preserves argument boundaries, and kills oversized output', async () => {
  const probe = await spawnAuthenticodeRunner(process.execPath, ['-e',
    'process.stdout.write(JSON.stringify({locale:process.env.LC_ALL,arg:process.argv[1]}))',
    'value;Write-Output SHELL_INJECTION'])
  assert.equal(probe.code, 0)
  assert.deepEqual(JSON.parse(probe.stdout), { locale: 'C', arg: 'value;Write-Output SHELL_INJECTION' })
  const overflow = await spawnAuthenticodeRunner(process.execPath,
    ['-e', `process.stdout.write('x'.repeat(${1024 * 1024 + 1}))`])
  assert.equal(overflow.overflow, true)
  assert.notEqual(overflow.code, 0)
})

function stuckChild(chunks: Array<{ stream: 'stdout' | 'stderr'; data: Buffer }>): ChildProcessWithoutNullStreams {
  const stdout = new PassThrough(); const stderr = new PassThrough()
  const child = new EventEmitter() as ChildProcessWithoutNullStreams
  Object.assign(child, { stdout, stderr, stdin: new PassThrough(),
    kill: () => false, killed: false, connected: false, exitCode: null, signalCode: null, pid: 123 })
  queueMicrotask(() => { for (const chunk of chunks) (chunk.stream === 'stdout' ? stdout : stderr).write(chunk.data) })
  return child
}

test('spawn runner settles after kill without close and retains at most one aggregate MiB', async () => {
  const chunk = Buffer.alloc(600 * 1024, 0x78)
  const result = await spawnAuthenticodeRunner('ignored', [], {
    spawn: () => stuckChild([{ stream: 'stdout', data: chunk }, { stream: 'stderr', data: chunk }]),
    timeoutMs: 100, killGraceMs: 20,
  })
  assert.equal(result.overflow, true)
  assert(Buffer.byteLength(result.stdout) + Buffer.byteLength(result.stderr) <= 1024 * 1024)

  const started = Date.now()
  const timeout = await spawnAuthenticodeRunner('ignored', [], {
    spawn: () => stuckChild([]), timeoutMs: 10, killGraceMs: 20,
  })
  assert.equal(timeout.timedOut, true)
  assert(Date.now() - started < 500)
})

async function fixture() {
  const root = await mkdtemp(join(tmpdir(), 'release-store-'))
  const store = new ClientReleaseStore(root)
  await store.initialize()
  const exeTempName = store.createTempName()
  const sidecarTempName = store.createTempName()
  await writeFile(store.tempPath(exeTempName), EXE)
  await writeFile(store.tempPath(sidecarTempName), sidecar())
  return { root, store, exeTempName, sidecarTempName }
}

test('store rejects caller-chosen temp and target paths and never overwrites immutable objects', async () => {
  const { root, store, exeTempName } = await fixture()
  assert.throws(() => store.tempPath('../escape'), /RELEASE_TEMP_NAME_INVALID/)
  assert.throws(() => store.tempPath('C:\\escape.exe'), /RELEASE_TEMP_NAME_INVALID/)
  const object = await store.adopt(exeTempName, EXE_HASH, EXE.length)
  assert.match(object.objectKey, /^objects\/sha256\/[a-f0-9]{2}\/[a-f0-9]{64}$/u)
  assert.deepEqual(await readFile(join(root, ...object.objectKey.split('/'))), EXE)

  const second = store.createTempName()
  await writeFile(store.tempPath(second), Buffer.alloc(EXE.length, 0x78))
  await assert.rejects(() => store.adopt(second, EXE_HASH, EXE.length), /RELEASE_TEMP_HASH_MISMATCH/)
  assert.deepEqual(await readFile(join(root, ...object.objectKey.split('/'))), EXE)
})

test('store publishes an owned staging copy immune to later writes through the upload inode', async () => {
  const { root, store, exeTempName } = await fixture()
  const prepared = await store.prepare(exeTempName, 1024)
  await writeFile(store.tempPath(exeTempName), Buffer.alloc(EXE.length, 0x78))
  const object = await store.publishPrepared(prepared)
  const stored = await readFile(join(root, ...object.objectKey.split('/')))
  assert.deepEqual(stored, EXE)
  assert.equal(createHash('sha256').update(stored).digest('hex'), object.sha256)
})

test('store discards owned staging when a publish hook throws without masking the error', async () => {
  const { root, store, exeTempName } = await fixture()
  const prepared = await store.prepare(exeTempName, 1024)
  store.setBeforePublishHookForTest(async () => { throw new Error('HOOK_FAILED') })
  await assert.rejects(() => store.publishPrepared(prepared), /HOOK_FAILED/)
  assert.equal((await readdir(join(root, 'tmp'))).some((name) => name.startsWith('.staging-')), false)
})

test('store fsyncs the object root when creating a shard and the shard after linking an object', async () => {
  const root = await mkdtemp(join(tmpdir(), 'release-store-sync-')); const synced: string[] = []
  const store = new ClientReleaseStore(root, { syncDirectory: async (path) => { synced.push(path) } })
  await store.initialize(); const name = store.createTempName(); await writeFile(store.tempPath(name), EXE)
  const prepared = await store.prepare(name, 1024); await store.publishPrepared(prepared)
  assert(synced.includes(join(root, 'objects', 'sha256')))
  assert(synced.includes(join(root, 'objects', 'sha256', EXE_HASH.slice(0, 2))))
})

test('store concurrently publishes different objects in the same new shard', async () => {
  const root = await mkdtemp(join(tmpdir(), 'release-store-concurrent-')); const store = new ClientReleaseStore(root)
  await store.initialize()
  let left = Buffer.from('left'); let right = Buffer.from('right')
  while (createHash('sha256').update(left).digest('hex').slice(0, 2) !==
      createHash('sha256').update(right).digest('hex').slice(0, 2)) right = Buffer.concat([right, Buffer.from('x')])
  const names = [store.createTempName(), store.createTempName()]
  await Promise.all([writeFile(store.tempPath(names[0]!), left), writeFile(store.tempPath(names[1]!), right)])
  const prepared = await Promise.all([store.prepare(names[0]!, 1024), store.prepare(names[1]!, 1024)])
  const objects = await Promise.all(prepared.map((item) => store.publishPrepared(item)))
  assert.deepEqual(await readFile(join(root, ...objects[0]!.objectKey.split('/'))), left)
  assert.deepEqual(await readFile(join(root, ...objects[1]!.objectKey.split('/'))), right)
})

test('store owns and removes the source on prepare success or failure', async () => {
  const { store, exeTempName } = await fixture(); const source = store.tempPath(exeTempName)
  const prepared = await store.prepare(exeTempName, 1024)
  await assert.rejects(() => lstat(source), /ENOENT/)
  await store.discardPrepared(prepared)
  const bad = store.createTempName(); const badPath = store.tempPath(bad); await writeFile(badPath, EXE)
  await assert.rejects(() => store.prepare(bad, 1), /RELEASE_FILE_INVALID/)
  await assert.rejects(() => lstat(badPath), /ENOENT/)
})

test('store rejects tampered prepared metadata and still removes its internal staging', async () => {
  const { root, store, exeTempName } = await fixture(); const prepared = await store.prepare(exeTempName, 1024)
  assert.throws(() => { (prepared as { sha256: string }).sha256 = 'f'.repeat(64) })
  await store.discardPrepared(prepared)
  assert.equal((await readdir(join(root, 'tmp'))).some((name) => name.startsWith('.staging-')), false)
  await assert.rejects(() => store.publishPrepared(prepared), /RELEASE_PREPARED_INVALID/)
})

test('store rejects a tampered prepared token, cleans staging, and consumes the trusted handle', async () => {
  const { root, store, exeTempName } = await fixture(); const prepared = await store.prepare(exeTempName, 1024)
  assert.throws(() => { (prepared as { token: string }).token = store.createTempName() })
  await store.discardPrepared(prepared)
  assert.equal((await readdir(join(root, 'tmp'))).some((name) => name.startsWith('.staging-')), false)
  await assert.rejects(() => store.publishPrepared(prepared), /RELEASE_PREPARED_INVALID/)
})

test('store rejects an existing symlink object instead of following or replacing it', async (t) => {
  const { root, store, exeTempName } = await fixture()
  const target = join(root, 'outside')
  await writeFile(target, EXE)
  const objectPath = join(root, 'objects', 'sha256', EXE_HASH.slice(0, 2), EXE_HASH)
  await mkdir(join(root, 'objects', 'sha256', EXE_HASH.slice(0, 2)), { recursive: true })
  try { await symlink(target, objectPath, 'file') } catch { t.skip('symlinks unavailable'); return }
  await assert.rejects(() => store.adopt(exeTempName, EXE_HASH, EXE.length), /RELEASE_OBJECT_INVALID/)
  assert((await lstat(objectPath)).isSymbolicLink())
})

class MemoryDb {
  rows: Array<Record<string, unknown>> = []
  failInsert = false
  failAudit = false
  auditCount = 0
  private transactionRows: Array<Record<string, unknown>> | undefined
  async connect() {
    return { query: this.query.bind(this), release() {} }
  }
  async query<T = Record<string, unknown>>(sql: string, values: unknown[] = []) {
    const normalized = sql.replace(/\s+/gu, ' ').trim().toLowerCase()
    if (normalized === 'begin') { this.transactionRows = structuredClone(this.rows); return { rows: [], rowCount: 0 } }
    if (normalized === 'commit') { this.transactionRows = undefined; return { rows: [], rowCount: 0 } }
    if (normalized === 'rollback') {
      if (this.transactionRows) this.rows = this.transactionRows
      this.transactionRows = undefined
      return { rows: [], rowCount: 0 }
    }
    if (normalized.startsWith('insert into client_releases')) {
      if (this.failInsert) throw new Error('DB_INSERT_FAILED')
      if (this.rows.some((row) => row.tenantId === values[1] && (row.version === values[2] ||
          (row.executableSha256 === values[4] && row.sidecarSha256 === values[8])))) throw new Error('duplicate key')
      const row = { id: values[0], tenantId: values[1], version: values[2], executableName: values[3],
        executableSha256: values[4], executableSize: values[5], sidecarName: values[7], sidecarSha256: values[8],
        sidecarSize: values[9], signerFingerprintSha256: values[11], sidecarMetadata: JSON.parse(values[12] as string),
        status: 'draft', createdAt: '2026-08-13T00:00:00.000Z', publishedAt: null, disabledAt: null }
      this.rows.push(row); return { rows: [row as T], rowCount: 1 }
    }
    if (normalized.startsWith('update client_releases')) {
      const row = this.rows.find((item) => item.id === values[0] && item.tenantId === values[1])
      if (!row || row.status !== values[2]) return { rows: [], rowCount: 0 }
      row.status = values[3]; return { rows: [row as T], rowCount: 1 }
    }
    if (normalized.startsWith('insert into audit_log')) {
      if (this.failAudit) throw new Error('AUDIT_WRITE_FAILED')
      this.auditCount += 1
      return { rows: [{ id: String(this.auditCount) } as T], rowCount: 1 }
    }
    if (normalized.startsWith('select')) return { rows: this.rows.filter((row) => row.tenantId === values[0]) as T[], rowCount: this.rows.length }
    throw new Error(`unexpected query: ${normalized}`)
  }
}

async function serviceFixture() {
  const files = await fixture()
  const db = new MemoryDb()
  const service = new ClientReleaseService(db, files.store, new SidecarVerifier([KEY], () => NOW),
    { verify: async () => FINGERPRINT }, { tenantId: 'tenant-a', maxExecutableBytes: 1024, maxSidecarBytes: 16384,
      now: () => new Date(NOW) })
  return { ...files, db, service }
}

test('createDraft validates paired basenames, safe Windows names, presence, and regular files before DB insert', async () => {
  for (const names of [
    ['A.exe', 'B.psup'], ['../A.exe', '../A.psup'], ['A\u0001.exe', 'A\u0001.psup'], ['CON.exe', 'CON.psup'],
    ['COM¹.exe', 'COM¹.psup'], ['LPT².exe', 'LPT².psup'], ['COM³.exe', 'COM³.psup'],
  ]) {
    const { service, db, exeTempName, sidecarTempName } = await serviceFixture()
    await assert.rejects(() => service.createDraft({ executableTempName: exeTempName, sidecarTempName,
      executableName: names[0]!, sidecarName: names[1]!, version: '1.2.3.4', actorId: null }))
    assert.equal(db.rows.length, 0)
  }
  const { service, db, exeTempName } = await serviceFixture()
  await assert.rejects(() => service.createDraft({ executableTempName: exeTempName,
    sidecarTempName: '00000000-0000-4000-8000-000000000000', executableName: 'A.exe', sidecarName: 'A.psup',
    version: '1.2.3.4', actorId: null }), /RELEASE_FILE_INVALID/)
  assert.equal(db.rows.length, 0)
})

test('createDraft performs sidecar and Authenticode checks before inserting and returns path-free DTOs', async () => {
  const { service, db, exeTempName, sidecarTempName } = await serviceFixture()
  const created = await service.createDraft({ executableTempName: exeTempName, sidecarTempName,
    executableName: 'PersonalSafer Setup 1.2.3.4.exe', sidecarName: 'PersonalSafer Setup 1.2.3.4.psup',
    version: '1.2.3.4', actorId: null })
  assert.equal(created.status, 'draft')
  assert.equal(JSON.stringify(created).includes('object'), false)
  assert.equal(JSON.stringify(created).includes('path'), false)
  assert.equal(db.rows.length, 1)
})

test('createDraft verifies and publishes the same store-owned bytes when caller source is exchanged', async () => {
  const files = await fixture(); const db = new MemoryDb(); let verified = Buffer.alloc(0)
  const service = new ClientReleaseService(db, files.store, new SidecarVerifier([KEY], () => NOW), {
    verify: async (ownedPath) => {
      verified = await readFile(ownedPath)
      await writeFile(files.store.tempPath(files.exeTempName), Buffer.alloc(EXE.length, 0x78))
      return FINGERPRINT
    },
  }, { tenantId: 'tenant-a', maxExecutableBytes: 1024, maxSidecarBytes: 16384 })
  await service.createDraft({ executableTempName: files.exeTempName, sidecarTempName: files.sidecarTempName,
    executableName: 'A.exe', sidecarName: 'A.psup', version: '1.2.3.4', actorId: null })
  const objectPath = join(files.root, 'objects', 'sha256', EXE_HASH.slice(0, 2), EXE_HASH)
  assert.deepEqual(await readFile(objectPath), verified)
})

test('createDraft never inserts on verification failure and DB failure leaves adopted immutable objects', async () => {
  const bad = await serviceFixture()
  const rejecting = new ClientReleaseService(bad.db, bad.store, new SidecarVerifier([KEY], () => NOW),
    { verify: async () => { throw new Error('AUTHENTICODE_VERIFY_FAILED') } },
    { tenantId: 'tenant-a', maxExecutableBytes: 1024, maxSidecarBytes: 16384 })
  await assert.rejects(() => rejecting.createDraft({ executableTempName: bad.exeTempName,
    sidecarTempName: bad.sidecarTempName, executableName: 'A.exe', sidecarName: 'A.psup',
    version: '1.2.3.4', actorId: null }), /AUTHENTICODE_VERIFY_FAILED/)
  assert.equal(bad.db.rows.length, 0)
  await assert.rejects(() => lstat(bad.store.tempPath(bad.exeTempName)), /ENOENT/)
  await assert.rejects(() => lstat(bad.store.tempPath(bad.sidecarTempName)), /ENOENT/)
  assert.equal((await readdir(join(bad.root, 'tmp'))).some((name) => name.startsWith('.staging-')), false)

  const failed = await serviceFixture(); failed.db.failInsert = true
  await assert.rejects(() => failed.service.createDraft({ executableTempName: failed.exeTempName,
    sidecarTempName: failed.sidecarTempName, executableName: 'A.exe', sidecarName: 'A.psup',
    version: '1.2.3.4', actorId: null }), /DB_INSERT_FAILED/)
  const object = join(failed.root, 'objects', 'sha256', EXE_HASH.slice(0, 2), EXE_HASH)
  assert.deepEqual(await readFile(object), EXE)
  assert.equal(failed.db.rows.length, 0)
  await assert.rejects(() => lstat(failed.store.tempPath(failed.exeTempName)), /ENOENT/)
  await assert.rejects(() => lstat(failed.store.tempPath(failed.sidecarTempName)), /ENOENT/)
  assert.equal((await readdir(join(failed.root, 'tmp'))).some((name) => name.startsWith('.staging-')), false)
})

test('sidecar prepare failure discards executable staging and both owned sources', async () => {
  const files = await fixture(); await writeFile(files.store.tempPath(files.sidecarTempName), Buffer.alloc(20_000))
  const db = new MemoryDb(); const service = new ClientReleaseService(db, files.store,
    new SidecarVerifier([KEY], () => NOW), { verify: async () => FINGERPRINT },
    { tenantId: 'tenant-a', maxExecutableBytes: 1024, maxSidecarBytes: 16_384 })
  await assert.rejects(() => service.createDraft({ executableTempName: files.exeTempName,
    sidecarTempName: files.sidecarTempName, executableName: 'A.exe', sidecarName: 'A.psup',
    version: '1.2.3.4', actorId: null }), /RELEASE_FILE_INVALID/)
  await assert.rejects(() => lstat(files.store.tempPath(files.exeTempName)), /ENOENT/)
  await assert.rejects(() => lstat(files.store.tempPath(files.sidecarTempName)), /ENOENT/)
  assert.equal((await readdir(join(files.root, 'tmp'))).some((name) => name.startsWith('.staging-')), false)
})

test('duplicate tenant version or artifact pair is rejected and releases cannot be overwritten', async () => {
  const first = await serviceFixture()
  const input = { executableTempName: first.exeTempName, sidecarTempName: first.sidecarTempName,
    executableName: 'A.exe', sidecarName: 'A.psup', version: '1.2.3.4', actorId: null }
  const created = await first.service.createDraft(input)
  const next = await fixture()
  const duplicateService = new ClientReleaseService(first.db, next.store, new SidecarVerifier([KEY], () => NOW),
    { verify: async () => FINGERPRINT }, { tenantId: 'tenant-a', maxExecutableBytes: 1024, maxSidecarBytes: 16384 })
  await assert.rejects(() => duplicateService.createDraft({ ...input, executableTempName: next.exeTempName,
    sidecarTempName: next.sidecarTempName }), /RELEASE_DUPLICATE/)
  await assert.rejects(() => first.service.replaceFiles(created.id, input), /RELEASE_IMMUTABLE/)
})

test('release status transitions only draft to published and published to disabled', async () => {
  const { service, exeTempName, sidecarTempName } = await serviceFixture()
  const draft = await service.createDraft({ executableTempName: exeTempName, sidecarTempName,
    executableName: 'A.exe', sidecarName: 'A.psup', version: '1.2.3.4', actorId: null })
  await assert.rejects(() => service.disable(draft.id), /RELEASE_STATE_INVALID/)
  assert.equal((await service.publish(draft.id)).status, 'published')
  await assert.rejects(() => service.publish(draft.id), /RELEASE_STATE_INVALID/)
  assert.equal((await service.disable(draft.id)).status, 'disabled')
  await assert.rejects(() => service.publish(draft.id), /RELEASE_STATE_INVALID/)
})

test('release creation and transitions roll back when their audit write fails', async () => {
  const created = await serviceFixture(); created.db.failAudit = true
  const audit = { actorId: 'admin-1', action: 'client_release.upload', targetType: 'client_release',
    outcome: 'success' as const, ipAddress: '127.0.0.1' }
  await assert.rejects(() => created.service.createDraft({ executableTempName: created.exeTempName,
    sidecarTempName: created.sidecarTempName, executableName: 'A.exe', sidecarName: 'A.psup',
    version: '1.2.3.4', actorId: 'admin-1' }, audit), /AUDIT_WRITE_FAILED/)
  assert.equal(created.db.rows.length, 0)

  const transitioned = await serviceFixture()
  const draft = await transitioned.service.createDraft({ executableTempName: transitioned.exeTempName,
    sidecarTempName: transitioned.sidecarTempName, executableName: 'A.exe', sidecarName: 'A.psup',
    version: '1.2.3.4', actorId: 'admin-1' })
  transitioned.db.failAudit = true
  await assert.rejects(() => transitioned.service.publish(draft.id,
    { ...audit, action: 'client_release.publish' }), /AUDIT_WRITE_FAILED/)
  assert.equal((await transitioned.service.get(draft.id))?.status, 'draft')
})

test('release config requires only the immutable package storage path', () => {
  const native = (linux: string, windows: string) => process.platform === 'win32' ? windows : linux
  const base = { PS_DATABASE_URL: 'postgres://localhost/db', PS_SESSION_SECRET: 'x'.repeat(32),
    PS_MASTER_KEY: Buffer.alloc(32).toString('base64'),
    PS_CLIENT_RELEASE_STORAGE_PATH: native('/var/lib/personalsafer/releases', 'C:\\releases') }
  const config = loadConfig(base)
  assert.equal('clientReleaseSignerSha256' in config, false)
  assert.equal('osslsigncodePath' in config, false)
  assert.equal('trustedUpgradePublicKeysPath' in config, false)
  assert.throws(() => loadConfig({ ...base, PS_CLIENT_RELEASE_STORAGE_PATH: 'relative' }), /CONFIG_CLIENT_RELEASE_STORAGE_PATH_INVALID/)
  const foreign = process.platform === 'win32' ? '/var/lib/releases' : 'C:\\releases'
  assert.throws(() => loadConfig({ ...base, PS_CLIENT_RELEASE_STORAGE_PATH: foreign }),
    /CONFIG_CLIENT_RELEASE_STORAGE_PATH_INVALID/)
  for (const [name, code] of [
    ['PS_CLIENT_RELEASE_STORAGE_PATH', 'CONFIG_CLIENT_RELEASE_STORAGE_PATH_REQUIRED'],
  ] as const) {
    const { [name]: _omitted, ...missing } = base
    assert.throws(() => loadConfig(missing), new RegExp(code, 'u'))
  }
})
