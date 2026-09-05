import { createHash, randomUUID } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { link, lstat, mkdir, open, readFile, readdir, statfs, unlink } from 'node:fs/promises'
import { join } from 'node:path'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u
const SHA256 = /^[a-f0-9]{64}$/u

async function hashFile(path: string): Promise<{ sha256: string; size: number }> {
  const hash = createHash('sha256'); let size = 0
  for await (const chunk of createReadStream(path)) { const data = chunk as Buffer; size += data.length; hash.update(data) }
  return { sha256: hash.digest('hex'), size }
}

async function syncDirectory(path: string): Promise<void> {
  let handle
  try { handle = await open(path, 'r'); await handle.sync() } catch (error) {
    if (process.platform !== 'win32') throw error
  } finally { await handle?.close().catch(() => undefined) }
}

export interface PreparedReleaseObject { readonly token: string; readonly sha256: string; readonly size: number }
export interface StoredReleaseObject { objectKey: string; sha256: string; size: number }
export interface ClientReleaseStoreOptions {
  syncDirectory?: (path: string) => Promise<void>
  availableBytes?: (path: string) => Promise<number>
}

export class ClientReleaseStore {
  private readonly tempRoot: string
  private readonly objectRoot: string
  private readonly syncDirectory: (path: string) => Promise<void>
  private readonly availableBytes: (path: string) => Promise<number>
  private readonly preparedObjects = new WeakMap<PreparedReleaseObject, {
    path: string; token: string; sha256: string; size: number
  }>()
  private beforePublishHookForTest?: () => Promise<void>
  constructor(storageRoot: string, options: ClientReleaseStoreOptions = {}) {
    this.tempRoot = join(storageRoot, 'tmp'); this.objectRoot = join(storageRoot, 'objects', 'sha256')
    this.syncDirectory = options.syncDirectory ?? syncDirectory
    this.availableBytes = options.availableBytes ?? (async (path) => {
      const value = await statfs(path); return Number(value.bavail) * Number(value.bsize)
    })
  }

  async initialize(): Promise<void> {
    await mkdir(this.tempRoot, { recursive: true }); await mkdir(this.objectRoot, { recursive: true })
  }

  createTempName(): string { return randomUUID() }

  async assertCapacity(requiredBytes: number): Promise<void> {
    if (!Number.isSafeInteger(requiredBytes) || requiredBytes < 1) throw new Error('RELEASE_CAPACITY_INVALID')
    const available = await this.availableBytes(this.tempRoot)
    if (!Number.isFinite(available) || available < requiredBytes) throw new Error('CLIENT_RELEASE_STORAGE_LOW')
  }

  async cleanupTemporary(ttlMs: number, now = new Date()): Promise<number> {
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1) throw new Error('RELEASE_TEMP_TTL_INVALID')
    let removed = 0
    for (const name of await readdir(this.tempRoot)) {
      if (!UUID.test(name) && !/^\.staging-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(name)) continue
      const path = join(this.tempRoot, name); const metadata = await lstat(path).catch(() => undefined)
      if (!metadata?.isFile() || metadata.isSymbolicLink() || now.getTime() - metadata.mtimeMs < ttlMs) continue
      await unlink(path).catch(() => undefined); removed += 1
    }
    return removed
  }
  setBeforePublishHookForTest(hook: () => Promise<void>): void { this.beforePublishHookForTest = hook }

  tempPath(name: string): string {
    if (!UUID.test(name)) throw new Error('RELEASE_TEMP_NAME_INVALID')
    return join(this.tempRoot, name)
  }

  async discardTemp(name: string): Promise<void> {
    await unlink(this.tempPath(name)).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== 'ENOENT') throw error
    })
  }

  async prepare(tempName: string, maxSize: number): Promise<PreparedReleaseObject> {
    if (!Number.isSafeInteger(maxSize) || maxSize < 1) throw new Error('RELEASE_MAX_SIZE_INVALID')
    const source = this.tempPath(tempName)
    let metadata
    try { metadata = await lstat(source) } catch { await unlink(source).catch(() => undefined); throw new Error('RELEASE_FILE_INVALID') }
    if (!metadata.isFile() || metadata.isSymbolicLink() || metadata.size < 1 || metadata.size > maxSize) {
      await unlink(source).catch(() => undefined)
      throw new Error('RELEASE_FILE_INVALID')
    }
    const token = randomUUID(); const staging = join(this.tempRoot, `.staging-${token}`)
    let handle; let success = false; const hash = createHash('sha256'); let size = 0
    try {
      handle = await open(staging, 'wx', 0o600)
      for await (const chunk of createReadStream(source)) {
        const data = chunk as Buffer; size += data.length
        if (size > maxSize) throw new Error('RELEASE_FILE_INVALID')
        hash.update(data); await handle.write(data)
      }
      if (size < 1 || size !== metadata.size) throw new Error('RELEASE_FILE_CHANGED')
      await handle.sync(); await handle.close(); handle = undefined
      const prepared = Object.freeze({ token, sha256: hash.digest('hex'), size })
      this.preparedObjects.set(prepared, { path: staging, token, sha256: prepared.sha256, size: prepared.size }); success = true
      return prepared
    } finally {
      await handle?.close().catch(() => undefined)
      if (!success) await unlink(staging).catch(() => undefined)
      await unlink(source).catch(() => undefined)
    }
  }

  async withPreparedPath<T>(prepared: PreparedReleaseObject, use: (path: string) => Promise<T>): Promise<T> {
    return use(this.preparedPath(prepared))
  }

  async readPreparedText(prepared: PreparedReleaseObject): Promise<string> {
    return readFile(this.preparedPath(prepared), 'utf8')
  }

  async publishPrepared(prepared: PreparedReleaseObject): Promise<StoredReleaseObject> {
    const internal = this.preparedObjects.get(prepared)
    if (!internal) throw new Error('RELEASE_PREPARED_INVALID')
    const staging = internal.path; let shardCreated = false; let destinationCreated = false
    try {
      if (!SHA256.test(prepared.sha256) || !Number.isSafeInteger(prepared.size) || prepared.size < 1 ||
          prepared.sha256 !== internal.sha256 || prepared.size !== internal.size) throw new Error('RELEASE_PREPARED_INVALID')
      const directory = join(this.objectRoot, internal.sha256.slice(0, 2)); const destination = join(directory, internal.sha256)
      const objectKey = `objects/sha256/${internal.sha256.slice(0, 2)}/${internal.sha256}`
      try {
        await mkdir(directory); shardCreated = true; await this.syncDirectory(this.objectRoot)
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
        const shard = await lstat(directory)
        if (!shard.isDirectory() || shard.isSymbolicLink()) throw new Error('RELEASE_OBJECT_SHARD_INVALID')
      }
      await this.beforePublishHookForTest?.()
      try { await link(staging, destination); destinationCreated = true } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
      }
      const metadata = await lstat(destination); const verified = await hashFile(destination)
      if (!metadata.isFile() || metadata.isSymbolicLink() || verified.sha256 !== internal.sha256 ||
          verified.size !== internal.size) {
        if (destinationCreated) await unlink(destination).catch(() => undefined)
        throw new Error('RELEASE_OBJECT_INVALID')
      }
      await this.syncDirectory(directory)
      return { objectKey, sha256: internal.sha256, size: internal.size }
    } finally {
      this.preparedObjects.delete(prepared)
      await unlink(staging).catch(() => undefined)
      if (shardCreated) await this.syncDirectory(this.objectRoot).catch(() => undefined)
    }
  }

  async discardPrepared(prepared: PreparedReleaseObject): Promise<void> {
    const internal = this.preparedObjects.get(prepared)
    this.preparedObjects.delete(prepared)
    if (internal) await unlink(internal.path).catch(() => undefined)
  }

  async adopt(tempName: string, expectedSha256: string, expectedSize: number): Promise<StoredReleaseObject> {
    const prepared = await this.prepare(tempName, expectedSize)
    try {
      if (prepared.sha256 !== expectedSha256) throw new Error('RELEASE_TEMP_HASH_MISMATCH')
      if (prepared.size !== expectedSize) throw new Error('RELEASE_TEMP_SIZE_MISMATCH')
      return await this.publishPrepared(prepared)
    } finally { await this.discardPrepared(prepared) }
  }

  async withStoredObject<T>(objectKey: string, expectedSha256: string, expectedSize: number,
      use: (path: string) => Promise<T>): Promise<T> {
    if (!SHA256.test(expectedSha256) || !Number.isSafeInteger(expectedSize) || expectedSize < 1 ||
        objectKey !== `objects/sha256/${expectedSha256.slice(0, 2)}/${expectedSha256}`) {
      throw new Error('RELEASE_OBJECT_INVALID')
    }
    const path = join(this.objectRoot, expectedSha256.slice(0, 2), expectedSha256)
    const metadata = await lstat(path).catch(() => undefined)
    if (!metadata?.isFile() || metadata.isSymbolicLink() || metadata.size !== expectedSize) {
      throw new Error('RELEASE_OBJECT_INVALID')
    }
    const verified = await hashFile(path)
    if (verified.sha256 !== expectedSha256 || verified.size !== expectedSize) throw new Error('RELEASE_OBJECT_INVALID')
    return use(path)
  }

  private preparedPath(prepared: PreparedReleaseObject): string {
    const internal = this.preparedObjects.get(prepared)
    if (!internal || prepared.token !== internal.token || !UUID.test(internal.token) ||
        prepared.sha256 !== internal.sha256 || prepared.size !== internal.size) {
      throw new Error('RELEASE_PREPARED_INVALID')
    }
    return internal.path
  }
}
