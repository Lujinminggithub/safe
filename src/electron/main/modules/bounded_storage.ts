import {
  appendFileSync,
  closeSync,
  existsSync,
  openSync,
  readSync,
  readdirSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'

export interface BoundedAppendOptions {
  maxFileBytes: number
  maxArchives: number
}

function archivePath(path: string, index: number): string {
  return `${path}.${index}`
}

function trimToTail(path: string, maxBytes: number): void {
  const size = statSync(path).size
  if (size <= maxBytes) return
  const handle = openSync(path, 'r')
  try {
    const buffer = Buffer.allocUnsafe(maxBytes)
    readSync(handle, buffer, 0, maxBytes, size - maxBytes)
    const firstNewline = buffer.indexOf(0x0a)
    const tail = firstNewline >= 0 && firstNewline + 1 < buffer.length
      ? buffer.subarray(firstNewline + 1)
      : buffer
    writeFileSync(path, tail)
  } finally {
    closeSync(handle)
  }
}

function rotate(path: string, maxBytes: number, maxArchives: number): void {
  if (!existsSync(path)) return
  trimToTail(path, maxBytes)
  if (maxArchives <= 0) {
    rmSync(path, { force: true })
    return
  }
  rmSync(archivePath(path, maxArchives), { force: true })
  for (let index = maxArchives - 1; index >= 1; index--) {
    const source = archivePath(path, index)
    if (existsSync(source)) renameSync(source, archivePath(path, index + 1))
  }
  renameSync(path, archivePath(path, 1))
}

export function appendBoundedFile(path: string, content: string | Buffer, options: BoundedAppendOptions): void {
  const maxFileBytes = Math.max(1, Math.floor(options.maxFileBytes))
  const maxArchives = Math.max(0, Math.floor(options.maxArchives))
  let payload = Buffer.isBuffer(content) ? content : Buffer.from(content, 'utf8')
  if (payload.length > maxFileBytes) payload = payload.subarray(payload.length - maxFileBytes)
  const currentBytes = existsSync(path) ? statSync(path).size : 0
  if (currentBytes > 0 && currentBytes + payload.length > maxFileBytes) rotate(path, maxFileBytes, maxArchives)
  appendFileSync(path, payload)
}

export function enforceDirectoryBudget(directory: string, pattern: RegExp, maxTotalBytes: number): void {
  if (!existsSync(directory)) return
  const budget = Math.max(0, Math.floor(maxTotalBytes))
  const files = readdirSync(directory)
    .filter((name) => pattern.test(name))
    .map((name) => ({ name, path: join(directory, name), stat: statSync(join(directory, name)) }))
    .filter((entry) => entry.stat.isFile())
    .sort((left, right) => left.stat.mtimeMs - right.stat.mtimeMs || left.name.localeCompare(right.name))
  let total = files.reduce((sum, entry) => sum + entry.stat.size, 0)
  for (const entry of files) {
    if (total <= budget) break
    rmSync(entry.path, { force: true })
    total -= entry.stat.size
  }
}
