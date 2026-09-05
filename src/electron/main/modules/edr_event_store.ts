import { createHash } from 'node:crypto'
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  statSync,
  truncateSync,
  writeFileSync,
  writeSync,
} from 'node:fs'
import { join } from 'node:path'
import type { EdrCapabilityState, EdrObservation } from './edr_types'

const EVENT_SCHEMA_VERSION = 1
const MAX_LINE_BYTES = 64 * 1024
const DEFAULT_SEGMENT_BYTES = 256 * 1024 * 1024
const SEGMENT_PATTERN = /^events-(\d{4}-\d{2}-\d{2})-(\d{4})\.jsonl$/

export interface EdrStoredEvent {
  schemaVersion: number
  sequence: string
  timestampMs: number
  checksum: string
  observation: EdrObservation
}

export interface EdrEventStoreIo {
  appendAndSync(path: string, content: string): void
}

export interface EdrEventStoreOptions {
  now?: () => number
  maxSegmentBytes?: number
  maxQueue?: number
  maxAgeMs?: number
  maxTotalBytes?: number
  io?: EdrEventStoreIo
}

export interface EdrEventStoreHealth {
  state: EdrCapabilityState
  details: string
  queued: number
  dropped: number
  lastSequence: string
}

interface PendingEvent {
  event: EdrStoredEvent
  line: string
}

interface EventIndex {
  schemaVersion: number
  lastSequence: string
  updatedAtMs: number
  checksum: string
}

function checksum(value: Omit<EdrStoredEvent, 'checksum'>): string {
  return createHash('sha256').update(JSON.stringify(value), 'utf8').digest('hex')
}

function defaultAppendAndSync(path: string, content: string): void {
  const fd = openSync(path, 'a')
  try {
    writeSync(fd, content, undefined, 'utf8')
    fsyncSync(fd)
  } finally {
    closeSync(fd)
  }
}

export class EdrEventStore {
  private readonly now: () => number
  private readonly maxSegmentBytes: number
  private readonly maxQueue: number
  private readonly maxAgeMs: number
  private readonly maxTotalBytes: number
  private readonly io: EdrEventStoreIo
  private readonly queue: PendingEvent[] = []
  private nextSequence = 1n
  private dropped = 0
  private state: EdrCapabilityState = 'active'
  private details = 'Checksummed event segments ready'
  private scheduled = false
  private flushHandle: NodeJS.Immediate | null = null
  private flushPromise: Promise<void> | null = null
  private reconcileQueueBeforeFlush = false

  constructor(private readonly root: string, options: EdrEventStoreOptions = {}) {
    this.now = options.now || Date.now
    this.maxSegmentBytes = Math.max(1, options.maxSegmentBytes || DEFAULT_SEGMENT_BYTES)
    this.maxQueue = Math.max(1, options.maxQueue || 4096)
    this.maxAgeMs = Math.max(1, options.maxAgeMs || 90 * 24 * 60 * 60 * 1000)
    this.maxTotalBytes = Math.max(1, options.maxTotalBytes || 2 * 1024 * 1024 * 1024)
    this.io = options.io || { appendAndSync: defaultAppendAndSync }
    mkdirSync(root, { recursive: true })
    const replayed = this.replay()
    const last = replayed.at(-1)?.sequence
    if (last) this.nextSequence = BigInt(last) + 1n
    const indexed = this.loadBestIndex()
    if (indexed && BigInt(indexed.lastSequence) >= this.nextSequence) this.nextSequence = BigInt(indexed.lastSequence) + 1n
  }

  enqueue(observation: EdrObservation): { accepted: boolean; sequence: string } {
    const sequence = this.nextSequence.toString()
    if (this.queue.length >= this.maxQueue) {
      this.dropped++
      this.markDegraded('Event queue capacity exceeded')
      return { accepted: false, sequence }
    }

    const unsigned = {
      schemaVersion: EVENT_SCHEMA_VERSION,
      sequence,
      timestampMs: Number.isFinite(observation.timestampMs) ? observation.timestampMs : this.now(),
      observation,
    }
    const event: EdrStoredEvent = { ...unsigned, checksum: checksum(unsigned) }
    const line = `${JSON.stringify(event)}\n`
    if (Buffer.byteLength(line, 'utf8') > MAX_LINE_BYTES) {
      this.dropped++
      this.markDegraded('Event exceeded the 64 KiB record limit')
      return { accepted: false, sequence }
    }

    this.nextSequence++
    this.queue.push({ event, line })
    this.scheduleFlush()
    return { accepted: true, sequence }
  }

  async flush(): Promise<void> {
    if (this.flushPromise) return this.flushPromise
    if (this.flushHandle) clearImmediate(this.flushHandle)
    this.flushHandle = null
    this.scheduled = false
    this.flushPromise = this.flushQueue().finally(() => {
      this.flushPromise = null
    })
    return this.flushPromise
  }

  async close(): Promise<void> {
    await this.flush()
  }

  replay(): EdrStoredEvent[] {
    const result: EdrStoredEvent[] = []
    let previous = 0n
    const segments = this.segmentNames()
    for (let segmentIndex = 0; segmentIndex < segments.length; segmentIndex++) {
      const path = join(this.root, segments[segmentIndex])
      const content = readFileSync(path)
      let offset = 0
      let validOffset = 0
      let lineIndex = 0
      while (offset < content.length) {
        const newline = content.indexOf(0x0a, offset)
        const isTail = segmentIndex === segments.length - 1 && newline < 0
        const end = newline < 0 ? content.length : newline
        const raw = content.subarray(offset, end).toString('utf8')
        const isLastRecord = segmentIndex === segments.length - 1 && end === content.length
        let event: EdrStoredEvent | null = null
        try {
          event = this.parseLine(raw)
          const current = BigInt(event.sequence)
          if (current <= previous) throw new Error('sequence is not strictly increasing')
          previous = current
        } catch (error: any) {
          if (isTail || isLastRecord) {
            truncateSync(path, validOffset)
            this.markDegraded(`Recovered invalid event tail in ${segments[segmentIndex]}`)
            return result
          }
          this.markDegraded(`Event segment corruption in ${segments[segmentIndex]} line ${lineIndex + 1}: ${error?.message || String(error)}`)
          return []
        }
        result.push(event)
        validOffset = newline < 0 ? end : newline + 1
        offset = validOffset
        lineIndex++
      }
    }
    return result
  }

  health(): EdrEventStoreHealth {
    return {
      state: this.state,
      details: this.details,
      queued: this.queue.length,
      dropped: this.dropped,
      lastSequence: (this.nextSequence - 1n).toString(),
    }
  }

  private async flushQueue(): Promise<void> {
    if (!this.queue.length) return
    if (this.reconcileQueueBeforeFlush) {
      try {
        const durable = this.replay()
        const durableSequence = BigInt(durable.at(-1)?.sequence || '0')
        const pending = this.queue.filter((item) => BigInt(item.event.sequence) > durableSequence)
        this.queue.splice(0, this.queue.length, ...pending)
        this.reconcileQueueBeforeFlush = false
        if (!this.queue.length) {
          this.state = 'active'
          this.details = 'Checksummed event segments ready'
          return
        }
      } catch (error: any) {
        this.markDegraded(`Event reconciliation failed: ${error?.code || error?.message || String(error)}`)
        return
      }
    }
    const batch = this.queue.splice(0, this.queue.length)
    try {
      let cursor = 0
      while (cursor < batch.length) {
        const path = this.selectSegment(batch[cursor].event.timestampMs, Buffer.byteLength(batch[cursor].line, 'utf8'))
        let content = ''
        let contentBytes = 0
        const size = existsSync(path) ? statSync(path).size : 0
        const day = new Date(batch[cursor].event.timestampMs).toISOString().slice(0, 10)
        while (cursor < batch.length) {
          const item = batch[cursor]
          const lineBytes = Buffer.byteLength(item.line, 'utf8')
          const itemDay = new Date(item.event.timestampMs).toISOString().slice(0, 10)
          if (content && (itemDay !== day || size + contentBytes + lineBytes > this.maxSegmentBytes)) break
          content += item.line
          contentBytes += lineBytes
          cursor++
          if (size + contentBytes >= this.maxSegmentBytes) break
        }
        this.io.appendAndSync(path, content)
      }
      this.writeIndexes()
      this.applyRetention()
      this.state = 'active'
      this.details = 'Checksummed event segments ready'
    } catch (error: any) {
      let durableSequence = 0n
      let recoveryError: any = null
      try {
        const durable = this.replay()
        durableSequence = BigInt(durable.at(-1)?.sequence || '0')
      } catch (candidate: any) {
        recoveryError = candidate
      }
      const retry = batch.filter((item) => BigInt(item.event.sequence) > durableSequence)
      this.queue.unshift(...retry.slice(0, Math.max(0, this.maxQueue - this.queue.length)))
      const appendDetails = error?.code || error?.message || String(error)
      const recoveryDetails = recoveryError
        ? `; recovery read failed: ${recoveryError?.code || recoveryError?.message || String(recoveryError)}`
        : ''
      if (recoveryError) this.reconcileQueueBeforeFlush = true
      this.markDegraded(`Event append failed: ${appendDetails}${recoveryDetails}`)
    }
  }

  private selectSegment(timestampMs: number, incomingBytes: number): string {
    const day = new Date(timestampMs).toISOString().slice(0, 10)
    const matching = this.segmentNames().filter((name) => name.startsWith(`events-${day}-`))
    if (matching.length) {
      const current = join(this.root, matching.at(-1)!)
      if (statSync(current).size + incomingBytes <= this.maxSegmentBytes) return current
    }
    const index = matching.length ? Number(SEGMENT_PATTERN.exec(matching.at(-1)!)?.[2] || 0) + 1 : 0
    return join(this.root, `events-${day}-${String(index).padStart(4, '0')}.jsonl`)
  }

  private parseLine(raw: string): EdrStoredEvent {
    if (!raw || Buffer.byteLength(raw, 'utf8') > MAX_LINE_BYTES) throw new Error('invalid line size')
    const parsed = JSON.parse(raw) as EdrStoredEvent
    if (parsed?.schemaVersion !== EVENT_SCHEMA_VERSION || !/^\d+$/.test(parsed.sequence) ||
        !Number.isFinite(parsed.timestampMs) || !parsed.observation || typeof parsed.checksum !== 'string') {
      throw new Error('invalid event structure')
    }
    const unsigned = {
      schemaVersion: parsed.schemaVersion,
      sequence: parsed.sequence,
      timestampMs: parsed.timestampMs,
      observation: parsed.observation,
    }
    if (checksum(unsigned) !== parsed.checksum) throw new Error('checksum mismatch')
    return parsed
  }

  private segmentNames(): string[] {
    if (!existsSync(this.root)) return []
    return readdirSync(this.root).filter((name) => SEGMENT_PATTERN.test(name)).sort()
  }

  private writeIndexes(): void {
    const unsigned = {
      schemaVersion: EVENT_SCHEMA_VERSION,
      lastSequence: (this.nextSequence - 1n).toString(),
      updatedAtMs: this.now(),
    }
    const value: EventIndex = { ...unsigned, checksum: createHash('sha256').update(JSON.stringify(unsigned), 'utf8').digest('hex') }
    const content = `${JSON.stringify(value)}\n`
    this.atomicWrite(join(this.root, 'events.index.backup.json'), content)
    this.atomicWrite(join(this.root, 'events.index.json'), content)
  }

  private loadBestIndex(): EventIndex | null {
    const candidates = ['events.index.json', 'events.index.backup.json']
      .map((name) => this.readIndex(join(this.root, name)))
      .filter((value): value is EventIndex => value !== null)
    return candidates.sort((left, right) => BigInt(left.lastSequence) < BigInt(right.lastSequence) ? 1 : -1)[0] || null
  }

  private readIndex(path: string): EventIndex | null {
    if (!existsSync(path)) return null
    try {
      const value = JSON.parse(readFileSync(path, 'utf8')) as EventIndex
      if (value?.schemaVersion !== EVENT_SCHEMA_VERSION || !/^\d+$/.test(value.lastSequence) ||
          !Number.isFinite(value.updatedAtMs) || typeof value.checksum !== 'string') return null
      const unsigned = { schemaVersion: value.schemaVersion, lastSequence: value.lastSequence, updatedAtMs: value.updatedAtMs }
      const expected = createHash('sha256').update(JSON.stringify(unsigned), 'utf8').digest('hex')
      return expected === value.checksum ? value : null
    } catch {
      return null
    }
  }

  private atomicWrite(path: string, content: string): void {
    const temporary = `${path}.${process.pid}.${this.now()}.tmp`
    const fd = openSync(temporary, 'w')
    try {
      writeSync(fd, content, undefined, 'utf8')
      fsyncSync(fd)
    } finally {
      closeSync(fd)
    }
    rmSync(path, { force: true })
    renameSync(temporary, path)
  }

  private applyRetention(): void {
    const names = this.segmentNames()
    if (names.length <= 1) return
    const newest = names.at(-1)!
    const cutoff = this.now() - this.maxAgeMs
    for (const name of names) {
      if (name === newest) continue
      const day = SEGMENT_PATTERN.exec(name)?.[1]
      if (day && Date.parse(`${day}T23:59:59.999Z`) < cutoff) rmSync(join(this.root, name), { force: true })
    }
    const retained = this.segmentNames()
    let total = retained.reduce((sum, name) => sum + statSync(join(this.root, name)).size, 0)
    for (const name of retained) {
      if (total <= this.maxTotalBytes || name === retained.at(-1)) break
      const path = join(this.root, name)
      total -= statSync(path).size
      rmSync(path, { force: true })
    }
  }

  private scheduleFlush(): void {
    if (this.scheduled || this.flushPromise) return
    this.scheduled = true
    this.flushHandle = setImmediate(() => {
      this.flushHandle = null
      void this.flush().catch((error: any) => {
        this.markDegraded(`Event flush failed: ${error?.code || error?.message || String(error)}`)
      })
    })
  }

  private markDegraded(details: string): void {
    this.state = 'degraded'
    this.details = details
  }
}
