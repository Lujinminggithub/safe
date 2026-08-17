import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'

export interface ManagementEvent {
  sequence: number
  eventType: string
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical'
  occurredAt: string
  summary: Record<string, unknown>
}
interface QueueDocument { version: 1; nextSequence: number; acknowledgedThrough: number; events: ManagementEvent[] }
const SEVERITIES = new Set(['info', 'low', 'medium', 'high', 'critical'])

export class ManagementEventQueue {
  private document: QueueDocument
  constructor(private readonly path: string, private readonly maximum = 10_000) { this.document = this.load() }
  append(eventType: string, severity: ManagementEvent['severity'], summary: Record<string, unknown>): ManagementEvent {
    if (!/^[a-z][a-z0-9._-]{0,127}$/u.test(eventType) || !SEVERITIES.has(severity) ||
        summary === null || typeof summary !== 'object' || Array.isArray(summary) ||
        Buffer.byteLength(JSON.stringify(summary), 'utf8') > 64 * 1024) throw new Error('MANAGEMENT_EVENT_INVALID')
    const event = { sequence: this.document.nextSequence++, eventType, severity,
      occurredAt: new Date().toISOString(), summary: structuredClone(summary) }
    this.document.events.push(event)
    if (this.document.events.length > this.maximum) {
      const removable = this.document.events.filter((item) => item.sequence <= this.document.acknowledgedThrough).length
      this.document.events.splice(0, Math.min(removable, this.document.events.length - this.maximum))
      if (this.document.events.length > this.maximum) throw new Error('MANAGEMENT_EVENT_QUEUE_FULL')
    }
    this.persist(); return structuredClone(event)
  }
  pending(limit: number): ManagementEvent[] {
    if (!Number.isInteger(limit) || limit < 1 || limit > 512) throw new Error('MANAGEMENT_EVENT_LIMIT_INVALID')
    return this.document.events.filter((event) => event.sequence > this.document.acknowledgedThrough)
      .slice(0, limit).map((event) => structuredClone(event))
  }
  acknowledgeThrough(sequence: number): void {
    if (!Number.isSafeInteger(sequence) || sequence < this.document.acknowledgedThrough ||
        sequence >= this.document.nextSequence) throw new Error('MANAGEMENT_EVENT_ACK_INVALID')
    this.document.acknowledgedThrough = sequence
    this.document.events = this.document.events.filter((event) => event.sequence > sequence)
    this.persist()
  }
  private load(): QueueDocument {
    try {
      const value = JSON.parse(readFileSync(this.path, 'utf8')) as QueueDocument
      if (value.version !== 1 || !Number.isSafeInteger(value.nextSequence) || !Array.isArray(value.events)) throw new Error()
      return value
    } catch { return { version: 1, nextSequence: 1, acknowledgedThrough: 0, events: [] } }
  }
  private persist(): void {
    mkdirSync(dirname(this.path), { recursive: true }); const temporary = `${this.path}.tmp-${process.pid}`
    writeFileSync(temporary, JSON.stringify(this.document), { encoding: 'utf8', mode: 0o600 }); renameSync(temporary, this.path)
  }
}
