import type {
  EdrQueueStats,
  EdrTransportAcceptResult,
  EdrTransportEvent,
  EdrTransportHealth,
} from './edr_types'

function parseCounter(value: unknown): bigint | null {
  if (typeof value !== 'string' || !/^\d+$/.test(value)) return null
  try {
    return BigInt(value)
  } catch {
    return null
  }
}

export class EdrIngestion {
  private lastSequence = 0n
  private sequenceGaps = 0n
  private duplicates = 0n
  private malformed = 0n

  accept(event: Pick<EdrTransportEvent, 'sequence'>): EdrTransportAcceptResult {
    const sequence = parseCounter(event?.sequence)
    if (sequence === null || sequence === 0n) {
      this.malformed += 1n
      return { accepted: false, lost: 0 }
    }
    if (sequence <= this.lastSequence) {
      this.duplicates += 1n
      return { accepted: false, lost: 0 }
    }

    const lost = this.lastSequence === 0n ? 0n : sequence - this.lastSequence - 1n
    this.lastSequence = sequence
    this.sequenceGaps += lost
    return {
      accepted: true,
      lost: lost > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(lost),
    }
  }

  markMalformed(): void {
    this.malformed += 1n
  }

  health(stats: EdrQueueStats | null | undefined): EdrTransportHealth {
    const metrics = {
      lastSequence: this.lastSequence.toString(),
      sequenceGaps: this.sequenceGaps.toString(),
      duplicates: this.duplicates.toString(),
      malformed: this.malformed.toString(),
      criticalDropped: stats?.criticalDropped || '0',
      normalDropped: stats?.normalDropped || '0',
      criticalDepth: stats?.criticalDepth || 0,
      normalDepth: stats?.normalDepth || 0,
    }
    if (!stats) {
      return { state: 'unsupported', details: 'EDR V2 native transport is unavailable', metrics }
    }
    if (!stats.available) {
      return { state: 'degraded', details: `EDR V2 driver transport unavailable (${stats.errorCode})`, metrics }
    }

    const criticalDropped = parseCounter(stats.criticalDropped) || 0n
    const normalDropped = parseCounter(stats.normalDropped) || 0n
    const degraded = criticalDropped !== 0n || normalDropped !== 0n ||
      this.sequenceGaps !== 0n || this.duplicates !== 0n || this.malformed !== 0n
    return {
      state: degraded ? 'degraded' : 'active',
      details: degraded
        ? 'EDR V2 transport observed dropped, duplicate, malformed, or missing events'
        : 'EDR V2 transport is active with continuous delivery',
      metrics,
    }
  }
}
