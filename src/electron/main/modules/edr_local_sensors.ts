import { EDR_SCHEMA_VERSION, type EdrCapabilityId, type EdrCapabilityState, type EdrObservation, type EdrObservationType } from './edr_types'
import type { EdrBaselineFamily, EdrBaselineItem, EdrPersistenceBaseline } from './edr_signed_baseline'

const MAX_ITEMS_PER_SECTION = 4096
const MAX_PERSISTENCE_ITEMS = 65_536
const MAX_ID_LENGTH = 512
const MAX_FIELD_LENGTH = 1024

export interface EdrScheduledTaskSummary {
  id: string
  action: string
  author: string
  principal: string
  trigger: string
  hidden: boolean
  xmlHash: string
}

export interface EdrWmiSubscriptionSummary {
  id: string
  filterId: string
  consumerId: string
  bindingId: string
  query?: string
}

export interface EdrAccountSummary {
  id: string
  name: string
  enabled: boolean
  administrator: boolean
  remoteDesktopUser: boolean
  authenticationPackagesHash: string
}

export interface EdrLocalSensorSection<T> {
  state: EdrCapabilityState
  details: string
  items: T[]
  attributions?: EdrLocalAttribution[]
}

export interface EdrLocalAttribution {
  targetId: string
  operation: string
  provider: 'task_scheduler' | 'wmi_activity'
  eventRecordId: string
  eventTimestampMs: number
  actorProcessId: number
  actorCreateTimeMs: number
  actorUserSid: string
}

export interface EdrLocalSensorSnapshot {
  tasks: EdrLocalSensorSection<EdrScheduledTaskSummary>
  wmi: EdrLocalSensorSection<EdrWmiSubscriptionSummary>
  accounts: EdrLocalSensorSection<EdrAccountSummary>
  persistence: EdrLocalSensorSection<EdrBaselineItem>
}

export interface EdrLocalSensorsOptions {
  capture: () => Promise<EdrLocalSensorSnapshot> | EdrLocalSensorSnapshot
  setCapability: (id: EdrCapabilityId, state: EdrCapabilityState, details: string) => void
  resolveProcessKey?: (pid: number, timestampMs: number) => string | null
  baselineStore?: {
    load: () => EdrPersistenceBaseline | undefined
    save: (value: EdrPersistenceBaseline) => void
    health: () => { state: 'active' | 'degraded'; details: string }
  }
  resolvePersistenceActor?: (id: string, family: EdrBaselineFamily, timestampMs: number) => string | null
}

interface SectionDefinition<T extends { id: string }> {
  capabilityId: EdrCapabilityId
  observationType: EdrObservationType
  attributionProvider?: EdrLocalAttribution['provider']
  sanitize: (item: T) => T | null
}

const ATTRIBUTION_MAX_AGE_MS = 120_000
const EMPTY_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'

function boundedString(value: unknown, maximum = MAX_FIELD_LENGTH): string {
  return typeof value === 'string' ? value.slice(0, maximum) : ''
}

function validHash(value: unknown): string {
  const normalized = boundedString(value, 64).toLowerCase()
  return /^[a-f0-9]{64}$/.test(normalized) ? normalized : ''
}

function stableValue(value: Record<string, unknown>): string {
  return JSON.stringify(Object.keys(value).sort().map((key) => [key, value[key]]))
}

export class EdrLocalSensors {
  private readonly baselines = new Map<string, Map<string, string>>()
  private sequence = 0
  private timer: NodeJS.Timeout | null = null
  private polling = false

  constructor(private readonly options: EdrLocalSensorsOptions) {}

  start(onObservations: (observations: EdrObservation[]) => void, intervalMs = 60_000): void {
    if (this.timer) return
    const run = async () => {
      if (this.polling) return
      this.polling = true
      try {
        const observations = await this.poll()
        if (observations.length) onObservations(observations)
      } finally {
        this.polling = false
      }
    }
    void run()
    this.timer = setInterval(() => void run(), Math.max(10_000, intervalMs))
    this.timer.unref?.()
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer)
    this.timer = null
  }

  async poll(observedAtMs = Date.now()): Promise<EdrObservation[]> {
    let snapshot: EdrLocalSensorSnapshot
    try {
      snapshot = await this.options.capture()
    } catch (error: any) {
      this.options.setCapability('local_persistence_sensors', 'degraded', error?.message || String(error))
      return []
    }

    const observations: EdrObservation[] = []
    this.diffSection('tasks', snapshot.tasks, {
      capabilityId: 'scheduled_task_sensor',
      observationType: 'task_change',
      attributionProvider: 'task_scheduler',
      sanitize: (item) => {
        const id = boundedString(item?.id, MAX_ID_LENGTH)
        if (!id) return null
        return {
          id,
          action: boundedString(item.action),
          author: boundedString(item.author),
          principal: boundedString(item.principal),
          trigger: boundedString(item.trigger),
          hidden: item.hidden === true,
          xmlHash: validHash(item.xmlHash),
        }
      },
    }, observedAtMs, observations)
    this.diffSection('wmi', snapshot.wmi, {
      capabilityId: 'wmi_sensor',
      observationType: 'wmi_activity',
      attributionProvider: 'wmi_activity',
      sanitize: (item) => {
        const id = boundedString(item?.id, MAX_ID_LENGTH)
        if (!id) return null
        return {
          id,
          filterId: boundedString(item.filterId),
          consumerId: boundedString(item.consumerId),
          bindingId: boundedString(item.bindingId),
          query: boundedString(item.query),
        }
      },
    }, observedAtMs, observations)
    this.diffSection('accounts', snapshot.accounts, {
      capabilityId: 'account_sensor',
      observationType: 'account_change',
      sanitize: (item) => {
        const id = boundedString(item?.id, MAX_ID_LENGTH)
        if (!id) return null
        return {
          id,
          name: boundedString(item.name),
          enabled: item.enabled === true,
          administrator: item.administrator === true,
          remoteDesktopUser: item.remoteDesktopUser === true,
          authenticationPackagesHash: validHash(item.authenticationPackagesHash),
        }
      },
    }, observedAtMs, observations)
    this.diffPersistence(snapshot.persistence, observedAtMs, observations)

    const states = [snapshot.tasks?.state, snapshot.wmi?.state, snapshot.accounts?.state, snapshot.persistence?.state]
    const aggregate: EdrCapabilityState = states.includes('degraded') ? 'degraded' :
      states.every((state) => state === 'unsupported') ? 'unsupported' : 'active'
    this.options.setCapability('local_persistence_sensors', aggregate,
      `Local sensor snapshot completed; observations=${observations.length}`)
    return observations
  }

  private diffPersistence(
    section: EdrLocalSensorSection<EdrBaselineItem> | null | undefined,
    observedAtMs: number,
    output: EdrObservation[],
  ): void {
    const store = this.options.baselineStore
    const state: EdrCapabilityState = section?.state === 'active' || section?.state === 'degraded' || section?.state === 'unsupported'
      ? section.state : 'degraded'
    this.options.setCapability('signed_persistence_baseline', state,
      boundedString(section?.details, MAX_FIELD_LENGTH) || 'No persistence inventory details')
    if (!store || state !== 'active' || !Array.isArray(section?.items)) return
    const current: EdrBaselineItem[] = []
    const seen = new Set<string>()
    for (const raw of section.items.slice(0, MAX_PERSISTENCE_ITEMS)) {
      const id = boundedString(raw?.id, MAX_ID_LENGTH)
      const family = boundedString(raw?.family, 32) as EdrBaselineFamily
      const digest = validHash(raw?.digest)
      const recoveryValue: unknown = (raw as any).recoveryBlob
      const recoveryBlob = typeof recoveryValue === 'string' ? recoveryValue :
        recoveryValue instanceof Uint8Array ? Buffer.from(recoveryValue).toString('base64') : undefined
      const aclDigest = validHash(raw?.aclDigest)
      const key = `${family}\0${id.toLowerCase()}`
      if (!id || !digest || seen.has(key)) continue
      seen.add(key)
      current.push({
        id, family, digest,
        ...(recoveryBlob ? { recoveryBlob } : {}),
        ...(aclDigest ? { aclDigest } : {}),
        ...(raw?.originalType ? { originalType: boundedString(raw.originalType, 64) } : {}),
      })
    }
    try {
      const baseline = store.load()
      if (!baseline) {
        store.save({ generation: 1, capturedAtMs: observedAtMs, items: current })
        const health = store.health()
        this.options.setCapability('signed_persistence_baseline', health.state, health.details)
        return
      }
      const trusted = new Map(baseline.items.map((item) => [`${item.family}\0${item.id.toLowerCase()}`, item]))
      const observed = new Map(current.map((item) => [`${item.family}\0${item.id.toLowerCase()}`, item]))
      for (const [key, item] of observed) {
        const before = trusted.get(key)
        const valueChanged = before?.digest !== item.digest
        const aclChanged = Boolean(before && before.aclDigest && item.aclDigest && before.aclDigest !== item.aclDigest)
        if (before && !valueChanged && !aclChanged) continue
        const recoveryItem = before ? {
          ...item,
          encryptedBlobRef: before.encryptedBlobRef,
          aclDigest: before.aclDigest,
          originalType: before.originalType,
        } : item
        this.persistenceObservation(recoveryItem, before ? 'changed' : 'created',
          aclChanged && !valueChanged ? before?.aclDigest || '' : before?.digest || '',
          aclChanged && !valueChanged ? item.aclDigest || '' : item.digest, observedAtMs, output,
          aclChanged && !valueChanged ? 'acl' : before ? 'value' : 'created')
      }
      for (const [key, item] of trusted) {
        if (!observed.has(key)) this.persistenceObservation(item, 'removed', item.digest, '', observedAtMs, output)
      }
      const health = store.health()
      this.options.setCapability('signed_persistence_baseline', health.state, health.details)
    } catch (error: any) {
      this.options.setCapability('signed_persistence_baseline', 'degraded', error?.message || String(error))
    }
  }

  private persistenceObservation(
    item: EdrBaselineItem,
    action: string,
    baselineDigest: string,
    currentDigest: string,
    timestampMs: number,
    output: EdrObservation[],
    driftKind = action,
  ): void {
    const processKey = this.options.resolvePersistenceActor?.(item.id, item.family, timestampMs) || ''
    const match = /^(\d+):(\d+)$/.exec(processKey)
    output.push({
      schemaVersion: EDR_SCHEMA_VERSION,
      type: 'persistence_drift',
      timestampMs,
      ...(match ? { pid: Number(match[1]), processKey } : {}),
      target: item.id,
      action,
      details: {
        source: 'signed_persistence_baseline',
        sequence: ++this.sequence,
        family: item.family,
        baselineDigest,
        currentDigest,
        driftKind,
        rollbackSupported: action === 'changed' && Boolean(item.encryptedBlobRef),
        inventoryFamily: item.family,
        beforeDigest: baselineDigest || EMPTY_SHA256,
        afterDigest: currentDigest || EMPTY_SHA256,
        baselineSigned: true,
        ...(match ? { actorProcessKey: processKey } : {}),
        actorAttributionReliable: Boolean(match),
        ...(item.encryptedBlobRef ? { encryptedBlobRef: item.encryptedBlobRef, trustedBlob: true } : {}),
        ...(item.aclDigest ? { aclDigest: item.aclDigest } : {}),
        ...(item.originalType ? { originalType: item.originalType } : {}),
      },
    })
  }

  private diffSection<T extends { id: string }>(
    key: string,
    section: EdrLocalSensorSection<T> | null | undefined,
    definition: SectionDefinition<T>,
    observedAtMs: number,
    output: EdrObservation[],
  ): void {
    const state: EdrCapabilityState = section?.state === 'active' || section?.state === 'degraded' || section?.state === 'unsupported'
      ? section.state : 'degraded'
    this.options.setCapability(definition.capabilityId, state, boundedString(section?.details, MAX_FIELD_LENGTH) || 'No sensor details')
    if (state !== 'active' || !Array.isArray(section?.items)) return

    const current = new Map<string, { fingerprint: string; item: T }>()
    for (const candidate of section.items.slice(0, MAX_ITEMS_PER_SECTION)) {
      const item = definition.sanitize(candidate)
      if (!item || current.has(item.id)) continue
      current.set(item.id, { fingerprint: stableValue(item as unknown as Record<string, unknown>), item })
    }
    const previous = this.baselines.get(key)
    this.baselines.set(key, new Map(Array.from(current, ([id, value]) => [id, value.fingerprint])))
    if (!previous) return

    const attributions = this.validAttributions(section.attributions, definition.attributionProvider, observedAtMs)

    for (const [id, value] of current) {
      const before = previous.get(id)
      if (before === value.fingerprint) continue
      const action = before === undefined ? 'created' : 'changed'
      output.push(this.observation(definition.observationType, action, id,
        value.item as unknown as Record<string, unknown>, observedAtMs,
        this.findAttribution(attributions, id, action, value.item as unknown as Record<string, unknown>)))
    }
    for (const id of previous.keys()) {
      if (!current.has(id)) output.push(this.observation(definition.observationType, 'removed', id, {}, observedAtMs,
        attributions.get(`${id}\0removed`)))
    }
  }

  private observation(
    type: EdrObservationType,
    action: string,
    target: string,
    item: Record<string, unknown>,
    timestampMs: number,
    attribution?: EdrLocalAttribution,
  ): EdrObservation {
    const reliable = Boolean(attribution)
    return {
      schemaVersion: EDR_SCHEMA_VERSION,
      type,
      timestampMs: attribution?.eventTimestampMs || timestampMs,
      ...(reliable ? {
        pid: attribution!.actorProcessId,
        processKey: `${attribution!.actorProcessId}:${attribution!.actorCreateTimeMs}`,
      } : {}),
      target,
      action,
      details: {
        source: 'local_sensor', sequence: ++this.sequence, ...item,
        actorAttributionReliable: reliable,
        ...(attribution ? {
          attributionProvider: attribution.provider,
          eventRecordId: attribution.eventRecordId,
          actorUserSid: attribution.actorUserSid,
        } : {}),
      },
    }
  }

  private validAttributions(
    values: EdrLocalAttribution[] | undefined,
    provider: EdrLocalAttribution['provider'] | undefined,
    observedAtMs: number,
  ): Map<string, EdrLocalAttribution> {
    const result = new Map<string, EdrLocalAttribution>()
    if (!provider || !Array.isArray(values)) return result
    for (const raw of values.slice(0, MAX_ITEMS_PER_SECTION)) {
      const targetId = boundedString(raw?.targetId, MAX_ID_LENGTH)
      const operation = boundedString(raw?.operation, 32)
      const eventRecordId = boundedString(raw?.eventRecordId, 32)
      const eventTimestampMs = Number(raw?.eventTimestampMs)
      const actorProcessId = Number(raw?.actorProcessId)
      let actorCreateTimeMs = Number(raw?.actorCreateTimeMs)
      if (Number.isInteger(actorProcessId) && actorProcessId > 0) {
        const resolved = this.options.resolveProcessKey?.(actorProcessId, eventTimestampMs) || ''
        const match = /^(\d+):(\d+)$/.exec(resolved)
        if (match && Number(match[1]) === actorProcessId && Number(match[2]) <= eventTimestampMs) {
          actorCreateTimeMs = Number(match[2])
        }
      }
      if (raw?.provider !== provider || !targetId || !['created', 'changed', 'removed'].includes(operation) ||
          !/^\d+$/.test(eventRecordId) || !Number.isFinite(eventTimestampMs) || eventTimestampMs <= 0 ||
          eventTimestampMs > observedAtMs + 5_000 || observedAtMs - eventTimestampMs > ATTRIBUTION_MAX_AGE_MS ||
          !Number.isInteger(actorProcessId) || actorProcessId <= 0 || !Number.isSafeInteger(actorCreateTimeMs) ||
          actorCreateTimeMs <= 0 || actorCreateTimeMs > eventTimestampMs) continue
      const value: EdrLocalAttribution = {
        targetId, operation, provider, eventRecordId, eventTimestampMs, actorProcessId, actorCreateTimeMs,
        actorUserSid: boundedString(raw.actorUserSid, 256),
      }
      const key = `${targetId}\0${operation}`
      const existing = result.get(key)
      if (!existing || existing.eventTimestampMs < eventTimestampMs) result.set(key, value)
    }
    return result
  }

  private findAttribution(
    values: Map<string, EdrLocalAttribution>,
    id: string,
    operation: string,
    item: Record<string, unknown>,
  ): EdrLocalAttribution | undefined {
    const aliases = [id, item.bindingId, item.consumerId, item.filterId, item.query]
      .filter((value): value is string => typeof value === 'string' && Boolean(value))
    return aliases.map((value) => values.get(`${value}\0${operation}`))
      .filter((value): value is EdrLocalAttribution => Boolean(value))
      .sort((left, right) => right.eventTimestampMs - left.eventTimestampMs)[0]
  }
}
