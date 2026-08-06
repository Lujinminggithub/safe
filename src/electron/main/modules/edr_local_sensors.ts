import { EDR_SCHEMA_VERSION, type EdrCapabilityState, type EdrObservation, type EdrObservationType } from './edr_types'

const MAX_ITEMS_PER_SECTION = 4096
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
}

export interface EdrLocalSensorSnapshot {
  tasks: EdrLocalSensorSection<EdrScheduledTaskSummary>
  wmi: EdrLocalSensorSection<EdrWmiSubscriptionSummary>
  accounts: EdrLocalSensorSection<EdrAccountSummary>
}

export interface EdrLocalSensorsOptions {
  capture: () => Promise<EdrLocalSensorSnapshot> | EdrLocalSensorSnapshot
  setCapability: (id: string, state: EdrCapabilityState, details: string) => void
}

interface SectionDefinition<T extends { id: string }> {
  capabilityId: string
  observationType: EdrObservationType
  sanitize: (item: T) => T | null
}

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
      sanitize: (item) => {
        const id = boundedString(item?.id, MAX_ID_LENGTH)
        if (!id) return null
        return {
          id,
          filterId: boundedString(item.filterId),
          consumerId: boundedString(item.consumerId),
          bindingId: boundedString(item.bindingId),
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

    const states = [snapshot.tasks?.state, snapshot.wmi?.state, snapshot.accounts?.state]
    const aggregate: EdrCapabilityState = states.includes('degraded') ? 'degraded' :
      states.every((state) => state === 'unsupported') ? 'unsupported' : 'active'
    this.options.setCapability('local_persistence_sensors', aggregate,
      `Local sensor snapshot completed; observations=${observations.length}`)
    return observations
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

    for (const [id, value] of current) {
      const before = previous.get(id)
      if (before === value.fingerprint) continue
      output.push(this.observation(definition.observationType, before === undefined ? 'created' : 'changed', id,
        value.item as unknown as Record<string, unknown>, observedAtMs))
    }
    for (const id of previous.keys()) {
      if (!current.has(id)) output.push(this.observation(definition.observationType, 'removed', id, {}, observedAtMs))
    }
  }

  private observation(
    type: EdrObservationType,
    action: string,
    target: string,
    item: Record<string, unknown>,
    timestampMs: number,
  ): EdrObservation {
    return {
      schemaVersion: EDR_SCHEMA_VERSION,
      type,
      timestampMs,
      target,
      action,
      details: { source: 'local_sensor', sequence: ++this.sequence, ...item },
    }
  }
}
