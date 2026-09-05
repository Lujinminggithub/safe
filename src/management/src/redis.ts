import { createClient } from 'redis'
import { parseControlMessage, type ControlMessage } from './protocol.ts'

export type NotificationListener = (message: ControlMessage) => void

export interface NotificationBus {
  publishDevice(deviceId: string, message: ControlMessage): Promise<void>
  subscribeDevice(deviceId: string, listener: NotificationListener): Promise<() => Promise<void>>
  close(): Promise<void>
}

function channel(deviceId: string): string {
  if (!/^[A-Za-z0-9._:-]{1,128}$/u.test(deviceId)) throw new Error('NOTIFICATION_DEVICE_ID_INVALID')
  return `personalsafer:device:${deviceId}`
}

export class InMemoryNotificationBus implements NotificationBus {
  private readonly listeners = new Map<string, Set<NotificationListener>>()

  async publishDevice(deviceId: string, message: ControlMessage): Promise<void> {
    const parsed = parseControlMessage(message)
    for (const listener of this.listeners.get(channel(deviceId)) ?? []) listener(parsed)
  }

  async subscribeDevice(deviceId: string, listener: NotificationListener): Promise<() => Promise<void>> {
    const key = channel(deviceId)
    const listeners = this.listeners.get(key) ?? new Set<NotificationListener>()
    listeners.add(listener)
    this.listeners.set(key, listeners)
    return async () => {
      listeners.delete(listener)
      if (listeners.size === 0) this.listeners.delete(key)
    }
  }

  async close(): Promise<void> {
    this.listeners.clear()
  }
}

export class RedisNotificationBus implements NotificationBus {
  private readonly publisher: ReturnType<typeof createClient>
  private readonly subscriber: ReturnType<typeof createClient>

  private constructor(url: string) {
    this.publisher = createClient({ url })
    this.subscriber = this.publisher.duplicate()
  }

  static async connect(url: string): Promise<RedisNotificationBus> {
    const bus = new RedisNotificationBus(url)
    await Promise.all([bus.publisher.connect(), bus.subscriber.connect()])
    return bus
  }

  async publishDevice(deviceId: string, message: ControlMessage): Promise<void> {
    const parsed = parseControlMessage(message)
    await this.publisher.publish(channel(deviceId), JSON.stringify(parsed))
  }

  async subscribeDevice(deviceId: string, listener: NotificationListener): Promise<() => Promise<void>> {
    const key = channel(deviceId)
    const callback = (raw: string): void => {
      try {
        listener(parseControlMessage(JSON.parse(raw)))
      } catch {
        // Invalid pub/sub messages are untrusted transient input and are ignored.
      }
    }
    await this.subscriber.subscribe(key, callback)
    return async () => { await this.subscriber.unsubscribe(key, callback) }
  }

  async close(): Promise<void> {
    await Promise.allSettled([this.subscriber.quit(), this.publisher.quit()])
  }
}
