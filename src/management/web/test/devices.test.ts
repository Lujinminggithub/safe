import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { useDevicesStore } from '@/stores/devices'

function deferred<T>() {
  let resolve!: (value: T) => void
  const promise = new Promise<T>((done) => { resolve = done })
  return { promise, resolve }
}

describe('device inventory', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.restoreAllMocks()
  })

  it('discards a stale search response', async () => {
    const oldResponse = deferred<Response>()
    const newResponse = deferred<Response>()
    vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) => {
      const url = String(input)
      return url.includes('search=old') ? oldResponse.promise : newResponse.promise
    }))

    const store = useDevicesStore()
    const first = store.load({ search: 'old' })
    const second = store.load({ search: 'new' })
    newResponse.resolve(new Response(JSON.stringify({ items: [{
      id: 'device-new', name: 'new-device', state: 'protected', online: true,
      agentVersion: '1.0.0.1', policyGeneration: 4, lastSeenAt: '2026-08-10T00:00:00Z', scan: null,
    }], nextCursor: null, totalApproximate: null }), { status: 200 }))
    oldResponse.resolve(new Response(JSON.stringify({ items: [{
      id: 'device-old', name: 'old-device', state: 'attention', online: false,
      agentVersion: '1.0.0.0', policyGeneration: 3, lastSeenAt: '2026-08-09T00:00:00Z', scan: null,
    }], nextCursor: null, totalApproximate: null }), { status: 200 }))

    await Promise.all([first, second])

    expect(store.query.search).toBe('new')
    expect(store.items.map((device) => device.name)).toEqual(['new-device'])
  })

  it('renders readable Chinese endpoint details with one template root', () => {
    const path = join(process.cwd(), 'web', 'src', 'views', 'DeviceDetailView.vue')
    const source = readFileSync(path, 'utf8')
    expect(source).toContain('终端详情')
    expect(source).toContain('保护状态')
    expect(source.match(/<\/template>/gu)).toHaveLength(2)
  })
})
