import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { useDevicesStore } from '@/stores/devices'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { useSessionStore } from '@/stores/session'
import DeviceDetailView from '@/views/DeviceDetailView.vue'
import DevicesView from '@/views/DevicesView.vue'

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

  it('offers uninstall authorization only to system administrators and binds the installation', () => {
    const source = readFileSync(join(process.cwd(), 'web', 'src', 'views', 'DeviceDetailView.vue'), 'utf8')
    expect(source).toContain('data-testid="uninstall-authorization-entry"')
    expect(source).toContain("session.user?.role === 'system_admin'")
    expect(source).toContain('installationId: data.device.installation_id')
  })

  it('binds the installation returned by the detail API into the authorization route', async () => {
    const pinia = createPinia(); setActivePinia(pinia)
    useSessionStore().apply({ user: { id: 'admin-1', username: 'admin', role: 'system_admin' },
      csrfToken: 'csrf', expiresAt: '2026-08-12T01:00:00.000Z',
      bootstrap: { mustChangePassword: false, mustEnrollTotp: false } })
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({
      device: { id: 'device-1', name: 'PC', installation_id: 'install-api-1', state: 'protected' },
      health: null, scans: [], events: [],
    }), { status: 200, headers: { 'content-type': 'application/json' } })))
    const router = createRouter({ history: createMemoryHistory(), routes: [
      { path: '/devices/:deviceId', name: 'device-detail', component: DeviceDetailView },
      { path: '/devices/:deviceId/uninstall-authorization', name: 'uninstall-authorization', component: { template: '<div />' } },
    ] })
    await router.push('/devices/device-1'); await router.isReady()
    const wrapper = mount(DeviceDetailView, { global: { plugins: [pinia, router] } })
    await flushPromises()
    expect(wrapper.get('[data-testid="uninstall-authorization-entry"] a').attributes('href'))
      .toContain('installationId=install-api-1')
  })

  it('retires naked enrollment JSON downloads in favor of deployment packages', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ items: [], nextCursor: null,
      totalApproximate: 0 }), { status: 200, headers: { 'content-type': 'application/json' } })))
    const pinia = createPinia(); setActivePinia(pinia)
    useSessionStore().apply({ user: { id: 'admin-1', username: 'admin', role: 'system_admin' },
      csrfToken: 'csrf', expiresAt: '2026-08-14T00:00:00.000Z',
      bootstrap: { mustChangePassword: false, mustEnrollTotp: false } })
    const router = createRouter({ history: createMemoryHistory(), routes: [
      { path: '/devices', component: DevicesView },
      { path: '/client-releases', name: 'client-releases', component: { template: '<div />' } },
    ] })
    await router.push('/devices'); await router.isReady()
    const wrapper = mount(DevicesView, { global: { plugins: [pinia, router] } }); await flushPromises()
    expect(wrapper.text()).not.toContain('生成注册文件')
    expect(wrapper.text()).toContain('客户端发布')
    expect(wrapper.find('a[href="/client-releases"]').exists()).toBe(true)
  })

  it('hides the client release entry from non-system administrators', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ items: [], nextCursor: null,
      totalApproximate: 0 }), { status: 200, headers: { 'content-type': 'application/json' } })))
    const pinia = createPinia(); setActivePinia(pinia)
    useSessionStore().apply({ user: { id: 'policy-1', username: 'policy', role: 'policy_admin' },
      csrfToken: 'csrf', expiresAt: '2026-08-14T00:00:00.000Z',
      bootstrap: { mustChangePassword: false, mustEnrollTotp: false } })
    const router = createRouter({ history: createMemoryHistory(), routes: [
      { path: '/devices', component: DevicesView }, { path: '/client-releases', component: { template: '<div />' } },
    ] })
    await router.push('/devices'); await router.isReady()
    const wrapper = mount(DevicesView, { global: { plugins: [pinia, router] } }); await flushPromises()
    expect(wrapper.text()).not.toContain('客户端发布')
  })
})
