import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { setCsrfToken } from '@/api/client'
import { resolveSessionNavigation } from '@/router'
import { useSessionStore } from '@/stores/session'
import UninstallAuthorizationView from '@/views/UninstallAuthorizationView.vue'

async function mountView(role: 'system_admin' | 'policy_admin' = 'system_admin') {
  const pinia = createPinia()
  setActivePinia(pinia)
  useSessionStore().apply({
    user: { id: 'admin-1', username: 'admin', role },
    csrfToken: 'csrf-1', expiresAt: '2026-08-12T01:00:00.000Z',
    bootstrap: { mustChangePassword: false, mustEnrollTotp: false },
  })
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{
      path: '/devices/:deviceId/uninstall-authorization',
      component: UninstallAuthorizationView,
      meta: { roles: ['system_admin'] },
    }, {
      path: '/devices/:deviceId', name: 'device-detail', component: { template: '<div />' },
    }],
  })
  await router.push('/devices/device-1/uninstall-authorization?installationId=install-1')
  await router.isReady()
  return mount(UninstallAuthorizationView, { global: { plugins: [pinia, router] } })
}

describe('uninstall authorization view', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-08-12T00:00:00.000Z'))
    vi.restoreAllMocks()
    setCsrfToken(null)
  })
  afterEach(() => vi.useRealTimers())

  it('allows only system administrators through the route gate', () => {
    const target = { name: 'uninstall-authorization', fullPath: '/devices/device-1/uninstall-authorization',
      meta: { roles: ['system_admin' as const] } }
    expect(resolveSessionNavigation(target, {
      authenticated: true, bootstrapPending: false, role: 'system_admin',
    })).toBe(true)
    expect(resolveSessionNavigation(target, {
      authenticated: true, bootstrapPending: false, role: 'policy_admin',
    })).toEqual({ name: 'dashboard' })
  })

  it('requires a bounded reason and posts the concrete device installation', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({
      authorizationId: 'auth-1', code: '12345678', expiresAt: '2026-08-12T00:10:00.000Z',
    }), { status: 201, headers: { 'content-type': 'application/json' } }))
    vi.stubGlobal('fetch', fetchMock)
    const wrapper = await mountView()

    expect(wrapper.get('textarea[name="reason"]').attributes('required')).toBeDefined()
    expect(wrapper.get('textarea[name="reason"]').attributes('maxlength')).toBe('512')
    await wrapper.get('form').trigger('submit')
    expect(fetchMock).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('请输入卸载原因')

    await wrapper.get('textarea[name="reason"]').setValue('Retire endpoint')
    await wrapper.get('form').trigger('submit')
    await flushPromises()
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/devices/device-1/uninstall-authorizations',
      expect.objectContaining({ method: 'POST', body: JSON.stringify({
        installationId: 'install-1', reason: 'Retire endpoint',
      }) }))
  })

  it('keeps the plaintext code only in memory and shows countdown then expiry', async () => {
    const getItem = vi.spyOn(Storage.prototype, 'getItem')
    const setItem = vi.spyOn(Storage.prototype, 'setItem')
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({
      authorizationId: 'auth-1', code: '12345678', expiresAt: '2026-08-12T00:10:00.000Z',
    }), { status: 201, headers: { 'content-type': 'application/json' } })))
    const wrapper = await mountView()
    await wrapper.get('textarea[name="reason"]').setValue('Retire endpoint')
    await wrapper.get('form').trigger('submit')
    await flushPromises()

    expect(wrapper.text()).toContain('12345678')
    expect(wrapper.text()).toContain('10:00')
    expect(wrapper.text()).toContain('授权在有效期内')
    expect(wrapper.text()).not.toContain('等待设备使用')
    expect(getItem).not.toHaveBeenCalled()
    expect(setItem).not.toHaveBeenCalled()
    vi.advanceTimersByTime(10 * 60_000)
    await wrapper.vm.$nextTick()
    expect(wrapper.text()).not.toContain('12345678')
    expect(wrapper.text()).toContain('授权已过期')

    wrapper.unmount()
    const reloaded = await mountView()
    expect(reloaded.text()).not.toContain('12345678')
  })

  it('renders API failures inside the page without leaking a previous code', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({
      error: 'UNINSTALL_INSTALLATION_MISMATCH',
    }), { status: 409, headers: { 'content-type': 'application/json' } })))
    const wrapper = await mountView()
    await wrapper.get('textarea[name="reason"]').setValue('Retire endpoint')
    await wrapper.get('form').trigger('submit')
    await flushPromises()
    expect(wrapper.find('[role="alert"]').exists()).toBe(true)
    expect(wrapper.text()).toContain('安装实例已变更')
    expect(wrapper.text()).not.toContain('12345678')
  })

  it('keeps offline recovery in the CLI and presents only the import workflow', async () => {
    vi.stubGlobal('fetch', vi.fn())
    const wrapper = await mountView()
    await wrapper.get('[data-mode="offline"]').trigger('click')
    expect(wrapper.text()).toContain('pnpm create-offline-uninstall-token')
    expect(wrapper.text()).toContain('.psua')
    expect(wrapper.find('input[type="file"]').exists()).toBe(false)
    expect(wrapper.find('[download]').exists()).toBe(false)
  })
})
