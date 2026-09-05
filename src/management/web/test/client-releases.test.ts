import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { setCsrfToken } from '@/api/client'
import { resolveSessionNavigation } from '@/router'
import { useSessionStore } from '@/stores/session'
import ClientReleasesView from '@/views/ClientReleasesView.vue'

const current = {
  id: 'release-current', version: '2.0.0.3', executableName: 'PersonalSafer Setup 2.0.0.3.exe',
  executableSha256: 'a'.repeat(64), executableSize: 230 * 1024 * 1024,
  zipName: 'PersonalSafer-2.0.0.3.zip', zipSha256: 'b'.repeat(64), zipSize: 231 * 1024 * 1024,
  createdBy: 'admin-1', createdAt: '2026-08-17T03:00:00.000Z', current: true,
}
const history = [current, { ...current, id: 'release-old', version: '2.0.0.2', current: false,
  executableName: 'PersonalSafer Setup 2.0.0.2.exe', createdAt: '2026-08-16T03:00:00.000Z' }]

function response(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
}

function apiFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const path = String(input)
  if (path === '/api/v1/client-package-releases' && init?.method === 'POST') return Promise.resolve(response(current, 201))
  if (path === '/api/v1/client-package-releases') return Promise.resolve(response({ releases: history }))
  if (path === '/api/v1/client-package-current') return Promise.resolve(response({ release: current }))
  if (path === '/api/v1/auth/me') return Promise.resolve(response({ ok: true }))
  if (path.endsWith('/activate')) return Promise.resolve(response(current))
  return Promise.resolve(response({ error: 'NOT_FOUND' }, 404))
}

async function mountView() {
  const pinia = createPinia()
  setActivePinia(pinia)
  useSessionStore().apply({ user: { id: 'admin-1', username: 'admin', role: 'system_admin' }, csrfToken: 'csrf',
    expiresAt: '2026-08-18T00:00:00.000Z', bootstrap: { mustChangePassword: false, mustEnrollTotp: false } })
  const router = createRouter({ history: createMemoryHistory(), routes: [
    { path: '/client-releases', component: ClientReleasesView, meta: { roles: ['system_admin'] } },
  ] })
  await router.push('/client-releases')
  await router.isReady()
  return mount(ClientReleasesView, { global: { plugins: [pinia, router] } })
}

describe('simple client package releases', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
    setCsrfToken(null)
    vi.stubGlobal('fetch', vi.fn(apiFetch))
    Object.defineProperty(navigator, 'clipboard', { configurable: true,
      value: { writeText: vi.fn(async () => undefined) } })
  })

  it('keeps the route system_admin-only and removes every PSUP/signature/deployment-token control', async () => {
    const target = { fullPath: '/client-releases', meta: { roles: ['system_admin' as const] } }
    expect(resolveSessionNavigation(target, { authenticated: true, bootstrapPending: false, role: 'system_admin' })).toBe(true)
    expect(resolveSessionNavigation(target, { authenticated: true, bootstrapPending: false, role: 'policy_admin' }))
      .toEqual({ name: 'dashboard' })
    const wrapper = await mountView()
    await flushPromises()
    expect(wrapper.text()).toContain('客户端发布')
    expect(wrapper.find('input[name="installer"]').exists()).toBe(true)
    expect(wrapper.find('input[name="sidecar"]').exists()).toBe(false)
    expect(wrapper.text()).not.toContain('PSUP')
    expect(wrapper.text()).not.toContain('签名验证')
    expect(wrapper.text()).not.toContain('部署授权')
  })

  it('shows the fixed public link, current version, and only the three-version history model', async () => {
    const wrapper = await mountView()
    await flushPromises()
    expect(wrapper.text()).toContain('/downloads/PersonalSafer-latest.zip')
    expect(wrapper.text()).toContain('当前版本 2.0.0.3')
    expect(wrapper.findAll('tbody tr')).toHaveLength(2)
    expect(wrapper.get('[data-testid="download-latest"]').attributes('href'))
      .toBe('/downloads/PersonalSafer-latest.zip')
    await wrapper.get('[data-testid="copy-download-link"]').trigger('click')
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith(
      `${window.location.origin}/downloads/PersonalSafer-latest.zip`)
  })

  it('uploads one installer with progress and no sidecar form field', async () => {
    let uploadBody: Document | XMLHttpRequestBodyInit | null = null
    class UploadRequest {
      status = 201; responseText = JSON.stringify(current); withCredentials = false
      upload = { onprogress: null as ((event: ProgressEvent) => void) | null }
      onload: (() => void) | null = null; onerror: (() => void) | null = null
      open() { /* tested through send */ }
      setRequestHeader() { /* covered by API integration */ }
      send(body: Document | XMLHttpRequestBodyInit | null) {
        uploadBody = body
        this.upload.onprogress?.({ lengthComputable: true, loaded: 1, total: 2 } as ProgressEvent)
        this.onload?.()
      }
    }
    vi.stubGlobal('XMLHttpRequest', UploadRequest)
    const wrapper = await mountView()
    await flushPromises()
    const file = new File(['exe'], 'PersonalSafer Setup 2.0.0.4.exe')
    const input = wrapper.get('input[name="installer"]')
    Object.defineProperty(input.element, 'files', { value: [file] })
    await input.trigger('change')
    await wrapper.get('[data-testid="upload-release"]').trigger('click')
    await flushPromises()
    expect(uploadBody).toBeInstanceOf(FormData)
    const submitted = uploadBody as unknown as FormData
    expect(submitted.get('installer')).toBe(file)
    expect(submitted.has('sidecar')).toBe(false)
  })

  it('opens the installer file chooser from the explicit select button', async () => {
    const wrapper = await mountView()
    await flushPromises()
    const input = wrapper.get('input[name="installer"]')
    const click = vi.spyOn(input.element as HTMLInputElement, 'click').mockImplementation(() => undefined)
    await wrapper.get('[data-testid="select-installer"]').trigger('click')
    expect(click).toHaveBeenCalledOnce()
  })

  it('reactivates a historical version and globally blocks a repeated click in flight', async () => {
    let resolve!: (value: Response) => void
    const pending = new Promise<Response>((done) => { resolve = done })
    const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).endsWith('/activate') && init?.method === 'POST') return pending
      return apiFetch(input, init)
    })
    vi.stubGlobal('fetch', fetchMock)
    const wrapper = await mountView()
    await flushPromises()
    const button = wrapper.get('[data-testid="activate-release"]')
    await button.trigger('click')
    await button.trigger('click')
    expect(fetchMock.mock.calls.filter((call) => String(call[0]).endsWith('/activate'))).toHaveLength(1)
    resolve(response(current))
    await flushPromises()
  })

  it('shows a clear safe Chinese upload error without internal details', async () => {
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => String(input) === '/api/v1/client-package-releases'
      ? response({ error: 'CLIENT_PACKAGE_DUPLICATE' }, 409) : apiFetch(input)))
    const wrapper = await mountView()
    await flushPromises()
    expect(wrapper.get('[role="alert"]').text()).toContain('该版本或相同内容的安装程序已经发布')
    expect(wrapper.text()).not.toContain('CLIENT_PACKAGE_DUPLICATE')
  })
})
