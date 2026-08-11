import { defineStore } from 'pinia'
import { api, ApiError, setCsrfToken } from '@/api/client'

export type AdminRole = 'system_admin' | 'policy_admin' | 'auditor'
export interface SessionUser { id: string; username: string; role: AdminRole }
export interface BootstrapState { mustChangePassword: boolean; mustEnrollTotp: boolean }
export interface SessionResponse {
  user: SessionUser
  csrfToken: string
  expiresAt: string
  bootstrap: BootstrapState
}

const restoreRequests = new WeakMap<object, Promise<void>>()

export const useSessionStore = defineStore('session', {
  state: () => ({ user: null as SessionUser | null, expiresAt: null as string | null,
    bootstrap: null as BootstrapState | null,
    initialized: false, busy: false, restoreError: '' }),
  getters: {
    bootstrapPending: (state) => Boolean(state.bootstrap?.mustChangePassword || state.bootstrap?.mustEnrollTotp),
    canManageDevices: (state) => state.user?.role === 'system_admin',
    canPublishPolicies: (state) => state.user?.role === 'system_admin' || state.user?.role === 'policy_admin',
    canAudit: (state) => state.user?.role === 'system_admin' || state.user?.role === 'auditor',
  },
  actions: {
    apply(response: SessionResponse) {
      this.user = response.user
      this.expiresAt = response.expiresAt
      this.bootstrap = response.bootstrap
      this.initialized = true
      this.restoreError = ''
      setCsrfToken(response.csrfToken)
    },
    async restore() {
      if (this.initialized) return
      const pending = restoreRequests.get(this)
      if (pending) return pending
      const request = (async () => {
        this.restoreError = ''
        let response: SessionResponse
        try {
          response = await api<SessionResponse>('/api/v1/auth/me')
        } catch (error) {
          this.clearLocalSession()
          this.restoreError = error instanceof ApiError
            ? (error.status === 401 ? '' : error.code)
            : 'MANAGEMENT_UNAVAILABLE'
          return
        }
        this.apply(response)
      })()
      restoreRequests.set(this, request)
      try {
        await request
      } finally {
        if (restoreRequests.get(this) === request) restoreRequests.delete(this)
      }
    },
    async login(credentials: { username: string; password: string; totp?: string }) {
      this.busy = true
      this.restoreError = ''
      try { this.apply(await api<SessionResponse>('/api/v1/auth/login', { method: 'POST', body: JSON.stringify(credentials) })) }
      finally { this.busy = false }
    },
    async changeBootstrapPassword(currentPassword: string, newPassword: string) {
      const response = await api<{ bootstrap: BootstrapState }>('/api/v1/auth/bootstrap/password', {
        method: 'POST', body: JSON.stringify({ currentPassword, newPassword }),
      })
      const bootstrap = response.bootstrap
      if (bootstrap.mustChangePassword || bootstrap.mustEnrollTotp) this.bootstrap = bootstrap
      else this.clearLocalSession()
      return bootstrap
    },
    async startBootstrapTotp() {
      return api<{ secret: string; otpauthUri: string }>('/api/v1/auth/bootstrap/totp/start', { method: 'POST' })
    },
    async confirmBootstrapTotp(token: string) {
      await api<void>('/api/v1/auth/bootstrap/totp/confirm', {
        method: 'POST', body: JSON.stringify({ token }),
      })
      this.clearLocalSession()
    },
    clearLocalSession() {
      this.user = null
      this.expiresAt = null
      this.bootstrap = null
      this.initialized = true
      setCsrfToken(null)
    },
    async logout() {
      await api<void>('/api/v1/auth/logout', { method: 'POST' })
      this.clearLocalSession()
    },
  },
})
