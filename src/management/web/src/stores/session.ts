import { defineStore } from 'pinia'
import { api, ApiError, setCsrfToken } from '@/api/client'

export type AdminRole = 'system_admin' | 'policy_admin' | 'auditor'
export interface SessionUser { id: string; username: string; role: AdminRole }
interface SessionResponse { user: SessionUser; csrfToken: string; expiresAt: string }

export const useSessionStore = defineStore('session', {
  state: () => ({ user: null as SessionUser | null, expiresAt: null as string | null,
    initialized: false, busy: false, restoreError: '' }),
  getters: {
    canManageDevices: (state) => state.user?.role === 'system_admin',
    canPublishPolicies: (state) => state.user?.role === 'system_admin' || state.user?.role === 'policy_admin',
    canAudit: (state) => state.user?.role === 'system_admin' || state.user?.role === 'auditor',
  },
  actions: {
    apply(response: SessionResponse) {
      this.user = response.user
      this.expiresAt = response.expiresAt
      this.initialized = true
      this.restoreError = ''
      setCsrfToken(response.csrfToken)
    },
    async restore() {
      if (this.initialized) return
      try { this.apply(await api<SessionResponse>('/api/v1/auth/me')) }
      catch (error) {
        if (!(error instanceof ApiError)) throw error
        if (error.status !== 401) this.restoreError = error.code
        this.initialized = true
      }
    },
    async login(credentials: { username: string; password: string; totp: string }) {
      this.busy = true
      this.restoreError = ''
      try { this.apply(await api<SessionResponse>('/api/v1/auth/login', { method: 'POST', body: JSON.stringify(credentials) })) }
      finally { this.busy = false }
    },
    async logout() {
      await api<void>('/api/v1/auth/logout', { method: 'POST' })
      this.user = null
      this.expiresAt = null
      this.initialized = true
      setCsrfToken(null)
    },
  },
})
