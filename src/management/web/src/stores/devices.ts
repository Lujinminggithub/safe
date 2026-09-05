import { defineStore } from 'pinia'
import { api } from '@/api/client'

export interface DeviceListRow {
  id: string; name: string; state: string; online: boolean; agentVersion: string;
  policyGeneration: number; lastSeenAt: string; scan: { state: string; progress: number | null } | null
}
interface Page { items: DeviceListRow[]; nextCursor: string | null; totalApproximate: number | null }

export const useDevicesStore = defineStore('devices', {
  state: () => ({ items: [] as DeviceListRow[], loading: false, error: '', nextCursor: null as string | null,
    query: { search: '', state: '' }, requestGeneration: 0 }),
  actions: {
    async load(query: { search?: string; state?: string } = {}) {
      const generation = ++this.requestGeneration
      this.query = { search: query.search ?? this.query.search, state: query.state ?? this.query.state }
      this.loading = true
      this.error = ''
      const params = new URLSearchParams({ limit: '100' })
      if (this.query.search) params.set('search', this.query.search)
      if (this.query.state) params.set('state', this.query.state)
      try {
        const page = await api<Page>(`/api/v1/devices?${params}`)
        if (generation !== this.requestGeneration) return
        this.items = page.items
        this.nextCursor = page.nextCursor
      } catch (error) {
        if (generation === this.requestGeneration) this.error = error instanceof Error ? error.message : 'DEVICE_LOAD_FAILED'
      } finally {
        if (generation === this.requestGeneration) this.loading = false
      }
    },
  },
})
