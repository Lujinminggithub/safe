import { defineStore } from 'pinia'
import { api } from '@/api/client'

export interface PolicyFormModel {
  name: string
  dlp: { enabled: boolean; mode: 'monitor' | 'block'; keywords: string[]; blockedDomains: string[] }
  edr: { enabled: boolean; profile: 'monitor' | 'balanced' | 'strict' }
  audit: { enabled: boolean; retentionDays: number }
}

export interface PublishedPolicy {
  id: string; generation: number; content_sha256?: string; key_id?: string; published_at?: string
}

export function createDefaultPolicy(): PolicyFormModel {
  return { name: '默认终端策略', dlp: { enabled: false, mode: 'monitor', keywords: [], blockedDomains: [] },
    edr: { enabled: true, profile: 'balanced' }, audit: { enabled: true, retentionDays: 180 } }
}

export function serializePolicyForm(model: PolicyFormModel): PolicyFormModel {
  return { name: model.name.trim(), dlp: { enabled: model.dlp.enabled, mode: model.dlp.mode,
    keywords: [...new Set(model.dlp.keywords.map((item) => item.trim()).filter(Boolean))],
    blockedDomains: [...new Set(model.dlp.blockedDomains.map((item) => item.trim().toLowerCase()).filter(Boolean))] },
  edr: { enabled: model.edr.enabled, profile: model.edr.profile },
  audit: { enabled: model.audit.enabled, retentionDays: Number(model.audit.retentionDays) } }
}

export function validatePolicyForm(model: PolicyFormModel): string {
  if (!model.name.trim() || model.name.length > 128) return '策略名称长度应为 1 至 128 个字符。'
  if (!Number.isInteger(model.audit.retentionDays) || model.audit.retentionDays < 1 || model.audit.retentionDays > 3650) {
    return '审计保留天数应为 1 至 3650 天。'
  }
  const invalidDomain = model.dlp.blockedDomains.find((domain) => !/^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/u.test(domain))
  return invalidDomain ? `域名格式不正确：${invalidDomain}` : ''
}

interface Page<T> { items: T[]; nextCursor: string | null }

export const usePoliciesStore = defineStore('policies', {
  state: () => ({ versions: [] as PublishedPolicy[], form: createDefaultPolicy(), busy: false, error: '', notice: '' }),
  actions: {
    async load() {
      const page = await api<Page<PublishedPolicy>>('/api/v1/policies?limit=100')
      this.versions = page.items
    },
    async publish() {
      const validation = validatePolicyForm(this.form)
      if (validation) { this.error = validation; return false }
      this.busy = true; this.error = ''; this.notice = ''
      try {
        const published = await api<PublishedPolicy>('/api/v1/policies/publish', {
          method: 'POST', body: JSON.stringify(serializePolicyForm(this.form)),
        })
        this.notice = `策略已发布，代次 ${published.generation}`
        await this.load()
        return true
      } catch (error) { this.error = error instanceof Error ? error.message : 'POLICY_PUBLISH_FAILED'; return false }
      finally { this.busy = false }
    },
    async rollback(policyId: string) {
      this.busy = true; this.error = ''; this.notice = ''
      try {
        const published = await api<PublishedPolicy>(`/api/v1/policies/${encodeURIComponent(policyId)}/rollback`, { method: 'POST' })
        this.notice = `已创建回滚代次 ${published.generation}`
        await this.load()
      } catch (error) { this.error = error instanceof Error ? error.message : 'POLICY_ROLLBACK_FAILED' }
      finally { this.busy = false }
    },
  },
})
