import { describe, expect, it } from 'vitest'
import { serializePolicyForm, validatePolicyForm, type PolicyFormModel } from '@/stores/policies'

const model: PolicyFormModel = {
  name: '默认终端策略',
  dlp: { enabled: false, mode: 'block', keywords: ['机密'], blockedDomains: ['example.test'] },
  edr: { enabled: true, profile: 'balanced' },
  audit: { enabled: true, retentionDays: 180 },
}

describe('friendly policy workflow', () => {
  it('submits explicit module switches without raw envelope fields', () => {
    const request = serializePolicyForm(model)
    expect(request.dlp.enabled).toBe(false)
    expect(request.edr.enabled).toBe(true)
    expect(request.audit.enabled).toBe(true)
    expect(request).not.toHaveProperty('signature')
    expect(request).not.toHaveProperty('protection')
  })

  it('rejects audit retention outside the server bounds', () => {
    expect(validatePolicyForm({ ...model, audit: { enabled: true, retentionDays: 0 } })).toContain('审计保留天数')
    expect(validatePolicyForm({ ...model, audit: { enabled: true, retentionDays: 3651 } })).toContain('审计保留天数')
  })
})
