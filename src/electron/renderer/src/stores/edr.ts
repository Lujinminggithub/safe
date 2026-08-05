import { computed, ref } from 'vue'
import { defineStore } from 'pinia'

export interface EdrCapability {
  id: string
  name: string
  state: 'active' | 'degraded' | 'unsupported'
  details: string
  lastUpdatedMs: number
}

export interface EdrFinding {
  id: string
  ruleId: string
  ruleName: string
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical'
  mode: 'disabled' | 'audit' | 'block'
  timestampMs: number
  processName: string
  pid: number
  target: string
  summary: string
}

export const useEdrStore = defineStore('edr', () => {
  const status = ref<any>(null)
  const findings = ref<EdrFinding[]>([])
  const policy = ref<any>(null)
  const loading = ref(false)
  const error = ref<string | null>(null)

  const statusText = computed(() => {
    if (error.value) return 'EDR unavailable'
    if (!status.value) return 'EDR starting'
    const degraded = status.value.capabilities?.filter((item: EdrCapability) => item.state === 'degraded').length || 0
    return degraded ? `EDR degraded (${degraded})` : 'EDR active'
  })

  async function refresh() {
    if (loading.value) return
    loading.value = true
    try {
      const [nextStatus, nextFindings, nextPolicy] = await Promise.all([
        window.saferAPI.edr.getStatus(),
        window.saferAPI.edr.getFindings(200),
        window.saferAPI.edr.getPolicy(),
      ])
      status.value = nextStatus
      findings.value = Array.isArray(nextFindings) ? nextFindings : []
      policy.value = nextPolicy
      error.value = null
    } catch (caught: any) {
      error.value = caught?.message || 'EDR runtime unavailable'
    } finally {
      loading.value = false
    }
  }

  async function setRuleMode(ruleId: string, mode: 'disabled' | 'audit' | 'block') {
    if (!policy.value) return
    const next = JSON.parse(JSON.stringify(policy.value))
    next.policyGeneration = Number(next.policyGeneration || 0) + 1
    const rule = next.rules?.find((item: any) => item.id === ruleId)
    if (!rule) return
    rule.mode = mode
    policy.value = await window.saferAPI.edr.setPolicy(next)
    await refresh()
  }

  async function clearFindings() {
    await window.saferAPI.edr.clearFindings()
    findings.value = []
    await refresh()
  }

  return { status, findings, policy, loading, error, statusText, refresh, setRuleMode, clearFindings }
})
