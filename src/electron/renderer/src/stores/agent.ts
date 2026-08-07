import { ref } from 'vue'
import { defineStore } from 'pinia'

export type AgentSummary = Awaited<ReturnType<Window['saferAPI']['agent']['getSummary']>>
export type AgentEvent = Awaited<ReturnType<Window['saferAPI']['agent']['getEvents']>>[number]

export const useAgentStore = defineStore('agent', () => {
  const summary = ref<AgentSummary | null>(null)
  const events = ref<AgentEvent[]>([])
  const loading = ref(false)
  const error = ref<string | null>(null)

  async function refresh(): Promise<void> {
    if (loading.value) return

    loading.value = true
    try {
      const [nextSummary, nextEvents] = await Promise.all([
        window.saferAPI.agent.getSummary(),
        window.saferAPI.agent.getEvents(50),
      ])
      summary.value = nextSummary
      events.value = Array.isArray(nextEvents) ? nextEvents : []
      error.value = null
    } catch {
      error.value = '暂时无法获取安全状态，请稍后重试。'
    } finally {
      loading.value = false
    }
  }

  return { summary, events, loading, error, refresh }
})
