import { ref } from 'vue'
import { defineStore } from 'pinia'

export type AgentSummary = Awaited<ReturnType<Window['saferAPI']['agent']['getSummary']>>
export type AgentEvent = Awaited<ReturnType<Window['saferAPI']['agent']['getEvents']>>[number]

export const useAgentStore = defineStore('agent', () => {
  const summary = ref<AgentSummary | null>(null)
  const events = ref<AgentEvent[]>([])
  const loading = ref(false)
  const summaryError = ref<string | null>(null)
  const eventsError = ref<string | null>(null)

  async function refresh(): Promise<void> {
    if (loading.value) return

    loading.value = true
    try {
      const summaryTask = Promise.resolve().then(() => window.saferAPI.agent.getSummary()).then(
        (nextSummary) => {
          summary.value = nextSummary
          summaryError.value = null
        },
        () => {
          summary.value = null
          summaryError.value = '无法确认保护状态，请检查客户端服务。'
        },
      )
      const eventsTask = Promise.resolve().then(() => window.saferAPI.agent.getEvents(50)).then(
        (nextEvents) => {
          events.value = Array.isArray(nextEvents) ? nextEvents : []
          eventsError.value = null
        },
        () => {
          eventsError.value = '暂时无法获取安全事件，请稍后重试。'
        },
      )
      await Promise.allSettled([summaryTask, eventsTask])
    } finally {
      loading.value = false
    }
  }

  return { summary, events, loading, summaryError, eventsError, refresh }
})
