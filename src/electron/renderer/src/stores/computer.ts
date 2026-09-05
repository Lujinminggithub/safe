import { ref } from 'vue'
import { defineStore } from 'pinia'

export type ComputerInfo = Awaited<ReturnType<Window['saferAPI']['agent']['getComputerInfo']>>

export const useComputerStore = defineStore('computer', () => {
  const info = ref<ComputerInfo | null>(null)
  const loading = ref(false)
  const error = ref<string | null>(null)

  async function refresh(): Promise<void> {
    if (loading.value) return
    loading.value = true
    try {
      info.value = await window.saferAPI.agent.getComputerInfo()
      error.value = null
    } catch {
      error.value = '暂时无法读取计算机信息'
    } finally {
      loading.value = false
    }
  }

  return { info, loading, error, refresh }
})
