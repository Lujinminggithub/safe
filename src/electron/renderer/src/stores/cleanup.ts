import { computed, ref } from 'vue'
import { defineStore } from 'pinia'
import type { CleanupRuleId, CleanupPlanView, CleanupExecutionView } from '@/types/global'

export const CLEANUP_OPTIONS: ReadonlyArray<{ id: CleanupRuleId; label: string; description: string }> = [
  { id: 'user-temp', label: '用户临时文件', description: '应用和安装程序留下的临时缓存' },
  { id: 'windows-temp', label: 'Windows 临时文件', description: '系统组件产生的可安全移除缓存' },
  { id: 'go-build', label: 'Go 构建缓存', description: '本机 Go 编译产生的临时对象' },
  { id: 'npm-cache', label: 'npm 缓存', description: '可在需要时重新下载的软件包缓存' },
  { id: 'vscode-cache', label: 'VS Code 缓存', description: '不包含设置、扩展数据和工作区状态' },
]

function messageOf(error: unknown): string {
  const code = error instanceof Error ? error.message : String(error)
  if (code.includes('ACTIVE_USER')) return '当前没有可用的桌面用户会话。'
  if (code.includes('CANCELLED')) return '操作已取消。'
  if (code.includes('EXPIRED') || code.includes('NOT_FOUND')) return '扫描结果已过期，请重新扫描。'
  return '磁盘清理暂时不可用，请稍后重试。'
}

export const useCleanupStore = defineStore('cleanup', () => {
  const selected = ref<CleanupRuleId[]>(CLEANUP_OPTIONS.map((item) => item.id))
  const plan = ref<CleanupPlanView | null>(null)
  const result = ref<CleanupExecutionView | null>(null)
  const scanning = ref(false)
  const cleaning = ref(false)
  const error = ref('')
  const confirmVisible = ref(false)
  const activeOperationId = ref('')
  const selectedBytes = computed(() => plan.value?.rules
    .filter((item) => selected.value.includes(item.id)).reduce((sum, item) => sum + item.bytes, 0) || 0)

  async function scan(): Promise<void> {
    if (selected.value.length === 0) return
    scanning.value = true
    error.value = ''
    result.value = null
    activeOperationId.value = `cleanup-op-${crypto.randomUUID()}`
    try { plan.value = await window.saferAPI.agent.scanCleanup({ ruleIds: selected.value, operationId: activeOperationId.value }) }
    catch (cause) { error.value = messageOf(cause); plan.value = null }
    finally { scanning.value = false; activeOperationId.value = '' }
  }

  function requestCleanup(): void {
    if (plan.value && selectedBytes.value > 0) confirmVisible.value = true
  }

  async function execute(): Promise<void> {
    if (!plan.value) return
    confirmVisible.value = false
    cleaning.value = true
    activeOperationId.value = `cleanup-op-${crypto.randomUUID()}`
    error.value = ''
    try {
      result.value = await window.saferAPI.agent.executeCleanup({
        planId: plan.value.planId, digest: plan.value.digest, operationId: activeOperationId.value,
      })
      plan.value = null
    } catch (cause) { error.value = messageOf(cause) }
    finally { cleaning.value = false; activeOperationId.value = '' }
  }

  function closeConfirmation(): void { confirmVisible.value = false }

  async function cancel(): Promise<void> {
    if (!activeOperationId.value) return
    await window.saferAPI.agent.cancelCleanup(activeOperationId.value)
  }

  return { selected, plan, result, scanning, cleaning, error, confirmVisible, selectedBytes,
    scan, requestCleanup, execute, cancel, closeConfirmation }
})
