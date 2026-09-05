import { computed, ref } from 'vue'
import { defineStore } from 'pinia'

export type ScanView = Awaited<ReturnType<Window['saferAPI']['agent']['getScans']>>[number]
export type ScanFinding = Awaited<ReturnType<Window['saferAPI']['agent']['getScanFindings']>>['items'][number]

function readErrorCode(input: unknown): string {
  const message = input instanceof Error ? input.message : String(input || '')
  if (message.includes('MALWARE_ENGINE_UNAVAILABLE')) return 'MALWARE_ENGINE_UNAVAILABLE'
  if (message.includes('MALWARE_DEFENDER_SCAN_FAILED')) return 'MALWARE_DEFENDER_SCAN_FAILED'
  if (message.includes('MALWARE_SCAN_UNAVAILABLE')) return 'MALWARE_SCAN_UNAVAILABLE'
  return 'MALWARE_SCAN_FAILED'
}

function errorText(code: string): string {
  if (code === 'MALWARE_ENGINE_UNAVAILABLE') {
    return '病毒扫描引擎暂不可用。请检查本地扫描组件、病毒库更新状态或管理策略。'
  }
  if (code === 'MALWARE_DEFENDER_SCAN_FAILED') {
    return '病毒扫描暂不可用。Microsoft Defender 可能已被其他安全软件停用，请启用 Defender 或配置其他扫描引擎。'
  }
  if (code === 'MALWARE_SCAN_UNAVAILABLE') return '扫描服务尚未就绪，请稍后重试。'
  return '扫描操作未能完成，请稍后重试。'
}

export const useScannerStore = defineStore('scanner', () => {
  const scans = ref<ScanView[]>([])
  const loading = ref(false)
  const actionPending = ref(false)
  const error = ref<string | null>(null)
  const errorCode = ref<string | null>(null)
  const findings = ref<ScanFinding[]>([])
  const findingsTotal = ref(0)
  const findingLoading = ref(false)
  const findingActionPending = ref<string | null>(null)

  const activeScan = computed(() => {
    const active = scans.value.filter((scan) => ['queued', 'enumerating', 'scanning', 'paused'].includes(scan.state))
    return active.sort((left, right) => right.startedAtMs - left.startedAtMs)[0] ||
      [...scans.value].sort((left, right) => (right.completedAtMs || right.startedAtMs) -
        (left.completedAtMs || left.startedAtMs))[0] || null
  })

  async function refresh(): Promise<void> {
    if (loading.value) return
    loading.value = true
    try {
      const result = await window.saferAPI.agent.getScans()
      scans.value = Array.isArray(result) ? result : []
      const latest = [...scans.value].sort((left, right) =>
        (right.completedAtMs || right.startedAtMs) - (left.completedAtMs || left.startedAtMs))[0]
      if (latest?.state === 'failed' && latest.errorCode) {
        errorCode.value = readErrorCode(latest.errorCode)
        error.value = errorText(errorCode.value)
      } else {
        error.value = null
        errorCode.value = null
      }
    } catch (cause) {
      errorCode.value = readErrorCode(cause)
      error.value = '暂时无法读取扫描状态。'
    } finally {
      loading.value = false
    }
  }

  async function run(action: () => Promise<ScanView>): Promise<void> {
    if (actionPending.value) return
    actionPending.value = true
    try {
      await action()
      error.value = null
      errorCode.value = null
      await refresh()
    } catch (cause) {
      errorCode.value = readErrorCode(cause)
      error.value = errorText(errorCode.value)
    } finally {
      actionPending.value = false
    }
  }

  async function loadFindings(scanTaskId = activeScan.value?.taskId): Promise<void> {
    if (!scanTaskId || findingLoading.value) return
    findingLoading.value = true
    try {
      const result = await window.saferAPI.agent.getScanFindings({ scanTaskId, limit: 200, offset: 0 })
      findings.value = Array.isArray(result.items) ? result.items : []
      findingsTotal.value = Math.max(0, Number(result.total) || 0)
    } catch (cause) {
      errorCode.value = readErrorCode(cause)
      error.value = '暂时无法读取扫描结果。'
    } finally {
      findingLoading.value = false
    }
  }

  async function runFinding(id: string, action: () => Promise<ScanFinding>): Promise<void> {
    if (findingActionPending.value) return
    findingActionPending.value = id
    try {
      const updated = await action()
      findings.value = findings.value.map((item) => item.id === updated.id ? updated : item)
      error.value = null
    } catch {
      error.value = '安全处置未能完成，请检查文件状态后重试。'
    } finally {
      findingActionPending.value = null
    }
  }

  function reviewFinding(id: string): Promise<void> {
    return runFinding(id, () => window.saferAPI.agent.reviewFinding(id))
  }

  function restoreFinding(id: string): Promise<void> {
    return runFinding(id, () => window.saferAPI.agent.restoreFinding(id))
  }

  function deleteFinding(id: string): Promise<void> {
    return runFinding(id, () => window.saferAPI.agent.deleteFinding(id))
  }

  function startQuick(): Promise<void> { return run(() => window.saferAPI.agent.startScan('quick')) }
  function startFull(): Promise<void> { return run(() => window.saferAPI.agent.startScan('full')) }
  function pause(): Promise<void> {
    return activeScan.value ? run(() => window.saferAPI.agent.pauseScan(activeScan.value!.taskId)) : Promise.resolve()
  }
  function resume(): Promise<void> {
    return activeScan.value ? run(() => window.saferAPI.agent.resumeScan(activeScan.value!.taskId)) : Promise.resolve()
  }
  function cancel(): Promise<void> {
    return activeScan.value ? run(() => window.saferAPI.agent.cancelScan(activeScan.value!.taskId)) : Promise.resolve()
  }

  return { scans, activeScan, loading, actionPending, error, errorCode, findings, findingsTotal,
    findingLoading, findingActionPending, refresh, loadFindings, startQuick, startFull, pause, resume, cancel,
    reviewFinding, restoreFinding, deleteFinding }
})
