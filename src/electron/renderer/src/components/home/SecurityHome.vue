<script setup lang="ts">
import { computed, onMounted, onUnmounted, watch } from 'vue'
import LiquidScanOrb from './LiquidScanOrb.vue'
import ScanResultsTable from './ScanResultsTable.vue'
import { useAgentStore } from '@/stores/agent'
import { useScannerStore } from '@/stores/scanner'

const props = defineProps<{ detailed?: boolean }>()
const agent = useAgentStore()
const scanner = useScannerStore()
let timer: ReturnType<typeof setInterval> | null = null

const stateText = computed(() => {
  if (!agent.summary) return '正在确认保护状态'
  return ({
    protected: '设备已受保护', protected_offline: '离线保护正常', attention: '发现需要处理的风险',
    repair_required: '部分保护需要修复', maintenance: '正在维护保护组件',
  } as const)[agent.summary.state]
})
const stateTone = computed(() => agent.summary?.state === 'protected' ? 'healthy' :
  agent.summary?.state === 'protected_offline' ? 'offline' : 'attention')
const running = computed(() => ['queued', 'enumerating', 'scanning', 'paused'].includes(scanner.activeScan?.state || ''))

onMounted(() => {
  void scanner.refresh()
  timer = setInterval(() => void scanner.refresh(), running.value ? 1000 : 5000)
})
onUnmounted(() => { if (timer) clearInterval(timer) })
watch(() => [scanner.activeScan?.taskId, scanner.activeScan?.state, scanner.activeScan?.findings], () => {
  if (props.detailed && scanner.activeScan?.state === 'completed' && (scanner.activeScan.findings || 0) > 0) {
    void scanner.loadFindings(scanner.activeScan.taskId)
  }
}, { immediate: true })
</script>

<template>
  <section class="security-home">
    <div class="hero-band">
      <div class="orb-zone"><LiquidScanOrb :scan="scanner.activeScan" /></div>
      <div class="hero-copy">
        <span :class="['state-pill', stateTone]"><i></i>{{ stateText }}</span>
        <h2>{{ detailed ? '病毒扫描' : '守护这台电脑' }}</h2>
        <p v-if="scanner.activeScan?.state === 'scanning'">扫描正在进行，可以继续使用电脑。</p>
        <p v-else-if="scanner.activeScan?.state === 'paused'">扫描已暂停，进度已经保留。</p>
        <p v-else>快速检查常见风险位置，或开始完整的全盘扫描。</p>
        <div class="scan-actions">
          <button v-if="!running" class="primary" type="button" :disabled="scanner.actionPending" @click="scanner.startQuick">立即体检</button>
          <button v-if="!running" type="button" :disabled="scanner.actionPending" @click="scanner.startFull">全盘扫描</button>
          <button v-if="scanner.activeScan?.state === 'scanning'" type="button" :disabled="scanner.actionPending" @click="scanner.pause">暂停</button>
          <button v-if="scanner.activeScan?.state === 'paused'" class="primary" type="button" :disabled="scanner.actionPending" @click="scanner.resume">继续</button>
          <button v-if="running" class="danger" type="button" :disabled="scanner.actionPending" @click="scanner.cancel">取消</button>
        </div>
        <p v-if="scanner.error" class="operation-error" role="status">{{ scanner.error }}</p>
      </div>
    </div>

    <dl class="security-metrics">
      <div><dt>最近事件</dt><dd>{{ agent.summary?.eventCount ?? 0 }}</dd></div>
      <div><dt>发现风险</dt><dd>{{ scanner.activeScan?.findings ?? 0 }}</dd></div>
      <div><dt>管理连接</dt><dd>{{ agent.summary?.managementConnected ? '已连接' : '离线' }}</dd></div>
      <div><dt>最近同步</dt><dd>{{ agent.summary?.lastSyncAt ? new Date(agent.summary.lastSyncAt).toLocaleString('zh-CN') : '尚未同步' }}</dd></div>
    </dl>
    <ScanResultsTable v-if="detailed && scanner.activeScan?.state === 'completed' && scanner.findings.length > 0"
      :findings="scanner.findings" :pending-id="scanner.findingActionPending"
      @review-finding="scanner.reviewFinding" @restore-finding="scanner.restoreFinding"
      @delete-finding="scanner.deleteFinding" />
  </section>
</template>

<style scoped>
.security-home { display: grid; gap: 16px; }
.hero-band { min-height: 390px; display: grid; grid-template-columns: minmax(300px, .9fr) minmax(360px, 1.1fr); align-items: center; border: 1px solid #283b4c; border-radius: 8px; background: #101a27; overflow: hidden; transition: border-color .25s ease, box-shadow .25s ease; }
.hero-band:hover { border-color: #35566b; box-shadow: 0 14px 34px rgba(0, 0, 0, .18); }
.orb-zone { min-height: 390px; display: grid; place-items: center; background: #0d1622; }
.hero-copy { padding: 42px 48px; }
.state-pill { display: inline-flex; align-items: center; gap: 8px; color: #b7c7d2; font-size: 13px; }
.state-pill i { width: 9px; height: 9px; border-radius: 50%; background: #e0af4f; box-shadow: 0 0 0 5px rgba(224, 175, 79, .12); }
.state-pill.healthy i { background: #26cf9c; box-shadow: 0 0 0 5px rgba(38, 207, 156, .12); }
.state-pill.offline i { background: #5fb7d8; box-shadow: 0 0 0 5px rgba(95, 183, 216, .12); }
h2 { margin: 20px 0 8px; color: #f1f7fa; font-size: 30px; font-weight: 700; letter-spacing: 0; }
p { margin: 0; color: #91a5b5; line-height: 1.7; }
.scan-actions { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 28px; }
button { min-width: 112px; height: 42px; padding: 0 18px; border: 1px solid #355069; border-radius: 7px; background: #152538; color: #dce9f0; cursor: pointer; transition: transform .2s ease, background .2s ease, border-color .2s ease; }
button:hover:not(:disabled) { transform: translateY(-1px); border-color: #5d8aa5; background: #1a3046; }
button.primary { border-color: #16b98d; background: #12a980; color: #fff; }
button.danger { border-color: #7b4550; color: #f4aab1; }
button:disabled { opacity: .55; cursor: wait; }
.operation-error { margin-top: 14px; color: #ef929c; }
.security-metrics { margin: 0; display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); border: 1px solid #283b4c; border-radius: 8px; background: #101a27; overflow: hidden; }
.security-metrics div { min-height: 82px; display: grid; align-content: center; gap: 7px; padding: 14px 20px; border-left: 1px solid #233544; }
.security-metrics div:first-child { border-left: 0; }
dt { color: #7890a2; font-size: 12px; } dd { margin: 0; color: #eef5f8; font-size: 17px; overflow-wrap: anywhere; }
@media (max-width: 780px) { .hero-band { grid-template-columns: 1fr; } .orb-zone { min-height: 310px; } .hero-copy { padding: 28px; } .security-metrics { grid-template-columns: repeat(2, 1fr); } }
</style>
