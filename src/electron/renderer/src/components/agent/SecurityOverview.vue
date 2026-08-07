<script setup lang="ts">
import { computed } from 'vue'
import { useAgentStore } from '@/stores/agent'

const agentStore = useAgentStore()

const statePresentation = computed(() => {
  if (agentStore.summaryError) {
    return { label: '无法确认保护状态', description: '客户端服务暂时不可用，请重试或检查服务。', tone: 'danger' }
  }
  switch (agentStore.summary?.state) {
    case 'protected':
      return { label: '已保护', description: '设备保护运行正常', tone: 'healthy' }
    case 'protected_offline':
      return { label: '离线保护', description: '设备仍受保护，管理连接当前离线', tone: 'offline' }
    case 'attention':
      return { label: '需要关注', description: '发现需要您留意的安全状态', tone: 'attention' }
    case 'repair_required':
      return { label: '需要修复', description: '部分保护未正常运行', tone: 'danger' }
    case 'maintenance':
      return { label: '维护中', description: '设备保护正在进行维护', tone: 'maintenance' }
    default:
      return { label: '正在启动', description: '正在获取设备安全状态', tone: 'starting' }
  }
})

function formatTime(value: string | null | undefined): string {
  if (!value) return '尚未同步'
  const timestamp = new Date(value)
  return Number.isNaN(timestamp.getTime()) ? '尚未同步' : timestamp.toLocaleString('zh-CN')
}
</script>

<template>
  <section class="overview" aria-labelledby="overview-title">
    <div v-if="agentStore.summaryError" class="notice-band" role="status">
      <span>{{ agentStore.summaryError }}</span>
      <button type="button" :disabled="agentStore.loading" @click="agentStore.refresh">重试</button>
    </div>

    <div :class="['protection-band', statePresentation.tone]">
      <div class="protection-copy">
        <span class="section-label">安全概览</span>
        <h2 id="overview-title">{{ statePresentation.label }}</h2>
        <p>{{ statePresentation.description }}</p>
      </div>
      <span class="status-indicator" aria-hidden="true"></span>
    </div>

    <dl class="summary-list">
      <div>
        <dt>最近事件</dt>
        <dd>{{ agentStore.summary?.eventCount ?? 0 }}</dd>
      </div>
      <div>
        <dt>最近同步</dt>
        <dd>{{ formatTime(agentStore.summary?.lastSyncAt) }}</dd>
      </div>
    </dl>
  </section>
</template>

<style scoped>
.overview { display: grid; gap: 16px; }
.notice-band {
  min-height: 44px;
  display: flex;
  align-items: center;
  gap: 14px;
  padding: 8px 14px;
  border: 1px solid #65494e;
  border-left: 3px solid #e16a74;
  background: #1c1821;
  color: #e8cbd0;
}
.notice-band span { flex: 1; overflow-wrap: anywhere; }
.notice-band button {
  width: 72px;
  height: 32px;
  border: 1px solid #58697d;
  background: #172434;
  color: #e4edf5;
  cursor: pointer;
}
.notice-band button:disabled { cursor: default; opacity: .5; }
.protection-band {
  min-height: 156px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 24px;
  padding: 24px 28px;
  border: 1px solid #2c3b4d;
  border-left: 4px solid #718196;
  border-radius: 6px;
  background: #111b29;
}
.protection-band.healthy { border-left-color: #3fc18b; }
.protection-band.offline { border-left-color: #61a9bd; }
.protection-band.attention { border-left-color: #e4bd5c; }
.protection-band.danger { border-left-color: #ed6a73; }
.protection-band.maintenance { border-left-color: #a88bd1; }
.protection-copy { min-width: 0; }
.section-label { color: #8295a9; font-size: 12px; }
h2 { margin: 8px 0 5px; color: #f1f6fa; font-size: 24px; font-weight: 650; letter-spacing: 0; }
p { margin: 0; color: #aebbc8; line-height: 1.6; }
.status-indicator {
  width: 42px;
  height: 42px;
  flex: 0 0 42px;
  border: 10px solid #718196;
  border-radius: 50%;
  box-shadow: 0 0 0 5px rgba(113, 129, 150, .12);
}
.healthy .status-indicator { border-color: #3fc18b; box-shadow: 0 0 0 5px rgba(63, 193, 139, .12); }
.offline .status-indicator { border-color: #61a9bd; }
.attention .status-indicator { border-color: #e4bd5c; }
.danger .status-indicator { border-color: #ed6a73; }
.maintenance .status-indicator { border-color: #a88bd1; }
.summary-list {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  margin: 0;
  border: 1px solid #2c3b4d;
  background: #101925;
}
.summary-list div { min-height: 88px; padding: 17px 20px; }
.summary-list div + div { border-left: 1px solid #2c3b4d; }
.summary-list dt { color: #8295a9; font-size: 12px; }
.summary-list dd { margin: 8px 0 0; color: #e7eef5; font-size: 17px; font-weight: 600; overflow-wrap: anywhere; }
@media (max-width: 600px) {
  .protection-band { min-height: 132px; padding: 20px; }
  .summary-list { grid-template-columns: 1fr; }
  .summary-list div + div { border-top: 1px solid #2c3b4d; border-left: 0; }
}
</style>
