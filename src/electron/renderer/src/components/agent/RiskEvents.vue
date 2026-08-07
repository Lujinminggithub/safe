<script setup lang="ts">
import { useAgentStore, type AgentEvent } from '@/stores/agent'

const agentStore = useAgentStore()

const severityLabels: Record<AgentEvent['severity'], string> = {
  info: '提示',
  warning: '警告',
  high: '高风险',
  critical: '严重',
}

const outcomeLabels: Record<AgentEvent['outcome'], string> = {
  observed: '已记录',
  blocked: '已阻止',
  contained: '已隔离',
  failed: '未完成',
}

function formatTime(value: string): string {
  const timestamp = new Date(value)
  return Number.isNaN(timestamp.getTime()) ? '-' : timestamp.toLocaleString('zh-CN')
}
</script>

<template>
  <section class="events-view" aria-labelledby="events-title">
    <header class="section-header">
      <div>
        <h2 id="events-title">风险事件</h2>
        <p>最近的设备安全记录</p>
      </div>
      <button type="button" :disabled="agentStore.loading" @click="agentStore.refresh">
        {{ agentStore.loading ? '刷新中' : '刷新' }}
      </button>
    </header>

    <div v-if="agentStore.error" class="state-message error" role="status">{{ agentStore.error }}</div>
    <div v-else class="table-wrap">
      <table aria-label="风险事件列表">
        <thead>
          <tr><th>时间</th><th>级别</th><th>应用</th><th>目标</th><th>结果</th></tr>
        </thead>
        <tbody>
          <tr v-for="event in agentStore.events" :key="event.id">
            <td>{{ formatTime(event.timestamp) }}</td>
            <td><span :class="['severity', event.severity]">{{ severityLabels[event.severity] }}</span></td>
            <td class="truncate" :title="event.application || '-'">{{ event.application || '-' }}</td>
            <td class="truncate target" :title="event.target || '-'">{{ event.target || '-' }}</td>
            <td>{{ outcomeLabels[event.outcome] }}</td>
          </tr>
          <tr v-if="!agentStore.loading && agentStore.events.length === 0">
            <td class="state-message" colspan="5">暂无风险事件</td>
          </tr>
          <tr v-if="agentStore.loading && agentStore.events.length === 0">
            <td class="state-message" colspan="5">正在加载安全记录...</td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>

<style scoped>
.events-view { border: 1px solid #2c3b4d; background: #101925; }
.section-header {
  min-height: 66px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 10px 16px;
  border-bottom: 1px solid #2c3b4d;
}
.section-header h2 { margin: 0; color: #edf3f8; font-size: 16px; font-weight: 650; letter-spacing: 0; }
.section-header p { margin: 4px 0 0; color: #8092a5; font-size: 12px; }
.section-header button {
  width: 72px;
  height: 32px;
  border: 1px solid #42667a;
  background: #173344;
  color: #def3f8;
  cursor: pointer;
}
.section-header button:disabled { cursor: default; opacity: .55; }
.table-wrap { width: 100%; overflow: auto; }
table { width: 100%; min-width: 720px; border-collapse: collapse; table-layout: fixed; font-size: 12px; }
th { height: 38px; padding: 0 12px; background: #0c1520; color: #8597aa; text-align: left; font-weight: 500; }
td { height: 44px; padding: 7px 12px; border-top: 1px solid #202d3c; color: #d7e0e8; }
th:nth-child(1), td:nth-child(1) { width: 170px; }
th:nth-child(2), td:nth-child(2) { width: 82px; }
th:nth-child(3), td:nth-child(3) { width: 150px; }
th:nth-child(5), td:nth-child(5) { width: 86px; }
.truncate { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.target { color: #aebbc8; }
.severity { font-weight: 650; }
.severity.info { color: #66bdd0; }
.severity.warning { color: #e2bd61; }
.severity.high { color: #ee945d; }
.severity.critical { color: #f06c77; }
.state-message { height: 76px; color: #8192a5; text-align: center; }
div.state-message { display: grid; place-items: center; }
.state-message.error { color: #ef9aa2; }
</style>
