<script setup lang="ts">
import { useAgentStore } from '@/stores/agent'

const agentStore = useAgentStore()

function formatTime(value: string | null | undefined): string {
  if (!value) return '尚未同步'
  const timestamp = new Date(value)
  return Number.isNaN(timestamp.getTime()) ? '尚未同步' : timestamp.toLocaleString('zh-CN')
}
</script>

<template>
  <section class="device-view" aria-labelledby="device-title">
    <header>
      <h2 id="device-title">设备状态</h2>
      <p>当前客户端与管理连接信息</p>
    </header>
    <dl>
      <div><dt>设备名称</dt><dd>{{ agentStore.summary?.deviceName || '-' }}</dd></div>
      <div><dt>客户端版本</dt><dd>{{ agentStore.summary?.version || '-' }}</dd></div>
      <div>
        <dt>管理连接</dt>
        <dd :class="!agentStore.summary ? 'unknown' : agentStore.summary.managementConnected ? 'connected' : 'offline'">
          {{ !agentStore.summary ? '无法确认' : agentStore.summary.managementConnected ? '已连接' : '离线' }}
        </dd>
      </div>
      <div><dt>最近同步</dt><dd>{{ formatTime(agentStore.summary?.lastSyncAt) }}</dd></div>
    </dl>
    <p v-if="agentStore.summaryError" class="error" role="status">{{ agentStore.summaryError }}</p>
  </section>
</template>

<style scoped>
.device-view { border: 1px solid #2c3b4d; background: #101925; }
header { min-height: 66px; padding: 13px 18px; border-bottom: 1px solid #2c3b4d; }
h2 { margin: 0; color: #edf3f8; font-size: 16px; font-weight: 650; letter-spacing: 0; }
header p { margin: 5px 0 0; color: #8092a5; font-size: 12px; }
dl { margin: 0; }
dl div {
  min-height: 58px;
  display: grid;
  grid-template-columns: minmax(130px, 28%) minmax(0, 1fr);
  align-items: center;
  padding: 8px 18px;
  border-top: 1px solid #202d3c;
}
dl div:first-child { border-top: 0; }
dt { color: #8597aa; }
dd { margin: 0; color: #e0e8ef; overflow-wrap: anywhere; }
dd.connected { color: #4bc493; }
dd.offline { color: #e1bd62; }
dd.unknown { color: #ef9aa2; }
.error { margin: 0; padding: 14px 18px; border-top: 1px solid #65494e; color: #ef9aa2; }
@media (max-width: 520px) {
  dl div { grid-template-columns: 1fr; gap: 6px; }
}
</style>
