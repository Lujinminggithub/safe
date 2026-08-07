<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import SecurityOverview from '@/components/agent/SecurityOverview.vue'
import RiskEvents from '@/components/agent/RiskEvents.vue'
import DeviceStatus from '@/components/agent/DeviceStatus.vue'
import AppErrorDialog from '@/components/common/AppErrorDialog.vue'
import { useAgentStore } from '@/stores/agent'

const activeTab = ref<'overview' | 'events' | 'device'>('overview')
const agentStore = useAgentStore()
const alertOpen = ref(false)
const alertTitle = ref('')
const alertMessage = ref('')
let refreshTimer: ReturnType<typeof setInterval> | null = null
let removeAlertListener: (() => void) | null = null

const INTERNAL_DETAIL_PATTERN = /["']?(?:[a-z]+Id|evidence|technique|generation)["']?\s*[:=]/i

function sanitizeUserText(value: unknown, fallback: string, maxLength: number): string {
  if (typeof value !== 'string') return fallback
  const cleaned = value
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
  if (!cleaned) return fallback
  const looksLikeRawData = (cleaned.includes('{') && cleaned.includes('}'))
    || (cleaned.includes('[') && cleaned.includes(']'))
  if (looksLikeRawData || INTERNAL_DETAIL_PATTERN.test(cleaned)) return fallback
  return cleaned.length > maxLength ? `${cleaned.slice(0, maxLength - 1)}...` : cleaned
}

function closeWindow(): void {
  window.saferAPI.app.closeWindow()
}

onMounted(() => {
  removeAlertListener = window.saferAPI.security.onAlert((alert) => {
    alertTitle.value = sanitizeUserText(alert?.title, '安全提示', 80)
    const message = sanitizeUserText(alert?.message, '设备已按安全要求处理该操作。', 320)
    const details = sanitizeUserText(alert?.details, '', 240)
    alertMessage.value = details && details !== message ? `${message}\n${details}` : message
    alertOpen.value = true
  })
  void agentStore.refresh()
  refreshTimer = setInterval(() => void agentStore.refresh(), 15000)
})

onUnmounted(() => {
  removeAlertListener?.()
  if (refreshTimer) clearInterval(refreshTimer)
})
</script>

<template>
  <div class="app-container">
    <header class="app-header">
      <div class="brand">
        <span class="product-mark" aria-hidden="true">PS</span>
        <h1>PersonalSafer</h1>
      </div>
      <nav class="header-tabs" aria-label="主要页面">
        <button :class="{ active: activeTab === 'overview' }" type="button" @click="activeTab = 'overview'">安全概览</button>
        <button :class="{ active: activeTab === 'events' }" type="button" @click="activeTab = 'events'">风险事件</button>
        <button :class="{ active: activeTab === 'device' }" type="button" @click="activeTab = 'device'">设备状态</button>
      </nav>
      <button class="window-close" type="button" title="关闭" aria-label="关闭" @click="closeWindow">×</button>
    </header>

    <main class="app-main">
      <SecurityOverview v-if="activeTab === 'overview'" />
      <RiskEvents v-else-if="activeTab === 'events'" />
      <DeviceStatus v-else-if="activeTab === 'device'" />
    </main>

    <AppErrorDialog :open="alertOpen" :title="alertTitle" :message="alertMessage" @close="alertOpen = false" />
  </div>
</template>

<style scoped>
.app-container {
  width: 100%;
  height: 100vh;
  display: flex;
  flex-direction: column;
  background: #0b121d;
  color: #dce5ee;
  font-size: 13px;
}
.app-header {
  min-height: 52px;
  display: grid;
  grid-template-columns: minmax(190px, 1fr) auto minmax(48px, 1fr);
  align-items: stretch;
  padding-left: 16px;
  border-bottom: 1px solid #2b394b;
  background: #111a28;
  -webkit-app-region: drag;
}
.brand { min-width: 0; display: flex; align-items: center; gap: 9px; }
.brand h1 { margin: 0; color: #eef5fa; font-size: 16px; font-weight: 650; letter-spacing: 0; }
.product-mark {
  width: 28px;
  height: 28px;
  display: grid;
  place-items: center;
  flex: 0 0 28px;
  border: 1px solid #3e8ba3;
  color: #67c4dc;
  font-size: 10px;
  font-weight: 750;
}
.header-tabs { display: flex; align-items: stretch; -webkit-app-region: no-drag; }
.header-tabs button {
  width: 112px;
  padding: 0 12px;
  border: 0;
  border-bottom: 2px solid transparent;
  background: transparent;
  color: #8b9cad;
  cursor: pointer;
  font: inherit;
}
.header-tabs button:hover { background: #172333; color: #e0e8ef; }
.header-tabs button.active { border-bottom-color: #4bb7d1; background: #142332; color: #eef8fb; }
.window-close {
  width: 48px;
  height: 52px;
  justify-self: end;
  padding: 0;
  border: 0;
  background: transparent;
  color: #a1afbd;
  cursor: pointer;
  font-size: 22px;
  line-height: 1;
  -webkit-app-region: no-drag;
}
.window-close:hover { background: #c42b3a; color: #fff; }
.window-close:focus-visible,
.header-tabs button:focus-visible { outline: 2px solid #59c2df; outline-offset: -3px; }
.app-main { flex: 1; min-height: 0; overflow: auto; padding: 16px; }
@media (max-width: 720px) {
  .app-header { min-height: 94px; grid-template-columns: 1fr 48px; }
  .header-tabs {
    height: 42px;
    grid-row: 2;
    grid-column: 1 / -1;
    justify-content: center;
    border-top: 1px solid #202d3d;
  }
  .header-tabs button { width: min(112px, 33.333%); }
  .window-close { grid-column: 2; grid-row: 1; }
}
</style>
