<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import SystemDashboard from '@/components/dashboard/SystemDashboard.vue'
import EdrStatus from '@/components/edr/EdrStatus.vue'
import AppErrorDialog from '@/components/common/AppErrorDialog.vue'
import { useEdrStore } from '@/stores/edr'

const activeTab = ref<'monitor' | 'edr'>('edr')
const edrStore = useEdrStore()
const alertOpen = ref(false)
const alertTitle = ref('')
const alertMessage = ref('')
let refreshTimer: ReturnType<typeof setInterval> | null = null
let removeAlertListener: (() => void) | null = null

function closeWindow() {
  window.saferAPI.app.closeWindow()
}

onMounted(() => {
  removeAlertListener = window.saferAPI.security.onAlert((alert) => {
    alertTitle.value = alert?.title || 'Endpoint protection alert'
    alertMessage.value = alert?.message || alert?.details || 'PersonalSafer blocked an operation according to endpoint policy.'
    alertOpen.value = true
  })
  void edrStore.refresh()
  refreshTimer = setInterval(() => {
    if (activeTab.value === 'edr') void edrStore.refresh()
  }, 3000)
})

onUnmounted(() => {
  removeAlertListener?.()
  if (refreshTimer) clearInterval(refreshTimer)
})
</script>

<template>
  <div class="app-container">
    <header class="app-header">
      <div class="header-left">
        <span class="product-mark" aria-hidden="true">PS</span>
        <h1>PersonalSafer</h1>
        <span class="edition">EDR</span>
        <span class="version">v1.0.0.1</span>
      </div>
      <nav class="header-tabs" aria-label="Primary views">
        <button :class="{ active: activeTab === 'edr' }" type="button" @click="activeTab = 'edr'">Endpoint security</button>
        <button :class="{ active: activeTab === 'monitor' }" type="button" @click="activeTab = 'monitor'">System health</button>
      </nav>
      <div class="header-right">
        <span :class="['runtime-state', { error: edrStore.error }]">{{ edrStore.statusText }}</span>
        <button class="window-close" type="button" title="Close" aria-label="Close" @click="closeWindow">×</button>
      </div>
    </header>
    <main class="app-main">
      <EdrStatus v-if="activeTab === 'edr'" />
      <SystemDashboard v-else />
    </main>
    <AppErrorDialog :open="alertOpen" :title="alertTitle" :message="alertMessage" @close="alertOpen = false" />
  </div>
</template>

<style scoped>
.app-container { display: flex; flex-direction: column; height: 100vh; background: #0b121d; color: #dce5ee; }
.app-header { min-height: 52px; display: grid; grid-template-columns: minmax(240px, 1fr) auto minmax(240px, 1fr); align-items: stretch; padding-left: 16px; background: #111a28; border-bottom: 1px solid #2b394b; -webkit-app-region: drag; }
.header-left, .header-right { display: flex; align-items: center; gap: 9px; }
.header-left h1 { margin: 0; color: #eef5fa; font-size: 16px; font-weight: 650; letter-spacing: 0; }
.product-mark { width: 28px; height: 28px; display: grid; place-items: center; border: 1px solid #3e8ba3; color: #67c4dc; font-size: 10px; font-weight: 750; }
.edition { padding: 2px 6px; background: #214f45; color: #7ee0bd; font-size: 10px; font-weight: 700; }
.version { color: #718194; font-size: 11px; }
.header-tabs { display: flex; align-items: stretch; -webkit-app-region: no-drag; }
.header-tabs button { min-width: 128px; padding: 0 18px; border: 0; border-bottom: 2px solid transparent; background: transparent; color: #8797a9; cursor: pointer; }
.header-tabs button:hover { color: #dce5ee; background: #172333; }
.header-tabs button.active { border-bottom-color: #4bb7d1; color: #eef8fb; background: #142332; }
.header-right { justify-content: flex-end; gap: 14px; -webkit-app-region: no-drag; }
.runtime-state { color: #72d5b1; font-size: 12px; }
.runtime-state.error { color: #ee7b84; }
.window-close { width: 48px; align-self: stretch; border: 0; background: transparent; color: #9dacbc; cursor: pointer; font-size: 23px; }
.window-close:hover { background: #c42b3a; color: #fff; }
.window-close:focus-visible, .header-tabs button:focus-visible { outline: 2px solid #59c2df; outline-offset: -3px; }
.app-main { flex: 1; min-height: 0; overflow-y: auto; padding: 16px; }
@media (max-width: 760px) {
  .app-header { grid-template-columns: 1fr auto; }
  .header-tabs { grid-row: 2; grid-column: 1 / -1; height: 42px; justify-content: center; border-top: 1px solid #202d3d; }
  .runtime-state, .version { display: none; }
}
</style>
