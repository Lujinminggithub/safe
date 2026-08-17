<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import SecurityHome from '@/components/home/SecurityHome.vue'
import ComputerInfo from '@/components/device/ComputerInfo.vue'
import SecurityTools from '@/components/tools/SecurityTools.vue'
import RiskEvents from '@/components/agent/RiskEvents.vue'
import AppErrorDialog from '@/components/common/AppErrorDialog.vue'
import { useAgentStore } from '@/stores/agent'
import { buildUserAlert } from '@/utils/user_alert'

type ClientView = 'home' | 'scanner' | 'computer' | 'tools' | 'events'
const activeView = ref<ClientView>('home')
const navigation: ReadonlyArray<{ id: Exclude<ClientView, 'events'>; label: string; symbol: string }> = [
  { id: 'home', label: '安全首页', symbol: '⌂' },
  { id: 'scanner', label: '病毒扫描', symbol: '◎' },
  { id: 'computer', label: '计算机信息', symbol: '▣' },
  { id: 'tools', label: '安全工具', symbol: '+' },
]
const agentStore = useAgentStore()
const alertOpen = ref(false)
const alertTitle = ref('')
const alertMessage = ref('')
let refreshTimer: ReturnType<typeof setInterval> | null = null
let removeAlertListener: (() => void) | null = null
let removeNavigationListener: (() => void) | null = null

function closeWindow(): void { window.saferAPI.app.closeWindow() }

onMounted(() => {
  removeAlertListener = window.saferAPI.security.onAlert((alert) => {
    const userAlert = buildUserAlert(alert)
    alertTitle.value = userAlert.title
    alertMessage.value = userAlert.message
    alertOpen.value = true
  })
  removeNavigationListener = window.saferAPI.app.onNavigate(() => { activeView.value = 'computer' })
  void agentStore.refresh()
  refreshTimer = setInterval(() => void agentStore.refresh(), 15000)
})

onUnmounted(() => {
  removeAlertListener?.()
  removeNavigationListener?.()
  if (refreshTimer) clearInterval(refreshTimer)
})
</script>

<template>
  <div class="app-shell">
    <header class="titlebar">
      <div class="brand"><span class="brand-mark">PS</span><strong>PersonalSafer</strong></div>
      <div class="protection-state"><i></i>{{ agentStore.summary?.state === 'protected' ? '保护正常' : '安全中心' }}</div>
      <button class="window-close" type="button" title="关闭" aria-label="关闭" @click="closeWindow">×</button>
    </header>

    <nav class="primary-nav" aria-label="主要功能">
      <button v-for="item in navigation" :key="item.id" :class="{ active: activeView === item.id }" type="button" @click="activeView = item.id">
        <i>{{ item.symbol }}</i><span>{{ item.label }}</span>
      </button>
      <button :class="{ active: activeView === 'events' }" type="button" @click="activeView = 'events'"><i>!</i><span>风险记录</span></button>
    </nav>

    <main class="app-main">
      <SecurityHome v-if="activeView === 'home'" />
      <SecurityHome v-else-if="activeView === 'scanner'" detailed />
      <ComputerInfo v-else-if="activeView === 'computer'" />
      <SecurityTools v-else-if="activeView === 'tools'" />
      <RiskEvents v-else />
    </main>

    <AppErrorDialog :open="alertOpen" :title="alertTitle" :message="alertMessage" @close="alertOpen = false" />
  </div>
</template>

<style scoped>
.app-shell{width:100%;height:100vh;display:flex;flex-direction:column;background:#0a121d;color:#dce7ed;font-family:"Segoe UI","Microsoft YaHei UI",sans-serif;font-size:13px}.titlebar{height:48px;display:grid;grid-template-columns:1fr auto 48px;align-items:center;padding-left:15px;border-bottom:1px solid #283747;background:#101a28;-webkit-app-region:drag}.brand{display:flex;align-items:center;gap:9px}.brand-mark{width:27px;height:27px;display:grid;place-items:center;border:1px solid #41839a;border-radius:6px;color:#69c9d7;font-size:10px}.brand strong{color:#f0f6f8;font-size:15px}.protection-state{display:flex;align-items:center;gap:8px;color:#90a5b5;font-size:12px}.protection-state i{width:8px;height:8px;border-radius:50%;background:#22ca98;box-shadow:0 0 0 4px rgba(34,202,152,.11)}.window-close{width:48px;height:48px;padding:0;border:0;background:transparent;color:#a7b6c1;cursor:pointer;font-size:22px;-webkit-app-region:no-drag}.window-close:hover{background:#c42b3a;color:#fff}.primary-nav{height:88px;display:flex;align-items:stretch;justify-content:center;border-bottom:1px solid #283747;background:#111c2a}.primary-nav button{width:132px;display:grid;place-content:center;justify-items:center;gap:7px;border:0;border-bottom:2px solid transparent;background:transparent;color:#91a4b4;cursor:pointer;transition:background .2s ease,color .2s ease,border-color .2s ease}.primary-nav button:hover{background:#152536;color:#dfeaf0}.primary-nav button.active{border-bottom-color:#42c4ce;background:#142332;color:#f0f8fa}.primary-nav i{width:30px;height:30px;display:grid;place-items:center;border:1px solid #36576c;border-radius:50%;color:#5dd0d6;font-size:17px;font-style:normal}.primary-nav span{font-size:12px}.app-main{flex:1;min-height:0;overflow:auto;padding:16px}.window-close:focus-visible,.primary-nav button:focus-visible{outline:2px solid #5bd4dc;outline-offset:-3px}@media(max-width:720px){.primary-nav{height:76px;overflow-x:auto;justify-content:flex-start}.primary-nav button{min-width:104px}.primary-nav i{width:26px;height:26px}.app-main{padding:10px}.protection-state{display:none}}
</style>
