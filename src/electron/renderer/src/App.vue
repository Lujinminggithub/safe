<script setup lang="ts">
import SystemDashboard from '@/components/dashboard/SystemDashboard.vue'
import DlpStatus from '@/components/dlp/DlpStatus.vue'
import AuditLog from '@/components/audit/FileAuditLog.vue'
import { useMonitorStore } from '@/stores/monitor'
import { useDlpStore } from '@/stores/dlp'
import { useAuditStore } from '@/stores/audit'
import { ref, onMounted, onUnmounted } from 'vue'

const activeTab = ref<'monitor' | 'dlp' | 'audit'>('monitor')
const appIconUrl = `${import.meta.env.BASE_URL}app-icon.png`
const minimizeWindow = () => window.saferAPI.app.minimize()
const closeWindow = () => window.saferAPI.app.close()

const monitorStore = useMonitorStore()
const dlpStore = useDlpStore()
const auditStore = useAuditStore()

let refreshTimer: ReturnType<typeof setInterval> | null = null

onMounted(() => {
  // 启动监控数据自动刷新
  refreshTimer = setInterval(async () => {
    if (activeTab.value === 'monitor') {
      await monitorStore.refreshAll()
    }
  }, 2000)

  // 加载DLP状态
  dlpStore.loadStatus()
})

onUnmounted(() => {
  if (refreshTimer) {
    clearInterval(refreshTimer)
  }
})
</script>

<template>
  <div class="app-container">
    <!-- 顶部导航栏 -->
    <header class="app-header">
      <div class="header-left">
        <span class="app-icon">🛡️</span>
        <img class="app-logo" :src="appIconUrl" alt="" />
        <h1 class="app-title">PersonalSafer</h1>
        <span class="app-version">v1.0.0</span>
      </div>
      <nav class="header-tabs">
        <button
          class="tab-btn"
          :class="{ active: activeTab === 'monitor' }"
          @click="activeTab = 'monitor'"
        >
          <span class="tab-icon">📊</span>
          系统监控
        </button>
        <button
          class="tab-btn"
          :class="{ active: activeTab === 'dlp' }"
          @click="activeTab = 'dlp'"
        >
          <span class="tab-icon">🔒</span>
          DLP 防护
        </button>
        <button
          class="tab-btn"
          :class="{ active: activeTab === 'audit' }"
          @click="activeTab = 'audit'"
        >
          <span class="tab-icon">📋</span>
          审计日志
        </button>
      </nav>
      <div class="header-right">
        <span class="status-text">{{ dlpStore.statusText }}</span>
        <div class="window-controls">
          <button
            class="window-control minimize-control"
            type="button"
            title="最小化"
            aria-label="最小化"
            @click="minimizeWindow"
          ><span></span></button>
          <button
            class="window-control close-control"
            type="button"
            title="关闭"
            aria-label="关闭"
            @click="closeWindow"
          ><span></span></button>
        </div>
      </div>
    </header>

    <!-- 主内容区 -->
    <main class="app-main">
      <SystemDashboard v-if="activeTab === 'monitor'" />
      <DlpStatus v-else-if="activeTab === 'dlp'" />
      <AuditLog v-else-if="activeTab === 'audit'" />
    </main>
  </div>
</template>

<style scoped>
.app-container {
  display: flex;
  flex-direction: column;
  height: 100vh;
  background: #0f0f23;
  color: #e0e0e0;
}

.app-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  min-height: 48px;
  padding: 0 0 0 20px;
  background: #1a1a2e;
  border-bottom: 1px solid #2a2a4a;
  flex-shrink: 0;
  -webkit-app-region: drag;
}

.header-left {
  display: flex;
  align-items: center;
  gap: 10px;
}

.app-icon {
  display: none;
}

.app-logo {
  width: 28px;
  height: 28px;
  object-fit: contain;
}

.app-title {
  font-size: 18px;
  font-weight: 600;
  color: #00d4ff;
}

.app-version {
  font-size: 12px;
  color: #888;
  background: #2a2a4a;
  padding: 2px 8px;
  border-radius: 10px;
}

.header-tabs {
  display: flex;
  gap: 4px;
  -webkit-app-region: no-drag;
}

.tab-btn {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 8px 16px;
  border: none;
  border-radius: 6px;
  background: transparent;
  color: #aaa;
  cursor: pointer;
  font-size: 14px;
  transition: all 0.2s;
}

.tab-btn:hover {
  background: #2a2a4a;
  color: #ddd;
}

.tab-btn.active {
  background: #00d4ff;
  color: #1a1a2e;
  font-weight: 500;
}

.tab-icon {
  font-size: 16px;
}

.header-right {
  display: flex;
  align-items: center;
  gap: 10px;
  align-self: stretch;
}

.status-text {
  font-size: 13px;
  color: #888;
  align-self: center;
}

.window-controls {
  display: flex;
  height: 100%;
  -webkit-app-region: no-drag;
}

.window-control {
  position: relative;
  width: 46px;
  height: 48px;
  padding: 0;
  border: 0;
  border-radius: 0;
  background: transparent;
  color: #b7c1c8;
  cursor: default;
}

.window-control:hover {
  background: #2a2a4a;
  color: #ffffff;
}

.window-control span,
.window-control span::before {
  position: absolute;
  left: 50%;
  top: 50%;
  display: block;
  width: 12px;
  height: 1px;
  background: currentColor;
  content: '';
}

.minimize-control span {
  transform: translate(-50%, 4px);
}

.close-control:hover {
  background: #c42b1c;
}

.close-control span {
  transform: translate(-50%, -50%) rotate(45deg);
}

.close-control span::before {
  transform: translate(-50%, -50%) rotate(90deg);
}

.app-main {
  flex: 1;
  overflow-y: auto;
  padding: 20px;
}
</style>
