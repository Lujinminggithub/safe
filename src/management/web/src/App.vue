<script setup lang="ts">
import { computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  Activity, ClipboardList, FileClock, LayoutDashboard, LogOut, MonitorCog, PackageCheck, ScrollText,
  Settings, ShieldCheck, SlidersHorizontal,
} from '@lucide/vue'
import { useSessionStore } from '@/stores/session'

const route = useRoute()
const router = useRouter()
const session = useSessionStore()
const standalonePage = computed(() => route.meta.public === true || route.meta.setup === true)
const items = computed(() => [
  { to: '/', label: '总览', icon: LayoutDashboard },
  { to: '/devices', label: '终端', icon: MonitorCog },
  ...(session.user?.role === 'system_admin' ? [{ to: '/client-releases', label: '客户端发布', icon: PackageCheck }] : []),
  { to: '/policies', label: '策略', icon: SlidersHorizontal },
  { to: '/events', label: '事件', icon: Activity },
  { to: '/tasks', label: '任务', icon: ClipboardList },
  ...(session.canAudit ? [{ to: '/audit', label: '审计', icon: ScrollText }] : []),
  ...(session.user?.role === 'system_admin' ? [{ to: '/settings', label: '系统设置', icon: Settings }] : []),
])

async function logout() {
  await session.logout()
  await router.replace('/login')
}
</script>

<template>
  <RouterView v-if="standalonePage" />
  <div v-else class="console-shell">
    <aside class="sidebar">
      <div class="brand"><span class="brand-mark"><ShieldCheck :size="20" /></span><span>PersonalSafer</span></div>
      <div class="tenant">终端安全管理平台</div>
      <nav aria-label="主导航">
        <RouterLink v-for="item in items" :key="item.to" :to="item.to" class="nav-link">
          <component :is="item.icon" :size="18" /><span>{{ item.label }}</span>
        </RouterLink>
      </nav>
      <div class="sidebar-foot"><FileClock :size="15" /><span>所有变更均记录审计</span></div>
    </aside>
    <div class="workspace">
      <header class="topbar">
        <div><strong>{{ String(route.meta.title ?? '') }}</strong></div>
        <div class="account">
          <span class="role-pill">{{ session.user?.role }}</span>
          <span>{{ session.user?.username }}</span>
          <button class="icon-button" title="退出登录" aria-label="退出登录" @click="logout"><LogOut :size="17" /></button>
        </div>
      </header>
      <main class="page"><RouterView /></main>
    </div>
  </div>
</template>
