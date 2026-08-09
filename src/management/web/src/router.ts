import { createRouter, createWebHistory, type RouteLocationNormalized } from 'vue-router'
import { useSessionStore, type AdminRole } from '@/stores/session'

declare module 'vue-router' {
  interface RouteMeta { public?: boolean; roles?: AdminRole[] }
}

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/login', name: 'login', component: () => import('@/views/LoginView.vue'), meta: { public: true } },
    { path: '/', name: 'dashboard', component: () => import('@/views/DashboardView.vue') },
    { path: '/devices', name: 'devices', component: () => import('@/views/DevicesView.vue') },
    { path: '/devices/:deviceId', name: 'device-detail', component: () => import('@/views/DeviceDetailView.vue') },
    { path: '/policies', name: 'policies', component: () => import('@/views/PoliciesView.vue') },
    { path: '/events', name: 'events', component: () => import('@/views/EventsView.vue') },
    { path: '/tasks', name: 'tasks', component: () => import('@/views/TasksView.vue') },
    { path: '/audit', name: 'audit', component: () => import('@/views/AuditView.vue'),
      meta: { roles: ['system_admin', 'auditor'] } },
    { path: '/settings', name: 'settings', component: () => import('@/views/SettingsView.vue'),
      meta: { roles: ['system_admin'] } },
  ],
})

export function routeAllowed(to: RouteLocationNormalized, role: AdminRole | null): boolean {
  if (to.meta.public) return true
  if (!role) return false
  return !to.meta.roles || to.meta.roles.includes(role)
}

router.beforeEach(async (to) => {
  const session = useSessionStore()
  await session.restore()
  if (to.meta.public) return session.user && to.name === 'login' ? { name: 'dashboard' } : true
  if (!session.user) return { name: 'login', query: { redirect: to.fullPath } }
  if (!routeAllowed(to, session.user.role)) return { name: 'dashboard' }
  return true
})
