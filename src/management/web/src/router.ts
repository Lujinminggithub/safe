import { createRouter, createWebHistory, type RouteLocationNormalized } from 'vue-router'
import { useSessionStore, type AdminRole } from '@/stores/session'

declare module 'vue-router' {
  interface RouteMeta { public?: boolean; setup?: boolean; roles?: AdminRole[] }
}

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/login', name: 'login', component: () => import('@/views/LoginView.vue'), meta: { public: true } },
    { path: '/setup', name: 'setup', component: () => import('@/views/BootstrapView.vue'), meta: { setup: true } },
    { path: '/', name: 'dashboard', component: () => import('@/views/DashboardView.vue') },
    { path: '/devices', name: 'devices', component: () => import('@/views/DevicesView.vue') },
    { path: '/devices/:deviceId', name: 'device-detail', component: () => import('@/views/DeviceDetailView.vue') },
    { path: '/client-releases', name: 'client-releases', component: () => import('@/views/ClientReleasesView.vue'),
      meta: { roles: ['system_admin'] } },
    { path: '/devices/:deviceId/uninstall-authorization', name: 'uninstall-authorization',
      component: () => import('@/views/UninstallAuthorizationView.vue'), meta: { roles: ['system_admin'] } },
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

export function resolvePostLoginRedirect(value: unknown): string {
  if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//') || value.includes('\\')) return '/'
  const path = value.split(/[?#]/u, 1)[0] ?? ''
  if (/^\/(?:login|setup)(?:\/|$)/u.test(path)) return '/'
  return value
}

interface SessionNavigationTarget {
  name?: unknown
  fullPath: string
  meta: { public?: boolean; setup?: boolean; roles?: AdminRole[] }
}

interface SessionNavigationState {
  authenticated: boolean
  bootstrapPending: boolean
  role: AdminRole | null
}

export function resolveSessionNavigation(to: SessionNavigationTarget, session: SessionNavigationState) {
  if (!session.authenticated) {
    return to.meta.public ? true : { name: 'login', query: { redirect: to.fullPath } }
  }
  if (session.bootstrapPending) return to.meta.setup ? true : { name: 'setup' }
  if (to.meta.setup || (to.meta.public && to.name === 'login')) return { name: 'dashboard' }
  if (to.meta.public) return true
  if (to.meta.roles && (!session.role || !to.meta.roles.includes(session.role))) return { name: 'dashboard' }
  return true
}

router.beforeEach(async (to) => {
  const session = useSessionStore()
  await session.restore()
  return resolveSessionNavigation(to, {
    authenticated: Boolean(session.user),
    bootstrapPending: session.bootstrapPending,
    role: session.user?.role ?? null,
  })
})
