# PersonalSafer Management Console UI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the administrator web console for endpoint status, policies, events, tasks, audit, and system settings.

**Architecture:** A Vue 3 application consumes only documented administrator APIs. Pinia stores own remote state by domain, route guards enforce session state, and the server remains the only authority for validation, signing, authorization, and audit.

**Tech Stack:** Vue 3, Vite, Pinia, Vue Router, TypeScript, Vitest, Playwright.

---

### Task 1: Scaffold the console shell and authenticated API client

**Files:**
- Create: `src/management/web/index.html`
- Create: `src/management/web/src/main.ts`
- Create: `src/management/web/src/App.vue`
- Create: `src/management/web/src/router.ts`
- Create: `src/management/web/src/api/client.ts`
- Create: `src/management/web/src/stores/session.ts`
- Create: `src/management/web/test/session.test.ts`

- [ ] Write tests for login, TOTP challenge, CSRF refresh, session expiry, and role route guards.

```ts
it('keeps opaque sessions out of browser storage', async () => {
  apiMock.onPost('/api/v1/auth/login').reply(200, { user: { role: 'auditor' }, csrfToken: 'csrf-1' })
  await session.login({ username: 'audit', password: 'password', totp: '123456' })
  expect(localStorage.length).toBe(0)
  expect(session.user?.role).toBe('auditor')
})
```

- [ ] Implement a compact full-height shell with navigation: 总览、终端、策略、事件、任务、审计、系统设置.

```ts
export const routes = [
  { path: '/', component: DashboardView, meta: { permission: 'device.read' } },
  { path: '/devices', component: DevicesView, meta: { permission: 'device.read' } },
  { path: '/policies', component: PoliciesView, meta: { permission: 'policy.read' } },
  { path: '/audit', component: AuditView, meta: { permission: 'audit.read' } },
]
```

- [ ] Implement an API client that sends credentials and CSRF tokens but never stores session tokens in localStorage.
- [ ] Run: `pnpm --dir src/management test:web`; expected: session and route tests pass.
- [ ] Commit: `git commit -m "feat(console): add secure management shell"`.

### Task 2: Implement dashboard, endpoint list, and endpoint detail

**Files:**
- Create: `src/management/web/src/views/DashboardView.vue`
- Create: `src/management/web/src/views/DevicesView.vue`
- Create: `src/management/web/src/views/DeviceDetailView.vue`
- Create: `src/management/web/src/stores/devices.ts`
- Create: `src/management/web/test/devices.test.ts`

- [ ] Write tests for pagination, search, status filters, stale responses, and terminal detail refresh.

```ts
it('discards a stale device search response', async () => {
  const first = store.load({ search: 'old' })
  const second = store.load({ search: 'new' })
  await Promise.allSettled([first, second])
  expect(store.query.search).toBe('new')
  expect(store.items.every((item) => item.name.includes('new'))).toBe(true)
})
```

- [ ] Build dense tables for protection state, online state, Agent version, policy generation, last seen, and current scan.

```ts
export interface DeviceListRow {
  id: string
  name: string
  state: 'protected' | 'protected_offline' | 'attention' | 'repair_required' | 'maintenance'
  online: boolean
  agentVersion: string
  policyGeneration: number
  lastSeenAt: string | null
  scan: { state: string; progress: number | null } | null
}
```

- [ ] Add device detail sections for system information, policy state, recent events, scan progress, and allowed structured actions.
- [ ] Run: `pnpm --dir src/management test:web -- devices.test.ts`; expected: filters and stale-request cancellation pass.
- [ ] Commit: `git commit -m "feat(console): manage endpoint inventory"`.

### Task 3: Implement simple DLP, EDR, and audit policy editors

**Files:**
- Create: `src/management/web/src/views/PoliciesView.vue`
- Create: `src/management/web/src/components/policy/DlpPolicyForm.vue`
- Create: `src/management/web/src/components/policy/EdrPolicyForm.vue`
- Create: `src/management/web/src/components/policy/AuditPolicyForm.vue`
- Create: `src/management/web/src/components/policy/PolicyDiffDialog.vue`
- Create: `src/management/web/src/stores/policies.ts`
- Create: `src/management/web/test/policies.test.ts`

- [ ] Write tests proving every module emits explicit `enabled`, rejects invalid regex and bounded numbers, and never submits arbitrary JSON.

```ts
it('submits the friendly form and not a raw policy envelope', async () => {
  const request = serializePolicyForm({ dlp: { enabled: false }, edr: { enabled: true, mode: 'balanced' }, audit: { enabled: true } })
  expect(request.dlp.enabled).toBe(false)
  expect(request).not.toHaveProperty('signature')
  expect(request).not.toHaveProperty('protection')
})
```

- [ ] Use switches, selectors, tags, and numeric inputs for friendly settings; keep rule IDs and kernel fields hidden.

```ts
export interface PolicyFormModel {
  dlp: { enabled: boolean; mode: 'audit' | 'block'; keywords: string[]; ocrEnabled: boolean }
  edr: { enabled: boolean; mode: 'detect' | 'balanced' | 'strict'; webProtection: boolean }
  audit: { enabled: boolean; retentionDays: number; uploadIntervalSeconds: number }
}
```

- [ ] Add read-only compiled JSON preview, semantic diff, publish confirmation, assignment, and high-generation rollback.
- [ ] Run: `pnpm --dir src/management test:web -- policies.test.ts`; expected: compilation requests and role restrictions pass.
- [ ] Commit: `git commit -m "feat(console): add modular policy workflows"`.

### Task 4: Implement events, tasks, audit, and settings

**Files:**
- Create: `src/management/web/src/views/EventsView.vue`
- Create: `src/management/web/src/views/TasksView.vue`
- Create: `src/management/web/src/views/AuditView.vue`
- Create: `src/management/web/src/views/SettingsView.vue`
- Create: `src/management/web/test/operations.test.ts`

- [ ] Write tests for event filters, task progress, task permission visibility, audit immutability, and TOTP/key rotation flows.

```ts
it('never offers process termination to an auditor', () => {
  session.user = { id: 'a-1', role: 'auditor', permissions: ['task.read'] }
  expect(visibleActions(session.user).map((action) => action.type)).not.toContain('process_terminate')
})
```

- [ ] Implement server-driven pagination and bounded exports; never load full event or audit history into browser memory.

```ts
export interface CursorPage<T> {
  items: T[]
  nextCursor: string | null
  totalApproximate: number | null
}
```

- [ ] Render only structured remote actions and confirmation dialogs; no command text area or arbitrary payload editor.
- [ ] Run: `pnpm --dir src/management test:web -- operations.test.ts`; expected: role and pagination tests pass.
- [ ] Commit: `git commit -m "feat(console): add security operations views"`.

### Task 5: Build and visually verify the console

**Files:**
- Modify: `src/management/package.json`
- Modify: `src/management/src/app.ts`
- Create: `src/management/web/playwright.config.ts`
- Create: `src/management/web/e2e/console.spec.ts`

- [ ] Add Vite build output under `src/management/dist/web` and serve it with immutable asset caching plus no-cache HTML.

```ts
await app.register(fastifyStatic, { root: webRoot, wildcard: false, immutable: true, maxAge: '1y' })
app.get('/*', async (_request, reply) => reply.header('cache-control', 'no-cache').sendFile('index.html'))
```

- [ ] Add Playwright flows for login, endpoint search, policy draft/publish, remote scan, task progress, and audit lookup.

```ts
test('publishes a policy and starts a quick scan', async ({ page }) => {
  await loginAsPolicyAdmin(page)
  await page.getByRole('link', { name: '策略' }).click()
  await page.getByRole('button', { name: '发布' }).click()
  await expect(page.getByText('策略已发布')).toBeVisible()
  await page.getByRole('link', { name: '终端' }).click()
  await page.getByRole('button', { name: '快速扫描' }).first().click()
  await expect(page.getByText('任务已创建')).toBeVisible()
})
```
- [ ] Capture desktop and 1280x720 screenshots and verify no overflow, nested cards, clipped labels, or hidden commands.
- [ ] Run: `pnpm --dir src/management build && pnpm --dir src/management test:e2e`; expected: build and all console journeys pass.
- [ ] Commit: `git commit -m "feat(console): ship the management web application"`.
