export type AdminRole = 'system_admin' | 'policy_admin' | 'auditor'

export type Permission =
  | 'device.read'
  | 'device.manage'
  | 'policy.read'
  | 'policy.write'
  | 'policy.publish'
  | 'event.read'
  | 'task.read'
  | 'task.quick_scan'
  | 'task.full_scan'
  | 'task.signature_update'
  | 'task.diagnostics'
  | 'task.file_quarantine'
  | 'task.file_restore'
  | 'task.process_terminate'
  | 'task.network_isolate'
  | 'task.network_release'
  | 'task.client_repair'
  | 'task.client_upgrade'
  | 'audit.read'
  | 'settings.manage'
  | 'uninstall.authorize'
  | 'client_release.read'
  | 'client_release.write'
  | 'client_release.publish'
  | 'deployment_package.create'

const ALL_PERMISSIONS: readonly Permission[] = [
  'device.read', 'device.manage', 'policy.read', 'policy.write', 'policy.publish', 'event.read', 'task.read',
  'task.quick_scan', 'task.full_scan', 'task.signature_update', 'task.diagnostics', 'task.file_quarantine',
  'task.file_restore', 'task.process_terminate', 'task.network_isolate', 'task.network_release',
  'task.client_repair', 'task.client_upgrade', 'audit.read', 'settings.manage', 'uninstall.authorize',
  'client_release.read', 'client_release.write', 'client_release.publish', 'deployment_package.create',
]

export const ROLE_PERMISSIONS: Readonly<Record<AdminRole, readonly Permission[]>> = {
  system_admin: ALL_PERMISSIONS,
  policy_admin: [
    'device.read', 'policy.read', 'policy.write', 'policy.publish', 'event.read', 'task.read',
    'task.quick_scan', 'task.full_scan', 'task.signature_update', 'task.diagnostics', 'task.file_quarantine',
  ],
  auditor: ['device.read', 'policy.read', 'event.read', 'task.read', 'audit.read'],
}

export function hasPermission(role: AdminRole, permission: Permission): boolean {
  return ROLE_PERMISSIONS[role].includes(permission)
}

export function requirePermission(role: AdminRole, permission: Permission): void {
  if (!hasPermission(role, permission)) throw new Error(`AUTH_FORBIDDEN:${permission}`)
}
