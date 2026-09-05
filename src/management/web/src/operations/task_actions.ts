import type { AdminRole } from '@/stores/session'

export type StructuredTaskType = 'quick_scan' | 'full_scan' | 'signature_update' | 'diagnostics' |
  'network_isolate' | 'network_release' | 'client_repair' | 'client_upgrade'

export interface TaskAction { type: StructuredTaskType; label: string; destructive: boolean }

const READ_ACTIONS: readonly TaskAction[] = []
const POLICY_ACTIONS: readonly TaskAction[] = [
  { type: 'quick_scan', label: '快速扫描', destructive: false },
  { type: 'full_scan', label: '全盘扫描', destructive: false },
  { type: 'signature_update', label: '更新检测数据', destructive: false },
  { type: 'diagnostics', label: '收集诊断信息', destructive: false },
]
const SYSTEM_ACTIONS: readonly TaskAction[] = [
  ...POLICY_ACTIONS,
  { type: 'network_isolate', label: '隔离网络', destructive: true },
  { type: 'network_release', label: '解除隔离', destructive: true },
  { type: 'client_repair', label: '修复客户端', destructive: true },
  { type: 'client_upgrade', label: '升级客户端', destructive: true },
]

export function visibleTaskActions(role: AdminRole): readonly TaskAction[] {
  if (role === 'system_admin') return SYSTEM_ACTIONS
  if (role === 'policy_admin') return POLICY_ACTIONS
  return READ_ACTIONS
}
