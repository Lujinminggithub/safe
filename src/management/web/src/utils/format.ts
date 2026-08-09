export function dateTime(value: unknown): string {
  if (typeof value !== 'string') return '—'
  const date = new Date(value)
  return Number.isFinite(date.getTime()) ? date.toLocaleString('zh-CN', { hour12: false }) : '—'
}

export function stateLabel(value: string): string {
  return ({ protected: '保护正常', protected_offline: '保护正常·离线', attention: '需要关注',
    repair_required: '需要修复', maintenance: '维护中', pending: '等待中', leased: '已下发', running: '执行中',
    succeeded: '已完成', failed: '失败', completed: '已完成' } as Record<string, string>)[value] ?? value
}

export function statusClass(value: string): string {
  if (['protected', 'succeeded', 'completed', 'ready'].includes(value)) return 'good'
  if (['attention', 'pending', 'leased', 'running', 'maintenance', 'medium'].includes(value)) return 'warn'
  if (['repair_required', 'failed', 'critical', 'high'].includes(value)) return 'bad'
  return 'muted'
}
