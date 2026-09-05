import { describe, expect, it } from 'vitest'
import { visibleTaskActions } from '@/operations/task_actions'
import { pageUrl } from '@/operations/paging'

describe('structured remote operations', () => {
  it('never offers destructive response actions to an auditor', () => {
    const actions = visibleTaskActions('auditor').map((action) => action.type)
    expect(actions).not.toContain('process_terminate')
    expect(actions).not.toContain('network_isolate')
    expect(actions).not.toContain('client_upgrade')
  })

  it('offers only bounded task types to system administrators', () => {
    const actions = visibleTaskActions('system_admin')
    expect(actions.length).toBeGreaterThan(0)
    expect(actions.every((action) => !('command' in action))).toBe(true)
  })

  it('uses the server cursor without requesting unbounded history', () => {
    const url = pageUrl('/api/v1/events', { limit: 100, cursor: 'MTAw', severity: 'high' })
    expect(url).toBe('/api/v1/events?limit=100&cursor=MTAw&severity=high')
    expect(() => pageUrl('/api/v1/events', { limit: 500 })).toThrow('PAGE_LIMIT_INVALID')
  })
})
