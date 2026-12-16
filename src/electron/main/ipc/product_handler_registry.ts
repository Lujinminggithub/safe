import { app, BrowserWindow, ipcMain, type IpcMain, type WebContents } from 'electron'
import { assertAgentSummaryParams, parseAgentEventsLimit } from '../modules/agent_view'
import { requestBroker } from '../modules/broker_client'

type AgentBrokerMethod =
  | 'im.text.status'
  | 'agent.summary'
  | 'agent.events'
  | 'agent.computerInfo'
  | 'malware.scan.tasks'
  | 'malware.scan.start'
  | 'malware.scan.pause'
  | 'malware.scan.resume'
  | 'malware.scan.cancel'
  | 'malware.scan.findings'
  | 'malware.finding.review'
  | 'malware.quarantine.restore'
  | 'malware.quarantine.purge'
  | 'cleanup.scan'
  | 'cleanup.execute'
  | 'cleanup.cancel'

export interface ProductAppInfo {
  name: string
  version: string
  platform: string
  arch: string
}

export interface ProductHandlerDependencies {
  ipc: Pick<IpcMain, 'handle' | 'on'>
  findWindowFromSender: (sender: WebContents) => Pick<BrowserWindow, 'close'> | null
  requestAgent: (method: AgentBrokerMethod, params?: unknown) => Promise<unknown>
  readAppInfo: () => ProductAppInfo
}

const defaultDependencies: ProductHandlerDependencies = {
  ipc: ipcMain,
  findWindowFromSender: (sender) => BrowserWindow.fromWebContents(sender),
  requestAgent: (method, params) => requestBroker(method, params),
  readAppInfo: () => ({
    name: app.getName(),
    version: app.getVersion(),
    platform: process.platform,
    arch: process.arch,
  }),
}

export function registerProductHandlers(
  dependencies: ProductHandlerDependencies = defaultDependencies,
): void {
  dependencies.ipc.on('app:close-window', (event) => {
    dependencies.findWindowFromSender(event.sender)?.close()
  })

  dependencies.ipc.handle('app:get-info', () => dependencies.readAppInfo())
  dependencies.ipc.handle('dlp:get-im-text-status', () => dependencies.requestAgent('im.text.status'))

  dependencies.ipc.handle('agent:get-summary', async (_event, params?: unknown) => {
    assertAgentSummaryParams(params)
    try {
      return await dependencies.requestAgent('agent.summary')
    } catch (cause) {
      throw new Error('AGENT_SUMMARY_UNAVAILABLE', { cause })
    }
  })

  dependencies.ipc.handle('agent:get-events', async (_event, limit?: unknown) => {
    const params = limit === undefined ? undefined : { limit }
    const validatedLimit = parseAgentEventsLimit(params)
    try {
      return await dependencies.requestAgent(
        'agent.events',
        limit === undefined ? undefined : { limit: validatedLimit },
      )
    } catch (cause) {
      throw new Error('AGENT_EVENTS_UNAVAILABLE', { cause })
    }
  })

  dependencies.ipc.handle('agent:get-computer-info', async () => {
    try { return await dependencies.requestAgent('agent.computerInfo') }
    catch (cause) { throw new Error('AGENT_COMPUTER_INFO_UNAVAILABLE', { cause }) }
  })

  dependencies.ipc.handle('cleanup:scan', async (_event, request: unknown) => {
    if (!request || typeof request !== 'object' || Array.isArray(request)) throw new Error('CLEANUP_RULE_ID_INVALID')
    const value = request as Record<string, unknown>
    if (Object.keys(value).some((key) => key !== 'ruleIds' && key !== 'operationId') ||
        typeof value.operationId !== 'string' || !/^cleanup-op-[A-Fa-f0-9-]{36}$/u.test(value.operationId)) {
      throw new Error('CLEANUP_RULE_ID_INVALID')
    }
    const ruleIds = value.ruleIds
    const allowed = new Set(['user-temp', 'windows-temp', 'go-build', 'npm-cache', 'vscode-cache'])
    if (!Array.isArray(ruleIds) || ruleIds.length < 1 || ruleIds.length > allowed.size ||
        new Set(ruleIds).size !== ruleIds.length || ruleIds.some((id) => typeof id !== 'string' || !allowed.has(id))) {
      throw new Error('CLEANUP_RULE_ID_INVALID')
    }
    return dependencies.requestAgent('cleanup.scan', { ruleIds, operationId: value.operationId })
  })

  dependencies.ipc.handle('cleanup:cancel', async (_event, operationId: unknown) => {
    if (typeof operationId !== 'string' || !/^cleanup-op-[A-Fa-f0-9-]{36}$/u.test(operationId)) {
      throw new Error('CLEANUP_OPERATION_ID_INVALID')
    }
    return dependencies.requestAgent('cleanup.cancel', { operationId })
  })

  dependencies.ipc.handle('cleanup:execute', async (_event, request: unknown) => {
    if (!request || typeof request !== 'object' || Array.isArray(request)) throw new Error('CLEANUP_PLAN_INVALID')
    const value = request as Record<string, unknown>
    if (Object.keys(value).some((key) => key !== 'planId' && key !== 'digest' && key !== 'operationId') ||
        typeof value.planId !== 'string' || !/^cleanup-[A-Fa-f0-9-]{36}$/u.test(value.planId) ||
        typeof value.digest !== 'string' || !/^[a-f0-9]{64}$/u.test(value.digest) ||
        typeof value.operationId !== 'string' || !/^cleanup-op-[A-Fa-f0-9-]{36}$/u.test(value.operationId)) {
      throw new Error('CLEANUP_PLAN_INVALID')
    }
    return dependencies.requestAgent('cleanup.execute', {
      planId: value.planId, digest: value.digest, operationId: value.operationId,
    })
  })

  dependencies.ipc.handle('agent:get-scans', async () => {
    try { return await dependencies.requestAgent('malware.scan.tasks') }
    catch (cause) { throw new Error('AGENT_SCANS_UNAVAILABLE', { cause }) }
  })

  dependencies.ipc.handle('agent:start-scan', async (_event, type: unknown) => {
    if (type !== 'quick' && type !== 'full') throw new Error('AGENT_SCAN_TYPE_INVALID')
    return dependencies.requestAgent('malware.scan.start', { type })
  })

  for (const [channel, method] of [
    ['agent:pause-scan', 'malware.scan.pause'],
    ['agent:resume-scan', 'malware.scan.resume'],
    ['agent:cancel-scan', 'malware.scan.cancel'],
  ] as const) {
    dependencies.ipc.handle(channel, async (_event, taskId: unknown) => {
      if (typeof taskId !== 'string' || !/^scan-[A-Za-z0-9-]{1,123}$/u.test(taskId)) {
        throw new Error('AGENT_SCAN_ID_INVALID')
      }
      return dependencies.requestAgent(method, { id: taskId })
    })
  }

  dependencies.ipc.handle('agent:get-scan-findings', async (_event, query?: unknown) => {
    const value = query && typeof query === 'object' ? query as Record<string, unknown> : {}
    const scanTaskId = value.scanTaskId === undefined ? undefined : String(value.scanTaskId)
    if (scanTaskId !== undefined && !/^scan-[A-Za-z0-9-]{1,123}$/u.test(scanTaskId)) {
      throw new Error('AGENT_SCAN_ID_INVALID')
    }
    return dependencies.requestAgent('malware.scan.findings', {
      scanTaskId,
      verdict: value.verdict,
      status: value.status,
      limit: Math.min(200, Math.max(1, Number(value.limit) || 50)),
      offset: Math.min(1_000_000, Math.max(0, Number(value.offset) || 0)),
    })
  })

  for (const [channel, method] of [
    ['agent:review-finding', 'malware.finding.review'],
    ['agent:restore-finding', 'malware.quarantine.restore'],
    ['agent:delete-finding', 'malware.quarantine.purge'],
  ] as const) {
    dependencies.ipc.handle(channel, async (_event, findingId: unknown) => {
      if (typeof findingId !== 'string' || !/^finding-[A-Fa-f0-9-]{36}$/u.test(findingId)) {
        throw new Error('AGENT_FINDING_ID_INVALID')
      }
      return dependencies.requestAgent(method, { id: findingId })
    })
  }
}
