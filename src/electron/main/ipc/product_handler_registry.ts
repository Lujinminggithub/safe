import { app, BrowserWindow, ipcMain, type IpcMain, type WebContents } from 'electron'
import { assertAgentSummaryParams, parseAgentEventsLimit } from '../modules/agent_view'
import { requestBroker } from '../modules/broker_client'

type AgentBrokerMethod = 'agent.summary' | 'agent.events'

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
}
