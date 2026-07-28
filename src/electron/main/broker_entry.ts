import { initLogger } from './modules/logger'
import { startSystemBroker, stopSystemBroker } from './modules/system_broker'

initLogger()

process.on('uncaughtException', (error: any) => {
  console.error('[SystemBroker] uncaught exception:', error?.stack || error)
  process.exitCode = 1
})
process.on('unhandledRejection', (reason: any) => {
  console.error('[SystemBroker] unhandled rejection:', reason)
  process.exitCode = 1
})

async function shutdown(): Promise<void> {
  try { await stopSystemBroker() } finally { process.exit() }
}

process.once('SIGTERM', () => void shutdown())
process.once('SIGINT', () => void shutdown())

void startSystemBroker().catch((error) => {
  console.error('[SystemBroker] fatal startup error:', error?.stack || error)
  process.exit(1)
})
