import { writeSync } from 'node:fs'
import { initLogger } from './modules/logger'
import { getAddon } from './modules/native_loader'
import { startSystemBroker, stopSystemBroker } from './modules/system_broker'

const snapshotWorker = process.argv.includes('--edr-local-snapshot-worker')

function runSnapshotWorker(): void {
  try {
    const sensor: any = getAddon()?.edr?.local_sensor
    if (typeof sensor?.captureSnapshotSync !== 'function') {
      throw new Error('EDR_LOCAL_SENSOR_SYNC_UNAVAILABLE')
    }
    const includeRecoveryBlobs = process.argv[process.argv.length - 1] === '1'
    const snapshot = sensor.captureSnapshotSync({ includeRecoveryBlobs })
    writeSync(1, JSON.stringify(snapshot))
    process.exit(0)
  } catch (error: any) {
    writeSync(2, `${error?.message || String(error)}\n`)
    process.exit(1)
  }
}

function runBroker(): void {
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
}

if (snapshotWorker) runSnapshotWorker()
else runBroker()
