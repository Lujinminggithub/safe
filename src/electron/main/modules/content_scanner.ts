import { Worker } from 'node:worker_threads'
import { join } from 'node:path'
import type { ContentScanRequest, ContentScanResult } from './content_scan_types'

function workerPath(): string {
  return join(__dirname, 'content_scan_worker.js')
}

export function scanFileContent(request: ContentScanRequest, timeoutMs: number): Promise<ContentScanResult> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(workerPath(), { workerData: request })
    let settled = false
    const finish = (callback: () => void) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      callback()
    }
    const timer = setTimeout(() => {
      finish(() => {
        void worker.terminate()
        reject(new Error('CONTENT_SCAN_TIMEOUT'))
      })
    }, timeoutMs)
    worker.once('message', (message: { success: boolean; result?: ContentScanResult; error?: string }) => {
      finish(() => message.success && message.result
        ? resolve(message.result)
        : reject(new Error(message.error || 'CONTENT_SCAN_FAILED')))
    })
    worker.once('error', (error) => finish(() => reject(error)))
    worker.once('exit', (code) => {
      if (code !== 0) finish(() => reject(new Error(`CONTENT_SCAN_WORKER_EXIT_${code}`)))
    })
  })
}
