import { createHash } from 'node:crypto'
import {
  mkdir, open, readFile, readdir, rename, rm, stat, writeFile,
} from 'node:fs/promises'
import { basename, join, resolve } from 'node:path'
import { adjudicateFile, type FileVerdictResult } from './file_content_adjudicator'

type DeliveryState =
  | 'staged' | 'scanning' | 'blocking' | 'approved' | 'delivering'
  | 'delivered' | 'blocked' | 'failed'

export interface OutboundTransaction {
  version: 1
  id: string
  state: DeliveryState
  source: string
  target: string
  channel: 'network_share' | 'removable'
  processId: number
  processName: string
  createdAt: string
  updatedAt: string
  attempts: number
  verdict?: FileVerdictResult | null
  error?: string
  errorCode?: number
  evidencePath?: string
}

export interface OutboundDeliveryResult {
  transaction: OutboundTransaction
  auditEvent: any
}

const MAX_RECOVERY_ATTEMPTS = 3

function roots(): { journal: string; blocked: string; staging: string } {
  const data = process.env.ProgramData || 'C:\\ProgramData'
  return {
    journal: join(data, 'PersonalSafer', 'OutboundTransactions'),
    blocked: join(data, 'PersonalSafer', 'Quarantine', 'Blocked'),
    staging: join(data, 'PersonalSafer', 'Quarantine', 'OutboundStaging'),
  }
}

function transactionPath(id: string): string {
  return join(roots().journal, `${id}.json`)
}

async function persist(transaction: OutboundTransaction): Promise<void> {
  await mkdir(roots().journal, { recursive: true })
  transaction.updatedAt = new Date().toISOString()
  const target = transactionPath(transaction.id)
  const temporary = `${target}.${process.pid}.${Date.now()}.tmp`
  await writeFile(temporary, JSON.stringify(transaction, null, 2), 'utf8')
  const handle = await open(temporary, 'r+')
  try { await handle.sync() } finally { await handle.close() }
  await rename(temporary, target)
}

async function waitForClosedStagingFile(path: string): Promise<void> {
  let lastError: any
  for (let attempt = 0; attempt < 20; attempt += 1) {
    try {
      const info = await stat(path)
      if (!info.isFile()) throw new Error('STAGING_PATH_IS_NOT_A_FILE')
      const handle = await open(path, 'r')
      await handle.close()
      return
    } catch (error) {
      lastError = error
      await new Promise((resolveWait) => setTimeout(resolveWait, 100 + attempt * 25))
    }
  }
  throw lastError || new Error('STAGING_FILE_NOT_READY')
}

function validateEvent(event: any): { source: string; target: string; channel: 'network_share' | 'removable' } {
  const source = resolve(String(event?.quarantineFileName || ''))
  const target = String(event?.originalFileName || event?.fileName || '')
  const channel = event?.channel
  const stagingRoot = resolve(roots().staging)
  if (!source.toLowerCase().startsWith(`${stagingRoot.toLowerCase()}\\`)) {
    throw new Error('INVALID_STAGING_SOURCE')
  }
  if (!target || !['network_share', 'removable'].includes(channel)) {
    throw new Error('INVALID_OUTBOUND_EVENT')
  }
  return { source, target, channel }
}

function createTransaction(event: any): OutboundTransaction {
  const { source, target, channel } = validateEvent(event)
  const id = createHash('sha256')
    .update(`${source}\0${target}`)
    .digest('hex').slice(0, 32)
  const now = new Date().toISOString()
  return {
    version: 1,
    id,
    state: 'staged',
    source,
    target,
    channel,
    processId: Number(event.processId || event.pid || 0),
    processName: String(event.processName || ''),
    createdAt: now,
    updatedAt: now,
    attempts: 0,
  }
}

async function retainBlocked(transaction: OutboundTransaction): Promise<void> {
  await mkdir(roots().blocked, { recursive: true })
  const destination = transaction.evidencePath ||
    join(roots().blocked, `${transaction.id}-${basename(transaction.source)}`)
  transaction.evidencePath = destination
  try {
    await rename(transaction.source, destination)
    transaction.source = destination
  } catch (error: any) {
    if (error?.code !== 'ENOENT') throw error
    const evidence = await stat(destination)
    if (!evidence.isFile()) throw error
    transaction.source = destination
  }
}

function auditResult(transaction: OutboundTransaction): OutboundDeliveryResult {
  return {
    transaction,
    auditEvent: {
      type: 'outbound_delivery',
      action: transaction.state === 'blocked' ? 'blocked'
        : transaction.state === 'delivered' ? (transaction.verdict?.action || 'allowed')
          : 'failed',
      fileName: transaction.target,
      processId: transaction.processId,
      processName: transaction.processName,
      channel: transaction.channel,
      direction: 'outbound',
      timestamp: new Date().toISOString(),
      timestampMs: Date.now(),
      details: {
        transactionId: transaction.id,
        state: transaction.state,
        stagingFile: transaction.source,
        attempts: transaction.attempts,
        error: transaction.error,
        errorCode: transaction.errorCode,
        sha256: transaction.verdict?.evidence?.sha256,
        detectedType: transaction.verdict?.evidence?.detectedType,
        matches: transaction.verdict?.evidence?.matches,
        classification: transaction.verdict?.evidence?.classification,
        warnings: transaction.verdict?.evidence?.warnings,
        metrics: transaction.verdict?.evidence?.metrics,
      },
    },
  }
}

async function runTransaction(addon: any, transaction: OutboundTransaction): Promise<OutboundDeliveryResult> {
  try {
    transaction.attempts += 1
    transaction.error = undefined
    transaction.errorCode = undefined
    if (transaction.state === 'blocking') {
      await retainBlocked(transaction)
      transaction.state = 'blocked'
      await persist(transaction)
      return auditResult(transaction)
    }

    if (!['approved', 'delivering'].includes(transaction.state)) {
      transaction.state = 'scanning'
      await persist(transaction)
      await waitForClosedStagingFile(transaction.source)
      transaction.verdict = await adjudicateFile(transaction.source, transaction.channel)
    }

    const action = transaction.verdict?.action || 'allow'
    if (action === 'block' || action === 'quarantine') {
      transaction.state = 'blocking'
      transaction.evidencePath = join(
        roots().blocked, `${transaction.id}-${basename(transaction.source)}`)
      await persist(transaction)
      await retainBlocked(transaction)
      transaction.state = 'blocked'
      await persist(transaction)
    } else {
      transaction.state = 'approved'
      await persist(transaction)
      transaction.state = 'delivering'
      await persist(transaction)
      const nativeResult = await addon?.dlp?.kernel_comm?.deliverOutboundFile?.({
        source: transaction.source,
        target: transaction.target,
        processId: transaction.processId,
        impersonate: transaction.channel === 'network_share',
      })
      if (!nativeResult?.success) {
        const failure: any = new Error(nativeResult?.error || 'OUTBOUND_DELIVERY_FAILED')
        failure.code = Number(nativeResult?.errorCode || 0)
        throw failure
      }
      transaction.state = 'delivered'
      await persist(transaction)
      try { await rm(transaction.source, { force: true }) } catch {}
    }
  } catch (error: any) {
    transaction.state = 'failed'
    transaction.error = error?.message || String(error)
    transaction.errorCode = Number(error?.code) || 0
    await persist(transaction)
  }

  return auditResult(transaction)
}

export async function processOutboundReady(addon: any, event: any): Promise<OutboundDeliveryResult> {
  const transaction = createTransaction(event)
  try {
    const existing = JSON.parse(await readFile(transactionPath(transaction.id), 'utf8')) as OutboundTransaction
    if (existing?.version === 1) {
      if (existing.state === 'delivered') {
        try { await rm(existing.source, { force: true }) } catch {}
        return auditResult(existing)
      }
      if (existing.state === 'blocked') return auditResult(existing)
      return runTransaction(addon, existing)
    }
  } catch {}
  await persist(transaction)
  return runTransaction(addon, transaction)
}

export async function recoverOutboundTransactions(addon: any): Promise<OutboundDeliveryResult[]> {
  await mkdir(roots().journal, { recursive: true })
  await mkdir(roots().staging, { recursive: true })
  const results: OutboundDeliveryResult[] = []
  const knownSources = new Set<string>()
  for (const name of await readdir(roots().journal)) {
    if (!name.endsWith('.json')) continue
    try {
      const parsed = JSON.parse(await readFile(join(roots().journal, name), 'utf8')) as OutboundTransaction
      if (parsed?.version !== 1 || !parsed.id) continue
      knownSources.add(resolve(parsed.source).toLowerCase())
      if (parsed.evidencePath) knownSources.add(resolve(parsed.evidencePath).toLowerCase())
      if (parsed.state === 'delivered') {
        try { await rm(parsed.source, { force: true }) } catch {}
        continue
      }
      if (parsed.state === 'blocked' || parsed.attempts >= MAX_RECOVERY_ATTEMPTS) continue
      results.push(await runTransaction(addon, parsed))
    } catch (error) {
      console.warn('[OutboundDelivery] recovery record rejected:', name, error)
    }
  }

  for (const entry of await readdir(roots().staging, { withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.toLowerCase().startsWith('outbound_')) continue
    const source = resolve(join(roots().staging, entry.name))
    if (knownSources.has(source.toLowerCase())) continue
    try {
      const metadata = await readFile(`${source}:PersonalSafer.Outbound`)
      if (metadata.length < 1572 || metadata.readUInt32LE(0) !== 0x4d535350 ||
          metadata.readUInt16LE(4) !== 1 || metadata.readUInt16LE(6) !== 1572) {
        throw new Error('OUTBOUND_METADATA_INVALID')
      }
      const processNameLength = Math.min(metadata.readUInt16LE(24), 259)
      const targetLength = Math.min(metadata.readUInt16LE(26), 511)
      const rawTarget = metadata.subarray(548, 548 + targetLength * 2).toString('utf16le')
      const normalizedTarget = addon?.dlp?.kernel_comm?.normalizeFilePath?.(rawTarget) || rawTarget
      const channelValue = metadata.readUInt32LE(12)
      const channel = channelValue === 3 ? 'network_share'
        : channelValue === 4 ? 'removable' : null
      if (!channel || !normalizedTarget) throw new Error('OUTBOUND_METADATA_CHANNEL_INVALID')
      const processName = metadata.subarray(28, 28 + processNameLength * 2).toString('utf16le')
      const recovered = createTransaction({
        quarantineFileName: source,
        originalFileName: normalizedTarget,
        channel,
        processId: metadata.readUInt32LE(8),
        processName,
      })
      await persist(recovered)
      results.push(await runTransaction(addon, recovered))
    } catch (error) {
      console.error('[OutboundDelivery] orphan staging recovery failed:', source, error)
    }
  }
  return results
}

export async function pruneDeliveredTransactions(maxAgeMs = 7 * 24 * 60 * 60 * 1000): Promise<void> {
  await mkdir(roots().journal, { recursive: true })
  const cutoff = Date.now() - maxAgeMs
  for (const name of await readdir(roots().journal)) {
    if (!name.endsWith('.json')) continue
    const path = join(roots().journal, name)
    try {
      const parsed = JSON.parse(await readFile(path, 'utf8')) as OutboundTransaction
      if (parsed.state === 'delivered' && Date.parse(parsed.updatedAt) < cutoff) {
        await rm(path, { force: true })
      }
    } catch {}
  }
}
