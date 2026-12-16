import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import type { ContentScanResult } from './content_scan_types'
import { runtimePath } from './runtime'

type CacheEntry = { expiresAt: number; lastUsedAt: number; evidence: ContentScanResult }

const MAX_ENTRIES = 2048
let loaded = false
const entries = new Map<string, CacheEntry>()

function storagePath(): string {
  return join(runtimePath('userData'), 'config', 'file-classification-cache.json')
}

function ensureLoaded(): void {
  if (loaded) return
  loaded = true
  try {
    const document = existsSync(storagePath()) ? JSON.parse(readFileSync(storagePath(), 'utf8')) : null
    if (document?.version !== 1 || !Array.isArray(document.entries)) return
    const now = Date.now()
    for (const item of document.entries.slice(-MAX_ENTRIES)) {
      if (typeof item?.key === 'string' && item.expiresAt > now && item.evidence?.sha256) {
        entries.set(item.key, {
          expiresAt: Number(item.expiresAt),
          lastUsedAt: Number(item.lastUsedAt) || now,
          evidence: item.evidence,
        })
      }
    }
  } catch {}
}

function persist(): void {
  const path = storagePath()
  mkdirSync(dirname(path), { recursive: true })
  const temporary = `${path}.tmp`
  const sorted = [...entries.entries()]
    .sort((left, right) => left[1].lastUsedAt - right[1].lastUsedAt)
    .slice(-MAX_ENTRIES)
    .map(([key, value]) => ({ key, ...value }))
  writeFileSync(temporary, JSON.stringify({ version: 1, entries: sorted }), 'utf8')
  renameSync(temporary, path)
}

export function classificationCacheKey(fileName: string, policyGeneration: number,
  size: number, modifiedMs: number, instance?: { device: string; fileId: string; changedNs: string }): string {
  return `${policyGeneration}:${size}:${modifiedMs}:${instance ? `${instance.device}:${instance.fileId}:${instance.changedNs}:` : ''}${fileName.toLowerCase()}`
}

export function getCachedClassification(key: string): ContentScanResult | null {
  ensureLoaded()
  const entry = entries.get(key)
  if (!entry) return null
  if (entry.expiresAt <= Date.now()) {
    entries.delete(key)
    return null
  }
  entry.lastUsedAt = Date.now()
  return entry.evidence
}

export function setCachedClassification(key: string, evidence: ContentScanResult, ttlSeconds: number): void {
  ensureLoaded()
  entries.set(key, {
    expiresAt: Date.now() + Math.max(1, ttlSeconds) * 1000,
    lastUsedAt: Date.now(),
    evidence,
  })
  if (entries.size > MAX_ENTRIES) {
    const oldest = [...entries.entries()].sort((left, right) => left[1].lastUsedAt - right[1].lastUsedAt)
    for (const [entryKey] of oldest.slice(0, entries.size - MAX_ENTRIES)) entries.delete(entryKey)
  }
  try { persist() } catch {}
}

export function clearClassificationCache(): void {
  entries.clear()
  loaded = true
  try { persist() } catch {}
}
