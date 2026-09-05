import { basename } from 'node:path'
import { dirname, join } from 'node:path'
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { getAddon } from './native_loader'
import { runtimePath } from './runtime'

export interface ProcessIdentity {
  available: boolean
  processId: number
  processName: string
  imagePath?: string
  createTimeMs?: number
  sessionId?: number
  userSid?: string
  userName?: string
  groupSids: string[]
  groupNames: string[]
  integrityLevel?: string
  signatureTrusted?: boolean
  publisher?: string
  sha256?: string
  stage?: string
  errorCode?: number
}

export interface FileIdentity {
  available: boolean
  path: string
  signatureTrusted?: boolean
  publisher?: string
  sha256?: string
  errorCode?: number
}

const CACHE_TTL_MS = 5 * 60_000
const unavailableCacheTtlMs = 5_000
const cache = new Map<number, { expiresAt: number; createTimeMs?: number; identity: ProcessIdentity }>()
const SID_CACHE_TTL_MS = 24 * 60 * 60_000
type SidCacheEntry = { name: string; resolvedAt: number }
let sidCache: Record<string, SidCacheEntry> | null = null

function sidCachePath(): string {
  return join(runtimePath('userData'), 'config', 'identity-sid-cache.json')
}

function loadSidCache(): Record<string, SidCacheEntry> {
  if (sidCache) return sidCache
  try {
    const parsed = existsSync(sidCachePath()) ? JSON.parse(readFileSync(sidCachePath(), 'utf8')) : {}
    sidCache = parsed && parsed.version === 1 && parsed.entries ? parsed.entries : {}
  } catch {
    sidCache = {}
  }
  return sidCache!
}

function saveSidCache(): void {
  if (!sidCache) return
  const path = sidCachePath()
  mkdirSync(dirname(path), { recursive: true })
  const temporary = `${path}.tmp`
  writeFileSync(temporary, JSON.stringify({ version: 1, entries: sidCache }, null, 2), 'utf8')
  renameSync(temporary, path)
}

function resolveSidName(sid: string): string | undefined {
  if (!sid) return undefined
  const entries = loadSidCache()
  const key = sid.toUpperCase()
  const cached = entries[key]
  if (cached && Date.now() - cached.resolvedAt < SID_CACHE_TTL_MS) return cached.name
  try {
    const result = getAddon()?.dlp?.identity_resolver?.resolveSidName?.(sid)
    if (result?.available && result.name) {
      entries[key] = { name: String(result.name), resolvedAt: Date.now() }
      saveSidCache()
      return entries[key].name
    }
  } catch {}
  // A stale entry is still a previously verified mapping and is preferable
  // to inventing identity data while the domain controller is unavailable.
  return cached?.name
}

function normalizedName(value: unknown): string {
  return String(value || '').trim().toLowerCase()
}

export function resolveProcessIdentity(processId: number, expectedProcessName = '', expectedCreateTimeMs?: number): ProcessIdentity {
  const pid = Number(processId) >>> 0
  const expected = normalizedName(expectedProcessName)
  const cached = cache.get(pid)
  if (cached && cached.expiresAt > Date.now()) {
    const cachedName = normalizedName(cached.identity.processName)
    const sameCreation = expectedCreateTimeMs === undefined || cached.createTimeMs === expectedCreateTimeMs
    if (sameCreation && (!expected || !cachedName || cachedName === expected)) return cached.identity
    cache.delete(pid)
  }

  let identity: ProcessIdentity
  try {
    const raw = getAddon()?.dlp?.identity_resolver?.resolveProcess?.(pid, expectedCreateTimeMs)
    const imagePath = typeof raw?.imagePath === 'string' ? raw.imagePath : ''
    identity = {
      available: raw?.available === true,
      processId: pid,
      processName: imagePath ? basename(imagePath) : String(expectedProcessName || ''),
      imagePath: imagePath || undefined,
      createTimeMs: Number.isFinite(raw?.createTimeMs) && raw.createTimeMs > 0 ? Number(raw.createTimeMs) : undefined,
      sessionId: Number.isInteger(raw?.sessionId) ? Number(raw.sessionId) : undefined,
      userSid: typeof raw?.userSid === 'string' && raw.userSid ? raw.userSid : undefined,
      userName: typeof raw?.userSid === 'string' ? resolveSidName(raw.userSid) : undefined,
      groupSids: Array.isArray(raw?.groupSids) ? raw.groupSids.map(String).filter(Boolean) : [],
      groupNames: Array.isArray(raw?.groupSids)
        ? raw.groupSids.map(String).filter(Boolean).slice(0, 64)
          .map(resolveSidName).filter((value: string | undefined): value is string => !!value)
        : [],
      integrityLevel: typeof raw?.integrityLevel === 'string' ? raw.integrityLevel : undefined,
      signatureTrusted: typeof raw?.signatureTrusted === 'boolean' ? raw.signatureTrusted : undefined,
      publisher: typeof raw?.publisher === 'string' && raw.publisher ? raw.publisher : undefined,
      sha256: typeof raw?.sha256 === 'string' && /^[a-f0-9]{64}$/i.test(raw.sha256)
        ? raw.sha256.toLowerCase()
        : undefined,
      stage: typeof raw?.stage === 'string' ? raw.stage : undefined,
      errorCode: Number.isInteger(raw?.errorCode) ? Number(raw.errorCode) : undefined,
    }
    if (expectedCreateTimeMs !== undefined && expectedCreateTimeMs > 0 && identity.createTimeMs !== expectedCreateTimeMs) {
      identity = {
        ...identity,
        available: false,
        stage: 'process-reused',
        errorCode: 1168,
      }
    }
  } catch (error: any) {
    identity = {
      available: false,
      processId: pid,
      processName: String(expectedProcessName || ''),
      groupSids: [],
      groupNames: [],
      stage: 'native-resolver',
      errorCode: Number(error?.code) || undefined,
    }
  }
  cache.set(pid, {
    identity,
    createTimeMs: identity.createTimeMs,
    expiresAt: Date.now() + (identity.available ? CACHE_TTL_MS : unavailableCacheTtlMs),
  })
  return identity
}

export function resolveProcessIdentityForProcessKey(processId: number, expectedProcessName: string, processKey: string | undefined): ProcessIdentity {
  const pid = Number(processId) >>> 0
  const match = /^(\d+):(\d+)$/.exec(String(processKey || ''))
  if (!match || Number(match[1]) !== pid || !Number.isSafeInteger(Number(match[2])) || Number(match[2]) <= 0) {
    return {
      available: false,
      processId: pid,
      processName: String(expectedProcessName || ''),
      groupSids: [],
      groupNames: [],
      stage: 'invalid-process-key',
      errorCode: 87,
    }
  }
  return resolveProcessIdentity(pid, expectedProcessName, Number(match[2]))
}

export function invalidateProcessIdentity(processId?: number): void {
  if (processId === undefined) cache.clear()
  else cache.delete(Number(processId) >>> 0)
}

export function resolveFileIdentity(path: string): FileIdentity {
  const value = String(path || '')
  try {
    const raw = getAddon()?.dlp?.identity_resolver?.resolveFile?.(value)
    return {
      available: raw?.available === true,
      path: typeof raw?.path === 'string' ? raw.path : value,
      signatureTrusted: typeof raw?.signatureTrusted === 'boolean' ? raw.signatureTrusted : undefined,
      publisher: typeof raw?.publisher === 'string' && raw.publisher ? raw.publisher : undefined,
      sha256: typeof raw?.sha256 === 'string' && /^[a-f0-9]{64}$/i.test(raw.sha256) ? raw.sha256.toLowerCase() : undefined,
      errorCode: Number.isInteger(raw?.errorCode) ? Number(raw.errorCode) : undefined,
    }
  } catch (error: any) {
    return { available: false, path: value, errorCode: Number(error?.code) || undefined }
  }
}
