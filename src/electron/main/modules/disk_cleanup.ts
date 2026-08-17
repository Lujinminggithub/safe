import { createHash, randomUUID } from 'crypto'
import { appendFile, lstat, mkdir, open, readdir, rename, rm, stat } from 'fs/promises'
import { dirname, isAbsolute, join, normalize, parse, relative, resolve, sep } from 'path'

export const CLEANUP_RULE_IDS = [
  'user-temp',
  'windows-temp',
  'go-build',
  'npm-cache',
  'vscode-cache',
] as const

export type CleanupRuleId = typeof CLEANUP_RULE_IDS[number]

export interface CleanupRoots {
  localAppData: string
  roamingAppData: string
  windowsDirectory: string
}

interface CleanupEntry {
  path: string
  root: string
  type: 'file' | 'directory'
  size: number
  modifiedAtMs: number
}

interface StoredCleanupPlan {
  planId: string
  digest: string
  createdAtMs: number
  expiresAtMs: number
  roots: CleanupRoots
  entries: CleanupEntry[]
  rules: CleanupRuleSummary[]
}

export interface CleanupRuleSummary {
  id: CleanupRuleId
  label: string
  files: number
  bytes: number
  skipped: number
}

export interface CleanupPlanView {
  planId: string
  digest: string
  createdAtMs: number
  expiresAtMs: number
  totalFiles: number
  totalBytes: number
  rules: CleanupRuleSummary[]
}

export interface CleanupExecutionView {
  planId: string
  deletedFiles: number
  deletedDirectories: number
  releasedBytes: number
  skippedItems: number
  failedItems: number
  errors: string[]
}

interface CleanupLimits {
  maxEntries: number
  maxRuntimeMs: number
  planTtlMs: number
}

export interface DiskCleanupDependencies {
  resolveRoots: () => Promise<CleanupRoots>
  now?: () => number
  auditPath: string
  limits?: Partial<CleanupLimits>
}

const DEFAULT_LIMITS: CleanupLimits = {
  maxEntries: 500_000,
  maxRuntimeMs: 5 * 60_000,
  planTtlMs: 10 * 60_000,
}
const MAX_PLANS = 16
const MAX_AUDIT_BYTES = 1024 * 1024

const RULE_LABELS: Record<CleanupRuleId, string> = {
  'user-temp': '用户临时文件',
  'windows-temp': 'Windows 临时文件',
  'go-build': 'Go 构建缓存',
  'npm-cache': 'npm 缓存',
  'vscode-cache': 'Visual Studio Code 缓存',
}

function assertRuleIds(value: unknown): CleanupRuleId[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > CLEANUP_RULE_IDS.length) {
    throw new Error('CLEANUP_RULE_ID_INVALID')
  }
  const unique = [...new Set(value)]
  if (unique.some((item) => typeof item !== 'string' || !CLEANUP_RULE_IDS.includes(item as CleanupRuleId))) {
    throw new Error('CLEANUP_RULE_ID_INVALID')
  }
  return unique as CleanupRuleId[]
}

function canonicalPath(value: string): string {
  if (!value || !isAbsolute(value)) throw new Error('CLEANUP_ROOT_INVALID')
  return normalize(resolve(value))
}

function pathEquals(left: string, right: string): boolean {
  return normalize(left).toLocaleLowerCase('en-US') === normalize(right).toLocaleLowerCase('en-US')
}

function isInside(root: string, candidate: string): boolean {
  const child = relative(root, candidate)
  return child !== '' && child !== '..' && !child.startsWith(`..${sep}`) && !isAbsolute(child)
}

function validateRoots(roots: CleanupRoots): CleanupRoots {
  const normalized = {
    localAppData: canonicalPath(roots.localAppData),
    roamingAppData: canonicalPath(roots.roamingAppData),
    windowsDirectory: canonicalPath(roots.windowsDirectory),
  }
  for (const value of Object.values(normalized)) {
    if (pathEquals(value, parse(value).root)) throw new Error('CLEANUP_ROOT_INVALID')
  }
  return normalized
}

function ruleRoots(id: CleanupRuleId, roots: CleanupRoots): string[] {
  switch (id) {
    case 'user-temp': return [join(roots.localAppData, 'Temp')]
    case 'windows-temp': return [join(roots.windowsDirectory, 'Temp')]
    case 'go-build': return [join(roots.localAppData, 'go-build')]
    case 'npm-cache': return [join(roots.localAppData, 'npm-cache')]
    case 'vscode-cache':
      return ['Cache', 'CachedData', 'Code Cache', 'GPUCache', 'logs']
        .map((name) => join(roots.roamingAppData, 'Code', name))
  }
}

function assertSafeRuleRoot(ruleRoot: string, roots: CleanupRoots): void {
  const value = canonicalPath(ruleRoot)
  const forbidden = [roots.localAppData, roots.roamingAppData, roots.windowsDirectory,
    dirname(roots.localAppData), dirname(roots.roamingAppData)]
  if (forbidden.some((item) => pathEquals(value, item)) || pathEquals(value, parse(value).root)) {
    throw new Error('CLEANUP_ROOT_INVALID')
  }
  if (![roots.localAppData, roots.roamingAppData, roots.windowsDirectory].some((root) => isInside(root, value))) {
    throw new Error('CLEANUP_ROOT_INVALID')
  }
}

function digestPlan(plan: Omit<StoredCleanupPlan, 'digest'>): string {
  return createHash('sha256').update(JSON.stringify({
    planId: plan.planId,
    createdAtMs: plan.createdAtMs,
    expiresAtMs: plan.expiresAtMs,
    roots: plan.roots,
    entries: plan.entries,
    rules: plan.rules,
  })).digest('hex')
}

async function assertNoReparsePath(root: string, target: string): Promise<void> {
  const parts = relative(root, target).split(sep).filter(Boolean)
  let current = root
  const rootInfo = await lstat(root)
  if (rootInfo.isSymbolicLink()) throw new Error('CLEANUP_REPARSE_POINT_REJECTED')
  for (const part of parts) {
    current = join(current, part)
    const info = await lstat(current)
    if (info.isSymbolicLink()) throw new Error('CLEANUP_REPARSE_POINT_REJECTED')
  }
}

export class DiskCleanupService {
  private readonly now: () => number
  private readonly limits: CleanupLimits
  private readonly plans = new Map<string, StoredCleanupPlan>()

  constructor(private readonly dependencies: DiskCleanupDependencies) {
    this.now = dependencies.now || Date.now
    this.limits = { ...DEFAULT_LIMITS, ...dependencies.limits }
  }

  async scan(ruleIds: unknown, signal?: AbortSignal): Promise<CleanupPlanView> {
    const selectedRules = assertRuleIds(ruleIds)
    const roots = validateRoots(await this.dependencies.resolveRoots())
    const startedAt = this.now()
    const entries: CleanupEntry[] = []
    const summaries: CleanupRuleSummary[] = []

    for (const id of selectedRules) {
      const summary: CleanupRuleSummary = { id, label: RULE_LABELS[id], files: 0, bytes: 0, skipped: 0 }
      for (const root of ruleRoots(id, roots)) {
        assertSafeRuleRoot(root, roots)
        await this.scanRoot(root, root, entries, summary, startedAt, signal)
      }
      summaries.push(summary)
    }

    const planWithoutDigest = {
      planId: `cleanup-${randomUUID()}`,
      createdAtMs: this.now(),
      expiresAtMs: this.now() + this.limits.planTtlMs,
      roots,
      entries,
      rules: summaries,
    }
    const plan: StoredCleanupPlan = { ...planWithoutDigest, digest: digestPlan(planWithoutDigest) }
    while (this.plans.size >= MAX_PLANS) this.plans.delete(this.plans.keys().next().value as string)
    this.plans.set(plan.planId, plan)
    await this.writeAudit('cleanup.scan', {
      planId: plan.planId, rules: selectedRules, files: summaries.reduce((n, item) => n + item.files, 0),
      bytes: summaries.reduce((n, item) => n + item.bytes, 0), skipped: summaries.reduce((n, item) => n + item.skipped, 0),
    })
    return this.toPlanView(plan)
  }

  async execute(request: { planId: string; digest: string }, signal?: AbortSignal): Promise<CleanupExecutionView> {
    if (!request || typeof request.planId !== 'string' || typeof request.digest !== 'string') {
      throw new Error('CLEANUP_PLAN_INVALID')
    }
    const plan = this.plans.get(request.planId)
    if (!plan) throw new Error('CLEANUP_PLAN_NOT_FOUND')
    if (plan.digest !== request.digest) throw new Error('CLEANUP_PLAN_DIGEST_MISMATCH')
    if (this.now() > plan.expiresAtMs) {
      this.plans.delete(plan.planId)
      throw new Error('CLEANUP_PLAN_EXPIRED')
    }
    const currentRoots = validateRoots(await this.dependencies.resolveRoots())
    if (JSON.stringify(currentRoots) !== JSON.stringify(plan.roots)) throw new Error('CLEANUP_ROOT_CHANGED')
    this.plans.delete(plan.planId)
    const result: CleanupExecutionView = {
      planId: plan.planId, deletedFiles: 0, deletedDirectories: 0, releasedBytes: 0,
      skippedItems: 0, failedItems: 0, errors: [],
    }
    const startedAt = this.now()
    const files = plan.entries.filter((item) => item.type === 'file')
    const directories = plan.entries.filter((item) => item.type === 'directory')
      .sort((left, right) => right.path.length - left.path.length)
    for (const entry of [...files, ...directories]) {
      this.assertOperational(startedAt, signal)
      try {
        if (!isInside(entry.root, entry.path)) throw new Error('CLEANUP_ENTRY_OUTSIDE_ROOT')
        await assertNoReparsePath(entry.root, entry.path)
        const current = await lstat(entry.path)
        if (current.isSymbolicLink()) throw new Error('CLEANUP_REPARSE_POINT_REJECTED')
        if (entry.type === 'file') {
          if (!current.isFile() || Number(current.size) !== entry.size || current.mtimeMs !== entry.modifiedAtMs) {
            result.skippedItems += 1
            continue
          }
          await rm(entry.path, { force: false })
          result.deletedFiles += 1
          result.releasedBytes += Number(current.size)
        } else {
          if (!current.isDirectory() || current.mtimeMs !== entry.modifiedAtMs) {
            result.skippedItems += 1
            continue
          }
          try { await rm(entry.path, { recursive: false, force: false }); result.deletedDirectories += 1 }
          catch { result.skippedItems += 1 }
        }
      } catch (error) {
        const code = error instanceof Error ? error.message : 'CLEANUP_ITEM_FAILED'
        if (code.includes('ENOENT')) result.skippedItems += 1
        else {
          result.failedItems += 1
          if (result.errors.length < 20) result.errors.push(code.slice(0, 120))
        }
      }
    }
    await this.writeAudit('cleanup.execute', {
      planId: plan.planId, rules: plan.rules.map((item) => item.id), deletedFiles: result.deletedFiles,
      deletedDirectories: result.deletedDirectories, releasedBytes: result.releasedBytes,
      skippedItems: result.skippedItems, failedItems: result.failedItems, errors: result.errors,
    })
    return result
  }

  private async scanRoot(root: string, current: string, entries: CleanupEntry[], summary: CleanupRuleSummary,
    startedAt: number, signal?: AbortSignal): Promise<void> {
    this.assertOperational(startedAt, signal)
    let currentInfo
    try { currentInfo = await lstat(current) }
    catch (error) {
      if (error instanceof Error && error.message.includes('ENOENT')) return
      summary.skipped += 1
      return
    }
    if (currentInfo.isSymbolicLink()) { summary.skipped += 1; return }
    if (!currentInfo.isDirectory()) return
    let children
    try { children = await readdir(current, { withFileTypes: true }) }
    catch { summary.skipped += 1; return }
    for (const child of children) {
      this.assertOperational(startedAt, signal)
      const childPath = join(current, child.name)
      let info
      try { info = await lstat(childPath) } catch { summary.skipped += 1; continue }
      if (info.isSymbolicLink()) { summary.skipped += 1; continue }
      if (info.isDirectory()) {
        await this.scanRoot(root, childPath, entries, summary, startedAt, signal)
        entries.push({ path: childPath, root, type: 'directory', size: 0, modifiedAtMs: info.mtimeMs })
      } else if (info.isFile()) {
        entries.push({ path: childPath, root, type: 'file', size: Number(info.size), modifiedAtMs: info.mtimeMs })
        summary.files += 1
        summary.bytes += Number(info.size)
      } else summary.skipped += 1
      if (entries.length > this.limits.maxEntries) throw new Error('CLEANUP_ENTRY_LIMIT_EXCEEDED')
    }
  }

  private assertOperational(startedAt: number, signal?: AbortSignal): void {
    if (signal?.aborted) throw new Error('CLEANUP_CANCELLED')
    if (this.now() - startedAt > this.limits.maxRuntimeMs) throw new Error('CLEANUP_TIME_LIMIT_EXCEEDED')
  }

  private toPlanView(plan: StoredCleanupPlan): CleanupPlanView {
    return {
      planId: plan.planId, digest: plan.digest, createdAtMs: plan.createdAtMs, expiresAtMs: plan.expiresAtMs,
      totalFiles: plan.rules.reduce((sum, item) => sum + item.files, 0),
      totalBytes: plan.rules.reduce((sum, item) => sum + item.bytes, 0), rules: plan.rules,
    }
  }

  private async writeAudit(event: string, details: Record<string, unknown>): Promise<void> {
    const target = this.dependencies.auditPath
    await mkdir(dirname(target), { recursive: true })
    try {
      const existing = await stat(target)
      if (existing.size >= MAX_AUDIT_BYTES) {
        await rm(`${target}.1`, { force: true })
        await rename(target, `${target}.1`)
      }
    } catch {}
    const record = `${JSON.stringify({ timestamp: new Date(this.now()).toISOString(), event, ...details })}\n`
    await appendFile(target, record, { encoding: 'utf8', mode: 0o600 })
    const handle = await open(target, 'r+')
    try { await handle.sync() } finally { await handle.close() }
  }
}
