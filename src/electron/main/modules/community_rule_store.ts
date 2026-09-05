import { createHash } from 'node:crypto'
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'

export type CommunityRuleKind = 'yara-x' | 'sigma' | 'reputation'

export interface CommunityRuleManifest {
  schemaVersion: 1
  kind: CommunityRuleKind
  version: string
  issuedAtMs: number
  entrypoint: string
  license: { id: string; authors: string[]; sourceUrl: string }
  files: Array<{ path: string; bytes: number; sha256: string }>
}

export interface ActiveCommunityRulePack extends CommunityRuleManifest {
  root: string
  entrypoint: string
}

const ROOT_FIELDS = new Set(['schemaVersion', 'kind', 'version', 'issuedAtMs', 'entrypoint', 'license', 'files'])
const LICENSE_FIELDS = new Set(['id', 'authors', 'sourceUrl'])
const FILE_FIELDS = new Set(['path', 'bytes', 'sha256'])
const KINDS = new Set<CommunityRuleKind>(['yara-x', 'sigma', 'reputation'])
const MAX_MANIFEST_BYTES = 1024 * 1024
const MAX_RULE_FILES = 256
const MAX_RULE_PACK_BYTES = 32 * 1024 * 1024

function record(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : null
}

function assertFields(value: Record<string, unknown>, allowed: Set<string>, path: string): void {
  const unexpected = Object.keys(value).find((field) => !allowed.has(field))
  if (unexpected) throw new Error(`COMMUNITY_RULE_FIELD_UNKNOWN:${path}${unexpected}`)
}

function safeRelativePath(value: unknown): value is string {
  if (typeof value !== 'string' || value.length < 1 || value.length > 260 || isAbsolute(value)) return false
  const normalized = value.replaceAll('/', sep)
  return !normalized.split(sep).some((part) => !part || part === '.' || part === '..')
}

function parseManifest(value: unknown): CommunityRuleManifest {
  const root = record(value)
  if (!root) throw new Error('COMMUNITY_RULE_MANIFEST_INVALID')
  assertFields(root, ROOT_FIELDS, '')
  const license = record(root.license)
  if (!license) throw new Error('COMMUNITY_RULE_LICENSE_INVALID')
  assertFields(license, LICENSE_FIELDS, 'license.')
  if (!safeRelativePath(root.entrypoint)) throw new Error('COMMUNITY_RULE_PATH_INVALID')
  if (root.schemaVersion !== 1 || typeof root.kind !== 'string' || !KINDS.has(root.kind as CommunityRuleKind) ||
      typeof root.version !== 'string' || !/^\d{4}\.\d{2}\.\d{2}\.[1-9]\d{0,5}$/.test(root.version) ||
      !Number.isSafeInteger(root.issuedAtMs) || (root.issuedAtMs as number) <= 0 ||
      typeof license.id !== 'string' || license.id.length < 1 || license.id.length > 64 ||
      !Array.isArray(license.authors) || license.authors.length < 1 || license.authors.length > 64 ||
      license.authors.some((author) => typeof author !== 'string' || author.length < 1 || author.length > 128) ||
      typeof license.sourceUrl !== 'string' || !/^https:\/\//i.test(license.sourceUrl) || license.sourceUrl.length > 2048 ||
      !Array.isArray(root.files) || root.files.length < 1 || root.files.length > MAX_RULE_FILES) {
    throw new Error('COMMUNITY_RULE_MANIFEST_INVALID')
  }
  const paths = new Set<string>()
  const files = root.files.map((item, index) => {
    const file = record(item)
    if (!file) throw new Error(`COMMUNITY_RULE_FILE_INVALID:${index}`)
    assertFields(file, FILE_FIELDS, `files[${index}].`)
    if (!safeRelativePath(file.path) || !Number.isSafeInteger(file.bytes) || (file.bytes as number) < 0 ||
        (file.bytes as number) > MAX_RULE_PACK_BYTES || typeof file.sha256 !== 'string' || !/^[a-f0-9]{64}$/i.test(file.sha256) ||
        paths.has(file.path as string)) throw new Error(`COMMUNITY_RULE_FILE_INVALID:${index}`)
    paths.add(file.path as string)
    return { path: file.path as string, bytes: file.bytes as number, sha256: (file.sha256 as string).toLowerCase() }
  })
  if (!paths.has(root.entrypoint as string) || files.reduce((total, file) => total + file.bytes, 0) > MAX_RULE_PACK_BYTES) {
    throw new Error('COMMUNITY_RULE_ENTRYPOINT_INVALID')
  }
  return {
    schemaVersion: 1,
    kind: root.kind as CommunityRuleKind,
    version: root.version as string,
    issuedAtMs: root.issuedAtMs as number,
    entrypoint: root.entrypoint as string,
    license: { id: license.id as string, authors: [...license.authors as string[]], sourceUrl: license.sourceUrl as string },
    files,
  }
}

function within(parent: string, candidate: string): boolean {
  const part = relative(parent, candidate)
  return part === '' || part !== '..' && !part.startsWith(`..${sep}`) && !isAbsolute(part)
}

export class CommunityRuleStore {
  private readonly root: string

  constructor(root: string) {
    this.root = resolve(root)
    mkdirSync(join(this.root, 'incoming'), { recursive: true })
    mkdirSync(join(this.root, 'versions'), { recursive: true })
  }

  activate(stagedRoot: string, validate?: (pack: ActiveCommunityRulePack) => void): ActiveCommunityRulePack {
    const requested = resolve(stagedRoot)
    const incoming = resolve(this.root, 'incoming')
    if (!within(incoming, requested) || lstatSync(requested).isSymbolicLink()) throw new Error('COMMUNITY_RULE_STAGE_INVALID')
    const resolvedRoot = realpathSync(requested)
    if (!within(realpathSync(incoming), resolvedRoot)) throw new Error('COMMUNITY_RULE_STAGE_INVALID')
    const manifest = this.loadAndValidate(resolvedRoot)
    const destination = join(this.root, 'versions', manifest.kind, manifest.version)
    if (existsSync(destination)) throw new Error('COMMUNITY_RULE_VERSION_EXISTS')
    mkdirSync(dirname(destination), { recursive: true })
    renameSync(resolvedRoot, destination)
    const active = this.resolveActive(manifest, destination)
    validate?.(active)
    const pointer = join(this.root, `active-${manifest.kind}.json`)
    const temporary = `${pointer}.${process.pid}.${Date.now()}.tmp`
    writeFileSync(temporary, `${JSON.stringify({ version: manifest.version })}\n`, { encoding: 'utf8', flag: 'wx' })
    renameSync(temporary, pointer)
    return active
  }

  getActive(kind: CommunityRuleKind): ActiveCommunityRulePack {
    const pointer = JSON.parse(readFileSync(join(this.root, `active-${kind}.json`), 'utf8')) as unknown
    const value = record(pointer)
    if (!value || typeof value.version !== 'string' || !/^\d{4}\.\d{2}\.\d{2}\.[1-9]\d{0,5}$/.test(value.version)) {
      throw new Error('COMMUNITY_RULE_POINTER_INVALID')
    }
    const packRoot = join(this.root, 'versions', kind, value.version)
    const manifest = this.loadAndValidate(packRoot)
    if (manifest.kind !== kind || manifest.version !== value.version) throw new Error('COMMUNITY_RULE_POINTER_INVALID')
    return this.resolveActive(manifest, packRoot)
  }

  private loadAndValidate(packRoot: string): CommunityRuleManifest {
    const manifestPath = join(packRoot, 'manifest.json')
    const metadata = lstatSync(manifestPath)
    if (!metadata.isFile() || metadata.isSymbolicLink() || metadata.size < 2 || metadata.size > MAX_MANIFEST_BYTES) {
      throw new Error('COMMUNITY_RULE_MANIFEST_INVALID')
    }
    const manifest = parseManifest(JSON.parse(readFileSync(manifestPath, 'utf8')))
    const canonicalRoot = realpathSync(packRoot)
    for (const file of manifest.files) {
      if (!safeRelativePath(file.path)) throw new Error('COMMUNITY_RULE_PATH_INVALID')
      const requested = resolve(canonicalRoot, file.path)
      if (!within(canonicalRoot, requested)) throw new Error('COMMUNITY_RULE_PATH_INVALID')
      const requestedMetadata = lstatSync(requested)
      if (!requestedMetadata.isFile() || requestedMetadata.isSymbolicLink()) throw new Error('COMMUNITY_RULE_FILE_INVALID')
      const resolved = realpathSync(requested)
      if (!within(canonicalRoot, resolved)) throw new Error('COMMUNITY_RULE_PATH_INVALID')
      const actual = statSync(resolved)
      if (actual.size !== file.bytes) throw new Error('COMMUNITY_RULE_SIZE_MISMATCH')
      const digest = createHash('sha256').update(readFileSync(resolved)).digest('hex')
      if (digest !== file.sha256) throw new Error('COMMUNITY_RULE_HASH_MISMATCH')
    }
    return manifest
  }

  private resolveActive(manifest: CommunityRuleManifest, root: string): ActiveCommunityRulePack {
    return Object.freeze({ ...manifest, root, entrypoint: join(root, manifest.entrypoint) })
  }
}
