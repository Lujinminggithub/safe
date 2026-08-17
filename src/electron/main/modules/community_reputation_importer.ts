import { isIP } from 'node:net'

type ReputationSource = 'urlhaus' | 'threatfox'
type ReputationType = 'url' | 'domain' | 'ip_cidr' | 'sha256'

export interface CommunityReputation {
  version: string
  issuedAtMs: number
  expiresAtMs: number
  active: boolean
  blockedDomains: string[]
  blockedIpPrefixes: string[]
  maliciousSha256: string[]
  sources: ReputationSource[]
}

const ROOT_FIELDS = new Set(['schemaVersion', 'version', 'issuedAtMs', 'expiresAtMs', 'indicators'])
const INDICATOR_FIELDS = new Set(['source', 'type', 'value', 'confidence'])
const SOURCES = new Set<ReputationSource>(['urlhaus', 'threatfox'])
const TYPES = new Set<ReputationType>(['url', 'domain', 'ip_cidr', 'sha256'])

function record(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : null
}

function assertFields(value: Record<string, unknown>, fields: ReadonlySet<string>, code: string): void {
  const unexpected = Object.keys(value).find((field) => !fields.has(field))
  if (unexpected) throw new Error(`${code}:${unexpected}`)
}

function domain(value: string): string | null {
  const normalized = value.trim().toLowerCase().replace(/\.+$/g, '')
  if (normalized.length < 1 || normalized.length > 253 || !/^[a-z0-9.-]+$/.test(normalized)) return null
  const labels = normalized.split('.')
  if (labels.length < 2 || labels.some((label) => !label || label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label))) return null
  return normalized
}

function privateAddress(address: string, family: number): boolean {
  const lower = address.toLowerCase()
  if (family === 4) {
    const octets = address.split('.').map(Number)
    return octets[0] === 0 || octets[0] === 10 || octets[0] === 127 ||
      octets[0] === 169 && octets[1] === 254 || octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31 ||
      octets[0] === 192 && octets[1] === 168 || octets[0] >= 224
  }
  return lower === '::' || lower === '::1' || /^(fc|fd)/.test(lower) || /^fe[89ab]/.test(lower) || /^ff/.test(lower)
}

function ipPrefix(value: string): string | null {
  const [address, rawPrefix, ...extra] = value.trim().split('/')
  if (extra.length) return null
  const family = isIP(address)
  if (!family || privateAddress(address, family)) return null
  const prefix = rawPrefix === undefined ? (family === 4 ? 32 : 128) : Number(rawPrefix)
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > (family === 4 ? 32 : 128)) return null
  return `${address.toLowerCase()}/${prefix}`
}

export function importCommunityReputationPack(value: unknown, now = Date.now()): CommunityReputation {
  const pack = record(value)
  if (!pack) throw new Error('COMMUNITY_REPUTATION_INVALID')
  assertFields(pack, ROOT_FIELDS, 'COMMUNITY_REPUTATION_FIELD_UNKNOWN')
  if (pack.schemaVersion !== 1 || typeof pack.version !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,127}$/i.test(pack.version) ||
      !Number.isSafeInteger(pack.issuedAtMs) || !Number.isSafeInteger(pack.expiresAtMs) ||
      (pack.issuedAtMs as number) <= 0 || (pack.expiresAtMs as number) <= (pack.issuedAtMs as number) ||
      !Array.isArray(pack.indicators) || pack.indicators.length > 100_000) throw new Error('COMMUNITY_REPUTATION_INVALID')
  const active = now <= (pack.expiresAtMs as number)
  const domains = new Set<string>()
  const prefixes = new Set<string>()
  const hashes = new Set<string>()
  const sources = new Set<ReputationSource>()
  for (const item of pack.indicators) {
    const indicator = record(item)
    if (!indicator) throw new Error('COMMUNITY_REPUTATION_INDICATOR_INVALID')
    assertFields(indicator, INDICATOR_FIELDS, 'COMMUNITY_REPUTATION_INDICATOR_FIELD_UNKNOWN')
    if (typeof indicator.source !== 'string' || !SOURCES.has(indicator.source as ReputationSource) ||
        typeof indicator.type !== 'string' || !TYPES.has(indicator.type as ReputationType) ||
        typeof indicator.value !== 'string' || indicator.value.length < 1 || indicator.value.length > 4096 ||
        !Number.isFinite(indicator.confidence) || Number(indicator.confidence) < 0 || Number(indicator.confidence) > 100) {
      throw new Error('COMMUNITY_REPUTATION_INDICATOR_INVALID')
    }
    if (Number(indicator.confidence) < 70) continue
    sources.add(indicator.source as ReputationSource)
    if (indicator.type === 'domain') {
      const normalized = domain(indicator.value)
      if (normalized) domains.add(normalized)
    } else if (indicator.type === 'url') {
      try {
        const parsed = new URL(indicator.value)
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') continue
        const normalized = domain(parsed.hostname)
        if (normalized) domains.add(normalized)
      } catch {}
    } else if (indicator.type === 'ip_cidr') {
      const normalized = ipPrefix(indicator.value)
      if (normalized) prefixes.add(normalized)
    } else {
      const normalized = indicator.value.toLowerCase()
      if (/^[a-f0-9]{64}$/.test(normalized)) hashes.add(normalized)
    }
  }
  return Object.freeze({
    version: pack.version as string,
    issuedAtMs: pack.issuedAtMs as number,
    expiresAtMs: pack.expiresAtMs as number,
    active,
    blockedDomains: active ? [...domains].sort().slice(0, 64) : [],
    blockedIpPrefixes: active ? [...prefixes].sort().slice(0, 128) : [],
    maliciousSha256: active ? [...hashes].sort().slice(0, 100_000) : [],
    sources: [...sources].sort(),
  })
}

export function overlayCommunityReputation(policy: any, reputation: CommunityReputation): any {
  if (!reputation.active) return structuredClone(policy)
  const managedDomains = Array.isArray(policy?.webProtection?.blockedDomains) ? policy.webProtection.blockedDomains : []
  const managedPrefixes = Array.isArray(policy?.webProtection?.blockedIpPrefixes) ? policy.webProtection.blockedIpPrefixes : []
  const blockedDomains = Array.from(new Set([...managedDomains, ...reputation.blockedDomains])).slice(0, 64)
  const blockedIpPrefixes = Array.from(new Set([...managedPrefixes, ...reputation.blockedIpPrefixes])).slice(0, 128)
  return {
    ...structuredClone(policy),
    blockedDomains,
    webProtection: {
      ...(policy.webProtection || {}),
      blockedDomains,
      blockedIpPrefixes,
      reputationVersion: `${policy.webProtection?.reputationVersion || 'managed'}+${reputation.version}`.slice(0, 128),
      reputationExpiresAtMs: reputation.expiresAtMs,
    },
  }
}
