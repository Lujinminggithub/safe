import { app, safeStorage } from 'electron'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs'
import { createHash, randomBytes } from 'node:crypto'
import { once } from 'node:events'
import * as http from 'node:http'
import * as http2 from 'node:http2'
import * as https from 'node:https'
import * as net from 'node:net'
import { basename, extname, join } from 'node:path'
import * as tls from 'node:tls'
import { gunzipSync, inflateSync } from 'node:zlib'
import { recordExternalNetEvent } from './dlp_events'
import { getAddon, isAddonLoaded } from './native_loader'
import { evaluateUnifiedPolicy } from './policy_matrix'
import { resolveProcessIdentity, type ProcessIdentity } from './process_identity'
import { adjudicateFile } from './file_content_adjudicator'
import { parseMultipartFileParts } from './multipart_upload'
import { isControlPlaneTarget, matchesControlPlaneAuthority } from './control_plane_access'

type DlpPolicyLike = {
  blockedDomains?: string[]
  blockedUrls?: string[]
  blockedHttpHeaders?: string[]
  blockedHttpTrailers?: string[]
  blockedHttpBodyPatterns?: string[]
  blockedJsonKeys?: string[]
  blockedJsonPaths?: string[]
  blockedJsonValues?: string[]
  unifiedRules?: any[]
  httpsInspection?: { compatibilityMode?: string; bypassDomains?: string[]; bypassProcessNames?: string[] }
  controlPlaneOrigins?: string[]
  applicationControl?: {
    enabled?: boolean
    imProcessNames?: string[]
    cloudProcessNames?: string[]
  }
  fileContentInspection?: any
}

export type LocalProxyConfig = {
  enabled?: boolean
  installSystemProxy?: boolean
  mitmEnabled?: boolean
  host?: string
  port?: number
}

type ProxyState = {
  running: boolean
  config: Required<LocalProxyConfig>
  frontServer: net.Server | null
  httpServer: http.Server | null
  httpsServer: tls.Server | null
  httpsParserServer: http.Server | null
  policy: DlpPolicyLike
  certDir: string
  leafCache: Map<string, tls.SecureContext>
  connections: Set<net.Socket>
  http2Sessions: Map<string, http2.ClientHttp2Session>
}

type InspectionResult = {
  blocked: boolean
  reason?: string
}

type JsonSemantic = {
  keys: string[]
  paths: string[]
  values: string[]
  entries: Array<{ key: string; path: string; value: string }>
}

type ProcessInfo = {
  pid: number
  processName: string
  identity: ProcessIdentity
  mapped: boolean
}

type UpstreamResponse = {
  statusCode: number
  headers: Record<string, string | string[]>
  trailers: Record<string, string | string[]>
  bodyStream: AsyncIterable<any>
  destroy: () => void
}

type GenericRequest = {
  method?: string
  url?: string
  headers: http.IncomingHttpHeaders
  rawHeaders?: string[]
  httpVersion?: string
  httpVersionMajor?: number
  socket: net.Socket
}

type GenericResponse = {
  writeHead: (statusCode: number, headers?: Record<string, any>) => GenericResponse
  write?: (chunk: any) => boolean
  once?: (event: string, listener: (...args: any[]) => void) => GenericResponse
  end: (chunk?: any) => void
}

type OriginalDestination = {
  address: string
  port: number
}

type WebSocketMessageState = {
  opcode: number
  compressed: boolean
  chunks: Buffer[]
  rawFrames: Buffer[]
  totalBytes: number
}

type WebSocketCompressionOptions = {
  perMessageDeflate: boolean
  clientNoContextTakeover: boolean
  serverNoContextTakeover: boolean
}

const ROOT_CA_SUBJECT = 'CN=PersonalSafer Local Root CA V2'
const LEGACY_ROOT_CA_SUBJECT = 'CN=PersonalSafer Local Root CA'
const MAX_CAPTURE_BYTES = 8 * 1024 * 1024
const MAX_REQUEST_CAPTURE_BYTES = 32 * 1024 * 1024
const MAX_DECODED_INSPECTION_BYTES = 16 * 1024 * 1024
const MAX_UPLOAD_SESSION_BYTES = 32 * 1024 * 1024
const UPLOAD_SESSION_TTL_MS = 10 * 60_000
type UploadSession = { chunks: Array<{ start: number; data: Buffer }>; bytes: number; expiresAt: number; fileName: string }
const uploadSessions = new Map<string, UploadSession>()
let certificatePassword: string | null = null
let rootCertificateCheckedAt = 0
let certificateDirectorySecured = false
let firefoxEnterpriseRootsPrevious: { exists: boolean; value: number } | null = null

const state: ProxyState = {
  running: false,
  config: {
    enabled: false,
    installSystemProxy: false,
    mitmEnabled: true,
    host: '127.0.0.1',
    port: 8899,
  },
  frontServer: null,
  httpServer: null,
  httpsServer: null,
  httpsParserServer: null,
  policy: {},
  certDir: '',
  leafCache: new Map(),
  connections: new Set(),
  http2Sessions: new Map(),
}

function getCertDir(): string {
  if (!state.certDir) {
    state.certDir = join(app.getPath('userData'), 'mitm-v2')
  }
  mkdirSync(state.certDir, { recursive: true })
  secureCertificateDirectory(state.certDir)
  return state.certDir
}

function secureCertificateDirectory(directory: string): void {
  if (certificateDirectorySecured) return
  const identity = resolveProcessIdentity(process.pid)
  if (!identity.userSid) throw new Error('MITM_CERTIFICATE_DIRECTORY_IDENTITY_UNAVAILABLE')
  const icacls = join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'icacls.exe')
  execFileSync(icacls, [
    directory,
    '/inheritance:r',
    '/grant:r',
    `*${identity.userSid}:(OI)(CI)F`,
    '*S-1-5-18:(OI)(CI)F',
    '/T', '/C', '/Q',
  ], { stdio: 'ignore', windowsHide: true })
  certificateDirectorySecured = true
}

function psQuote(value: string): string {
  return `'${value.replace(/'/g, "''")}'`
}

function runPowerShell(script: string): void {
  execFileSync(
    'powershell.exe',
    ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', script],
    { stdio: 'ignore' }
  )
}

function runPowerShellOutput(script: string): string {
  return execFileSync(
    'powershell.exe',
    ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', script],
    { encoding: 'utf8', windowsHide: true }
  ).trim()
}

type SystemProxyBackup = {
  proxyEnable: number
  proxyServer: string | null
}

function systemProxyBackupPath(): string {
  return join(app.getPath('userData'), 'system-proxy-backup.json')
}

function saveSystemProxyBackup(): void {
  const backupPath = systemProxyBackupPath()
  if (existsSync(backupPath)) return
  const output = runPowerShellOutput(`
$settings = Get-ItemProperty -LiteralPath 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'
@{
  proxyEnable = if ($null -eq $settings.ProxyEnable) { 0 } else { [int]$settings.ProxyEnable }
  proxyServer = if ($null -eq $settings.ProxyServer) { $null } else { [string]$settings.ProxyServer }
} | ConvertTo-Json -Compress
`)
  const backup = JSON.parse(output) as SystemProxyBackup
  writeFileSync(backupPath, JSON.stringify(backup), { encoding: 'utf8', mode: 0o600 })
}

function restoreSystemProxyBackup(): void {
  const backupPath = systemProxyBackupPath()
  if (!existsSync(backupPath)) return
  const backup = JSON.parse(readFileSync(backupPath, 'utf8')) as SystemProxyBackup
  execFileSync('reg', [
    'add',
    'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings',
    '/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', String(backup.proxyEnable ? 1 : 0), '/f',
  ], { stdio: 'ignore' })
  if (backup.proxyServer) {
    execFileSync('reg', [
      'add',
      'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings',
      '/v', 'ProxyServer', '/t', 'REG_SZ', '/d', backup.proxyServer, '/f',
    ], { stdio: 'ignore' })
  } else {
    try {
      execFileSync('reg', [
        'delete',
        'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings',
        '/v', 'ProxyServer', '/f',
      ], { stdio: 'ignore' })
    } catch {
      // The value did not exist before PersonalSafer enabled its proxy.
    }
  }
  unlinkSync(backupPath)
}

function getRootCerPath(): string {
  return join(getCertDir(), 'root.cer')
}

function certificateLifecyclePath(): string {
  return join(getCertDir(), 'lifecycle.json')
}

const FIREFOX_CERTIFICATE_POLICY_KEY = 'HKCU\\Software\\Policies\\Mozilla\\Firefox\\Certificates'

function queryFirefoxEnterpriseRoots(): { exists: boolean; value: number } {
  try {
    const output = execFileSync('reg.exe', ['query', FIREFOX_CERTIFICATE_POLICY_KEY, '/v', 'ImportEnterpriseRoots'], {
      encoding: 'utf8', windowsHide: true,
    })
    const match = /ImportEnterpriseRoots\s+REG_DWORD\s+(0x[0-9a-f]+|\d+)/i.exec(output)
    return { exists: !!match, value: match ? Number.parseInt(match[1], 0) : 0 }
  } catch { return { exists: false, value: 0 } }
}

function enableFirefoxEnterpriseRoots(): void {
  if (!firefoxEnterpriseRootsPrevious) firefoxEnterpriseRootsPrevious = queryFirefoxEnterpriseRoots()
  execFileSync('reg.exe', ['add', FIREFOX_CERTIFICATE_POLICY_KEY, '/v', 'ImportEnterpriseRoots', '/t', 'REG_DWORD', '/d', '1', '/f'], {
    stdio: 'ignore', windowsHide: true,
  })
}

function restoreFirefoxEnterpriseRoots(previous: { exists: boolean; value: number } | null): void {
  if (previous?.exists) {
    execFileSync('reg.exe', ['add', FIREFOX_CERTIFICATE_POLICY_KEY, '/v', 'ImportEnterpriseRoots', '/t', 'REG_DWORD', '/d', String(previous.value), '/f'], { stdio: 'ignore', windowsHide: true })
  } else {
    try { execFileSync('reg.exe', ['delete', FIREFOX_CERTIFICATE_POLICY_KEY, '/v', 'ImportEnterpriseRoots', '/f'], { stdio: 'ignore', windowsHide: true }) } catch {}
  }
}

type CertificateStoreStatus = {
  exists: boolean
  thumbprint?: string
  notBefore?: string
  notAfter?: string
  hasPrivateKey?: boolean
  trustedRoot?: boolean
  trustedPublisher?: boolean
}

function queryRootCertificateStatus(): CertificateStoreStatus {
  const output = runPowerShellOutput(`
$subject = ${psQuote(ROOT_CA_SUBJECT)}
$cert = Get-ChildItem Cert:\\CurrentUser\\My | Where-Object { $_.Subject -eq $subject } | Sort-Object NotAfter -Descending | Select-Object -First 1
if ($cert) {
  [pscustomobject]@{
    exists = $true
    thumbprint = $cert.Thumbprint
    notBefore = $cert.NotBefore.ToUniversalTime().ToString('o')
    notAfter = $cert.NotAfter.ToUniversalTime().ToString('o')
    hasPrivateKey = [bool]$cert.HasPrivateKey
    trustedRoot = [bool](Get-ChildItem Cert:\\CurrentUser\\Root | Where-Object { $_.Thumbprint -eq $cert.Thumbprint })
    trustedPublisher = [bool](Get-ChildItem Cert:\\CurrentUser\\TrustedPublisher | Where-Object { $_.Thumbprint -eq $cert.Thumbprint })
  } | ConvertTo-Json -Compress
} else {
  [pscustomobject]@{ exists = $false } | ConvertTo-Json -Compress
}
`)
  return JSON.parse(output) as CertificateStoreStatus
}

function writeCertificateLifecycle(event: string, status: CertificateStoreStatus, additionalPreviousThumbprints: string[] = []): void {
  let previous: any = null
  try { previous = JSON.parse(readFileSync(certificateLifecyclePath(), 'utf8')) } catch {}
  const rootCerPath = getRootCerPath()
  const rootCerSha256 = existsSync(rootCerPath)
    ? createHash('sha256').update(readFileSync(rootCerPath)).digest('hex')
    : null
  writeFileSync(certificateLifecyclePath(), JSON.stringify({
    version: 1,
    subject: ROOT_CA_SUBJECT,
    event,
    updatedAt: new Date().toISOString(),
    createdAt: previous?.createdAt || new Date().toISOString(),
    previousThumbprints: Array.from(new Set([
      ...(Array.isArray(previous?.previousThumbprints) ? previous.previousThumbprints : []),
      ...(previous?.thumbprint && previous.thumbprint !== status.thumbprint ? [previous.thumbprint] : []),
      ...additionalPreviousThumbprints.filter((thumbprint) => thumbprint && thumbprint !== status.thumbprint),
    ])),
    ...status,
    rootCerSha256,
    privateKeyProtection: 'Windows CurrentUser certificate store; non-exportable root key',
    firefoxEnterpriseRootsPrevious: previous?.firefoxEnterpriseRootsPrevious || firefoxEnterpriseRootsPrevious,
  }, null, 2), { encoding: 'utf8', mode: 0o600 })
}

function removeRootCertificateFromStores(): void {
  runPowerShell(`
$subject = ${psQuote(ROOT_CA_SUBJECT)}
$legacySubject = ${psQuote(LEGACY_ROOT_CA_SUBJECT)}
$my = Get-ChildItem Cert:\\CurrentUser\\My
$my | Where-Object { $_.Issuer -eq $subject -or $_.Subject -eq $subject -or $_.Subject -eq $legacySubject } | Remove-Item -Force
@('Cert:\\CurrentUser\\Root','Cert:\\CurrentUser\\TrustedPublisher') | ForEach-Object {
  Get-ChildItem $_ | Where-Object { $_.Subject -eq $subject -or $_.Subject -eq $legacySubject } | Remove-Item -Force
}
`)
}

function getCertificatePasswordPath(): string {
  return join(getCertDir(), 'pfx-password.dpapi')
}

function getCertificatePassword(): string {
  if (certificatePassword) return certificatePassword
  if (!safeStorage.isEncryptionAvailable()) {
    throw new Error('Windows credential protection is unavailable; refusing to create MITM keys')
  }

  const passwordPath = getCertificatePasswordPath()
  if (existsSync(passwordPath)) {
    certificatePassword = safeStorage.decryptString(readFileSync(passwordPath))
  } else {
    certificatePassword = randomBytes(32).toString('base64url')
    writeFileSync(passwordPath, safeStorage.encryptString(certificatePassword), { mode: 0o600 })
  }
  return certificatePassword
}

function getLeafPfxPath(hostname: string): string {
  return join(getCertDir(), `${hostname.replace(/[^a-zA-Z0-9.-]/g, '_')}.pfx`)
}

function ensureRootCertificate(): void {
  if (Date.now() - rootCertificateCheckedAt < 10 * 60_000 && existsSync(getRootCerPath())) return
  const rootCerPath = getRootCerPath()
  const legacyPfxPath = join(app.getPath('userData'), 'mitm', 'root.pfx')
  if (existsSync(legacyPfxPath)) unlinkSync(legacyPfxPath)

  const script = `
$legacySubject = ${psQuote(LEGACY_ROOT_CA_SUBJECT)}
@('Cert:\\CurrentUser\\Root','Cert:\\CurrentUser\\TrustedPublisher','Cert:\\CurrentUser\\My') | ForEach-Object {
  Get-ChildItem $_ | Where-Object { $_.Subject -eq $legacySubject } | Remove-Item -Force
}
$subject = ${psQuote(ROOT_CA_SUBJECT)}
$rootCer = ${psQuote(rootCerPath)}
$cert = Get-ChildItem Cert:\\CurrentUser\\My | Where-Object { $_.Subject -eq $subject } | Sort-Object NotAfter -Descending | Select-Object -First 1
if ($cert -and $cert.NotAfter -lt (Get-Date).AddDays(90)) {
  @('Cert:\\CurrentUser\\Root','Cert:\\CurrentUser\\TrustedPublisher') | ForEach-Object { Get-ChildItem $_ | Where-Object { $_.Thumbprint -eq $cert.Thumbprint } | Remove-Item -Force }
  $cert | Remove-Item -Force
  $cert = $null
}
if (-not $cert) {
  $cert = New-SelfSignedCertificate -Type Custom -Subject $subject -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyExportPolicy NonExportable -KeyUsage CertSign, CRLSign, DigitalSignature -TextExtension @('2.5.29.19={critical}{text}CA=true') -CertStoreLocation 'Cert:\\CurrentUser\\My' -NotAfter (Get-Date).AddYears(5)
}
Export-Certificate -Cert $cert -FilePath $rootCer -Force | Out-Null
`

  runPowerShell(script)
  try {
    execFileSync('certutil', ['-user', '-addstore', '-f', 'Root', rootCerPath], { stdio: 'ignore' })
  } catch {
    // Ignore duplicate import failures.
  }
  try {
    execFileSync('certutil', ['-user', '-addstore', '-f', 'TrustedPublisher', rootCerPath], { stdio: 'ignore' })
  } catch {
    // Ignore duplicate import failures.
  }
  rootCertificateCheckedAt = Date.now()
  enableFirefoxEnterpriseRoots()
  writeCertificateLifecycle('ensure', queryRootCertificateStatus())
}

function ensureLeafCertificate(hostname: string): string {
  const normalizedHost = hostname.toLowerCase()
  const leafPfxPath = getLeafPfxPath(normalizedHost)
  const password = getCertificatePassword()

  ensureRootCertificate()

  const script = `
$hostName = ${psQuote(normalizedHost)}
$subject = ${psQuote(ROOT_CA_SUBJECT)}
$leafPfx = ${psQuote(leafPfxPath)}
$pwd = ConvertTo-SecureString ${psQuote(password)} -AsPlainText -Force
$root = Get-ChildItem Cert:\\CurrentUser\\My | Where-Object { $_.Subject -eq $subject } | Sort-Object NotAfter -Descending | Select-Object -First 1
if (-not $root) { throw 'Root CA missing' }
$leafSubject = 'CN=' + $hostName
$leaf = Get-ChildItem Cert:\\CurrentUser\\My | Where-Object { $_.Subject -eq $leafSubject -and $_.Issuer -eq $root.Subject } | Sort-Object NotAfter -Descending | Select-Object -First 1
if (-not $leaf) {
  $leaf = New-SelfSignedCertificate -Type Custom -DnsName $hostName -Subject $leafSubject -Signer $root -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -KeyExportPolicy Exportable -TextExtension @('2.5.29.19={critical}{text}CA=false','2.5.29.37={text}1.3.6.1.5.5.7.3.1') -CertStoreLocation 'Cert:\\CurrentUser\\My' -NotAfter (Get-Date).AddYears(2)
}
Export-PfxCertificate -Cert $leaf -FilePath $leafPfx -Password $pwd -Force | Out-Null
`

  runPowerShell(script)
  return leafPfxPath
}

function getSecureContext(hostname: string): tls.SecureContext {
  const normalizedHost = hostname.toLowerCase()
  const cached = state.leafCache.get(normalizedHost)
  if (cached) {
    return cached
  }

  const pfxPath = ensureLeafCertificate(normalizedHost)
  const context = tls.createSecureContext({
    pfx: readFileSync(pfxPath),
    passphrase: getCertificatePassword(),
  })
  state.leafCache.set(normalizedHost, context)
  return context
}

function containsNoCase(haystack: string, needle: string): boolean {
  return haystack.toLowerCase().includes(needle.toLowerCase())
}

function domainMatches(host: string, rule: string): boolean {
  const normalizedHost = host.toLowerCase()
  const normalizedRule = rule.toLowerCase()
  return normalizedHost === normalizedRule || normalizedHost.endsWith(`.${normalizedRule}`)
}

function toHeaderStrings(headers: http.IncomingHttpHeaders | Record<string, string | string[]>): string[] {
  const values: string[] = []

  for (const [key, value] of Object.entries(headers)) {
    if (Array.isArray(value)) {
      for (const item of value) {
        values.push(`${key}: ${item}`)
      }
    } else if (typeof value === 'string') {
      values.push(`${key}: ${value}`)
    }
  }

  return values
}

function isInspectableContentType(contentType: string): boolean {
  const lowered = contentType.toLowerCase()
  return lowered.startsWith('text/') || lowered.startsWith('application/json')
}

function decodeBodyPreview(body: Buffer, contentEncoding: string): string {
  const encoding = contentEncoding.toLowerCase()
  if (encoding === 'gzip') {
    return gunzipSync(body, { maxOutputLength: MAX_DECODED_INSPECTION_BYTES }).toString('utf8')
  }
  if (encoding === 'deflate') {
    return inflateSync(body, { maxOutputLength: MAX_DECODED_INSPECTION_BYTES }).toString('utf8')
  }
  return body.toString('utf8')
}

function collectJsonSemantics(input: unknown, basePath: string, out: JsonSemantic): void {
  if (Array.isArray(input)) {
    input.forEach((item, index) => collectJsonSemantics(item, `${basePath}[${index}]`, out))
    return
  }

  if (input && typeof input === 'object') {
    for (const [key, value] of Object.entries(input as Record<string, unknown>)) {
      const nextPath = basePath ? `${basePath}.${key}` : key
      out.keys.push(key)
      out.paths.push(nextPath)
      collectJsonSemantics(value, nextPath, out)
    }
    return
  }

  if (input !== undefined && input !== null) {
    const value = String(input)
    out.values.push(value)
    out.entries.push({
      key: basePath.includes('.') ? basePath.slice(basePath.lastIndexOf('.') + 1) : basePath,
      path: basePath,
      value,
    })
  }
}

function normalizeJsonPathRule(rule: string): string {
  return rule.replace(/\[\]/g, '[*]')
}

function globMatchNoCase(text: string, pattern: string): boolean {
  let textIndex = 0
  let patternIndex = 0
  let starPattern = -1
  let starText = -1

  const foldedText = text.toLowerCase()
  const foldedPattern = normalizeJsonPathRule(pattern).toLowerCase()

  while (textIndex < foldedText.length) {
    if (patternIndex < foldedPattern.length && foldedPattern[patternIndex] === '*') {
      starPattern = ++patternIndex
      starText = textIndex
      continue
    }

    if (patternIndex < foldedPattern.length && foldedPattern[patternIndex] === foldedText[textIndex]) {
      patternIndex++
      textIndex++
      continue
    }

    if (starPattern !== -1) {
      patternIndex = starPattern
      textIndex = ++starText
      continue
    }

    return false
  }

  while (patternIndex < foldedPattern.length && foldedPattern[patternIndex] === '*') {
    patternIndex++
  }

  return patternIndex === foldedPattern.length
}

function jsonPathRuleMatches(path: string, rule: string): boolean {
  if (!rule) {
    return false
  }
  return globMatchNoCase(path, rule) || containsNoCase(path, rule)
}

function parseJsonPredicateRule(rule: string): null | {
  prefixPattern: string
  groups: Array<Array<{ key: string; valuePattern: string; operator: 'eq' | 'ne' | 'gt' | 'ge' | 'lt' | 'le' }>>
  suffix: string
} {
  const leftBrace = rule.indexOf('{')
  const rightBrace = leftBrace >= 0 ? rule.indexOf('}', leftBrace + 1) : -1
  if (leftBrace < 0 || rightBrace <= leftBrace + 1) {
    return null
  }

  const predicate = rule.slice(leftBrace + 1, rightBrace)
  const prefixPattern = rule.slice(0, leftBrace)
  const suffix = rule.slice(rightBrace + 1)
  const groupParts = predicate
    .split('||')
    .map((item) => item.trim())
    .filter(Boolean)
  const groups: Array<Array<{ key: string; valuePattern: string; operator: 'eq' | 'ne' | 'gt' | 'ge' | 'lt' | 'le' }>> = []

  for (const groupPart of groupParts) {
    const parts = groupPart
      .split(/&&|,/)
      .map((item) => item.trim())
      .filter(Boolean)
    const conditions: Array<{ key: string; valuePattern: string; operator: 'eq' | 'ne' | 'gt' | 'ge' | 'lt' | 'le' }> = []

    for (const part of parts) {
      const operators: Array<{ token: string; operator: 'eq' | 'ne' | 'gt' | 'ge' | 'lt' | 'le' }> = [
        { token: '!=', operator: 'ne' },
        { token: '>=', operator: 'ge' },
        { token: '<=', operator: 'le' },
        { token: '>', operator: 'gt' },
        { token: '<', operator: 'lt' },
        { token: '=', operator: 'eq' },
      ]
      let resolvedOperator: 'eq' | 'ne' | 'gt' | 'ge' | 'lt' | 'le' | null = null
      let splitIndex = -1
      let separatorLength = 0

      for (const candidate of operators) {
        const index = part.indexOf(candidate.token)
        if (index > 0) {
          resolvedOperator = candidate.operator
          splitIndex = index
          separatorLength = candidate.token.length
          break
        }
      }

      if (!resolvedOperator) {
        return null
      }

      if (splitIndex <= 0 || splitIndex >= part.length - separatorLength) {
        return null
      }
      const key = part.slice(0, splitIndex).trim()
      const valuePattern = part.slice(splitIndex + separatorLength).trim()
      if (!key || !valuePattern) {
        return null
      }
      conditions.push({ key, valuePattern, operator: resolvedOperator })
    }

    if (conditions.length === 0) {
      return null
    }
    groups.push(conditions)
  }

  if (groups.length === 0 || !suffix) {
    return null
  }

  return {
    prefixPattern,
    groups,
    suffix,
  }
}

function endsWithNoCase(text: string, suffix: string): boolean {
  return text.toLowerCase().endsWith(suffix.toLowerCase())
}

function equalsNoCase(left: string, right: string): boolean {
  return left.toLowerCase() === right.toLowerCase()
}

function valuePatternMatches(value: string, pattern: string): boolean {
  return globMatchNoCase(value, pattern) || containsNoCase(value, pattern)
}

function parseNumericValue(value: string): number | null {
  const trimmed = value.trim()
  if (!trimmed) {
    return null
  }
  if (!/^-?\d+(\.\d+)?$/.test(trimmed)) {
    return null
  }
  const parsed = Number(trimmed)
  return Number.isFinite(parsed) ? parsed : null
}

function predicateConditionMatches(
  candidateValue: string,
  condition: { valuePattern: string; operator: 'eq' | 'ne' | 'gt' | 'ge' | 'lt' | 'le' }
): boolean {
  if (condition.operator === 'eq') {
    return valuePatternMatches(candidateValue, condition.valuePattern)
  }
  if (condition.operator === 'ne') {
    return !valuePatternMatches(candidateValue, condition.valuePattern)
  }

  const left = parseNumericValue(candidateValue)
  const right = parseNumericValue(condition.valuePattern)
  if (left === null || right === null) {
    return false
  }

  if (condition.operator === 'gt') return left > right
  if (condition.operator === 'ge') return left >= right
  if (condition.operator === 'lt') return left < right
  return left <= right
}

function jsonPredicateRuleMatches(
  semantic: JsonSemantic,
  rule: string
): boolean {
  const parsed = parseJsonPredicateRule(rule)
  if (!parsed) {
    return false
  }

  for (const entry of semantic.entries) {
    if (!endsWithNoCase(entry.path, parsed.suffix)) {
      continue
    }

    const objectPath = entry.path.slice(0, entry.path.length - parsed.suffix.length)
    if (!jsonPathRuleMatches(objectPath, parsed.prefixPattern)) {
      continue
    }

    if (parsed.groups.some((conditions) => conditions.every((condition) => {
      const siblingPath = objectPath
        ? `${objectPath}.${condition.key}`
        : condition.key
      const candidateMatched = semantic.entries.some((candidate) =>
        equalsNoCase(candidate.path, siblingPath) &&
        predicateConditionMatches(candidate.value, condition)
      )
      return candidateMatched
    }))) {
      return true
    }
  }

  return false
}

function inspectTextualBody(bodyText: string, contentType: string): JsonSemantic {
  const semantic: JsonSemantic = { keys: [], paths: [], values: [], entries: [] }

  if (contentType.toLowerCase().startsWith('application/json')) {
    try {
      collectJsonSemantics(JSON.parse(bodyText), '', semantic)
    } catch {
      // Ignore malformed JSON here.
    }
  }

  return semantic
}

function applicationChannel(processInfo: ProcessInfo): 'network' | 'im' | 'cloud_drive' {
  const processName = processInfo.processName.toLowerCase()
  const control: any = (state.policy as any).applicationControl
  if (control?.enabled !== false && (control?.imProcessNames || [])
    .some((name: string) => name.toLowerCase() === processName)) return 'im'
  if (control?.enabled !== false && (control?.cloudProcessNames || [])
    .some((name: string) => name.toLowerCase() === processName)) return 'cloud_drive'
  return 'network'
}

async function adjudicateUploadBuffer(data: Buffer, fileName: string,
  processInfo: ProcessInfo): Promise<InspectionResult> {
  const extension = extname(fileName).replace(/[^a-z0-9.]/gi, '').slice(0, 16)
  const directory = join(app.getPath('userData'), 'upload-inspection')
  mkdirSync(directory, { recursive: true })
  const temporary = join(directory, `${Date.now()}-${randomBytes(8).toString('hex')}${extension}`)
  try {
    writeFileSync(temporary, data, { flag: 'wx' })
    const channel = applicationChannel(processInfo)
    const verdict = await adjudicateFile(temporary, channel, {
      processId: processInfo.pid,
      processName: processInfo.processName,
      direction: 'outbound',
      identity: processInfo.identity,
    })
    return verdict && (verdict.action === 'block' || verdict.action === 'quarantine')
      ? { blocked: true, reason: `upload:${fileName};${verdict.reason}` }
      : { blocked: false, reason: `upload:${fileName};${verdict?.reason || 'inspection-disabled'}` }
  } catch (error: any) {
    const policy: any = state.policy
    const channel = applicationChannel(processInfo)
    const failureKey = channel === 'cloud_drive' ? 'cloudDrive' : channel
    const failure = policy.fileContentInspection?.failureModeByChannel?.[failureKey] ||
      (policy.fileContentInspection?.failureMode === 'closed' ? 'block' : 'log')
    return { blocked: failure === 'block', reason: `upload-scan-failed:${fileName};${error?.message || error}` }
  } finally {
    try { unlinkSync(temporary) } catch {}
  }
}

function headerValue(headers: http.IncomingHttpHeaders, ...names: string[]): string {
  for (const name of names) {
    const value = headers[name]
    if (Array.isArray(value)) return value[0] || ''
    if (value !== undefined) return String(value)
  }
  return ''
}

async function inspectUploadRequest(targetUrl: URL, req: GenericRequest, body: Buffer,
  processInfo: ProcessInfo): Promise<InspectionResult> {
  if (!['POST', 'PUT', 'PATCH'].includes(String(req.method || '').toUpperCase()) || body.length === 0) {
    return { blocked: false }
  }
  const contentType = String(req.headers['content-type'] || '')
  if (/^multipart\/form-data\b/i.test(contentType)) {
    const parts = parseMultipartFileParts(contentType, body)
    if (parts.length === 0 && body.indexOf(Buffer.from('filename=', 'latin1')) >= 0) {
      return { blocked: true, reason: 'multipart-file-parse-failed' }
    }
    for (const part of parts) {
      const decision = await adjudicateUploadBuffer(part.data, part.fileName, processInfo)
      if (decision.blocked) return decision
    }
    return { blocked: false, reason: parts.length ? `multipart-files:${parts.length}` : 'multipart-no-files' }
  }

  const contentRange = headerValue(req.headers, 'content-range')
  const range = /^bytes\s+(\d+)-(\d+)\/(\d+|\*)$/i.exec(contentRange)
  const uploadId = headerValue(req.headers, 'x-upload-id', 'upload-id', 'x-goog-upload-id', 'x-ms-client-request-id')
  if (!range && !uploadId) return { blocked: false }
  const disposition = headerValue(req.headers, 'content-disposition')
  const fileName = /filename="([^"]+)"/i.exec(disposition)?.[1] ||
    headerValue(req.headers, 'x-file-name', 'x-upload-file-name') || basename(targetUrl.pathname) || 'upload.bin'
  const sessionKey = `${processInfo.pid}:${targetUrl.host}:${uploadId || targetUrl.pathname}:${fileName}`
  const now = Date.now()
  for (const [key, session] of uploadSessions) if (session.expiresAt <= now) uploadSessions.delete(key)
  const session = uploadSessions.get(sessionKey) || { chunks: [], bytes: 0, expiresAt: now + UPLOAD_SESSION_TTL_MS, fileName }
  const chunkStart = range ? Number(range[1]) : session.bytes
  const existingChunk = session.chunks.find((chunk) => chunk.start === chunkStart)
  const projectedBytes = session.bytes - (existingChunk?.data.length || 0) + body.length
  if (projectedBytes > MAX_UPLOAD_SESSION_BYTES) {
    uploadSessions.delete(sessionKey)
    return { blocked: true, reason: `upload-session-limit:${fileName}` }
  }
  if (!existingChunk) session.chunks.push({ start: chunkStart, data: body })
  else {
    session.bytes -= existingChunk.data.length
    existingChunk.data = body
  }
  session.bytes += body.length
  session.expiresAt = now + UPLOAD_SESSION_TTL_MS
  uploadSessions.set(sessionKey, session)
  const complete = range ? range[3] !== '*' && Number(range[2]) + 1 >= Number(range[3]) :
    /finalize|complete/i.test(headerValue(req.headers, 'x-goog-upload-command', 'x-upload-command'))
  if (!complete) return { blocked: false, reason: `upload-chunk-associated:${session.bytes}` }
  uploadSessions.delete(sessionKey)
  const ordered = session.chunks.sort((left, right) => left.start - right.start)
  let expectedStart = 0
  for (const chunk of ordered) {
    if (chunk.start !== expectedStart) return { blocked: true, reason: `upload-chunk-gap:${fileName}` }
    expectedStart += chunk.data.length
  }
  return adjudicateUploadBuffer(Buffer.concat(ordered.map((chunk) => chunk.data), session.bytes), session.fileName, processInfo)
}

function evaluateProxyPolicy(
  targetUrl: URL,
  headers: http.IncomingHttpHeaders | Record<string, string | string[]>,
  bodyText: string,
  contentType: string,
  headerRules: string[],
  bodyRules: string[],
  jsonKeyRules: string[],
  jsonPathRules: string[],
  jsonValueRules: string[]
): InspectionResult {
  const policy = state.policy
  const headerLines = toHeaderStrings(headers)

  for (const domainRule of policy.blockedDomains || []) {
    if (domainMatches(targetUrl.hostname, domainRule)) {
      return { blocked: true, reason: `domain:${domainRule}` }
    }
  }

  for (const urlRule of policy.blockedUrls || []) {
    if (containsNoCase(targetUrl.toString(), urlRule)) {
      return { blocked: true, reason: `url:${urlRule}` }
    }
  }

  for (const headerRule of headerRules) {
    if (headerLines.some((line) => containsNoCase(line, headerRule))) {
      return { blocked: true, reason: `header:${headerRule}` }
    }
  }

  if (bodyText) {
    for (const bodyRule of bodyRules) {
      if (containsNoCase(bodyText, bodyRule)) {
        return { blocked: true, reason: `body:${bodyRule}` }
      }
    }

    const semantic = inspectTextualBody(bodyText, contentType)
    for (const keyRule of jsonKeyRules) {
      if (semantic.keys.some((value) => containsNoCase(value, keyRule))) {
        return { blocked: true, reason: `json-key:${keyRule}` }
      }
    }
    for (const pathRule of jsonPathRules) {
      if (
        semantic.paths.some((value) => jsonPathRuleMatches(value, pathRule)) ||
        jsonPredicateRuleMatches(semantic, pathRule)
      ) {
        return { blocked: true, reason: `json-path:${pathRule}` }
      }
    }
    for (const valueRule of jsonValueRules) {
      if (semantic.values.some((value) => containsNoCase(value, valueRule))) {
        return { blocked: true, reason: `json-value:${valueRule}` }
      }
    }
  }

  return { blocked: false }
}

function applyUnifiedNetworkPolicy(
  decision: InspectionResult,
  processInfo: ProcessInfo,
  direction: 'inbound' | 'outbound'
): InspectionResult {
  const matrix = evaluateUnifiedPolicy(state.policy.unifiedRules, {
    channel: 'network',
    direction,
    identity: processInfo.identity,
    processName: processInfo.processName,
  }, decision.blocked ? 'block' : 'allow')
  if (!matrix.ruleId) return decision
  return {
    blocked: matrix.action === 'block' || matrix.action === 'quarantine',
    reason: matrix.explanation,
  }
}

function requiresHttpsMitm(): boolean {
  const policy = state.policy
  return [
    policy.blockedUrls,
    policy.blockedHttpHeaders,
    policy.blockedHttpTrailers,
    policy.blockedHttpBodyPatterns,
    policy.blockedJsonKeys,
    policy.blockedJsonPaths,
    policy.blockedJsonValues,
  ].some((rules) => Array.isArray(rules) && rules.length > 0)
}

function shouldBypassHttpsInspection(host: string, processInfo: ProcessInfo): boolean {
  const config = state.policy.httpsInspection
  if (config?.compatibilityMode !== 'explicit-bypass') return false
  const domainBypass = (config.bypassDomains || []).some((rule) => domainMatches(host, rule))
  const processName = processInfo.processName.toLowerCase()
  const processBypass = (config.bypassProcessNames || []).some((name) => name.toLowerCase() === processName)
  return domainBypass || processBypass
}

function isControlPlaneAuthority(host: string, port: number): boolean {
  return matchesControlPlaneAuthority(host, port, state.policy.controlPlaneOrigins || [])
}

async function readBody(stream: AsyncIterable<any>, maxBytes: number): Promise<Buffer> {
  const chunks: Buffer[] = []
  let total = 0

  for await (const chunk of stream) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    total += buffer.length
    if (total > maxBytes) {
      throw new Error(`payload too large: ${total}`)
    }
    chunks.push(buffer)
  }

  return Buffer.concat(chunks)
}

function normalizeAddress(address: string | undefined): string {
  if (!address) return ''
  if (address.startsWith('::ffff:')) {
    return address.slice(7)
  }
  return address
}

function getAddressFamily(address: string): number {
  return address.includes(':') ? 23 : 2
}

function lookupSocketProcess(socket: net.Socket): ProcessInfo {
  const cached = (socket as any).__psProcessInfo as ProcessInfo | undefined
  if (cached) {
    return cached
  }

  const fallbackIdentity = resolveProcessIdentity(0, 'unknown')
  const fallback: ProcessInfo = {
    pid: 0,
    processName: 'unknown',
    identity: fallbackIdentity,
    mapped: false,
  }
  const addon = getAddon()
  if (!addon || !isAddonLoaded() || !addon.dlp?.kernel_comm?.lookupConnectionProcess) {
    return fallback
  }

  const remoteAddress = normalizeAddress(socket.remoteAddress)
  const localAddress = normalizeAddress(socket.localAddress)
  const remotePort = socket.remotePort || 0
  const localPort = socket.localPort || 0

  if (!remoteAddress || !localAddress || !remotePort || !localPort) {
    return fallback
  }

  const mapped = addon.dlp.kernel_comm.lookupConnectionProcess({
    localAddress: remoteAddress,
    localPort: remotePort,
    remoteAddress: localAddress,
    remotePort: localPort,
  })

  const mappedPid = Number(mapped?.pid || 0)
  if (!mappedPid) return fallback
  const result: ProcessInfo = {
    pid: mappedPid,
    processName: String(mapped?.processName || 'unknown'),
    identity: resolveProcessIdentity(
      mappedPid,
      String(mapped?.processName || 'unknown'),
    ),
    mapped: true,
  }
  ;(socket as any).__psProcessInfo = result
  return result
}

function queryTransparentOriginalDestination(socket: net.Socket, processInfo: ProcessInfo): OriginalDestination | null {
  const cached = (socket as any).__psOriginalDestination as OriginalDestination | undefined
  if (cached) {
    return cached
  }

  const addon = getAddon()
  if (!addon || !isAddonLoaded() || !addon.dlp?.kernel_comm?.queryRedirectDestination) {
    return null
  }

  const localAddress = normalizeAddress(socket.remoteAddress || '127.0.0.1')
  const localPort = socket.remotePort || 0
  if (!localAddress || !localPort || !processInfo.pid) {
    return null
  }

  const query = addon.dlp.kernel_comm.queryRedirectDestination({
    processId: processInfo.pid,
    protocol: 6,
    addressFamily: getAddressFamily(localAddress),
    localPort,
    localAddress,
  })
  if (!query?.found) {
    console.log(`[netproxy] no redirect mapping pid=${processInfo.pid} local=${localAddress}:${localPort}`)
    return null
  }

  const destination = {
    address: String(query.originalRemoteAddress || ''),
    port: Number(query.originalRemotePort || 0),
  }
  console.log(`[netproxy] redirect mapping pid=${processInfo.pid} local=${localAddress}:${localPort} -> ${destination.address}:${destination.port}`)
  ;(socket as any).__psOriginalDestination = destination
  return destination
}

function buildTargetUrl(req: GenericRequest, forcedScheme?: 'http' | 'https'): URL {
  const authority = String(
    req.headers.host ||
    (req.headers as any)[':authority'] ||
    (req.socket as any).__psTargetHost ||
    ''
  )
  const originalDestination = (req.socket as any).__psOriginalDestination as OriginalDestination | undefined

  if (forcedScheme) {
    const host = authority || (originalDestination ? `${originalDestination.address}:${originalDestination.port}` : '')
    return new URL(`${forcedScheme}://${host}${req.url || '/'}`)
  }

  if (req.url && /^https?:\/\//i.test(req.url)) {
    return new URL(req.url)
  }

  return new URL(`http://${authority || (originalDestination ? `${originalDestination.address}:${originalDestination.port}` : '')}${req.url || '/'}`)
}

function filterUpstreamHeaders(
  headers: http.IncomingHttpHeaders,
  protocol: 'http1' | 'http2'
): Record<string, string | string[]> {
  const output: Record<string, string | string[]> = {}

  for (const [key, value] of Object.entries(headers)) {
    const lowered = key.toLowerCase()
    if (
      lowered === 'proxy-connection' ||
      lowered === 'connection' ||
      lowered === 'keep-alive' ||
      lowered === 'transfer-encoding' ||
      lowered === 'upgrade'
    ) {
      continue
    }
    if (protocol === 'http2' && lowered.startsWith(':')) {
      continue
    }
    if (value !== undefined) {
      output[key] = value
    }
  }

  return output
}

function filterDownstreamHeaders(headers: Record<string, string | string[]>): Record<string, string | string[]> {
  const output: Record<string, string | string[]> = {}

  for (const [key, value] of Object.entries(headers)) {
    const lowered = key.toLowerCase()
    if (lowered.startsWith(':') || lowered === 'transfer-encoding' || lowered === 'connection') {
      continue
    }
    output[key] = value
  }

  return output
}

function respondBlocked(res: GenericResponse, reason: string): void {
  res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8' })
  res.end(`Blocked by PersonalSafer local proxy: ${reason}`)
}

function recordProxyAudit(
  type: string,
  action: string,
  url: string,
  processInfo: ProcessInfo,
  remotePort: number,
  details?: string
): void {
  const identityDetails = [
    `TARGET ${url}`,
    `RULE ${details || 'allow'}`,
    processInfo.identity.userName || processInfo.identity.userSid
      ? `USER ${processInfo.identity.userName || processInfo.identity.userSid}` : '',
    processInfo.identity.publisher ? `PUBLISHER ${processInfo.identity.publisher}` : '',
  ].filter(Boolean).join(' | ')
  recordExternalNetEvent({
    type,
    action,
    processName: processInfo.processName || 'local_proxy',
    processId: processInfo.pid,
    url,
    details: identityDetails,
    timestamp: new Date().toISOString(),
    timestampMs: Date.now(),
    remotePort,
    localPort: state.config.port,
    protocol: 6,
  })
}

function recordWebSocketAudit(
  action: string,
  url: string,
  processInfo: ProcessInfo,
  remotePort: number,
  details?: string
): void {
  recordExternalNetEvent({
    type: 'websocket_message',
    action,
    processName: processInfo.processName || 'local_proxy',
    processId: processInfo.pid,
    url,
    details: details || url,
    timestamp: new Date().toISOString(),
    timestampMs: Date.now(),
    remotePort,
    localPort: state.config.port,
    protocol: 6,
  })
}

async function proxyViaHttp1(
  targetUrl: URL,
  req: GenericRequest,
  requestBody: Buffer
): Promise<UpstreamResponse> {
  const transport = targetUrl.protocol === 'https:' ? https : http

  return new Promise<UpstreamResponse>((resolve, reject) => {
    const upstreamReq = transport.request(
      {
        protocol: targetUrl.protocol,
        hostname: targetUrl.hostname,
        port: targetUrl.port ? Number(targetUrl.port) : (targetUrl.protocol === 'https:' ? 443 : 80),
        method: req.method,
        path: `${targetUrl.pathname}${targetUrl.search}`,
        headers: {
          ...filterUpstreamHeaders(req.headers, 'http1'),
          host: targetUrl.host,
          'content-length': String(requestBody.length),
        },
        rejectUnauthorized: true,
        servername: targetUrl.hostname,
      },
      (upstreamRes) => {
        const trailers: Record<string, string | string[]> = {}
        upstreamRes.once('end', () => Object.assign(
          trailers,
          filterDownstreamHeaders(upstreamRes.trailers as Record<string, string | string[]>),
        ))
        resolve({
          statusCode: upstreamRes.statusCode || 200,
          headers: filterDownstreamHeaders(upstreamRes.headers as Record<string, string | string[]>),
          trailers,
          bodyStream: upstreamRes,
          destroy: () => upstreamRes.destroy(),
        })
      }
    )

    upstreamReq.on('error', reject)
    if (requestBody.length > 0) {
      upstreamReq.write(requestBody)
    }
    upstreamReq.end()
  })
}

async function proxyViaHttp2(
  targetUrl: URL,
  req: GenericRequest,
  requestBody: Buffer
): Promise<UpstreamResponse> {
  const origin = `${targetUrl.protocol}//${targetUrl.host}`

  return new Promise<UpstreamResponse>((resolve, reject) => {
    let session = state.http2Sessions.get(origin)
    if (!session || session.closed || session.destroyed) {
      session = http2.connect(origin, {
        rejectUnauthorized: true,
        servername: targetUrl.hostname,
      })
      state.http2Sessions.set(origin, session)
      const ownedSession = session
      session.once('close', () => {
        if (state.http2Sessions.get(origin) === ownedSession) state.http2Sessions.delete(origin)
      })
      session.on('error', () => {
        if (!ownedSession.destroyed) ownedSession.destroy()
      })
    }
    const headers: http2.OutgoingHttpHeaders = {
      ':method': req.method || 'GET',
      ':path': `${targetUrl.pathname}${targetUrl.search}`,
      ':scheme': targetUrl.protocol.replace(':', ''),
      ':authority': targetUrl.host,
      ...filterUpstreamHeaders(req.headers, 'http2'),
    }
    const trailers: Record<string, string | string[]> = {}
    let settled = false
    const failBeforeHeaders = (error: any) => {
      if (!settled) reject(error)
    }

    const stream = session.request(headers)
    stream.on('response', (headersMap) => {
      let statusCode = 200
      const normalized: Record<string, string | string[]> = {}
      for (const [key, value] of Object.entries(headersMap)) {
        if (key === ':status') {
          statusCode = Number(value || 200)
        } else if (typeof value === 'string' || Array.isArray(value)) {
          normalized[key] = value
        }
      }
      settled = true
      resolve({
        statusCode,
        headers: filterDownstreamHeaders(normalized),
        trailers,
        bodyStream: stream,
        destroy: () => stream.destroy(),
      })
    })
    stream.on('trailers', (headersMap) => {
      for (const [key, value] of Object.entries(headersMap)) {
        if (typeof value === 'string' || Array.isArray(value)) {
          trailers[key] = value
        }
      }
    })
    stream.on('error', failBeforeHeaders)
    if (requestBody.length > 0) {
      stream.write(requestBody)
    }
    stream.end()
  })
}

async function proxyUpstream(
  targetUrl: URL,
  req: GenericRequest,
  requestBody: Buffer
): Promise<UpstreamResponse> {
  if (targetUrl.protocol === 'https:') {
    try {
      return await proxyViaHttp2(targetUrl, req, requestBody)
    } catch {
      return proxyViaHttp1(targetUrl, req, requestBody)
    }
  }

  return proxyViaHttp1(targetUrl, req, requestBody)
}

function hasResponseBodyRules(): boolean {
  return [
    state.policy.blockedHttpBodyPatterns,
    state.policy.blockedJsonKeys,
    state.policy.blockedJsonPaths,
    state.policy.blockedJsonValues,
  ].some((rules) => Array.isArray(rules) && rules.length > 0)
}

async function streamDownstreamBody(res: GenericResponse, bodyStream: AsyncIterable<any>): Promise<void> {
  if (!res.write) {
    res.end(await readBody(bodyStream, MAX_CAPTURE_BYTES))
    return
  }
  for await (const chunk of bodyStream) {
    if (!res.write(chunk) && res.once) await once(res as any, 'drain')
  }
  res.end()
}

async function handleProxyRequest(
  req: GenericRequest,
  res: GenericResponse,
  forcedScheme?: 'http' | 'https'
): Promise<void> {
  let targetUrl: URL
  let requestBody: Buffer<ArrayBufferLike> = Buffer.alloc(0)
  const processInfo = lookupSocketProcess(req.socket)

  try {
    targetUrl = buildTargetUrl(req, forcedScheme)
    requestBody = await readBody(req as any, MAX_REQUEST_CAPTURE_BYTES)
    console.log(`[netproxy] request ${req.method || 'GET'} ${targetUrl.toString()} transparent=${(req.socket as any).__psTransparent ? 'yes' : 'no'}`)
  } catch (error: any) {
    const reason = error?.message || 'invalid proxy request'
    const payloadLimit = String(reason).startsWith('payload too large:')
    if (payloadLimit) {
      recordProxyAudit('http_request', 'blocked', String(req.url || 'unknown-target'), processInfo,
        Number((req.socket as any)?.remotePort) || 0, `request-limit:${reason}`)
    }
    res.writeHead(payloadLimit ? 413 : 400, { 'content-type': 'text/plain; charset=utf-8' })
    res.end(reason)
    return
  }

  const controlPlaneTarget = isControlPlaneTarget(targetUrl, state.policy.controlPlaneOrigins || [])

  const requestContentType = String(req.headers['content-type'] || '')
  const requestText =
    requestBody.length > 0 && isInspectableContentType(requestContentType)
      ? requestBody.toString('utf8')
      : ''
  let requestDecision = controlPlaneTarget ? { blocked: false, reason: 'control-plane-bypass' } :
    applyUnifiedNetworkPolicy(evaluateProxyPolicy(
    targetUrl,
    req.headers,
    requestText,
    requestContentType,
    state.policy.blockedHttpHeaders || [],
    state.policy.blockedHttpBodyPatterns || [],
    state.policy.blockedJsonKeys || [],
    state.policy.blockedJsonPaths || [],
    state.policy.blockedJsonValues || []
  ), processInfo, 'outbound')

  if (!controlPlaneTarget && !requestDecision.blocked) {
    const uploadDecision = await inspectUploadRequest(targetUrl, req, requestBody, processInfo)
    if (uploadDecision.blocked) requestDecision = uploadDecision
  }

  recordProxyAudit(
    'http_request',
    requestDecision.blocked ? 'blocked' : 'logged',
    targetUrl.toString(),
    processInfo,
    targetUrl.port ? Number(targetUrl.port) : (targetUrl.protocol === 'https:' ? 443 : 80),
    requestDecision.reason
  )

  if (requestDecision.blocked) {
    respondBlocked(res, requestDecision.reason || 'request-policy')
    return
  }

  let upstream: UpstreamResponse
  try {
    upstream = await proxyUpstream(targetUrl, req, requestBody)
  } catch (error: any) {
    res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' })
    res.end(error?.message || 'upstream request failed')
    return
  }

  const responseContentType = String(upstream.headers['content-type'] || '')
  const responseEncoding = String(upstream.headers['content-encoding'] || '')
  const headerDecision = controlPlaneTarget ? { blocked: false, reason: 'control-plane-bypass' } :
    applyUnifiedNetworkPolicy(evaluateProxyPolicy(
    targetUrl,
    upstream.headers,
    '',
    responseContentType,
    state.policy.blockedHttpHeaders || [],
    [], [], [], []
  ), processInfo, 'inbound')

  if (headerDecision.blocked) {
    upstream.destroy()
    recordProxyAudit('http_response', 'blocked', targetUrl.toString(), processInfo,
      targetUrl.port ? Number(targetUrl.port) : (targetUrl.protocol === 'https:' ? 443 : 80), headerDecision.reason)
    respondBlocked(res, headerDecision.reason || 'response-header-policy')
    return
  }

  const inspectBody = !controlPlaneTarget && hasResponseBodyRules() && isInspectableContentType(responseContentType)
  const inspectTrailers = !controlPlaneTarget && (state.policy.blockedHttpTrailers || []).length > 0
  if (!inspectBody && !inspectTrailers) {
    recordProxyAudit('http_response', 'logged', targetUrl.toString(), processInfo,
      targetUrl.port ? Number(targetUrl.port) : (targetUrl.protocol === 'https:' ? 443 : 80))
    res.writeHead(upstream.statusCode, upstream.headers)
    try { await streamDownstreamBody(res, upstream.bodyStream) }
    catch { upstream.destroy(); try { res.end() } catch {} }
    return
  }

  let responseBody: Buffer
  try {
    responseBody = await readBody(upstream.bodyStream, MAX_CAPTURE_BYTES)
  } catch {
    upstream.destroy()
    recordProxyAudit('http_response', 'blocked', targetUrl.toString(), processInfo,
      targetUrl.port ? Number(targetUrl.port) : (targetUrl.protocol === 'https:' ? 443 : 80), 'response-inspection-limit')
    respondBlocked(res, 'response-inspection-limit')
    return
  }
  let responseText = ''
  try {
    responseText = inspectBody && responseBody.length > 0
      ? decodeBodyPreview(responseBody, responseEncoding)
      : ''
  } catch {
    recordProxyAudit('http_response', 'blocked', targetUrl.toString(), processInfo,
      targetUrl.port ? Number(targetUrl.port) : (targetUrl.protocol === 'https:' ? 443 : 80), 'response-decoding-limit')
    respondBlocked(res, 'response-decoding-limit')
    return
  }
  const responseDecision = applyUnifiedNetworkPolicy(evaluateProxyPolicy(
    targetUrl,
    { ...upstream.headers, ...upstream.trailers },
    responseText,
    responseContentType,
    state.policy.blockedHttpTrailers || [],
    state.policy.blockedHttpBodyPatterns || [],
    state.policy.blockedJsonKeys || [],
    state.policy.blockedJsonPaths || [],
    state.policy.blockedJsonValues || []
  ), processInfo, 'inbound')

  recordProxyAudit(
    'http_response',
    responseDecision.blocked ? 'blocked' : 'logged',
    targetUrl.toString(),
    processInfo,
    targetUrl.port ? Number(targetUrl.port) : (targetUrl.protocol === 'https:' ? 443 : 80),
    responseDecision.reason
  )

  if (responseDecision.blocked) {
    respondBlocked(res, responseDecision.reason || 'response-policy')
    return
  }

  const downstreamHeaders = {
    ...upstream.headers,
    'content-length': String(responseBody.length),
  }
  res.writeHead(upstream.statusCode, downstreamHeaders)
  res.end(responseBody)
}

function buildUpgradeRequest(targetUrl: URL, req: http.IncomingMessage): Buffer {
  const path = `${targetUrl.pathname}${targetUrl.search}`
  const lines = [`${req.method || 'GET'} ${path} HTTP/${req.httpVersion || '1.1'}`]
  let hasHost = false

  const rawHeaders = req.rawHeaders || []
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const name = rawHeaders[i]
    const value = rawHeaders[i + 1]
    const lowered = name.toLowerCase()
    if (lowered === 'proxy-connection') continue
    if (lowered === 'host') hasHost = true
    if (lowered === 'sec-websocket-extensions') {
      const extensions = value.split(',')
        .map((item) => item.trim())
        .filter((item) => item && !/^permessage-deflate(?:\s*;|$)/i.test(item))
      if (extensions.length > 0) lines.push(`${name}: ${extensions.join(', ')}`)
      continue
    }
    lines.push(`${name}: ${value}`)
  }

  if (!hasHost) {
    lines.push(`Host: ${targetUrl.host}`)
  }

  lines.push('', '')
  return Buffer.from(lines.join('\r\n'), 'utf8')
}

function createCloseFrame(code: number, reason = ''): Buffer {
  const reasonBuffer = Buffer.from(reason, 'utf8')
  const payload = Buffer.alloc(2 + reasonBuffer.length)
  payload.writeUInt16BE(code, 0)
  reasonBuffer.copy(payload, 2)
  const frame = Buffer.alloc(2 + payload.length)
  frame[0] = 0x88
  frame[1] = payload.length
  payload.copy(frame, 2)
  return frame
}

function inspectWebSocketTextMessage(
  text: string,
  targetUrl: URL,
  processInfo: ProcessInfo,
  remotePort: number,
  direction: 'c2s' | 's2c'
): InspectionResult {
  if (isControlPlaneTarget(targetUrl, state.policy.controlPlaneOrigins || [])) {
    recordWebSocketAudit('logged', `WS ${targetUrl.toString()}`, processInfo, remotePort,
      `${direction} control-plane-bypass`)
    return { blocked: false, reason: 'control-plane-bypass' }
  }
  const contentType = text.trim().startsWith('{') || text.trim().startsWith('[')
    ? 'application/json'
    : 'text/plain'
  const result = applyUnifiedNetworkPolicy(evaluateProxyPolicy(
    targetUrl,
    {},
    text,
    contentType,
    [],
    state.policy.blockedHttpBodyPatterns || [],
    state.policy.blockedJsonKeys || [],
    state.policy.blockedJsonPaths || [],
    state.policy.blockedJsonValues || []
  ), processInfo, direction === 'c2s' ? 'outbound' : 'inbound')

  recordWebSocketAudit(
    result.blocked ? 'blocked' : 'logged',
    `WS ${targetUrl.toString()}`,
    processInfo,
    remotePort,
    `${direction} ${text.slice(0, 256)}`
  )
  return result
}

function inspectWebSocketBinaryMessage(
  content: Buffer,
  targetUrl: URL,
  processInfo: ProcessInfo,
  remotePort: number,
  direction: 'c2s' | 's2c'
): InspectionResult {
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(content)
    return inspectWebSocketTextMessage(text, targetUrl, processInfo, remotePort, direction)
  } catch {
    recordWebSocketAudit('logged', `WS ${targetUrl.toString()}`, processInfo, remotePort,
      `${direction} binary bytes=${content.length} encoding=non-utf8`)
    return { blocked: false }
  }
}

function parseWebSocketCompressionOptions(headerText: string): WebSocketCompressionOptions {
  const match = /sec-websocket-extensions:\s*([^\r\n]+)/i.exec(headerText)
  if (!match) {
    return {
      perMessageDeflate: false,
      clientNoContextTakeover: false,
      serverNoContextTakeover: false,
    }
  }

  const value = match[1].toLowerCase()
  return {
    perMessageDeflate: value.includes('permessage-deflate'),
    clientNoContextTakeover: value.includes('client_no_context_takeover'),
    serverNoContextTakeover: value.includes('server_no_context_takeover'),
  }
}

function inflatePerMessageDeflateMessage(payload: Buffer): Buffer {
  return inflateSync(Buffer.concat([payload, Buffer.from([0x00, 0x00, 0xff, 0xff])]))
}

function attachWebSocketInspector(
  source: net.Socket,
  destination: net.Socket,
  targetUrl: URL,
  processInfo: ProcessInfo,
  direction: 'c2s' | 's2c',
  remotePort: number,
  compression: WebSocketCompressionOptions,
  closeBoth: (reason: string) => void
): void {
  let pending = Buffer.alloc(0)
  let messageState: WebSocketMessageState | null = null

  source.on('data', (chunk: Buffer) => {
    pending = Buffer.concat([pending, chunk])

    while (pending.length >= 2) {
      const first = pending[0]
      const second = pending[1]
      const fin = (first & 0x80) !== 0
      const rsv1 = (first & 0x40) !== 0
      const opcode = first & 0x0f
      const masked = (second & 0x80) !== 0
      let payloadLength = second & 0x7f
      let offset = 2

      if (payloadLength === 126) {
        if (pending.length < offset + 2) return
        payloadLength = pending.readUInt16BE(offset)
        offset += 2
      } else if (payloadLength === 127) {
        if (pending.length < offset + 8) return
        const bigLength = Number(pending.readBigUInt64BE(offset))
        if (!Number.isFinite(bigLength) || bigLength > MAX_CAPTURE_BYTES) {
          closeBoth('websocket-frame-too-large')
          return
        }
        payloadLength = bigLength
        offset += 8
      }

      const maskBytes = masked ? 4 : 0
      if (pending.length < offset + maskBytes + payloadLength) return

      const rawFrame = pending.subarray(0, offset + maskBytes + payloadLength)
      pending = pending.subarray(offset + maskBytes + payloadLength)

      let mask: Buffer | null = null
      if (masked) {
        mask = rawFrame.subarray(offset, offset + 4)
        offset += 4
      }

      const payload = Buffer.from(rawFrame.subarray(offset, offset + payloadLength))
      if (mask) {
        for (let i = 0; i < payload.length; i++) {
          payload[i] ^= mask[i % 4]
        }
      }

      if (opcode === 0x8) {
        destination.write(rawFrame)
        try { destination.end() } catch {}
        try { source.end() } catch {}
        return
      }

      if (opcode === 0x9 || opcode === 0xa) {
        destination.write(rawFrame)
        continue
      }

      if (opcode === 0x1 || (opcode === 0x0 && messageState?.opcode === 0x1)) {
        if (opcode === 0x1) {
          messageState = { opcode: 0x1, compressed: rsv1, chunks: [payload], rawFrames: [Buffer.from(rawFrame)], totalBytes: payload.length }
        } else if (messageState) {
          messageState.chunks.push(payload)
          messageState.rawFrames.push(Buffer.from(rawFrame))
          messageState.totalBytes += payload.length
        }

        if (messageState && messageState.totalBytes > MAX_CAPTURE_BYTES) {
          closeBoth('websocket-message-too-large')
          return
        }

        if (fin && messageState) {
          let content: Buffer<ArrayBufferLike> = Buffer.concat(messageState.chunks)
          let inspectable = true
          if (messageState.compressed && compression.perMessageDeflate) {
            const noContextTakeover = direction === 'c2s'
              ? compression.clientNoContextTakeover
              : compression.serverNoContextTakeover
            if (noContextTakeover) {
              try {
                content = inflatePerMessageDeflateMessage(content)
              } catch {
                closeBoth('websocket-permessage-deflate')
                return
              }
            } else {
              inspectable = false
            }
          }

          const rawFrames = messageState.rawFrames
          messageState = null
          if (inspectable) {
            const text = content.toString('utf8')
            const result = inspectWebSocketTextMessage(text, targetUrl, processInfo, remotePort, direction)
            if (result.blocked) {
              closeBoth(result.reason || 'websocket-policy')
              return
            }
          }
          for (const frame of rawFrames) {
            destination.write(frame)
          }
        }
      } else if (opcode === 0x2 || (opcode === 0x0 && messageState?.opcode === 0x2)) {
        if (opcode === 0x2) {
          messageState = { opcode: 0x2, compressed: rsv1, chunks: [payload], rawFrames: [Buffer.from(rawFrame)], totalBytes: payload.length }
        } else if (messageState) {
          messageState.chunks.push(payload)
          messageState.rawFrames.push(Buffer.from(rawFrame))
          messageState.totalBytes += payload.length
        }
        if (messageState && messageState.totalBytes > MAX_CAPTURE_BYTES) {
          closeBoth('websocket-message-too-large')
          return
        }
        if (fin) {
          if (messageState) {
            let content: Buffer<ArrayBufferLike> = Buffer.concat(messageState.chunks)
            if (messageState.compressed && compression.perMessageDeflate) {
              try { content = inflatePerMessageDeflateMessage(content) }
              catch { closeBoth('websocket-permessage-deflate'); return }
            }
            const result = inspectWebSocketBinaryMessage(content, targetUrl, processInfo, remotePort, direction)
            if (result.blocked) {
              closeBoth(result.reason || 'websocket-policy')
              return
            }
            for (const frame of messageState.rawFrames) {
              destination.write(frame)
            }
          }
          messageState = null
        }
      } else {
        destination.write(rawFrame)
      }
    }
  })
}

function parseHttpResponseHeader(buffer: Buffer): { headerEnd: number; statusCode: number } | null {
  const marker = buffer.indexOf('\r\n\r\n')
  if (marker < 0) return null
  const headerText = buffer.subarray(0, marker + 4).toString('latin1')
  const firstLine = headerText.split('\r\n', 1)[0] || ''
  const match = /^HTTP\/\d+\.\d+\s+(\d+)/i.exec(firstLine)
  return {
    headerEnd: marker + 4,
    statusCode: match ? Number(match[1]) : 0,
  }
}

function handleUpgrade(
  req: http.IncomingMessage,
  clientSocket: net.Socket,
  head: Buffer,
  forcedScheme?: 'http' | 'https'
): void {
  const targetUrl = buildTargetUrl(req as GenericRequest, forcedScheme)
  const processInfo = lookupSocketProcess(clientSocket)
  console.log(`[netproxy] upgrade request ${req.method || 'GET'} ${targetUrl.toString()} scheme=${forcedScheme || 'http'} transparent=${(clientSocket as any).__psTransparent ? 'yes' : 'no'}`)
  const decision = isControlPlaneTarget(targetUrl, state.policy.controlPlaneOrigins || [])
    ? { blocked: false, reason: 'control-plane-bypass' }
    : applyUnifiedNetworkPolicy(evaluateProxyPolicy(
    targetUrl,
    req.headers,
    '',
    '',
    state.policy.blockedHttpHeaders || [],
    [],
    [],
    [],
    []
  ), processInfo, 'outbound')

  recordProxyAudit(
    'http_request',
    decision.blocked ? 'blocked' : 'logged',
    `WS ${targetUrl.toString()}`,
    processInfo,
    targetUrl.port ? Number(targetUrl.port) : (targetUrl.protocol === 'wss:' || targetUrl.protocol === 'https:' ? 443 : 80),
    decision.reason
  )

  if (decision.blocked) {
    clientSocket.write('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n')
    clientSocket.destroy()
    return
  }

  const closeBoth = (reason: string) => {
    const closeFrame = createCloseFrame(1008, reason.slice(0, 64))
    try { clientSocket.write(closeFrame) } catch {}
    try { upstream.write(closeFrame) } catch {}
    setTimeout(() => {
      try { clientSocket.destroy() } catch {}
      try { upstream.destroy() } catch {}
    }, 50)
  }

  const upstream =
    targetUrl.protocol === 'wss:' || forcedScheme === 'https'
      ? tls.connect(
          targetUrl.port ? Number(targetUrl.port) : 443,
          targetUrl.hostname,
          { rejectUnauthorized: true, servername: targetUrl.hostname },
          () => {
            console.log(`[netproxy] upstream websocket connect secure ${targetUrl.host}`)
            upstream.write(buildUpgradeRequest(targetUrl, req))
            if (head.length > 0) upstream.write(head)
          }
        )
      : net.connect(
          targetUrl.port ? Number(targetUrl.port) : 80,
          targetUrl.hostname,
          () => {
            console.log(`[netproxy] upstream websocket connect plain ${targetUrl.host}`)
            upstream.write(buildUpgradeRequest(targetUrl, req))
            if (head.length > 0) upstream.write(head)
          }
        )

  let responseBuffer = Buffer.alloc(0)
  const onHandshakeData = (chunk: Buffer) => {
    responseBuffer = Buffer.concat([responseBuffer, chunk])
    const parsed = parseHttpResponseHeader(responseBuffer)
    if (!parsed) {
      return
    }

    upstream.off('data', onHandshakeData)
    console.log(`[netproxy] websocket handshake response ${parsed.statusCode} ${targetUrl.toString()}`)
    const headerChunk = responseBuffer.subarray(0, parsed.headerEnd)
    const leftover = responseBuffer.subarray(parsed.headerEnd)
    const compression = parseWebSocketCompressionOptions(headerChunk.toString('latin1'))
    clientSocket.write(headerChunk)

    if (parsed.statusCode !== 101) {
      if (leftover.length > 0) {
        clientSocket.write(leftover)
      }
      upstream.pipe(clientSocket)
      clientSocket.pipe(upstream)
      return
    }

    attachWebSocketInspector(
      clientSocket,
      upstream,
      targetUrl,
      processInfo,
      'c2s',
      targetUrl.port ? Number(targetUrl.port) : (targetUrl.protocol === 'wss:' || targetUrl.protocol === 'https:' ? 443 : 80),
      compression,
      closeBoth
    )
    attachWebSocketInspector(
      upstream,
      clientSocket,
      targetUrl,
      processInfo,
      's2c',
      targetUrl.port ? Number(targetUrl.port) : (targetUrl.protocol === 'wss:' || targetUrl.protocol === 'https:' ? 443 : 80),
      compression,
      closeBoth
    )
    if (leftover.length > 0) {
      upstream.emit('data', leftover)
    }
  }

  upstream.on('data', onHandshakeData)
  upstream.on('error', () => clientSocket.destroy())
  clientSocket.on('error', () => upstream.destroy())
}

function enableSystemProxy(): void {
  const proxy = `${state.config.host}:${state.config.port}`
  const refreshScript = `
Add-Type -Namespace WinInet -Name NativeMethods -MemberDefinition @"
[DllImport("wininet.dll", SetLastError=true)]
public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
"@
[WinInet.NativeMethods]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null
[WinInet.NativeMethods]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null
`

  saveSystemProxyBackup()
  execFileSync('reg', [
    'add',
    'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings',
    '/v',
    'ProxyEnable',
    '/t',
    'REG_DWORD',
    '/d',
    '1',
    '/f',
  ], { stdio: 'ignore' })
  execFileSync('reg', [
    'add',
    'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings',
    '/v',
    'ProxyServer',
    '/t',
    'REG_SZ',
    '/d',
    proxy,
    '/f',
  ], { stdio: 'ignore' })
  runPowerShell(refreshScript)
}

function disableSystemProxy(): void {
  const refreshScript = `
Add-Type -Namespace WinInet -Name NativeMethods -MemberDefinition @"
[DllImport("wininet.dll", SetLastError=true)]
public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
"@
[WinInet.NativeMethods]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null
[WinInet.NativeMethods]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null
`

  restoreSystemProxyBackup()
  runPowerShell(refreshScript)
}

function createHttpsMitmServer(): tls.Server {
  ensureRootCertificate()
  return tls.createServer(
    {
      SNICallback: (servername, callback) => {
        try {
          callback(null, getSecureContext(servername || 'localhost'))
        } catch (error) {
          callback(error as Error)
        }
      },
      pfx: readFileSync(getLeafPfxPath('localhost')),
      passphrase: getCertificatePassword(),
      ALPNProtocols: ['http/1.1'],
    },
    (secureSocket) => {
      console.log(
        `[netproxy] tls secure connection servername=${String((secureSocket as any).servername || '')} remote=${normalizeAddress(secureSocket.remoteAddress)}:${secureSocket.remotePort}`
      )
      ;(state.httpsParserServer as any)?.emit('connection', secureSocket)
    }
  )
}

function syncKernelRedirectConfig(enabled: boolean): void {
  const addon = getAddon()
  if (!addon || !isAddonLoaded() || !addon.dlp?.kernel_comm?.setRedirectConfig) {
    return
  }

  addon.dlp.kernel_comm.setRedirectConfig({
    enabled,
    proxyProcessId: process.pid,
    proxyPort: state.config.port,
    addressFamily: getAddressFamily(state.config.host),
    proxyAddress: state.config.host,
  })
  console.log(`[netproxy] kernel redirect ${enabled ? 'enabled' : 'disabled'} endpoint=${state.config.host}:${state.config.port} pid=${process.pid}`)
}

function parseClientHelloSni(data: Buffer): string {
  try {
    if (data.length < 9 || data[0] !== 0x16 || data[5] !== 0x01) return ''
    let offset = 9 + 2 + 32
    if (offset >= data.length) return ''
    offset += 1 + data[offset]
    if (offset + 2 > data.length) return ''
    offset += 2 + data.readUInt16BE(offset)
    if (offset >= data.length) return ''
    offset += 1 + data[offset]
    if (offset + 2 > data.length) return ''
    const extensionsEnd = Math.min(data.length, offset + 2 + data.readUInt16BE(offset))
    offset += 2
    while (offset + 4 <= extensionsEnd) {
      const type = data.readUInt16BE(offset)
      const length = data.readUInt16BE(offset + 2)
      offset += 4
      if (offset + length > extensionsEnd) return ''
      if (type === 0 && length >= 5) {
        let nameOffset = offset + 2
        const listEnd = Math.min(offset + length, nameOffset + data.readUInt16BE(offset))
        while (nameOffset + 3 <= listEnd) {
          const nameType = data[nameOffset]
          const nameLength = data.readUInt16BE(nameOffset + 1)
          nameOffset += 3
          if (nameOffset + nameLength > listEnd) return ''
          if (nameType === 0) return data.subarray(nameOffset, nameOffset + nameLength).toString('ascii').toLowerCase()
          nameOffset += nameLength
        }
      }
      offset += length
    }
  } catch {}
  return ''
}

function dispatchIncomingSocket(socket: net.Socket): void {
  socket.once('data', (firstChunk: Buffer) => {
    const firstByte = firstChunk[0]
    const isTls = firstByte === 0x16 || firstByte === 0x80
    console.log(`[netproxy] ingress ${isTls ? 'tls' : 'http'} remote=${normalizeAddress(socket.remoteAddress)}:${socket.remotePort} local=${normalizeAddress(socket.localAddress)}:${socket.localPort} transparent=${(socket as any).__psTransparent ? 'yes' : 'no'}`)

    if (isTls) {
      const processInfo = lookupSocketProcess(socket)
      const destination = ((socket as any).__psOriginalDestination as OriginalDestination | undefined) ||
        queryTransparentOriginalDestination(socket, processInfo) || undefined
      const sni = parseClientHelloSni(firstChunk)
      if (destination && sni && shouldBypassHttpsInspection(sni, processInfo)) {
        const upstream = net.connect(destination.port, destination.address, () => {
          recordProxyAudit('network_connect', 'logged', `TLS ${sni}`, processInfo, destination.port, 'https-transparent-compatibility-bypass')
          upstream.write(firstChunk)
          socket.pipe(upstream)
          upstream.pipe(socket)
        })
        upstream.on('error', () => socket.destroy())
        return
      }
      socket.unshift(firstChunk)
      ;(state.httpsServer as any)?.emit('connection', socket)
    } else {
      socket.unshift(firstChunk)
      state.httpServer?.emit('connection', socket)
    }
  })
}

function attachProxyServers(): void {
  state.httpServer = http.createServer((req, res) => {
    void handleProxyRequest(req as unknown as GenericRequest, res as unknown as GenericResponse)
  })
  state.httpsParserServer = http.createServer((req, res) => {
    console.log(`[netproxy] https parser request ${req.method || 'GET'} ${String(req.url || '')}`)
    void handleProxyRequest(req as unknown as GenericRequest, res as unknown as GenericResponse, 'https')
  })
  state.httpsServer = createHttpsMitmServer()
  state.frontServer = net.createServer((socket) => {
    state.connections.add(socket)
    socket.once('close', () => state.connections.delete(socket))
    const processInfo = lookupSocketProcess(socket)
    const originalDestination = queryTransparentOriginalDestination(socket, processInfo)
    if (originalDestination) {
      ;(socket as any).__psTransparent = true
      ;(socket as any).__psOriginalDestination = originalDestination
      ;(socket as any).__psTargetHost = `${originalDestination.address}:${originalDestination.port}`
    }
    dispatchIncomingSocket(socket)
  })

  state.httpServer.on('upgrade', (req, socket, head) => {
    handleUpgrade(req, socket as net.Socket, head, 'http')
  })

  state.httpsParserServer.on('upgrade', (req, socket, head) => {
    handleUpgrade(req, socket as net.Socket, head, 'https')
  })

  state.httpServer.on('connect', (req, clientSocket, head) => {
    const authority = String(req.url || '')
    const [host, portText] = authority.split(':')
    const port = Number(portText || 443)
    const processInfo = lookupSocketProcess(clientSocket as net.Socket)
    const controlPlaneBypass = isControlPlaneAuthority(host, port)

    const blockedDomain = controlPlaneBypass ? undefined : (state.policy.blockedDomains || [])
      .find((rule) => domainMatches(host, rule))
    const connectDecision = controlPlaneBypass
      ? { blocked: false, reason: 'control-plane-bypass' }
      : applyUnifiedNetworkPolicy({
        blocked: !!blockedDomain,
        reason: blockedDomain ? `domain:${blockedDomain}` : undefined,
      }, processInfo, 'outbound')
    if (connectDecision.blocked) {
      recordProxyAudit('network_connect', 'blocked', `domain:${host}`, processInfo, port, connectDecision.reason)
      clientSocket.end(
        'HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'
      )
      return
    }

    const compatibilityBypass = controlPlaneBypass || shouldBypassHttpsInspection(host, processInfo)
    const shouldMitmPort = !compatibilityBypass && requiresHttpsMitm() && (
      port === 443 ||
      port === 18443 ||
      (host === '127.0.0.1' && port >= 1024)
    )

    if (!state.config.mitmEnabled || !shouldMitmPort) {
      const upstream = net.connect(port, host, () => {
        recordProxyAudit('network_connect', 'logged', `CONNECT ${authority}`, processInfo, port,
          compatibilityBypass ? 'https-compatibility-bypass' : 'tunnel-no-inspection-rules')
        clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
        if (head.length > 0) upstream.write(head)
        upstream.pipe(clientSocket)
        clientSocket.pipe(upstream)
      })
      upstream.on('error', () => clientSocket.destroy())
      return
    }

    try {
      const secureContext = getSecureContext(host || 'localhost')
      ;(clientSocket as any).__psTargetHost = authority
      ;(clientSocket as any).__psProcessInfo = processInfo
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n')

      const secureSocket = new tls.TLSSocket(clientSocket, {
        isServer: true,
        secureContext,
      })
      ;(secureSocket as any).__psTargetHost = authority
      ;(secureSocket as any).__psProcessInfo = processInfo
      secureSocket.on('error', () => secureSocket.destroy())
      if (head.length > 0) {
        secureSocket.unshift(head)
      }

      console.log(`[netproxy] explicit CONNECT MITM host=${authority}`)
      recordProxyAudit('network_connect', 'logged', `MITM ${authority}`, processInfo, port)
      ;(state.httpsParserServer as any)?.emit('connection', secureSocket)
    } catch {
      clientSocket.destroy()
    }
  })
}

export function updateLocalProxyPolicy(policy: DlpPolicyLike): void {
  const previousFingerprint = JSON.stringify({
    blockedDomains: state.policy.blockedDomains || [],
    blockedUrls: state.policy.blockedUrls || [],
    blockedHttpHeaders: state.policy.blockedHttpHeaders || [],
    blockedHttpTrailers: state.policy.blockedHttpTrailers || [],
    blockedHttpBodyPatterns: state.policy.blockedHttpBodyPatterns || [],
    blockedJsonKeys: state.policy.blockedJsonKeys || [],
    blockedJsonPaths: state.policy.blockedJsonPaths || [],
    blockedJsonValues: state.policy.blockedJsonValues || [],
    unifiedRules: state.policy.unifiedRules || [],
    httpsInspection: state.policy.httpsInspection || {},
    controlPlaneOrigins: state.policy.controlPlaneOrigins || [],
  })
  const nextFingerprint = JSON.stringify({
    blockedDomains: policy.blockedDomains || [],
    blockedUrls: policy.blockedUrls || [],
    blockedHttpHeaders: policy.blockedHttpHeaders || [],
    blockedHttpTrailers: policy.blockedHttpTrailers || [],
    blockedHttpBodyPatterns: policy.blockedHttpBodyPatterns || [],
    blockedJsonKeys: policy.blockedJsonKeys || [],
    blockedJsonPaths: policy.blockedJsonPaths || [],
    blockedJsonValues: policy.blockedJsonValues || [],
    unifiedRules: policy.unifiedRules || [],
    httpsInspection: policy.httpsInspection || {},
    controlPlaneOrigins: policy.controlPlaneOrigins || [],
  })
  state.policy = { ...policy }
  if (state.running && previousFingerprint !== nextFingerprint) {
    for (const socket of state.connections) socket.destroy()
    state.connections.clear()
    for (const session of state.http2Sessions.values()) {
      try { session.destroy() } catch {}
    }
    state.http2Sessions.clear()
    console.log('[netproxy] active connections reset after policy update')
  }
}

export function getLocalProxyStatus(): Record<string, unknown> {
  return {
    running: state.running,
    config: { ...state.config },
    rootCertificatePath: getRootCerPath(),
  }
}

export function getProxyCertificateStatus(): Record<string, unknown> {
  try {
    const store = queryRootCertificateStatus()
    let lifecycle: any = null
    try { lifecycle = JSON.parse(readFileSync(certificateLifecyclePath(), 'utf8')) } catch {}
    return {
      available: true,
      ...store,
      subject: ROOT_CA_SUBJECT,
      rootCertificatePath: getRootCerPath(),
      lifecyclePath: certificateLifecyclePath(),
      lifecycle,
      rotationDue: !!store.notAfter && Date.parse(store.notAfter) <= Date.now() + 90 * 86400_000,
      privateKeyExportable: false,
      firefoxEnterpriseRoots: queryFirefoxEnterpriseRoots().value === 1,
    }
  } catch (error: any) {
    return { available: false, error: error?.message || String(error) }
  }
}

function resetCertificateRuntime(): void {
  certificatePassword = null
  rootCertificateCheckedAt = 0
  certificateDirectorySecured = false
  state.leafCache.clear()
  state.certDir = ''
}

function removeCertificateDirectory(): void {
  const directory = state.certDir || join(app.getPath('userData'), 'mitm-v2')
  const expected = join(app.getPath('userData'), 'mitm-v2')
  if (directory.toLowerCase() !== expected.toLowerCase()) {
    throw new Error(`MITM_CERTIFICATE_DIRECTORY_INVALID:${directory}`)
  }
  if (existsSync(directory)) rmSync(directory, { recursive: true, force: true })
  resetCertificateRuntime()
}

export async function rotateProxyCertificateAuthority(): Promise<Record<string, unknown>> {
  const wasRunning = state.running
  const previousConfig = { ...state.config }
  const previousStatus = getProxyCertificateStatus() as CertificateStoreStatus
  try {
    if (wasRunning) await stopLocalProxy()
    try {
      const lifecycle = JSON.parse(readFileSync(certificateLifecyclePath(), 'utf8'))
      firefoxEnterpriseRootsPrevious = lifecycle?.firefoxEnterpriseRootsPrevious || firefoxEnterpriseRootsPrevious
    } catch {}
    removeRootCertificateFromStores()
    removeCertificateDirectory()
    ensureRootCertificate()
    ensureLeafCertificate('localhost')
    const result = getProxyCertificateStatus()
    writeCertificateLifecycle('rotate', result as CertificateStoreStatus,
      previousStatus.thumbprint ? [previousStatus.thumbprint] : [])
    return result
  } finally {
    if (wasRunning && !state.running) await startLocalProxy(previousConfig)
  }
}

export async function repairProxyCertificateAuthority(): Promise<Record<string, unknown>> {
  rootCertificateCheckedAt = 0
  ensureRootCertificate()
  ensureLeafCertificate('localhost')
  const result = getProxyCertificateStatus()
  writeCertificateLifecycle('repair', result as CertificateStoreStatus)
  return result
}

export async function uninstallProxyCertificateAuthority(): Promise<Record<string, unknown>> {
  if (state.running) await stopLocalProxy()
  let lifecycle: any = null
  try { lifecycle = JSON.parse(readFileSync(certificateLifecyclePath(), 'utf8')) } catch {}
  removeRootCertificateFromStores()
  restoreFirefoxEnterpriseRoots(lifecycle?.firefoxEnterpriseRootsPrevious || firefoxEnterpriseRootsPrevious)
  removeCertificateDirectory()
  return { success: true, installed: false, subject: ROOT_CA_SUBJECT }
}

export async function startLocalProxy(config?: LocalProxyConfig): Promise<Record<string, unknown>> {
  if (state.running) {
    if (config?.installSystemProxy === true && !state.config.installSystemProxy) {
      state.config.installSystemProxy = true
      enableSystemProxy()
    }
    return getLocalProxyStatus()
  }

  state.config = {
    ...state.config,
    ...config,
    host: config?.host || state.config.host,
    port: config?.port || state.config.port,
    mitmEnabled: config?.mitmEnabled ?? state.config.mitmEnabled,
    installSystemProxy: config?.installSystemProxy ?? state.config.installSystemProxy,
    enabled: true,
  }

  ensureRootCertificate()
  ensureLeafCertificate('localhost')
  attachProxyServers()

  await new Promise<void>((resolve, reject) => {
    state.frontServer?.once('error', reject)
    state.frontServer?.listen(state.config.port, state.config.host, () => resolve())
  })

  state.running = true
  syncKernelRedirectConfig(true)
  if (state.config.installSystemProxy) {
    enableSystemProxy()
  }

  recordExternalNetEvent({
    type: 'network_connect',
    action: 'logged',
    processName: 'local_proxy',
    processId: process.pid,
    url: `proxy://${state.config.host}:${state.config.port}`,
    timestamp: new Date().toISOString(),
    timestampMs: Date.now(),
    remotePort: state.config.port,
    localPort: state.config.port,
    protocol: 6,
  })

  return getLocalProxyStatus()
}

export async function stopLocalProxy(): Promise<Record<string, unknown>> {
  if (!state.running) {
    return getLocalProxyStatus()
  }

  if (state.config.installSystemProxy) {
    disableSystemProxy()
  }
  syncKernelRedirectConfig(false)

  for (const socket of state.connections) {
    socket.destroy()
  }
  state.connections.clear()
  for (const session of state.http2Sessions.values()) {
    try { session.close() } catch {}
  }
  state.http2Sessions.clear()

  await Promise.all([
    new Promise<void>((resolve) => state.frontServer?.close(() => resolve()) ?? resolve()),
    new Promise<void>((resolve) => state.httpServer?.close(() => resolve()) ?? resolve()),
    new Promise<void>((resolve) => state.httpsParserServer?.close(() => resolve()) ?? resolve()),
    new Promise<void>((resolve) => state.httpsServer?.close(() => resolve()) ?? resolve()),
  ])

  state.frontServer = null
  state.httpServer = null
  state.httpsParserServer = null
  state.httpsServer = null
  state.running = false
  state.leafCache.clear()

  recordExternalNetEvent({
    type: 'network_disconnect',
    action: 'logged',
    processName: 'local_proxy',
    processId: process.pid,
    url: `proxy://${state.config.host}:${state.config.port}`,
    timestamp: new Date().toISOString(),
    timestampMs: Date.now(),
    remotePort: state.config.port,
    localPort: state.config.port,
    protocol: 6,
  })

  return getLocalProxyStatus()
}
