import { createPrivateKey, randomBytes, type KeyObject } from 'node:crypto'
import { execFile } from 'node:child_process'
import { chmod, link, open, readFile, stat, unlink } from 'node:fs/promises'
import { promisify } from 'node:util'
import { basename, dirname, extname, join, win32 } from 'node:path'
import { stdin, stderr } from 'node:process'
import { pathToFileURL } from 'node:url'
import { MAX_OFFLINE_RECOVERY_TTL_MS } from '../src/uninstall/offline_recovery.ts'
import { createOfflineRecoveryToken } from './offline_recovery_signer.ts'

interface CliArguments {
  tenantId: string; deviceId: string; installationId: string; reason: string
  keyId: string; keyFile: string; output: string; ttlHours: number
}

export function parseOfflineRecoveryCliArguments(argv: string[]): CliArguments {
  if (argv.some((value) => value === '--passphrase' || value.startsWith('--passphrase='))) {
    throw new Error('OFFLINE_RECOVERY_SECRET_ARGUMENT_FORBIDDEN')
  }
  const values = new Map<string, string>()
  const allowed = new Set(['--tenant-id', '--device-id', '--installation-id', '--reason', '--key-id', '--key-file', '--output', '--ttl-hours'])
  for (let index = 0; index < argv.length; index += 2) {
    const name = argv[index]
    const value = argv[index + 1]
    if (!name || !allowed.has(name) || !value || value.startsWith('--') || values.has(name)) {
      throw new Error('OFFLINE_RECOVERY_ARGUMENTS_INVALID')
    }
    values.set(name, value)
  }
  const required = ['--tenant-id', '--device-id', '--installation-id', '--reason', '--key-id', '--key-file', '--output']
  if (required.some((name) => !values.has(name))) throw new Error('OFFLINE_RECOVERY_ARGUMENTS_INVALID')
  const ttlHours = Number(values.get('--ttl-hours') ?? '24')
  const output = values.get('--output')!
  if (!Number.isFinite(ttlHours) || ttlHours <= 0 || ttlHours > 24 || extname(output).toLowerCase() !== '.psua') {
    throw new Error('OFFLINE_RECOVERY_ARGUMENTS_INVALID')
  }
  return {
    tenantId: values.get('--tenant-id')!, deviceId: values.get('--device-id')!,
    installationId: values.get('--installation-id')!, reason: values.get('--reason')!,
    keyId: values.get('--key-id')!, keyFile: values.get('--key-file')!, output, ttlHours,
  }
}

export function requireSecureTerminal(terminal: { inputIsTTY: boolean; outputIsTTY: boolean }): void {
  if (!terminal.inputIsTTY || !terminal.outputIsTTY) throw new Error('OFFLINE_RECOVERY_TTY_REQUIRED')
}

export function loadEncryptedOfflinePrivateKey(pem: string, passphrase: Buffer): KeyObject {
  try {
    if (!/^-----BEGIN ENCRYPTED PRIVATE KEY-----$/mu.test(pem)) throw new Error('OFFLINE_RECOVERY_KEY_NOT_ENCRYPTED')
    const key = createPrivateKey({ key: pem, format: 'pem', passphrase })
    if (key.asymmetricKeyType !== 'ed25519') throw new Error('OFFLINE_RECOVERY_KEY_INVALID')
    return key
  } catch (error) {
    if (error instanceof Error && error.message.startsWith('OFFLINE_RECOVERY_')) throw error
    throw new Error('OFFLINE_RECOVERY_KEY_DECRYPT_FAILED')
  } finally { passphrase.fill(0) }
}

export async function loadEncryptedOfflinePrivateKeyFile(path: string, passphrase: Buffer): Promise<KeyObject> {
  try { return loadEncryptedOfflinePrivateKey(await readFile(path, 'utf8'), passphrase) }
  finally { passphrase.fill(0) }
}

export interface PrivateFileOptions {
  platform?: NodeJS.Platform
  arch?: NodeJS.Architecture
  systemRoot?: string | undefined
  execute?: (file: string, args: string[]) => Promise<{ stdout: string }>
}

const executeFile = promisify(execFile)

export function resolveWindowsSystemExecutables(systemRoot: string | undefined,
    arch: NodeJS.Architecture = process.arch): { whoami: string; icacls: string } {
  if (arch !== 'x64') throw new Error('OFFLINE_RECOVERY_WINDOWS_ARCH_UNSUPPORTED')
  if (typeof systemRoot !== 'string' || !/^[A-Za-z]:\\/u.test(systemRoot) ||
      systemRoot.includes('/') || /[\0"<>|?*]/u.test(systemRoot) || systemRoot.slice(2).includes(':')) {
    throw new Error('OFFLINE_RECOVERY_WINDOWS_SYSTEM_ROOT_INVALID')
  }
  const withoutTrailingSlash = systemRoot.replace(/\\+$/u, '')
  const components = withoutTrailingSlash.slice(3).split('\\')
  if (!withoutTrailingSlash || components.some((component) => !component || component === '.' || component === '..') ||
      win32.normalize(withoutTrailingSlash) !== withoutTrailingSlash || !win32.isAbsolute(withoutTrailingSlash)) {
    throw new Error('OFFLINE_RECOVERY_WINDOWS_SYSTEM_ROOT_INVALID')
  }
  return {
    whoami: win32.join(withoutTrailingSlash, 'System32', 'whoami.exe'),
    icacls: win32.join(withoutTrailingSlash, 'System32', 'icacls.exe'),
  }
}

async function applyPrivatePermissions(path: string, options: PrivateFileOptions): Promise<void> {
  if ((options.platform ?? process.platform) === 'win32') {
    const configuredRoot = Object.prototype.hasOwnProperty.call(options, 'systemRoot')
      ? options.systemRoot : process.env.SystemRoot
    const tools = resolveWindowsSystemExecutables(configuredRoot, options.arch ?? process.arch)
    const execute = options.execute ?? (async (file, args) => {
      const result = await executeFile(file, args, { windowsHide: true, encoding: 'utf8' })
      return { stdout: result.stdout }
    })
    const identity = await execute(tools.whoami, ['/user', '/fo', 'csv', '/nh'])
    const sid = /,"(S-\d+(?:-\d+)+)"\s*$/u.exec(identity.stdout.trim())?.[1]
    if (!sid) throw new Error('OFFLINE_RECOVERY_WINDOWS_SID_INVALID')
    await execute(tools.icacls, [path, '/inheritance:r', '/grant:r',
      `*${sid}:(F)`, '*S-1-5-18:(F)', '*S-1-5-32-544:(F)'])
    return
  }
  await chmod(path, 0o600)
  if (((await stat(path)).mode & 0o777) !== 0o600) throw new Error('OFFLINE_RECOVERY_OUTPUT_MODE_INVALID')
}

export async function writePrivateFileAtomic(output: string, contents: string,
    options: PrivateFileOptions = {}): Promise<void> {
  const temporary = join(dirname(output), `.${basename(output)}.${randomBytes(12).toString('hex')}.tmp`)
  let handle
  try {
    handle = await open(temporary, 'wx', 0o600)
    await handle.writeFile(contents, 'utf8')
    await handle.sync()
    await handle.close()
    handle = undefined
    await applyPrivatePermissions(temporary, options)
    try { await link(temporary, output) } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'EEXIST') throw new Error('OFFLINE_RECOVERY_OUTPUT_EXISTS')
      throw error
    }
  } finally {
    await handle?.close().catch(() => undefined)
    await unlink(temporary).catch(() => undefined)
  }
}

export function editPassphraseBytes(bytes: number[], chunk: Buffer): { done: boolean; cancelled: boolean } {
  for (const byte of chunk) {
    if (byte === 3) return { done: false, cancelled: true }
    if (byte === 13 || byte === 10) return { done: true, cancelled: false }
    if (byte === 8 || byte === 127) {
      if (bytes.length > 0) {
        let start = bytes.length - 1
        while (start > 0 && ((bytes[start]! & 0xc0) === 0x80)) start -= 1
        bytes.splice(start)
      }
      continue
    }
    if (byte < 32) continue
    if (bytes.length >= 1024) throw new Error('OFFLINE_RECOVERY_PASSPHRASE_TOO_LARGE')
    bytes.push(byte)
  }
  return { done: false, cancelled: false }
}

async function readPassphraseFromTerminal(): Promise<Buffer> {
  requireSecureTerminal({ inputIsTTY: Boolean(stdin.isTTY), outputIsTTY: Boolean(stderr.isTTY) })
  stderr.write('Offline key passphrase: ')
  stdin.setRawMode(true)
  stdin.resume()
  const bytes: number[] = []
  try {
    for await (const chunk of stdin) {
      const result = editPassphraseBytes(bytes, chunk as Buffer)
      if (result.cancelled) throw new Error('OFFLINE_RECOVERY_CANCELLED')
      if (result.done) return Buffer.from(bytes)
    }
    throw new Error('OFFLINE_RECOVERY_TTY_CLOSED')
  } finally {
    stdin.setRawMode(false)
    stdin.pause()
    stderr.write('\n')
    bytes.fill(0)
  }
}

async function main(): Promise<void> {
  const args = parseOfflineRecoveryCliArguments(process.argv.slice(2))
  const key = await loadEncryptedOfflinePrivateKeyFile(args.keyFile, await readPassphraseFromTerminal())
  const issuedAt = new Date()
  const expiresAt = new Date(issuedAt.getTime() + Math.round(args.ttlHours * 60 * 60_000))
  if (expiresAt.getTime() - issuedAt.getTime() > MAX_OFFLINE_RECOVERY_TTL_MS) throw new Error('OFFLINE_RECOVERY_TTL_INVALID')
  const token = createOfflineRecoveryToken({
    tenantId: args.tenantId, deviceId: args.deviceId, installationId: args.installationId,
    reason: args.reason, keyId: args.keyId, privateKey: key,
    issuedAt: issuedAt.toISOString(), expiresAt: expiresAt.toISOString(),
    nonce: randomBytes(32).toString('base64url'),
  })
  await writePrivateFileAtomic(args.output, token)
  stderr.write(`Created ${args.output}\n`)
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  main().catch((error: unknown) => {
    stderr.write(`${error instanceof Error ? error.message : 'OFFLINE_RECOVERY_FAILED'}\n`)
    process.exitCode = 1
  })
}
