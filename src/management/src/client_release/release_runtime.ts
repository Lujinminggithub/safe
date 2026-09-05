import { access, lstat } from 'node:fs/promises'
import { constants } from 'node:fs'
import { spawnAuthenticodeRunner, type AuthenticodeRunner } from './authenticode_verifier.ts'

export async function verifyOsslsigncodeRuntime(path: string, allowedVersion: string,
    runner: AuthenticodeRunner = (executable, args) => spawnAuthenticodeRunner(executable, args,
      { timeoutMs: 10_000, killGraceMs: 1_000 })): Promise<void> {
  const metadata = await lstat(path).catch(() => undefined)
  if (!metadata?.isFile() || metadata.isSymbolicLink()) throw new Error('OSSLSIGNCODE_RUNTIME_INVALID')
  await access(path, constants.X_OK).catch(() => { throw new Error('OSSLSIGNCODE_RUNTIME_INVALID') })
  const result = await runner(path, ['--version']).catch(() => { throw new Error('OSSLSIGNCODE_RUNTIME_INVALID') })
  if (result.timedOut) throw new Error('CONFIG_OSSLSIGNCODE_TIMEOUT')
  if (result.overflow || result.code !== 0 || result.signal !== null) throw new Error('OSSLSIGNCODE_RUNTIME_INVALID')
  const output = `${result.stdout}\n${result.stderr}`
  if (!new RegExp(`(?:^|\\s)${allowedVersion.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')}(?:\\s|$)`, 'u').test(output)) {
    throw new Error('OSSLSIGNCODE_VERSION_UNSUPPORTED')
  }
}
