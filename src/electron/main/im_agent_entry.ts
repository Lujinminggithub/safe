export { createImTextAgentRuntime, parseImAgentBootstrap } from './im_text/bootstrap'
export type { ImTextAgentRuntime } from './im_text/bootstrap'
import { parseImAgentBootstrap } from './im_text/bootstrap'
import { createImTextAgentRuntime, type ImTextAgentRuntime } from './im_text/bootstrap'
import { readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { getAddon } from './modules/native_loader'
import { requestImSessionBroker } from './modules/broker_client'
import { WindowsPollingTargetDiscovery } from './im_text/platform/windows/target_discovery'

interface SessionFile { schemaVersion: 1; sessionId: number; userSid: string; token: string; entryPath: string }

function readSessionFile(path: string): SessionFile {
  let value: unknown
  try { value = JSON.parse(readFileSync(path, 'utf8')) } finally { rmSync(path, { force: true }) }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('IM_SESSION_FILE_INVALID')
  const source = value as Record<string, unknown>
  if (Object.keys(source).sort().join(',') !== 'entryPath,schemaVersion,sessionId,token,userSid' ||
      source.schemaVersion !== 1 || !Number.isSafeInteger(source.sessionId) || Number(source.sessionId) < 1 ||
      typeof source.userSid !== 'string' || !/^S-[0-9-]{3,184}$/u.test(source.userSid) ||
      typeof source.token !== 'string' || !/^[a-f0-9]{64}$/u.test(source.token) ||
      typeof source.entryPath !== 'string' || source.entryPath.length < 1 || source.entryPath.length > 1024) {
    throw new Error('IM_SESSION_FILE_INVALID')
  }
  return structuredClone(source) as unknown as SessionFile
}

export async function startImSessionAgentFromFile(path: string): Promise<ImTextAgentRuntime> {
  const sessionFile = readSessionFile(path)
  const token = Buffer.from(sessionFile.token, 'hex')
  const session = { token, sessionId: sessionFile.sessionId, userSid: sessionFile.userSid }
  const addon = getAddon()
  if (!addon?.im_text?.uia?.enumerateCandidates || !addon.dlp?.identity_resolver?.resolveProcess) {
    token.fill(0); throw new Error('IM_PLATFORM_CAPABILITY_MISSING')
  }
  const projection = await requestImSessionBroker('im.text.policy', { knownGeneration: 0 }, session)
  const discoveryProfiles = projection.profiles.map((profile: any) => ({ adapterId: profile.adapterId,
    processNames: profile.process.names, publishers: profile.process.publishers,
    architectures: profile.process.architectures.filter((item: string) => item === 'x86' || item === 'x64'),
    topLevelClasses: [], titlePatterns: [] }))
  const discovery = new WindowsPollingTargetDiscovery({
    enumerateCandidates: () => addon.im_text!.uia.enumerateCandidates(),
    resolveProcess: processId => addon.dlp.identity_resolver!.resolveProcess(processId), profiles: discoveryProfiles,
    schedule: callback => { const timer = setInterval(callback, 1000); return () => clearInterval(timer) },
  })
  const runtime = createImTextAgentRuntime({ schemaVersion: 1, sessionId: session.sessionId,
    userSid: session.userSid, brokerPipe: '\\\\.\\pipe\\PersonalSafer\\Control',
    cacheMappingName: 'Local\\PersonalSafer-ImSession', cacheNonce: '0'.repeat(32),
    policyGeneration: projection.policyGeneration }, {
    policy: projection.policy, profiles: projection.profiles, debounceMs: 100, maxTargets: 32,
  }, { runtimePlatform: process.platform, native: addon.im_text, discovery,
    hookDlls: { x86: join(process.resourcesPath, 'im-hook', 'x86', 'PersonalSaferImHook.dll'),
      x64: join(process.resourcesPath, 'im-hook', 'x64', 'PersonalSaferImHook.dll') },
    monotonicMs: () => Math.floor(process.uptime() * 1000), nowIso: () => new Date().toISOString(),
    schedule: (callback, delayMs) => { const timer = setTimeout(callback, delayMs); return () => clearTimeout(timer) },
    logger: { info: (code, fields) => console.log(`[IM] ${code}`, fields || ''),
      error: (code, fields) => console.error(`[IM] ${code}`, fields || '') },
    audit: event => requestImSessionBroker('im.text.audit', { schemaVersion: 1, ...event }, session) })
  await runtime.start()
  const healthTimer = setInterval(() => { void requestImSessionBroker('im.text.health', {
    adapters: runtime.status(),
  }, session).catch(error => console.error('[IM] health update failed', error)) }, 5000)
  const policyTimer = setInterval(() => { void requestImSessionBroker('im.text.policy', {
    knownGeneration: runtime.status()[0]?.policyGeneration || projection.policyGeneration,
  }, session).then((next) => {
    if (Number(next?.policyGeneration) > projection.policyGeneration) {
      projection.policyGeneration = next.policyGeneration
      runtime.updatePolicy({ policy: next.policy, policyGeneration: next.policyGeneration })
    }
  }).catch(error => console.error('[IM] policy refresh failed', error)) }, 30_000)
  const stop = runtime.stop.bind(runtime)
  runtime.stop = async () => { clearInterval(healthTimer); clearInterval(policyTimer); await stop(); token.fill(0) }
  return runtime
}

const argument = process.argv.find(item => item.startsWith('--im-session-agent='))
if (argument) {
  parseImAgentBootstrap(argument)
  process.title = 'PersonalSafer IM Session Agent'
}
