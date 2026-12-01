interface ImAgentBootstrap {
  schemaVersion: 1
  sessionId: number
  userSid: string
  brokerPipe: string
  cacheMappingName: string
  cacheNonce: string
  policyGeneration: number
}

function exact(value: Record<string, unknown>, fields: string[]): boolean {
  const actual = Object.keys(value).sort()
  const expected = [...fields].sort()
  return actual.length === expected.length && actual.every((field, index) => field === expected[index])
}

export function parseImAgentBootstrap(argument: string): ImAgentBootstrap {
  if (!argument.startsWith('--im-session-agent=')) throw new Error('IM_AGENT_BOOTSTRAP_INVALID')
  let value: unknown
  try {
    value = JSON.parse(Buffer.from(argument.slice(19), 'base64url').toString('utf8'))
  } catch {
    throw new Error('IM_AGENT_BOOTSTRAP_INVALID')
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('IM_AGENT_BOOTSTRAP_INVALID')
  const source = value as Record<string, unknown>
  if (!exact(source, ['schemaVersion', 'sessionId', 'userSid', 'brokerPipe', 'cacheMappingName', 'cacheNonce', 'policyGeneration']) ||
      source.schemaVersion !== 1 || !Number.isSafeInteger(source.sessionId) || Number(source.sessionId) < 1 ||
      !Number.isSafeInteger(source.policyGeneration) || Number(source.policyGeneration) < 1 ||
      typeof source.userSid !== 'string' || !/^S-[0-9-]{3,184}$/u.test(source.userSid) ||
      typeof source.brokerPipe !== 'string' || !/^\\\\\.\\pipe\\[A-Za-z0-9._-]{1,128}$/u.test(source.brokerPipe) ||
      typeof source.cacheMappingName !== 'string' || !/^Local\\[A-Za-z0-9._\\-]{1,240}$/u.test(source.cacheMappingName) ||
      typeof source.cacheNonce !== 'string' || !/^[a-f0-9]{32}$/u.test(source.cacheNonce)) {
    throw new Error('IM_AGENT_BOOTSTRAP_INVALID')
  }
  return structuredClone(source) as unknown as ImAgentBootstrap
}

const argument = process.argv.find(item => item.startsWith('--im-session-agent='))
if (argument) {
  parseImAgentBootstrap(argument)
  process.title = 'PersonalSafer IM Session Agent'
}
