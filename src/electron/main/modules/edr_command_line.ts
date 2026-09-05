export interface EdrScriptCommandInspection {
  tokens: string[]
  executionSignals: string[]
  effectSignals: string[]
  suspicious: boolean
}

const MAX_COMMAND_LINE = 16 * 1024
const MAX_TOKENS = 256

export function tokenizeWindowsCommandLine(value: string): string[] {
  const input = String(value || '').slice(0, MAX_COMMAND_LINE)
  const tokens: string[] = []
  let index = 0
  while (index < input.length && tokens.length < MAX_TOKENS) {
    while (index < input.length && /\s/.test(input[index])) index++
    if (index >= input.length) break
    let token = ''
    let quoted = false
    while (index < input.length) {
      if (!quoted && /\s/.test(input[index])) break
      let slashes = 0
      while (input[index] === '\\') {
        slashes++
        index++
      }
      if (input[index] === '"') {
        token += '\\'.repeat(Math.floor(slashes / 2))
        if (slashes % 2 === 1) token += '"'
        else quoted = !quoted
        index++
        continue
      }
      token += '\\'.repeat(slashes)
      if (index < input.length) token += input[index++]
    }
    if (token) tokens.push(token)
    while (index < input.length && /\s/.test(input[index])) index++
  }
  return tokens
}

export function inspectScriptCommandLine(value: string): EdrScriptCommandInspection {
  const tokens = tokenizeWindowsCommandLine(value)
  const normalized = tokens.map((token) => token.toLowerCase())
  const joined = normalized.join(' ')
  const executionSignals = new Set<string>()
  const effectSignals = new Set<string>()
  if (normalized.some((token) => ['-enc', '-encodedcommand', '/enc', '/encodedcommand'].includes(token)) ||
      joined.includes('frombase64string')) executionSignals.add('encoded')
  if (joined.includes('-windowstyle hidden') || normalized.some((token, index) =>
    ['-w', '-windowstyle'].includes(token) && normalized[index + 1] === 'hidden')) executionSignals.add('hidden')
  if (normalized.some((token) => ['-noninteractive', '-noni'].includes(token))) executionSignals.add('noninteractive')
  if (normalized.some((token) => ['-nop', '-noprofile'].includes(token)) && executionSignals.size > 0) executionSignals.add('profile-bypass')

  if (/\b(https?:\/\/|invoke-webrequest|iwr|downloadstring|downloadfile|start-bitstransfer|bitsadmin|certutil|curl(?:\.exe)?)\b/i.test(joined)) {
    effectSignals.add('download')
  }
  if (/\b(invoke-expression|iex|reflection\.assembly|virtualalloc|writeprocessmemory|createthread)\b/i.test(joined)) {
    effectSignals.add('memory-execution')
  }
  return {
    tokens: tokens.slice(0, 32).map((token) => token.slice(0, 256)),
    executionSignals: [...executionSignals],
    effectSignals: [...effectSignals],
    suspicious: executionSignals.size > 0 && effectSignals.size > 0,
  }
}
