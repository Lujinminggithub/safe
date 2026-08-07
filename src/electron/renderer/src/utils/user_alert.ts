import { EDR_CAPABILITY_IDS } from '../../../shared/edr_capabilities'

export interface UserAlertView {
  title: string
  message: string
}

const TITLE_FALLBACK = '安全提示'
const MESSAGE_FALLBACK = '设备已按安全要求处理该操作。'
const TITLE_LIMIT = 80
const MESSAGE_LIMIT = 320
const MAX_SCAN_LENGTH = 16_384
const MAX_JSON_NESTING = 64
const MAX_JSON_CANDIDATES = 128

const DEFAULT_IGNORABLE_PATTERN = /[\p{Cf}\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u3164\uFE00-\uFE0F\uFFA0\u{E0000}-\u{E0FFF}]/gu

const INTERNAL_PATTERNS: readonly RegExp[] = [
  /\b(?:EDR|DLP)\b/iu,
  /ATT\s*&\s*CK/iu,
  /\bATTCK\b/iu,
  /\battack[\s_-]+techniques?\b/iu,
  /(?:^|[^A-Z0-9])T\d{4}(?:\.\d{3})?(?:$|[^A-Z0-9])/iu,
  /\bpolicy[\s_-]*generation\b/iu,
  /\bsensor[\s_-]*capabilit(?:y|ies)\b/iu,
  /\bcapabilit(?:y|ies)(?:[\s_-]*ids?)?\b/iu,
  /\brule[\s_-]*ids?\b/iu,
  /\bevidence\b/iu,
  /\bEDR-[A-Z0-9]+(?:-[A-Z0-9]+)*-\d{3,}\b/iu,
]

function readField(input: unknown, field: 'title' | 'message' | 'details'): unknown {
  if ((typeof input !== 'object' || input === null) && typeof input !== 'function') return undefined
  try {
    return (input as Record<string, unknown>)[field]
  } catch {
    return undefined
  }
}

function isVersionBracket(fragment: string): boolean {
  return /^\[\s*\d{4}\s*\]$/u.test(fragment)
}

function isJsonObjectOrArray(fragment: string): boolean {
  if (isVersionBracket(fragment)) return false
  try {
    const parsed: unknown = JSON.parse(fragment)
    return Array.isArray(parsed) || (typeof parsed === 'object' && parsed !== null)
  } catch {
    return false
  }
}

function findJsonCandidateEnd(value: string, start: number): number | 'too_complex' | null {
  const stack: Array<'{' | '['> = []
  let inString = false
  let escaped = false

  for (let index = start; index < value.length; index += 1) {
    const character = value[index]
    if (inString) {
      if (escaped) escaped = false
      else if (character === '\\') escaped = true
      else if (character === '"') inString = false
      continue
    }
    if (character === '"') {
      inString = true
      continue
    }
    if (character === '{' || character === '[') {
      stack.push(character)
      if (stack.length > MAX_JSON_NESTING) return 'too_complex'
      continue
    }
    if (character !== '}' && character !== ']') continue
    const top = stack[stack.length - 1]
    const matches = top && ((top === '{' && character === '}') || (top === '[' && character === ']'))
    if (!matches) return null
    stack.pop()
    if (stack.length === 0) return index
  }
  return null
}

function containsRawStructure(value: string): boolean {
  let candidates = 0
  for (let start = 0; start < value.length; start += 1) {
    if (value[start] !== '{' && value[start] !== '[') continue
    candidates += 1
    if (candidates > MAX_JSON_CANDIDATES) return true
    const end = findJsonCandidateEnd(value, start)
    if (end === 'too_complex') return true
    if (end !== null && isJsonObjectOrArray(value.slice(start, end + 1))) return true
  }
  return false
}

function containsInternalContent(value: string): boolean {
  if (containsRawStructure(value) || INTERNAL_PATTERNS.some((pattern) => pattern.test(value))) return true
  const folded = value.toLocaleLowerCase('en-US')
  return EDR_CAPABILITY_IDS.some((capabilityId) => folded.includes(capabilityId))
}

function cleanCandidate(value: unknown, maxLength: number): string | null {
  if (typeof value !== 'string') return null
  if (value.length > MAX_SCAN_LENGTH) return null
  const cleaned = value
    .normalize('NFKC')
    .replace(DEFAULT_IGNORABLE_PATTERN, '')
    .replace(/\p{Cc}/gu, ' ')
    .replace(/\s+/gu, ' ')
    .trim()
  if (cleaned.length > MAX_SCAN_LENGTH) return null
  if (!cleaned || containsInternalContent(cleaned)) return null
  return cleaned.length > maxLength ? `${cleaned.slice(0, maxLength - 3)}...` : cleaned
}

export function buildUserAlert(input: unknown): UserAlertView {
  const title = cleanCandidate(readField(input, 'title'), TITLE_LIMIT)
  const message = cleanCandidate(readField(input, 'message'), MESSAGE_LIMIT)
  const details = cleanCandidate(readField(input, 'details'), MESSAGE_LIMIT)
  return {
    title: title ?? TITLE_FALLBACK,
    message: message ?? details ?? MESSAGE_FALLBACK,
  }
}
