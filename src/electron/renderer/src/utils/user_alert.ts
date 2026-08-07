export interface UserAlertView {
  title: string
  message: string
}

const TITLE_FALLBACK = '安全提示'
const MESSAGE_FALLBACK = '设备已按安全要求处理该操作。'
const TITLE_LIMIT = 80
const MESSAGE_LIMIT = 320

const INTERNAL_CAPABILITY_IDS = [
  'process_snapshot', 'file_sensor', 'network_sensor', 'process_handle_sensor', 'image_load_sensor',
  'registry_sensor', 'scheduled_task_sensor', 'wmi_sensor', 'account_sensor', 'amsi_sensor',
  'command_line_sensor', 'local_persistence_sensors', 'signed_persistence_baseline', 'event_transport',
  'event_reorder_buffer', 'event_store', 'finding_store', 'policy_store', 'incident_store',
  'process_response', 'file_quarantine', 'network_isolation', 'persistence_recovery', 'response_store',
] as const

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

function containsRawStructure(value: string): boolean {
  return (value.includes('{') && value.includes('}'))
    || (value.includes('[') && value.includes(']'))
    || /"(?:\\.|[^"\\])*"\s*:/u.test(value)
}

function containsInternalContent(value: string): boolean {
  if (containsRawStructure(value) || INTERNAL_PATTERNS.some((pattern) => pattern.test(value))) return true
  const folded = value.toLocaleLowerCase('en-US')
  return INTERNAL_CAPABILITY_IDS.some((capabilityId) => folded.includes(capabilityId))
}

function cleanCandidate(value: unknown, maxLength: number): string | null {
  if (typeof value !== 'string') return null
  const cleaned = value
    .normalize('NFKC')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/gu, ' ')
    .replace(/\s+/gu, ' ')
    .trim()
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
