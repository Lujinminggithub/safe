import { sanitizeUserVisibleText } from '../../../shared/user_visible_text'

export interface UserAlertView {
  title: string
  message: string
}

const TITLE_FALLBACK = '安全提示'
const MESSAGE_FALLBACK = '设备已按安全要求处理该操作。'
const TITLE_LIMIT = 80
const MESSAGE_LIMIT = 320

function readField(input: unknown, field: 'title' | 'message' | 'details'): unknown {
  if ((typeof input !== 'object' || input === null) && typeof input !== 'function') return undefined
  try {
    return (input as Record<string, unknown>)[field]
  } catch {
    return undefined
  }
}

export function buildUserAlert(input: unknown): UserAlertView {
  const title = sanitizeUserVisibleText(readField(input, 'title'), TITLE_LIMIT)
  const message = sanitizeUserVisibleText(readField(input, 'message'), MESSAGE_LIMIT)
  const details = sanitizeUserVisibleText(readField(input, 'details'), MESSAGE_LIMIT)
  return {
    title: title ?? TITLE_FALLBACK,
    message: message ?? details ?? MESSAGE_FALLBACK,
  }
}
