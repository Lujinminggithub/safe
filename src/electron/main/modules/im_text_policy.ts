import { createHash } from 'node:crypto'
import { parseImTextPolicy, type ImEditorIdentity, type ImTextPolicy, type ImTextVerdict } from './im_text_protocol'

interface CompiledDictionary {
  id: string
  terms: string[]
  minMatches: number
}

interface CompiledLabel {
  id: string
  name: string
  level: number
  patterns: string[]
  minMatches: number
}

export interface CompiledImTextPolicy extends Omit<ImTextPolicy, 'regexPatterns' | 'dictionaries' | 'labels'> {
  regexPatterns: RegExp[]
  dictionaries: CompiledDictionary[]
  labels: CompiledLabel[]
}

export interface ImTextEvaluationInput {
  text: string
  policyGeneration: number
  policy: ImTextPolicy | CompiledImTextPolicy
  identity: ImEditorIdentity & { isPassword?: boolean }
  nowMonotonicMs: number
}

export interface ImTextEvaluationResult extends ImTextVerdict {
  truncated: boolean
}

export function normalizeImText(text: string): string {
  return String(text).normalize('NFKC')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/gu, '')
    .replace(/([\p{Script=Han}])\s+(?=[\p{Script=Han}])/gu, '$1')
    .replace(/[ \t]+/gu, ' ')
    .replace(/\r\n?/gu, '\n')
    .trim()
}

export function sha256ImText(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex')
}

export function compileImTextPolicy(value: ImTextPolicy): CompiledImTextPolicy {
  const policy = parseImTextPolicy(value)
  let regexPatterns: RegExp[]
  try {
    regexPatterns = policy.regexPatterns.map((pattern) => new RegExp(pattern, 'giu'))
  } catch {
    throw new Error('IM_POLICY_REGEX_INVALID')
  }
  return {
    ...policy,
    regexPatterns,
    dictionaries: structuredClone(policy.dictionaries),
    labels: structuredClone(policy.labels),
  }
}

function compiled(value: ImTextPolicy | CompiledImTextPolicy): CompiledImTextPolicy {
  if (value.regexPatterns.every((pattern) => pattern instanceof RegExp)) return value as CompiledImTextPolicy
  return compileImTextPolicy(value as ImTextPolicy)
}

function occurrences(content: string, value: string): number {
  const haystack = content.toLocaleLowerCase()
  const needle = normalizeImText(value).toLocaleLowerCase()
  if (!needle) return 0
  let count = 0
  let offset = 0
  while ((offset = haystack.indexOf(needle, offset)) >= 0) {
    count++
    offset += Math.max(needle.length, 1)
  }
  return count
}

function validIdentity(identity: ImTextEvaluationInput['identity']): boolean {
  return Number.isSafeInteger(identity.sessionId) && identity.sessionId > 0 &&
    Number.isSafeInteger(identity.processId) && identity.processId > 0 &&
    Number.isSafeInteger(identity.processCreateTimeMs) && identity.processCreateTimeMs > 0 &&
    /^0x[a-fA-F0-9]+$/u.test(identity.topLevelWindow) &&
    /^[A-Za-z0-9:._-]{1,256}$/u.test(identity.editorRuntimeId) &&
    Number.isSafeInteger(identity.contentRevision) && identity.contentRevision >= 0
}

export function evaluateImText(input: ImTextEvaluationInput): ImTextEvaluationResult {
  if (typeof input.text !== 'string' || !validIdentity(input.identity) ||
      !Number.isSafeInteger(input.policyGeneration) || input.policyGeneration < 1 ||
      !Number.isSafeInteger(input.nowMonotonicMs) || input.nowMonotonicMs < 0) {
    throw new Error('IM_EVALUATION_INPUT_INVALID')
  }
  if (input.identity.isPassword === true) throw new Error('IM_PASSWORD_EDITOR_REJECTED')
  const policy = compiled(input.policy)
  const normalized = normalizeImText(input.text)
  const truncated = normalized.length > policy.maximumCharacters
  const content = normalized.slice(0, policy.maximumCharacters)
  const ruleIds: string[] = []

  if (policy.enabled && content) {
    for (const keyword of policy.keywords) {
      if (occurrences(content, keyword) > 0) ruleIds.push(`keyword:${keyword}`)
    }
    policy.regexPatterns.forEach((expression, index) => {
      expression.lastIndex = 0
      if (expression.test(content)) ruleIds.push(`regex:${index + 1}`)
      expression.lastIndex = 0
    })
    for (const dictionary of policy.dictionaries) {
      const matches = dictionary.terms.reduce((sum, term) => sum + (occurrences(content, term) > 0 ? 1 : 0), 0)
      if (matches >= dictionary.minMatches) ruleIds.push(`dictionary:${dictionary.id}`)
    }
  }

  let classification: { label: string; level: number } | undefined
  if (policy.enabled && content) {
    for (const label of policy.labels) {
      const matches = label.patterns.reduce((sum, pattern) => sum + (occurrences(content, pattern) > 0 ? 1 : 0), 0)
      if (matches >= label.minMatches) {
        ruleIds.push(`label:${label.id}`)
        if (!classification || label.level > classification.level) {
          classification = { label: label.name, level: label.level }
        }
      }
    }
  }

  const action = policy.enabled && ruleIds.length > 0 ? 'block' : 'allow'
  return {
    schemaVersion: 1,
    ...input.identity,
    contentSha256: sha256ImText(content),
    policyGeneration: input.policyGeneration,
    action,
    ruleIds,
    ...(classification ? { classification } : {}),
    createdAtMonotonicMs: input.nowMonotonicMs,
    expiresAtMonotonicMs: input.nowMonotonicMs + policy.verdictTtlMs,
    truncated,
  }
}
