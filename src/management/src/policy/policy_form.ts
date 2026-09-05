export type DlpMode = 'monitor' | 'block'
export type EdrProfile = 'monitor' | 'balanced' | 'strict'

export interface PolicyForm {
  name: string
  dlp: { enabled: boolean; mode: DlpMode; keywords: string[]; blockedDomains: string[] }
  edr: { enabled: boolean; profile: EdrProfile }
  audit: { enabled: boolean; retentionDays: number }
}

function object(value: unknown, code: string): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value) ||
      (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) throw new Error(code)
  return value as Record<string, unknown>
}

function fields(source: Record<string, unknown>, allowed: readonly string[], path: string): void {
  const known = new Set(allowed)
  const unknown = Object.keys(source).find((field) => !known.has(field))
  if (unknown) throw new Error(`POLICY_FORM_FIELD_UNKNOWN:${path}${unknown}`)
}

function text(value: unknown, maximum: number, pattern: RegExp, code: string): string {
  if (typeof value !== 'string' || value.length < 1 || value.length > maximum || !pattern.test(value)) throw new Error(code)
  return value
}

function textArray(value: unknown, maximumItems: number, maximumLength: number, pattern: RegExp, code: string): string[] {
  if (!Array.isArray(value) || value.length > maximumItems) throw new Error(code)
  const result = value.map((item) => text(item, maximumLength, pattern, code))
  return [...new Set(result)]
}

export function parsePolicyForm(value: unknown): PolicyForm {
  const root = object(value, 'POLICY_FORM_INVALID')
  fields(root, ['name', 'dlp', 'edr', 'audit'], '')
  const dlp = object(root.dlp, 'POLICY_FORM_DLP_INVALID')
  const edr = object(root.edr, 'POLICY_FORM_EDR_INVALID')
  const audit = object(root.audit, 'POLICY_FORM_AUDIT_INVALID')
  fields(dlp, ['enabled', 'mode', 'keywords', 'blockedDomains'], 'dlp.')
  fields(edr, ['enabled', 'profile'], 'edr.')
  fields(audit, ['enabled', 'retentionDays'], 'audit.')
  if (typeof dlp.enabled !== 'boolean' || !['monitor', 'block'].includes(String(dlp.mode))) throw new Error('POLICY_FORM_DLP_INVALID')
  if (typeof edr.enabled !== 'boolean' || !['monitor', 'balanced', 'strict'].includes(String(edr.profile))) {
    throw new Error('POLICY_FORM_EDR_INVALID')
  }
  if (typeof audit.enabled !== 'boolean' || !Number.isInteger(audit.retentionDays) ||
      Number(audit.retentionDays) < 1 || Number(audit.retentionDays) > 3650) throw new Error('POLICY_FORM_AUDIT_INVALID')
  return {
    name: text(root.name, 128, /^[^\u0000-\u001f\u007f]+$/u, 'POLICY_FORM_NAME_INVALID'),
    dlp: {
      enabled: dlp.enabled,
      mode: dlp.mode as DlpMode,
      keywords: textArray(dlp.keywords, 256, 512, /^[^\u0000-\u001f\u007f]+$/u, 'POLICY_FORM_KEYWORD_INVALID'),
      blockedDomains: textArray(dlp.blockedDomains, 512, 253,
        /^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/u,
        'POLICY_FORM_DOMAIN_INVALID').map((domain) => domain.toLowerCase()),
    },
    edr: { enabled: edr.enabled, profile: edr.profile as EdrProfile },
    audit: { enabled: audit.enabled, retentionDays: Number(audit.retentionDays) },
  }
}
