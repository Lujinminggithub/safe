import { canonicalJson } from './canonical_json.ts'
import { compilePolicyEnvelope, type CompiledPolicyEnvelope, type EdrRulePack } from './policy_compiler.ts'
import { parsePolicyForm, type PolicyForm } from './policy_form.ts'
import type { PolicySigner } from './policy_signer.ts'
import type { PolicyRepository, PublishedPolicy } from '../repositories/policy_repository.ts'

interface StoredPolicyDocument {
  schemaVersion: 1
  generation: number
  issuedAt: string
  form: PolicyForm
}

export interface PolicyServiceOptions {
  tenantId: string
  minimumAgentVersion: string
  rulePack: EdrRulePack
  now?: () => Date
  management?: Record<string, any>
}

function parseStored(policy: PublishedPolicy): StoredPolicyDocument {
  let value: unknown
  try {
    value = JSON.parse(policy.canonicalJson)
  } catch {
    throw new Error('POLICY_STORED_DOCUMENT_INVALID')
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('POLICY_STORED_DOCUMENT_INVALID')
  const source = value as Record<string, unknown>
  if (source.schemaVersion !== 1 || source.generation !== policy.generation || typeof source.issuedAt !== 'string') {
    throw new Error('POLICY_STORED_DOCUMENT_INVALID')
  }
  const issuedAt = new Date(source.issuedAt)
  if (!Number.isFinite(issuedAt.getTime())) throw new Error('POLICY_STORED_DOCUMENT_INVALID')
  return { schemaVersion: 1, generation: policy.generation, issuedAt: issuedAt.toISOString(),
    form: parsePolicyForm(source.form) }
}

export class PolicyService {
  private readonly repository: PolicyRepository
  private readonly signer: PolicySigner
  private readonly options: PolicyServiceOptions
  private readonly now: () => Date

  constructor(repository: PolicyRepository, signer: PolicySigner, options: PolicyServiceOptions) {
    this.repository = repository
    this.signer = signer
    this.options = options
    this.now = options.now ?? (() => new Date())
  }

  async publish(value: unknown, actorId: string | null): Promise<PublishedPolicy> {
    const form = parsePolicyForm(value)
    return this.publishForm(form, actorId)
  }

  async rollback(policyId: string, actorId: string | null): Promise<PublishedPolicy> {
    if (!/^[A-Za-z0-9-]{3,128}$/u.test(policyId)) throw new Error('POLICY_ID_INVALID')
    const source = await this.repository.findById(policyId)
    if (!source) throw new Error('POLICY_NOT_FOUND')
    if (!this.signer.verifyText(source.canonicalJson, source.signature)) throw new Error('POLICY_STORED_SIGNATURE_INVALID')
    return this.publishForm(parseStored(source).form, actorId)
  }

  async currentEnvelope(deviceId: string): Promise<{ envelope: CompiledPolicyEnvelope; etag: string; policyId: string }> {
    const current = await this.repository.latest()
    if (!current) throw new Error('POLICY_NOT_PUBLISHED')
    if (current.keyId !== this.signer.keyId || !this.signer.verifyText(current.canonicalJson, current.signature)) {
      throw new Error('POLICY_STORED_SIGNATURE_INVALID')
    }
    const document = parseStored(current)
    const envelope = await compilePolicyEnvelope(document.form, {
      generation: current.generation,
      deviceId,
      tenantId: this.options.tenantId,
      minimumAgentVersion: this.options.minimumAgentVersion,
      issuedAt: new Date(document.issuedAt),
      rulePack: this.options.rulePack,
      signer: this.signer,
      ...(this.options.management === undefined ? {} : { management: this.options.management }),
    })
    return { envelope, etag: `"policy-${current.generation}"`, policyId: current.id }
  }

  private async publishForm(form: PolicyForm, actorId: string | null): Promise<PublishedPolicy> {
    const issuedAt = this.now().toISOString()
    return this.repository.publishGenerated(actorId, (generation) => {
      const canonical = canonicalJson({ schemaVersion: 1, generation, issuedAt, form })
      return { canonicalJson: canonical, signature: this.signer.signText(canonical), keyId: this.signer.keyId }
    })
  }
}
