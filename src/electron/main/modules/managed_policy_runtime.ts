import { EdrEngine } from './edr_engine'
import type { EdrPolicy } from './edr_types'
import { type ManagedPolicyEnvelope, validateManagedPolicyEnvelope } from './managed_policy'
import { getDefaultPolicy } from './mock_data'
import { normalizePolicy, validatePolicy } from './policy_store'

export interface ManagedPolicyRuntimeProjection {
  generation: number
  protectionPolicy: any
  edrPolicy: EdrPolicy
  management: Record<string, unknown>
  agent: Record<string, unknown>
}

const PROTECTION_FIELDS = new Set(Object.keys(normalizePolicy(getDefaultPolicy())))

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

export function projectManagedPolicyEnvelope(
  envelope: ManagedPolicyEnvelope,
): ManagedPolicyRuntimeProjection {
  const envelopeErrors = validateManagedPolicyEnvelope(envelope)
  if (envelopeErrors.length > 0) {
    throw new Error(`MANAGED_POLICY_ENVELOPE_INVALID:${envelopeErrors.join(',')}`)
  }

  if (envelope.protection.policyGeneration !== envelope.generation) {
    throw new Error('MANAGED_POLICY_PROTECTION_GENERATION_MISMATCH')
  }
  if (envelope.detections.policyGeneration !== envelope.generation) {
    throw new Error('MANAGED_POLICY_DETECTION_GENERATION_MISMATCH')
  }

  for (const field of Object.keys(envelope.protection)) {
    if (!PROTECTION_FIELDS.has(field)) {
      throw new Error(`MANAGED_POLICY_PROTECTION_FIELD_UNKNOWN:${field}`)
    }
  }

  const protectionErrors = validatePolicy(envelope.protection)
  if (protectionErrors.length > 0) {
    throw new Error(`MANAGED_POLICY_PROTECTION_INVALID:${protectionErrors.join(',')}`)
  }
  const protectionPolicy = normalizePolicy(envelope.protection)

  let normalizedDetections: EdrPolicy
  try {
    normalizedDetections = new EdrEngine({ policy: envelope.detections as unknown as EdrPolicy }).getPolicy()
  } catch (error) {
    throw new Error(`MANAGED_POLICY_DETECTIONS_INVALID:${errorMessage(error)}`)
  }

  if (protectionPolicy.policyGeneration !== envelope.generation) {
    throw new Error('MANAGED_POLICY_PROTECTION_GENERATION_MISMATCH')
  }
  if (normalizedDetections.policyGeneration !== envelope.generation) {
    throw new Error('MANAGED_POLICY_DETECTION_GENERATION_MISMATCH')
  }

  const {
    signature: _signature,
    tenantId: _tenantId,
    deviceId: _deviceId,
    ...edrPolicy
  } = normalizedDetections as EdrPolicy & Record<string, unknown>

  return structuredClone({
    generation: envelope.generation,
    protectionPolicy,
    edrPolicy: edrPolicy as unknown as EdrPolicy,
    management: envelope.management,
    agent: envelope.agent,
  })
}
