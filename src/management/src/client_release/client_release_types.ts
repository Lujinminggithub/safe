export type ClientReleaseStatus = 'draft' | 'published' | 'disabled'

export interface UpgradeSidecar {
  contentSha256: string
  expiresAt: string
  installerSha256: string
  issuedAt: string
  keyId: string
  manifestSha256: string
  signature: string
  version: string
}

export interface ClientReleaseDto {
  id: string
  tenantId: string
  version: string
  executableName: string
  executableSha256: string
  executableSize: number
  sidecarName: string
  sidecarSha256: string
  sidecarSize: number
  signerFingerprintSha256: string
  sidecarMetadata: UpgradeSidecar
  status: ClientReleaseStatus
  createdAt: string
  publishedAt: string | null
  disabledAt: string | null
}

export interface CreateClientReleaseInput {
  executableTempName: string
  sidecarTempName: string
  executableName: string
  sidecarName: string
  version: string
  actorId: string | null
}
