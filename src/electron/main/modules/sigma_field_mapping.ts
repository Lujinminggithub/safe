import type { EdrObservation, EdrObservationType } from './edr_types'

export const SIGMA_WINDOWS_LOGSOURCES: Readonly<Record<string, EdrObservationType[]>> = Object.freeze({
  process_creation: ['process_start'],
  registry_event: ['registry_change'],
  file_event: ['file_create', 'file_write', 'file_read', 'file_delete', 'file_rename'],
  network_connection: ['network_connect'],
  image_load: ['image_load'],
})

const SUPPORTED_FIELDS = new Set([
  'Image', 'ProcessName', 'CommandLine', 'ParentImage', 'ParentCommandLine',
  'TargetFilename', 'TargetObject', 'ImageLoaded', 'DestinationHostname',
  'DestinationIp', 'DestinationPort', 'SourceIp', 'SourcePort', 'GrantedAccess',
])

export function assertSigmaFieldSupported(field: string): void {
  if (!SUPPORTED_FIELDS.has(field)) throw new Error(`SIGMA_FIELD_UNSUPPORTED:${field}`)
}

function detail(observation: EdrObservation, ...keys: string[]): unknown[] {
  const values: unknown[] = []
  for (const key of keys) {
    const value = observation.details?.[key]
    if (value !== undefined && value !== null && value !== '') values.push(value)
  }
  return values
}

export function sigmaObservationValues(observation: EdrObservation, field: string): unknown[] {
  switch (field) {
    case 'Image': return [observation.path, observation.processName].filter(Boolean)
    case 'ProcessName': return [observation.processName].filter(Boolean)
    case 'CommandLine': return detail(observation, 'commandLine')
    case 'ParentImage': return detail(observation, 'parentImagePath', 'parentImage')
    case 'ParentCommandLine': return detail(observation, 'parentCommandLine')
    case 'TargetFilename': return [observation.path, observation.target].filter(Boolean)
    case 'TargetObject': return [observation.target, observation.path].filter(Boolean)
    case 'ImageLoaded': return [observation.path, observation.target].filter(Boolean)
    case 'DestinationHostname': return detail(observation, 'sniDomain', 'destinationHostname', 'host')
    case 'DestinationIp': return detail(observation, 'remoteAddress', 'destinationIp')
    case 'DestinationPort': return detail(observation, 'remotePort', 'destinationPort')
    case 'SourceIp': return detail(observation, 'localAddress', 'sourceIp')
    case 'SourcePort': return detail(observation, 'localPort', 'sourcePort')
    case 'GrantedAccess': return detail(observation, 'grantedAccess')
    default: return []
  }
}
