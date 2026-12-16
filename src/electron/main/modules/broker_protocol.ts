export const BROKER_PIPE_PATH = process.env.PS_BROKER_PIPE_PATH || '\\\\.\\pipe\\PersonalSafer\\Control'
export const BROKER_PROTOCOL_VERSION = 1
export const BROKER_REQUEST_TIMEOUT_MS = 10_000

export type BrokerRole = 'ui_readonly' | 'service_internal' | 'maintenance_host' | 'im_session_agent'

export interface BrokerRequestAuth {
  role: 'service_internal' | 'maintenance_host' | 'im_session_agent'
  timestampMs: number
  nonce: string
  signature: string
  sessionId?: number
  userSid?: string
}

export type BrokerMethod =
  | 'health'
  | 'agent.summary'
  | 'agent.events'
  | 'agent.computerInfo'
  | 'cleanup.scan'
  | 'cleanup.execute'
  | 'cleanup.cancel'
  | 'driver.load'
  | 'driver.unload'
  | 'driver.status'
  | 'policy.get'
  | 'policy.set'
  | 'policy.sourceStatus'
  | 'policy.refresh'
  | 'quarantine.get'
  | 'quarantine.set'
  | 'protection.status'
  | 'protection.unlock'
  | 'protection.relock'
  | 'events.read'
  | 'file.submitVerdict'
  | 'edr.status'
  | 'edr.findings'
  | 'edr.policy.get'
  | 'malware.status'
  | 'malware.scan.tasks'
  | 'malware.scan.start'
  | 'malware.scan.pause'
  | 'malware.scan.resume'
  | 'malware.scan.cancel'
  | 'malware.scan.findings'
  | 'malware.finding.review'
  | 'malware.quarantine.list'
  | 'malware.quarantine.restore'
  | 'malware.quarantine.purge'
  | 'malware.signatures.update'
  | 'web.reputation.status'
  | 'web.reputation.update'
  | 'community.rules.status'
  | 'community.rules.activate'
  | 'im.text.bootstrap'
  | 'im.text.policy'
  | 'im.text.audit'
  | 'im.text.health'
  | 'im.text.shutdown'
  | 'im.text.status'
  | 'endpoint.audit'
  | 'maintenance.uninstall.redeem'
  | 'maintenance.uninstall.verifyOffline'
  | 'maintenance.uninstall.consume'
  | 'maintenance.upgrade.verify'
  | 'maintenance.upgrade.consume'
  | 'service.shutdown'

export interface BrokerRequest {
  version: number
  id: string
  method: BrokerMethod
  params?: any
  auth?: BrokerRequestAuth
}

export interface BrokerResponse {
  version: number
  id: string
  success: boolean
  result?: any
  error?: string
}
