import type { AgentRegistrationState } from './agent_enrollment'

export interface NativeManagementTransport {
  request(input: {
    url: string; method: 'GET' | 'POST'; headers: Record<string, string>; body: Buffer
    certificateFingerprintSha256: string; timeoutMs: number; rejectUnauthorized: true
    serverTrustAnchorSha256: string
  }): Promise<{ statusCode: number; headers: Record<string, string>; body: Buffer }>
}

export class ManagementHttpClient {
  private etag = ''
  private pendingEtag = ''
  constructor(private readonly registration: AgentRegistrationState, private readonly transport: NativeManagementTransport,
      private readonly timeoutMs = 15_000) {}
  private async call(method: 'GET' | 'POST', path: string, body?: unknown, headers: Record<string, string> = {}) {
    const encoded = body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body), 'utf8')
    return this.transport.request({ url: new URL(path, this.registration.managementUrl).toString(), method,
      headers: { accept: 'application/json', ...(encoded.length ? { 'content-type': 'application/json' } : {}), ...headers },
      body: encoded, certificateFingerprintSha256: this.registration.certificateFingerprintSha256,
      serverTrustAnchorSha256: this.registration.serverTrustAnchorSha256,
      timeoutMs: this.timeoutMs, rejectUnauthorized: true })
  }
  async pullPolicy(): Promise<{ changed: boolean; envelope?: unknown }> {
    const response = await this.call('GET', '/api/v1/agent/policy', undefined,
      this.etag ? { 'if-none-match': this.etag } : {})
    if (response.statusCode === 304) return { changed: false }
    if (response.statusCode !== 200 || response.body.length > 4 * 1024 * 1024) throw new Error(`MANAGEMENT_POLICY_HTTP_${response.statusCode}`)
    this.pendingEtag = response.headers.etag || ''
    return { changed: true, envelope: JSON.parse(response.body.toString('utf8')) }
  }
  acknowledgePolicy(): void {
    this.etag = this.pendingEtag
    this.pendingEtag = ''
  }
  async pushHealth(body: Record<string, unknown>): Promise<void> {
    const response = await this.call('POST', '/api/v1/agent/health', body)
    if (response.statusCode !== 204) throw new Error(`MANAGEMENT_HEALTH_HTTP_${response.statusCode}`)
  }
  async pushEvents(events: unknown[]): Promise<{ accepted: number; acknowledgedThrough: number }> {
    const response = await this.call('POST', '/api/v1/agent/events', { events })
    if (response.statusCode !== 200) throw new Error(`MANAGEMENT_EVENTS_HTTP_${response.statusCode}`)
    return JSON.parse(response.body.toString('utf8'))
  }
  async pullTasks(): Promise<unknown[]> {
    const response = await this.call('GET', '/api/v1/agent/tasks?limit=8')
    if (response.statusCode !== 200) throw new Error(`MANAGEMENT_TASKS_HTTP_${response.statusCode}`)
    const value = JSON.parse(response.body.toString('utf8'))
    return Array.isArray(value?.tasks) ? value.tasks : []
  }
  async pushTaskResult(taskId: string, body: Record<string, unknown>): Promise<void> {
    const response = await this.call('POST', `/api/v1/agent/tasks/${encodeURIComponent(taskId)}/result`, body)
    if (response.statusCode !== 200) throw new Error(`MANAGEMENT_TASK_RESULT_HTTP_${response.statusCode}`)
  }
  async redeemUninstallAuthorization(installationId: string, code: string): Promise<unknown> {
    const response = await this.call('POST', '/api/v1/agent/uninstall-authorizations/redeem', {
      installationId,
      code,
    })
    if (response.statusCode !== 200 || response.body.length > 64 * 1024) {
      throw new Error(`MANAGEMENT_UNINSTALL_REDEEM_HTTP_${response.statusCode}`)
    }
    const value = JSON.parse(response.body.toString('utf8'))
    if (!value || typeof value !== 'object' || !('ticket' in value)) throw new Error('MANAGEMENT_UNINSTALL_TICKET_INVALID')
    return value.ticket
  }
}
