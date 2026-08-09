import type { TLSSocket } from 'node:tls'
import type { FastifyRequest } from 'fastify'
import type { Pool } from 'pg'

export class AgentIdentityResolver {
  private readonly pool: Pool

  constructor(pool: Pool) {
    this.pool = pool
  }

  async resolve(request: FastifyRequest): Promise<string> {
    const socket = request.raw.socket as TLSSocket
    if (!socket.encrypted || !socket.authorized || typeof socket.getPeerCertificate !== 'function') {
      throw new Error('AGENT_MTLS_REQUIRED')
    }
    const certificate = socket.getPeerCertificate()
    const fingerprint = certificate?.fingerprint256?.replaceAll(':', '').toLowerCase()
    if (!fingerprint || !/^[a-f0-9]{64}$/u.test(fingerprint)) throw new Error('AGENT_MTLS_REQUIRED')
    const result = await this.pool.query<{ device_id: string }>(`
      select device_id from device_certificates
      where fingerprint_sha256 = $1 and revoked_at is null and expires_at > now()
    `, [fingerprint])
    const deviceId = result.rows[0]?.device_id
    if (!deviceId) throw new Error('AGENT_CERTIFICATE_INVALID')
    return deviceId
  }
}
