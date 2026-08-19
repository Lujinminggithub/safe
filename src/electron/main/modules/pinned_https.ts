import { createHash, X509Certificate } from 'node:crypto'
import { Agent, request } from 'node:https'
import { checkServerIdentity, connect, type DetailedPeerCertificate, type PeerCertificate, type TLSSocket } from 'node:tls'
import type { Duplex } from 'node:stream'

type ChainCertificate = PeerCertificate & { issuerCertificate?: ChainCertificate }

function fingerprint(certificate: ChainCertificate): string {
  return createHash('sha256').update(certificate.raw).digest('hex')
}

function current(certificate: X509Certificate, now = Date.now()): boolean {
  return Date.parse(certificate.validFrom) <= now && Date.parse(certificate.validTo) >= now
}

export function validatePinnedPeer(
  host: string,
  peer: DetailedPeerCertificate,
  trustAnchorSha256: string,
): Error | undefined {
  const identityError = checkServerIdentity(host, peer)
  if (identityError) return identityError
  const visited = new Set<string>()
  let certificate: ChainCertificate | undefined = peer as ChainCertificate
  for (let depth = 0; certificate?.raw?.length && depth < 16; depth += 1) {
    const digest = fingerprint(certificate)
    if (visited.has(digest)) break
    visited.add(digest)
    const parsed = new X509Certificate(certificate.raw)
    if (!current(parsed)) return new Error('ENROLLMENT_CERTIFICATE_EXPIRED')
    if (digest === trustAnchorSha256) return undefined
    const issuer: ChainCertificate | undefined = certificate.issuerCertificate
    if (!issuer?.raw?.length || issuer === certificate) break
    const parsedIssuer = new X509Certificate(issuer.raw)
    if (!current(parsedIssuer) || !parsed.checkIssued(parsedIssuer) || !parsed.verify(parsedIssuer.publicKey)) {
      return new Error('ENROLLMENT_CERTIFICATE_CHAIN_INVALID')
    }
    certificate = issuer
  }
  return new Error('ENROLLMENT_TRUST_ANCHOR_MISMATCH')
}

class PinnedHttpsAgent extends Agent {
  constructor(private readonly trustAnchorSha256: string) {
    super({ keepAlive: false, maxSockets: 1 })
  }

  override createConnection(options: any, callback?: (error: Error | null, socket: Duplex) => void): TLSSocket {
    let completed = false
    const finish = (error: Error | null, socket?: TLSSocket) => {
      if (completed) return
      completed = true
      if (callback) callback(error, socket as TLSSocket)
    }
    const socket = connect({ ...options, rejectUnauthorized: false })
    socket.once('secureConnect', () => {
      const peer = socket.getPeerCertificate(true)
      const error = !peer?.raw?.length
        ? new Error('ENROLLMENT_SERVER_CERTIFICATE_MISSING')
        : validatePinnedPeer(String(options.servername || options.host || ''), peer, this.trustAnchorSha256)
      if (error) {
        socket.destroy(error)
        finish(error)
      } else finish(null, socket)
    })
    socket.once('error', (error) => finish(error))
    return socket
  }
}

export interface PinnedJsonOptions {
  timeoutMs?: number
  expectedStatus?: number
  maximumResponseBytes?: number
  httpError?: (statusCode: number, body: Buffer) => Error
}

export function postPinnedJson(
  url: URL,
  body: unknown,
  trustAnchorSha256: string,
  options: PinnedJsonOptions = {},
): Promise<Record<string, unknown>> {
  if (!/^[a-f0-9]{64}$/u.test(trustAnchorSha256)) {
    return Promise.reject(new Error('ENROLLMENT_TRUST_ANCHOR_INVALID'))
  }
  const encoded = Buffer.from(JSON.stringify(body), 'utf8')
  const expectedStatus = options.expectedStatus ?? 201
  const maximumResponseBytes = options.maximumResponseBytes ?? 256 * 1024
  return new Promise((resolve, reject) => {
    const agent = new PinnedHttpsAgent(trustAnchorSha256)
    const outgoing = request(url, { agent, method: 'POST', timeout: options.timeoutMs ?? 15_000,
      headers: { accept: 'application/json', 'content-type': 'application/json', 'content-length': encoded.length } },
    (response) => {
      const chunks: Buffer[] = []; let size = 0
      response.on('data', (chunk: Buffer) => {
        size += chunk.length
        if (size > maximumResponseBytes) outgoing.destroy(new Error('ENROLLMENT_RESPONSE_TOO_LARGE'))
        else chunks.push(chunk)
      })
      response.on('end', () => {
        agent.destroy()
        const responseBody = Buffer.concat(chunks)
        if (response.statusCode !== expectedStatus) {
          reject(options.httpError?.(response.statusCode || 0, responseBody) ||
            new Error(`ENROLLMENT_HTTP_${response.statusCode || 0}`))
          return
        }
        try {
          const parsed = JSON.parse(responseBody.toString('utf8'))
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error()
          resolve(parsed as Record<string, unknown>)
        } catch { reject(new Error('ENROLLMENT_RESPONSE_INVALID')) }
      })
    })
    outgoing.on('timeout', () => outgoing.destroy(new Error('ENROLLMENT_TIMEOUT')))
    outgoing.on('error', (error) => { agent.destroy(); reject(error) })
    outgoing.end(encoded)
  })
}
