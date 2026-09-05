import { open, unlink } from 'node:fs/promises'
import type { MultipartFile } from '@fastify/multipart'
import type { FastifyInstance, FastifyRequest } from 'fastify'
import type { AuditInput } from '../audit.ts'
import type { AdminAuthService } from '../auth/admin_auth_service.ts'
import type { ClientReleaseService } from '../client_release/client_release_service.ts'
import type { ClientReleaseStore } from '../client_release/client_release_store.ts'
import { deploymentContentDisposition, type DeploymentPackageService } from '../client_release/deployment_package_service.ts'

const INSTALLER = /^PersonalSafer Setup (\d+\.\d+\.\d+(?:[.-]\d+)?)\.exe$/u

export interface ClientReleaseRouteOptions { maxFileBytes: number; maxTotalBytes: number }

function validOptions(options: ClientReleaseRouteOptions): void {
  if (!Number.isSafeInteger(options.maxFileBytes) || options.maxFileBytes < 1 ||
      !Number.isSafeInteger(options.maxTotalBytes) || options.maxTotalBytes < options.maxFileBytes) {
    throw new Error('RELEASE_ROUTE_OPTIONS_INVALID')
  }
}

async function writePart(part: MultipartFile, store: ClientReleaseStore, tempName: string,
    options: ClientReleaseRouteOptions, total: { bytes: number }): Promise<void> {
  const handle = await open(store.tempPath(tempName), 'wx', 0o600)
  let size = 0
  try {
    for await (const chunk of part.file) {
      const data = chunk as Buffer
      size += data.length; total.bytes += data.length
      if (size > options.maxFileBytes || total.bytes > options.maxTotalBytes) throw new Error('RELEASE_UPLOAD_TOO_LARGE')
      await writeAll(handle, data)
    }
    if (part.file.truncated) throw new Error('RELEASE_UPLOAD_TOO_LARGE')
    if (size < 1) throw new Error('RELEASE_UPLOAD_INVALID')
    await handle.sync()
  } finally { await handle.close() }
}

export async function writeAll(handle: Pick<Awaited<ReturnType<typeof open>>, 'write'>, data: Buffer): Promise<void> {
  let offset = 0
  while (offset < data.length) {
    const result = await handle.write(data, offset, data.length - offset)
    if (!Number.isSafeInteger(result.bytesWritten) || result.bytesWritten < 1 ||
        result.bytesWritten > data.length - offset) throw new Error('RELEASE_UPLOAD_WRITE_FAILED')
    offset += result.bytesWritten
  }
}

function auditDetails(release: Awaited<ReturnType<ClientReleaseService['createDraft']>>): Record<string, unknown> {
  return { version: release.version, executableSize: release.executableSize, sidecarSize: release.sidecarSize,
    executableSha256: release.executableSha256, sidecarSha256: release.sidecarSha256, result: release.status }
}

function isInterruptedMultipart(error: unknown): boolean {
  if (!(error instanceof Error)) return false
  return error.message === 'Unexpected end of multipart data' || error.message === 'Premature close'
}


function multipartError(error: unknown): Error | undefined {
  const code = typeof error === 'object' && error !== null && 'code' in error ? String(error.code) : ''
  if (code === 'FST_REQ_FILE_TOO_LARGE' || code === 'FST_ERR_CTP_BODY_TOO_LARGE') {
    return new Error('RELEASE_UPLOAD_TOO_LARGE')
  }
  if (code === 'FST_PARTS_LIMIT' || code === 'FST_FILES_LIMIT' || code === 'FST_FIELDS_LIMIT') {
    return new Error('RELEASE_UPLOAD_PARTS_INVALID')
  }
  return undefined
}

function releaseAudit(request: FastifyRequest, actorId: string, action: string): Omit<AuditInput, 'targetId' | 'details'> {
  return { actorId, action, targetType: 'client_release', outcome: 'success', ipAddress: request.ip }
}

export function registerAdminClientReleaseRoutes(app: FastifyInstance, auth: AdminAuthService,
    releases: ClientReleaseService, store: ClientReleaseStore, options: ClientReleaseRouteOptions,
    deployments?: DeploymentPackageService): void {
  validOptions(options)
  app.post('/api/v1/client-releases', async (request, reply) => {
    const session = await auth.requireRequestPermission(request, 'client_release.write')
    await store.assertCapacity(options.maxTotalBytes + 1024 * 1024 * 1024)
    const owned: string[] = []; const files = new Map<string, { name: string; tempName: string }>()
    const total = { bytes: 0 }
    try {
      for await (const part of request.parts()) {
        if (part.type !== 'file' || (part.fieldname !== 'installer' && part.fieldname !== 'sidecar') ||
            files.has(part.fieldname) || typeof part.filename !== 'string' || part.filename.length > 255) {
          throw new Error('RELEASE_UPLOAD_PARTS_INVALID')
        }
        const tempName = store.createTempName(); owned.push(tempName)
        await writePart(part, store, tempName, options, total)
        files.set(part.fieldname, { name: part.filename, tempName })
      }
      const installer = files.get('installer'); const sidecar = files.get('sidecar')
      if (!installer || !sidecar || files.size !== 2) throw new Error('RELEASE_UPLOAD_PARTS_INVALID')
      const match = INSTALLER.exec(installer.name)
      if (!match || sidecar.name !== installer.name.slice(0, -4) + '.psup') throw new Error('RELEASE_FILENAME_INVALID')
      const created = await releases.createDraft({ executableTempName: installer.tempName,
        sidecarTempName: sidecar.tempName, executableName: installer.name, sidecarName: sidecar.name,
        version: match[1]!, actorId: session.user.id }, releaseAudit(request, session.user.id, 'client_release.upload'))
      return reply.code(201).send(created)
    } catch (error) {
      const mapped = multipartError(error)
      if (mapped) throw mapped
      if (isInterruptedMultipart(error)) throw new Error('RELEASE_UPLOAD_INVALID')
      throw error
    } finally {
      await Promise.all(owned.map((name) => unlink(store.tempPath(name)).catch(() => undefined)))
    }
  })

  app.get('/api/v1/client-releases', async (request) => {
    await auth.requireReadPermission(request, 'client_release.read')
    return { releases: await releases.list() }
  })

  const transition = (action: 'publish' | 'disable', permission: 'client_release.publish') => {
    app.post(`/api/v1/client-releases/:id/${action}`, async (
        request: FastifyRequest<{ Params: { id: string } }>) => {
      const session = await auth.requireRequestPermission(request, permission)
      const changed = await releases[action](request.params.id,
        releaseAudit(request, session.user.id, `client_release.${action}`))
      return changed
    })
  }
  transition('publish', 'client_release.publish')
  transition('disable', 'client_release.publish')
  if (deployments) {
    app.get('/api/v1/deployment-packages', async (request) => {
      await auth.requireReadPermission(request, 'client_release.read')
      return { deployments: await deployments.listDeployments() }
    })
    app.post('/api/v1/client-releases/:id/deployment-packages', async (
        request: FastifyRequest<{ Params: { id: string } }>, reply) => {
      const session = await auth.requireRequestPermission(request, 'deployment_package.create')
      const audit = { actorId: session.user.id, sourceIp: request.ip }
      const deployment = await deployments.createDeployment(request.params.id, audit)
      const ticket = deployments.createDownloadTicket(deployment,
        { actorId: session.user.id, sessionId: session.sessionId })
      return reply.code(201).header('Cache-Control', 'no-store').header('Referrer-Policy', 'no-referrer')
        .send({ deploymentId: ticket.deploymentId, downloadUrl: ticket.downloadUrl })
    })
    app.get('/api/v1/deployment-downloads/:ticket', { logLevel: 'silent' }, async (
        request: FastifyRequest<{ Params: { ticket: string } }>, reply) => {
      const session = await auth.requireReadPermission(request, 'deployment_package.create')
      const audit = { actorId: session.user.id, sourceIp: request.ip }
      const { deployment } = deployments.consumeDownloadTicket(request.params.ticket,
        { actorId: session.user.id, sessionId: session.sessionId })
      await deployments.activateDownload(deployment, audit)
      const stream = deployments.openStream(deployment)
      let finished = false
      const finish = (outcome: 'success' | 'interrupted'): void => {
        if (finished) return; finished = true
        void deployments.finishDownload(deployment, outcome, audit).catch((error: unknown) => {
          request.log.error({ err: error, deploymentId: deployment.id }, 'deployment download audit failed')
        })
      }
      stream.once('error', () => finish('interrupted'))
      reply.raw.once('finish', () => finish('success'))
      reply.raw.once('close', () => { if (!reply.raw.writableFinished) finish('interrupted') })
      return reply.header('Cache-Control', 'no-store').header('Pragma', 'no-cache')
        .header('X-Content-Type-Options', 'nosniff').header('Content-Type', 'application/zip')
        .header('Referrer-Policy', 'no-referrer')
        .header('Content-Length', String(deployment.contentLength))
        .header('Content-Disposition', deploymentContentDisposition(deployment.filename))
        .send(stream)
    })
    app.post('/api/v1/enrollment-tokens/:id/revoke', async (
        request: FastifyRequest<{ Params: { id: string } }>) => {
      const session = await auth.requireRequestPermission(request, 'deployment_package.create')
      await deployments.revokeToken(request.params.id, { actorId: session.user.id, sourceIp: request.ip })
      return { revoked: true }
    })
  }
}
