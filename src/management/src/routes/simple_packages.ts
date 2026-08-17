import { open } from 'node:fs/promises'
import type { MultipartFile } from '@fastify/multipart'
import type { FastifyInstance, FastifyRequest } from 'fastify'

import type { AdminAuthService } from '../auth/admin_auth_service.ts'
import type { ClientReleaseStore } from '../client_release/client_release_store.ts'
import type { SimplePackageService } from '../client_release/simple_package_service.ts'
import { writeAll } from './admin_client_releases.ts'

export interface SimplePackageRouteOptions { maxFileBytes: number; maxTotalBytes: number }

function validateOptions(options: SimplePackageRouteOptions): void {
  if (!Number.isSafeInteger(options.maxFileBytes) || options.maxFileBytes < 1 ||
      !Number.isSafeInteger(options.maxTotalBytes) || options.maxTotalBytes < options.maxFileBytes) {
    throw new Error('CLIENT_PACKAGE_ROUTE_OPTIONS_INVALID')
  }
}

async function writeInstaller(part: MultipartFile, store: ClientReleaseStore, tempName: string,
    options: SimplePackageRouteOptions): Promise<void> {
  const handle = await open(store.tempPath(tempName), 'wx', 0o600)
  let size = 0
  try {
    for await (const chunk of part.file) {
      const data = chunk as Buffer
      size += data.length
      if (size > options.maxFileBytes || size > options.maxTotalBytes) throw new Error('CLIENT_PACKAGE_UPLOAD_TOO_LARGE')
      await writeAll(handle, data)
    }
    if (part.file.truncated) throw new Error('CLIENT_PACKAGE_UPLOAD_TOO_LARGE')
    if (size < 1) throw new Error('CLIENT_PACKAGE_UPLOAD_INVALID')
    await handle.sync()
  } finally { await handle.close() }
}

function mapMultipartError(error: unknown): Error | undefined {
  const code = typeof error === 'object' && error !== null && 'code' in error ? String(error.code) : ''
  if (code === 'FST_REQ_FILE_TOO_LARGE' || code === 'FST_ERR_CTP_BODY_TOO_LARGE') {
    return new Error('CLIENT_PACKAGE_UPLOAD_TOO_LARGE')
  }
  if (code === 'FST_PARTS_LIMIT' || code === 'FST_FILES_LIMIT' || code === 'FST_FIELDS_LIMIT') {
    return new Error('CLIENT_PACKAGE_UPLOAD_PARTS_INVALID')
  }
  if (error instanceof Error && (error.message === 'Unexpected end of multipart data' ||
      error.message === 'Premature close')) return new Error('CLIENT_PACKAGE_UPLOAD_INVALID')
  return undefined
}

function registerLegacyRetiredRoutes(app: FastifyInstance): void {
  const retired = async (_request: unknown, reply: any) => reply.code(410).send({
    error: 'CLIENT_RELEASE_LEGACY_RETIRED',
  })
  app.get('/api/v1/client-releases', retired)
  app.post('/api/v1/client-releases', retired)
  app.post('/api/v1/client-releases/:id/publish', retired)
  app.post('/api/v1/client-releases/:id/disable', retired)
  app.get('/api/v1/deployment-packages', retired)
  app.post('/api/v1/client-releases/:id/deployment-packages', retired)
  app.get('/api/v1/deployment-downloads/:ticket', { logLevel: 'silent' }, retired)
  app.post('/api/v1/enrollment-tokens/:id/revoke', retired)
}

export function registerSimplePackageRoutes(app: FastifyInstance, auth: AdminAuthService,
    service: SimplePackageService, store: ClientReleaseStore, options: SimplePackageRouteOptions): void {
  validateOptions(options)

  app.post('/api/v1/client-package-releases', async (request, reply) => {
    const session = await auth.requireRequestPermission(request, 'client_release.write')
    await store.assertCapacity(options.maxTotalBytes + 1024 * 1024 * 1024)
    let ownedTempName: string | undefined
    try {
      let installer: { filename: string; tempName: string } | undefined
      for await (const part of request.parts()) {
        if (part.type !== 'file' || part.fieldname !== 'installer' || installer ||
            typeof part.filename !== 'string' || part.filename.length > 255) {
          throw new Error('CLIENT_PACKAGE_UPLOAD_PARTS_INVALID')
        }
        const tempName = store.createTempName()
        ownedTempName = tempName
        await writeInstaller(part, store, tempName, options)
        installer = { filename: part.filename, tempName }
      }
      if (!installer) throw new Error('CLIENT_PACKAGE_UPLOAD_PARTS_INVALID')
      const created = await service.publish({
        tempName: installer.tempName,
        executableName: installer.filename,
        actorId: session.user.id,
        sourceIp: request.ip,
      })
      ownedTempName = undefined
      return reply.code(201).send(created)
    } catch (error) {
      throw mapMultipartError(error) ?? error
    } finally {
      if (ownedTempName) await store.discardTemp(ownedTempName)
    }
  })

  app.get('/api/v1/client-package-releases', async (request) => {
    await auth.requireReadPermission(request, 'client_release.read')
    return { releases: await service.list() }
  })

  app.get('/api/v1/client-package-current', async (request) => {
    await auth.requireReadPermission(request, 'client_release.read')
    return { release: await service.current() }
  })

  app.post('/api/v1/client-package-releases/:id/activate', async (
      request: FastifyRequest<{ Params: { id: string } }>) => {
    const session = await auth.requireRequestPermission(request, 'client_release.publish')
    return service.activate(request.params.id, { actorId: session.user.id, sourceIp: request.ip })
  })

  app.get('/downloads/PersonalSafer-latest.zip', { logLevel: 'silent' }, async (_request, reply) => {
    const opened = await service.openCurrent()
    return reply.header('Content-Type', 'application/zip')
      .header('Content-Length', String(opened.dto.zipSize))
      .header('Content-Disposition', 'attachment; filename="PersonalSafer-latest.zip"')
      .header('Cache-Control', 'no-cache')
      .header('ETag', `"${opened.dto.zipSha256}"`)
      .header('X-Content-Type-Options', 'nosniff')
      .send(opened.stream)
  })

  registerLegacyRetiredRoutes(app)
}
