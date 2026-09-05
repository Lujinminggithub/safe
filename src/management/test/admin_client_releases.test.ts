import assert from 'node:assert/strict'
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Readable } from 'node:stream'
import test from 'node:test'

import multipart from '@fastify/multipart'
import Fastify from 'fastify'
import type { ClientReleaseDto } from '../src/client_release/client_release_types.ts'
import { ClientReleaseStore } from '../src/client_release/client_release_store.ts'
import { registerManagementErrorHandler } from '../src/error_handler.ts'
import { registerAdminClientReleaseRoutes, writeAll } from '../src/routes/admin_client_releases.ts'

const RELEASE_ID = '123e4567-e89b-42d3-a456-426614174000'
const release: ClientReleaseDto = {
  id: RELEASE_ID, tenantId: 'tenant-local', version: '1.0.0.1',
  executableName: 'PersonalSafer Setup 1.0.0.1.exe', executableSha256: 'a'.repeat(64), executableSize: 4,
  sidecarName: 'PersonalSafer Setup 1.0.0.1.psup', sidecarSha256: 'b'.repeat(64), sidecarSize: 8,
  signerFingerprintSha256: 'c'.repeat(64), sidecarMetadata: {
    contentSha256: 'd'.repeat(64), expiresAt: '2027-01-01T00:00:00.000Z', installerSha256: 'a'.repeat(64),
    issuedAt: '2026-01-01T00:00:00.000Z', keyId: 'release-key', manifestSha256: 'e'.repeat(64),
    signature: 'signature', version: '1.0.0.1',
  }, status: 'draft', createdAt: '2026-08-13T00:00:00.000Z', publishedAt: null, disabledAt: null,
}

function multipartBody(parts: readonly { field: string; filename?: string; data: string }[], boundary = 'ps-boundary') {
  const chunks: string[] = []
  for (const part of parts) {
    chunks.push(`--${boundary}\r\n`)
    chunks.push(`Content-Disposition: form-data; name="${part.field}"${part.filename ? `; filename="${part.filename}"` : ''}\r\n`)
    if (part.filename) chunks.push('Content-Type: application/octet-stream\r\n')
    chunks.push(`\r\n${part.data}\r\n`)
  }
  chunks.push(`--${boundary}--\r\n`)
  return { payload: Buffer.from(chunks.join('')), headers: {
    'content-type': `multipart/form-data; boundary=${boundary}`, 'x-csrf-token': 'valid-csrf',
  } }
}

async function fixture(options: { role?: 'system_admin' | 'policy_admin' | 'auditor'; maxFileBytes?: number;
    maxTotalBytes?: number; createError?: Error; withDeployments?: boolean } = {}) {
  const root = await mkdtemp(join(tmpdir(), 'ps-release-route-'))
  const store = new ClientReleaseStore(root)
  await store.initialize()
  const calls: Array<{ action: string; value?: unknown }> = []
  const role = options.role ?? 'system_admin'
  const auth = {
    async requireRequestPermission(request: any, permission: string) {
      if (!request.headers['x-csrf-token']) throw new Error('AUTH_CSRF_INVALID')
      if (role !== 'system_admin') throw new Error(`AUTH_FORBIDDEN:${permission}`)
      return { sessionId: 'session-1', user: { id: 'admin-1', role } }
    },
    async requireReadPermission(_request: any, permission: string) {
      if (role !== 'system_admin') throw new Error(`AUTH_FORBIDDEN:${permission}`)
      return { sessionId: 'session-1', user: { id: 'admin-1', role } }
    },
  }
  const service = {
    async createDraft(input: any, audit?: any) {
      calls.push({ action: 'create', value: input })
      assert.equal(await readFile(store.tempPath(input.executableTempName), 'utf8'), 'EXE!')
      assert.equal(await readFile(store.tempPath(input.sidecarTempName), 'utf8'), 'SIDECAR!')
      if (options.createError) throw options.createError
      await rm(store.tempPath(input.executableTempName), { force: true })
      await rm(store.tempPath(input.sidecarTempName), { force: true })
      if (audit) audits.push({ ...audit, targetId: release.id, details: { result: release.status } })
      return release
    },
    async list() { calls.push({ action: 'list' }); return [release] },
    async publish(id: string, audit?: any) { calls.push({ action: 'publish', value: id })
      if (audit) audits.push({ ...audit, targetId: id }); return { ...release, status: 'published' } },
    async disable(id: string, audit?: any) { calls.push({ action: 'disable', value: id })
      if (audit) audits.push({ ...audit, targetId: id }); return { ...release, status: 'disabled' } },
  }
  const audits: any[] = []
  const app = Fastify({ bodyLimit: Math.max(options.maxTotalBytes ?? 1024, 4096) })
  registerManagementErrorHandler(app)
  await app.register(multipart, { limits: { files: 3, fileSize: options.maxFileBytes ?? 64,
    fields: 1, parts: 3, headerPairs: 32 } })
  registerAdminClientReleaseRoutes(app, auth as any, service as any, store,
    { maxFileBytes: options.maxFileBytes ?? 64, maxTotalBytes: options.maxTotalBytes ?? 1024 },
    options.withDeployments ? {
      async createDeployment(id: string) { calls.push({ action: 'deployment', value: id }); return {
        id: 'token-1', releaseId: id, filename: 'PersonalSafer-1.0.0.1-deployment-abcd1234.zip',
        contentLength: 3, expiresAt: '2026-08-14T00:00:00.000Z',
      } },
      openStream() { return Readable.from([Buffer.from('ZIP')]) },
      createDownloadTicket(deployment: any) { return { ticket: 't'.repeat(43), deploymentId: deployment.id,
        downloadUrl: `/api/v1/deployment-downloads/${'t'.repeat(43)}` } },
      consumeDownloadTicket(ticket: string) {
        if (ticket !== 't'.repeat(43)) throw new Error('DEPLOYMENT_DOWNLOAD_TICKET_INVALID')
        return { deployment: { id: 'token-1', releaseId: RELEASE_ID,
          filename: 'PersonalSafer-1.0.0.1-deployment-abcd1234.zip', contentLength: 3,
          expiresAt: '2026-08-14T00:00:00.000Z' } }
      },
      async activateDownload() { calls.push({ action: 'activateDownload' }) },
      async listDeployments() { return [{ id: 'token-1', releaseId: RELEASE_ID, version: '1.0.0.1',
        createdAt: '2026-08-13T00:00:00.000Z', expiresAt: '2026-08-14T00:00:00.000Z', status: 'unused',
        usedAt: null, revokedAt: null }] },
      async finishDownload() { calls.push({ action: 'finishDownload' }) },
      async revokeToken(id: string) { calls.push({ action: 'revoke', value: id }) },
    } as any : undefined)
  return { app, root, store, calls, audits, cleanup: async () => { await app.close(); await rm(root, { recursive: true, force: true }) } }
}

const validParts = [
  { field: 'installer', filename: release.executableName, data: 'EXE!' },
  { field: 'sidecar', filename: release.sidecarName, data: 'SIDECAR!' },
]

test('system admin streams exactly installer and sidecar into a draft without leaking paths', async () => {
  const f = await fixture()
  try {
    const response = await f.app.inject({ method: 'POST', url: '/api/v1/client-releases', ...multipartBody(validParts) })
    assert.equal(response.statusCode, 201)
    assert.deepEqual(response.json(), release)
    assert.equal(JSON.stringify(response.json()).includes(f.root), false)
    const input = f.calls[0]?.value as any
    assert.equal(input.version, '1.0.0.1')
    assert.equal(input.executableName, release.executableName)
    assert.equal(input.sidecarName, release.sidecarName)
    assert.equal(f.audits[0].action, 'client_release.upload')
    assert.equal(JSON.stringify(f.audits).includes(f.root), false)
  } finally { await f.cleanup() }
})

test('writeAll retries short FileHandle writes until the complete chunk is persisted', async () => {
  const writes: string[] = []
  await writeAll({ async write(data: Uint8Array, offset: number, length: number) {
    const written = Math.min(2, length)
    writes.push(Buffer.from(data.subarray(offset, offset + written)).toString())
    return { bytesWritten: written, buffer: data }
  } } as any, Buffer.from('abcdef'))
  assert.equal(writes.join(''), 'abcdef')
})

test('upload rejects missing, extra, duplicate, non-file, and mismatched file parts', async () => {
  for (const parts of [
    validParts.slice(0, 1),
    [...validParts, { field: 'extra', filename: 'extra.bin', data: 'x' }],
    [validParts[0]!, validParts[0]!, validParts[1]!],
    [...validParts, { field: 'note', data: 'x' }],
    [validParts[0]!, { ...validParts[1]!, filename: 'PersonalSafer Setup 2.0.0.psup' }],
  ]) {
    const f = await fixture()
    try {
      const response = await f.app.inject({ method: 'POST', url: '/api/v1/client-releases', ...multipartBody(parts) })
      assert.equal(response.statusCode, 400)
      assert.equal(f.calls.length, 0)
      assert.deepEqual(await readdir(join(f.root, 'tmp')), [])
    } finally { await f.cleanup() }
  }
})

test('upload rejects missing CSRF and non-system-admin before creating temporary files', async () => {
  for (const role of ['system_admin', 'policy_admin'] as const) {
    const f = await fixture({ role })
    try {
      const body = multipartBody(validParts)
      if (role === 'system_admin') delete (body.headers as any)['x-csrf-token']
      const response = await f.app.inject({ method: 'POST', url: '/api/v1/client-releases', ...body })
      assert.equal(response.statusCode, 403)
      assert.deepEqual(await readdir(join(f.root, 'tmp')), [])
    } finally { await f.cleanup() }
  }
})

test('upload size failures and service failures remove every route-owned temporary file', async () => {
  for (const f of [await fixture({ maxFileBytes: 4 }), await fixture({ maxFileBytes: 8, maxTotalBytes: 10 }),
    await fixture({ createError: new Error('RELEASE_HASH_MISMATCH') })]) {
    try {
      const response = await f.app.inject({ method: 'POST', url: '/api/v1/client-releases', ...multipartBody(validParts) })
      assert.ok([400, 413].includes(response.statusCode))
      assert.deepEqual(await readdir(join(f.root, 'tmp')), [])
    } finally { await f.cleanup() }
  }
})

test('truncated multipart upload is rejected and cleaned', async () => {
  const f = await fixture()
  try {
    const body = multipartBody(validParts)
    const response = await f.app.inject({ method: 'POST', url: '/api/v1/client-releases', headers: body.headers,
      payload: body.payload.subarray(0, body.payload.length - 12) })
    assert.equal(response.statusCode, 400)
    assert.deepEqual(await readdir(join(f.root, 'tmp')), [])
  } finally { await f.cleanup() }
})

test('list and lifecycle routes enforce permissions and return public DTOs', async () => {
  const f = await fixture()
  try {
    const listed = await f.app.inject({ method: 'GET', url: '/api/v1/client-releases' })
    assert.equal(listed.statusCode, 200)
    assert.deepEqual(listed.json(), { releases: [release] })
    assert.equal(JSON.stringify(listed.json()).includes('objectKey'), false)
    for (const action of ['publish', 'disable']) {
      const response = await f.app.inject({ method: 'POST', url: `/api/v1/client-releases/${RELEASE_ID}/${action}`,
        headers: { 'x-csrf-token': 'valid-csrf' } })
      assert.equal(response.statusCode, 200)
      assert.equal(f.audits.at(-1).action, `client_release.${action}`)
    }
  } finally { await f.cleanup() }
})

test('list and lifecycle routes reject unauthorized roles and lifecycle writes require CSRF', async () => {
  const denied = await fixture({ role: 'policy_admin' })
  try {
    const listed = await denied.app.inject({ method: 'GET', url: '/api/v1/client-releases' })
    assert.equal(listed.statusCode, 403)
    const published = await denied.app.inject({ method: 'POST',
      url: `/api/v1/client-releases/${RELEASE_ID}/publish`, headers: { 'x-csrf-token': 'valid-csrf' } })
    assert.equal(published.statusCode, 403)
    assert.equal(denied.calls.length, 0)
  } finally { await denied.cleanup() }

  const missingCsrf = await fixture()
  try {
    const response = await missingCsrf.app.inject({ method: 'POST',
      url: `/api/v1/client-releases/${RELEASE_ID}/disable` })
    assert.equal(response.statusCode, 403)
    assert.equal(missingCsrf.calls.length, 0)
  } finally { await missingCsrf.cleanup() }
})

test('deployment download is CSRF protected and returns a bounded attachment response', async () => {
  const f = await fixture({ withDeployments: true })
  try {
    const missing = await f.app.inject({ method: 'POST',
      url: `/api/v1/client-releases/${RELEASE_ID}/deployment-packages` })
    assert.equal(missing.statusCode, 403)
    const response = await f.app.inject({ method: 'POST',
      url: `/api/v1/client-releases/${RELEASE_ID}/deployment-packages`,
      headers: { 'x-csrf-token': 'valid-csrf' } })
    assert.equal(response.statusCode, 201)
    const created = response.json()
    assert.equal(created.deploymentId, 'token-1')
    assert.equal(created.downloadUrl, `/api/v1/deployment-downloads/${'t'.repeat(43)}`)
    assert.equal(response.headers['cache-control'], 'no-store')
    assert.equal(response.headers['referrer-policy'], 'no-referrer')
    const downloaded = await f.app.inject({ method: 'GET', url: created.downloadUrl })
    assert.equal(downloaded.statusCode, 200)
    assert.equal(downloaded.body, 'ZIP')
    assert.equal(downloaded.headers['content-type'], 'application/zip')
    assert.equal(downloaded.headers['content-length'], '3')
    assert.match(String(downloaded.headers['content-disposition']), /^attachment; filename="PersonalSafer-[^"]+\.zip"/u)
    assert.equal(downloaded.headers['cache-control'], 'no-store')
    assert.equal(downloaded.headers['x-content-type-options'], 'nosniff')
    assert.equal(downloaded.headers['referrer-policy'], 'no-referrer')
    const listed = await f.app.inject({ method: 'GET', url: '/api/v1/deployment-packages' })
    assert.equal(listed.statusCode, 200)
    assert.equal(JSON.stringify(listed.json()).includes('tokenHash'), false)
    assert.equal(JSON.stringify(listed.json()).includes('tokenFingerprint'), false)
    assert.equal(JSON.stringify(listed.json()).includes(f.root), false)
  } finally { await f.cleanup() }

  const denied = await fixture({ role: 'policy_admin', withDeployments: true })
  try {
    const response = await denied.app.inject({ method: 'POST',
      url: `/api/v1/client-releases/${RELEASE_ID}/deployment-packages`,
      headers: { 'x-csrf-token': 'valid-csrf' } })
    assert.equal(response.statusCode, 403)
    assert.equal(denied.calls.some((call) => call.action === 'deployment'), false)
    assert.equal((await denied.app.inject({ method: 'GET', url: '/api/v1/deployment-packages' })).statusCode, 403)
  } finally { await denied.cleanup() }
})

test('release errors map to stable validation, conflict, and upload-limit responses', async () => {
  const cases = [
    ['RELEASE_SIGNATURE_INVALID', 400], ['RELEASE_HASH_MISMATCH', 400], ['RELEASE_STATE_INVALID', 409],
    ['RELEASE_DUPLICATE', 409], ['RELEASE_UPLOAD_TOO_LARGE', 413],
  ] as const
  for (const [code, status] of cases) {
    const app = Fastify(); registerManagementErrorHandler(app)
    app.get('/', async () => { throw new Error(code) })
    const response = await app.inject('/')
    assert.equal(response.statusCode, status); assert.deepEqual(response.json(), { error: code })
    await app.close()
  }
})

test('internal release errors are never exposed as public validation failures', async () => {
  for (const code of ['RELEASE_INSERT_FAILED', 'RELEASE_OBJECT_INVALID', 'RELEASE_PREPARED_INVALID']) {
    const app = Fastify(); registerManagementErrorHandler(app)
    app.get('/', async () => { throw new Error(code) })
    const response = await app.inject('/')
    assert.equal(response.statusCode, 500)
    assert.deepEqual(response.json(), { error: 'INTERNAL_ERROR' })
    await app.close()
  }
})

test('production multipart plugin limits map file count to stable 400 and file size to stable 413', async () => {
  for (const [parts, expectedStatus, expectedCode] of [
    [[...validParts, { field: 'extra', filename: 'extra.bin', data: 'x' }], 400, 'RELEASE_UPLOAD_PARTS_INVALID'],
    [[{ ...validParts[0]!, data: 'TOO-LARGE' }, validParts[1]!], 413, 'RELEASE_UPLOAD_TOO_LARGE'],
  ] as const) {
    const f = await fixture({ maxFileBytes: 8, maxTotalBytes: 16 })
    try {
      const response = await f.app.inject({ method: 'POST', url: '/api/v1/client-releases', ...multipartBody(parts) })
      assert.equal(response.statusCode, expectedStatus)
      assert.deepEqual(response.json(), { error: expectedCode })
      assert.deepEqual(await readdir(join(f.root, 'tmp')), [])
    } finally { await f.cleanup() }
  }
})
