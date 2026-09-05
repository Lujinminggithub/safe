import assert from 'node:assert/strict'
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Readable } from 'node:stream'
import test from 'node:test'

import multipart from '@fastify/multipart'
import Fastify from 'fastify'

import { ClientReleaseStore } from '../src/client_release/client_release_store.ts'
import type { PackageReleaseDto } from '../src/client_release/simple_package_service.ts'
import { registerManagementErrorHandler } from '../src/error_handler.ts'
import { registerSimplePackageRoutes } from '../src/routes/simple_packages.ts'

const RELEASE_ID = '123e4567-e89b-42d3-a456-426614174000'
const release: PackageReleaseDto = {
  id: RELEASE_ID,
  version: '2.0.0.1',
  executableName: 'PersonalSafer Setup 2.0.0.1.exe',
  executableSha256: 'a'.repeat(64),
  executableSize: 4,
  zipName: 'PersonalSafer-2.0.0.1.zip',
  zipSha256: 'b'.repeat(64),
  zipSize: 3,
  createdBy: 'admin-1',
  createdAt: '2026-08-17T00:00:00.000Z',
  current: true,
}

function multipartBody(parts: readonly { field: string; filename: string; data: string }[]) {
  const boundary = 'simple-package-boundary'
  const chunks: string[] = []
  for (const part of parts) chunks.push(
    `--${boundary}\r\nContent-Disposition: form-data; name="${part.field}"; filename="${part.filename}"\r\n`,
    `Content-Type: application/octet-stream\r\n\r\n${part.data}\r\n`,
  )
  chunks.push(`--${boundary}--\r\n`)
  return { payload: Buffer.from(chunks.join('')), headers: {
    'content-type': `multipart/form-data; boundary=${boundary}`,
    'x-csrf-token': 'valid-csrf',
  } }
}

async function fixture(role: 'system_admin' | 'policy_admin' = 'system_admin') {
  const root = await mkdtemp(join(tmpdir(), 'ps-simple-routes-'))
  const store = new ClientReleaseStore(root)
  await store.initialize()
  const calls: string[] = []
  const auth = {
    async requireRequestPermission(request: any) {
      if (!request.headers['x-csrf-token']) throw new Error('AUTH_CSRF_INVALID')
      if (role !== 'system_admin') throw new Error('AUTH_FORBIDDEN:client_release.write')
      return { user: { id: 'admin-1', role } }
    },
    async requireReadPermission() {
      if (role !== 'system_admin') throw new Error('AUTH_FORBIDDEN:client_release.read')
      return { user: { id: 'admin-1', role } }
    },
  }
  const service = {
    async publish(input: any) {
      calls.push('publish')
      assert.equal(await readFile(store.tempPath(input.tempName), 'utf8'), 'EXE!')
      await store.discardTemp(input.tempName)
      return release
    },
    async list() { calls.push('list'); return [release] },
    async current() { calls.push('current'); return release },
    async activate() { calls.push('activate'); return release },
    async openCurrent() { calls.push('download'); return { dto: release, stream: Readable.from([Buffer.from('ZIP')]) } },
  }
  const app = Fastify({ bodyLimit: 4096 })
  registerManagementErrorHandler(app)
  await app.register(multipart, { limits: { files: 2, fileSize: 64, fields: 0, parts: 2 } })
  registerSimplePackageRoutes(app, auth as any, service as any, store, { maxFileBytes: 64, maxTotalBytes: 64 })
  return { app, calls, root, cleanup: async () => { await app.close(); await rm(root, { recursive: true, force: true }) } }
}

test('system_admin uploads exactly one installer file and it becomes current', async () => {
  const f = await fixture()
  try {
    const response = await f.app.inject({ method: 'POST', url: '/api/v1/client-package-releases',
      ...multipartBody([{ field: 'installer', filename: release.executableName, data: 'EXE!' }]) })
    assert.equal(response.statusCode, 201)
    assert.deepEqual(response.json(), release)
    assert.deepEqual(f.calls, ['publish'])
    assert.deepEqual(await readdir(join(f.root, 'tmp')), [])
  } finally { await f.cleanup() }
})

test('upload rejects missing CSRF, non-system-admin, extra files, and wrong field names', async () => {
  const missingCsrf = await fixture()
  try {
    const body = multipartBody([{ field: 'installer', filename: release.executableName, data: 'EXE!' }])
    delete (body.headers as Record<string, string>)['x-csrf-token']
    assert.equal((await missingCsrf.app.inject({ method: 'POST', url: '/api/v1/client-package-releases', ...body })).statusCode, 403)
  } finally { await missingCsrf.cleanup() }

  for (const parts of [
    [{ field: 'wrong', filename: release.executableName, data: 'EXE!' }],
    [
      { field: 'installer', filename: release.executableName, data: 'EXE!' },
      { field: 'installer', filename: release.executableName, data: 'EXE2' },
    ],
  ]) {
    const f = await fixture()
    try {
      const response = await f.app.inject({ method: 'POST', url: '/api/v1/client-package-releases',
        ...multipartBody(parts) })
      assert.equal(response.statusCode, 400)
      assert.deepEqual(await readdir(join(f.root, 'tmp')), [])
    } finally { await f.cleanup() }
  }
  const denied = await fixture('policy_admin')
  try {
    const response = await denied.app.inject({ method: 'POST', url: '/api/v1/client-package-releases',
      ...multipartBody([{ field: 'installer', filename: release.executableName, data: 'EXE!' }]) })
    assert.equal(response.statusCode, 403)
  } finally { await denied.cleanup() }
})

test('upload size limits return 413 and remove the temporary file', async () => {
  const f = await fixture()
  try {
    const response = await f.app.inject({ method: 'POST', url: '/api/v1/client-package-releases',
      ...multipartBody([{ field: 'installer', filename: release.executableName, data: 'X'.repeat(65) }]) })
    assert.equal(response.statusCode, 413)
    assert.deepEqual(await readdir(join(f.root, 'tmp')), [])
  } finally { await f.cleanup() }
})

test('list, current, and activation are system_admin-only and activation requires CSRF', async () => {
  const f = await fixture()
  try {
    assert.equal((await f.app.inject({ method: 'GET', url: '/api/v1/client-package-releases' })).statusCode, 200)
    assert.equal((await f.app.inject({ method: 'GET', url: '/api/v1/client-package-current' })).statusCode, 200)
    assert.equal((await f.app.inject({ method: 'POST',
      url: `/api/v1/client-package-releases/${RELEASE_ID}/activate` })).statusCode, 403)
    assert.equal((await f.app.inject({ method: 'POST', url: `/api/v1/client-package-releases/${RELEASE_ID}/activate`,
      headers: { 'x-csrf-token': 'valid-csrf' } })).statusCode, 200)
  } finally { await f.cleanup() }
  const denied = await fixture('policy_admin')
  try {
    assert.equal((await denied.app.inject({ method: 'GET', url: '/api/v1/client-package-releases' })).statusCode, 403)
  } finally { await denied.cleanup() }
})

test('fixed latest ZIP download is public, pointer-resolved, and integrity labelled', async () => {
  const f = await fixture('policy_admin')
  try {
    const response = await f.app.inject({ method: 'GET', url: '/downloads/PersonalSafer-latest.zip' })
    assert.equal(response.statusCode, 200)
    assert.deepEqual(response.rawPayload, Buffer.from('ZIP'))
    assert.equal(response.headers['content-type'], 'application/zip')
    assert.equal(response.headers['content-length'], '3')
    assert.equal(response.headers.etag, `"${release.zipSha256}"`)
    assert.equal(response.headers['cache-control'], 'no-cache')
    assert.match(response.headers['content-disposition']!, /PersonalSafer-latest\.zip/u)
    assert.deepEqual(f.calls, ['download'])
  } finally { await f.cleanup() }
})

test('legacy release, deployment, and enrollment-token endpoints return 410', async () => {
  const f = await fixture()
  try {
    for (const request of [
      { method: 'GET', url: '/api/v1/client-releases' },
      { method: 'POST', url: '/api/v1/client-releases' },
      { method: 'POST', url: `/api/v1/client-releases/${RELEASE_ID}/publish` },
      { method: 'POST', url: `/api/v1/client-releases/${RELEASE_ID}/disable` },
      { method: 'GET', url: '/api/v1/deployment-packages' },
      { method: 'POST', url: `/api/v1/client-releases/${RELEASE_ID}/deployment-packages` },
      { method: 'GET', url: `/api/v1/deployment-downloads/${'t'.repeat(43)}` },
      { method: 'POST', url: `/api/v1/enrollment-tokens/${RELEASE_ID}/revoke` },
    ]) {
      const response = await f.app.inject(request as any)
      assert.equal(response.statusCode, 410, `${request.method} ${request.url}`)
      assert.deepEqual(response.json(), { error: 'CLIENT_RELEASE_LEGACY_RETIRED' })
    }
  } finally { await f.cleanup() }
})
