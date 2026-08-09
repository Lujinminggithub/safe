import assert from 'node:assert/strict'
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import Fastify from 'fastify'
import { registerManagementWeb } from '../src/web_assets.ts'

test('serves no-cache application HTML and immutable built assets', async () => {
  const root = await mkdtemp(join(tmpdir(), 'personalsafer-web-'))
  await mkdir(join(root, 'assets'))
  await writeFile(join(root, 'index.html'), '<!doctype html><div id="app"></div>')
  await writeFile(join(root, 'assets', 'app.js'), 'console.log("ready")')
  const app = Fastify()
  await registerManagementWeb(app, root)

  const index = await app.inject({ url: '/devices/device-1' })
  assert.equal(index.statusCode, 200)
  assert.match(index.headers['cache-control'], /no-cache/u)
  const asset = await app.inject({ url: '/assets/app.js' })
  assert.equal(asset.statusCode, 200)
  assert.match(asset.headers['cache-control'], /immutable/u)
  const unknownApi = await app.inject({ url: '/api/v1/not-found' })
  assert.equal(unknownApi.statusCode, 404)

  await app.close()
  await rm(root, { recursive: true, force: true })
})
