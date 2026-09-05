import assert from 'node:assert/strict'
import test from 'node:test'
import Fastify from 'fastify'
import { registerAdminQueryRoutes } from '../src/routes/admin_queries.ts'

test('device detail API selects and returns the installation identifier', async () => {
  const queries = []
  const pool = { query: async (sql) => {
    queries.push(sql)
    if (/from devices where id/u.test(sql)) return { rows: [{ id: 'device-1', installation_id: 'install-1' }] }
    return { rows: [] }
  } }
  const app = Fastify()
  registerAdminQueryRoutes(app, { requireReadPermission: async () => {} }, pool)
  const response = await app.inject({ url: '/api/v1/devices/device-1' })
  assert.equal(response.statusCode, 200)
  assert.equal(response.json().device.installation_id, 'install-1')
  assert.match(queries[0], /installation_id/u)
  await app.close()
})
