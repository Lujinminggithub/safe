import assert from 'node:assert/strict'
import test from 'node:test'
import Fastify from 'fastify'
import { registerHealthRoutes } from '../src/app.ts'

test('readiness requires database and signing keys but tolerates Redis degradation', async () => {
  const app = Fastify()
  registerHealthRoutes(app, {
    database: async () => {},
    signingReady: () => true,
    redisState: () => 'degraded',
  })
  assert.equal((await app.inject({ url: '/healthz' })).statusCode, 200)
  const ready = await app.inject({ url: '/readyz' })
  assert.equal(ready.statusCode, 200)
  assert.equal(ready.json().redis, 'degraded')
  await app.close()
})

test('readiness fails closed when PostgreSQL or signing material is unavailable', async () => {
  const databaseDown = Fastify()
  registerHealthRoutes(databaseDown, {
    database: async () => { throw new Error('offline') },
    signingReady: () => true,
    redisState: () => 'ready',
  })
  assert.equal((await databaseDown.inject({ url: '/readyz' })).statusCode, 503)
  await databaseDown.close()

  const signingDown = Fastify()
  registerHealthRoutes(signingDown, {
    database: async () => {},
    signingReady: () => false,
    redisState: () => 'disabled',
  })
  assert.equal((await signingDown.inject({ url: '/readyz' })).statusCode, 503)
  await signingDown.close()
})
