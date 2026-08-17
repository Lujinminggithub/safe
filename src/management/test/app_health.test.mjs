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
    auditOutboxState: async () => ({ state: 'degraded', pendingCount: 2, oldestAgeMs: 120_000,
      maximumAttempts: 3, lastError: 'database unavailable' }),
  })
  assert.equal((await app.inject({ url: '/healthz' })).statusCode, 200)
  const ready = await app.inject({ url: '/readyz' })
  assert.equal(ready.statusCode, 200)
  assert.equal(ready.json().redis, 'degraded')
  assert.deepEqual(ready.json().auditOutbox, { state: 'degraded', pendingCount: 2, oldestAgeMs: 120_000,
    maximumAttempts: 3, lastError: 'database unavailable' })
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

  const storageLow = Fastify()
  registerHealthRoutes(storageLow, { database: async () => {}, signingReady: () => true,
    redisState: () => 'disabled', releaseStorage: async () => { throw new Error('CLIENT_RELEASE_STORAGE_LOW') } })
  assert.equal((await storageLow.inject({ url: '/readyz' })).statusCode, 503)
  await storageLow.close()
})
