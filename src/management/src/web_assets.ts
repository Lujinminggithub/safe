import type { FastifyInstance } from 'fastify'
import fastifyStatic from '@fastify/static'

export async function registerManagementWeb(app: FastifyInstance, root: string): Promise<void> {
  await app.register(fastifyStatic, {
    root,
    wildcard: false,
    index: false,
    immutable: true,
    maxAge: '1y',
  })
  const sendApplication = async (request: { url: string }, reply: any) => {
    if (request.url.startsWith('/api/')) return reply.code(404).send({ error: 'ROUTE_NOT_FOUND' })
    return reply.header('cache-control', 'no-cache, no-store, must-revalidate')
      .sendFile('index.html', { cacheControl: false })
  }
  app.get('/', sendApplication)
  app.get('/*', sendApplication)
}
