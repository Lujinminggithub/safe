import { createHash, randomUUID } from 'node:crypto'
import type { Pool } from 'pg'

export interface PublishedPolicy {
  id: string
  generation: number
  canonicalJson: string
  signature: string
}

export class PolicyRepository {
  private readonly pool: Pool

  constructor(pool: Pool) {
    this.pool = pool
  }

  async publish(input: { canonicalJson: string; signature: string; actorId: string | null }): Promise<PublishedPolicy> {
    const client = await this.pool.connect()
    try {
      await client.query('begin')
      const generationResult = await client.query<{ generation: string }>(`
        insert into policy_generation(singleton, generation) values(true, 1)
        on conflict(singleton) do update set generation = policy_generation.generation + 1
        returning generation
      `)
      const generation = Number(generationResult.rows[0]?.generation)
      if (!Number.isSafeInteger(generation) || generation < 1) throw new Error('POLICY_GENERATION_INVALID')
      const id = randomUUID()
      await client.query(`
        insert into policy_versions(id, generation, canonical_json, content_sha256, signature, published_by)
        values($1, $2, $3, $4, $5, $6)
      `, [
        id,
        generation,
        input.canonicalJson,
        createHash('sha256').update(input.canonicalJson, 'utf8').digest('hex'),
        input.signature,
        input.actorId,
      ])
      await client.query('commit')
      return { id, generation, canonicalJson: input.canonicalJson, signature: input.signature }
    } catch (error) {
      await client.query('rollback')
      throw error
    } finally {
      client.release()
    }
  }

  async replacePublished(_id: string, _canonicalJson: string): Promise<never> {
    throw new Error('POLICY_IMMUTABLE')
  }
}
