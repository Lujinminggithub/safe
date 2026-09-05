import { createHash, randomUUID } from 'node:crypto'
import type { Pool } from 'pg'

export interface PublishedPolicy {
  id: string
  generation: number
  canonicalJson: string
  signature: string
  keyId: string
  publishedAt: string
}

interface PublishedPolicyRow {
  id: string
  generation: string
  canonical_json: string
  signature: string
  key_id: string
  published_at: Date | string
}

function record(row: PublishedPolicyRow): PublishedPolicy {
  return {
    id: row.id,
    generation: Number(row.generation),
    canonicalJson: row.canonical_json,
    signature: row.signature,
    keyId: row.key_id,
    publishedAt: new Date(row.published_at).toISOString(),
  }
}

export class PolicyRepository {
  private readonly pool: Pool

  constructor(pool: Pool) {
    this.pool = pool
  }

  async publish(input: { canonicalJson: string; signature: string; actorId: string | null; keyId?: string }): Promise<PublishedPolicy> {
    return this.publishGenerated(input.actorId, () => ({
      canonicalJson: input.canonicalJson,
      signature: input.signature,
      keyId: input.keyId ?? 'policy-key-1',
    }))
  }

  async publishGenerated(actorId: string | null, generate: (generation: number) =>
      Promise<{ canonicalJson: string; signature: string; keyId: string }> | { canonicalJson: string; signature: string; keyId: string }):
      Promise<PublishedPolicy> {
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
      const input = await generate(generation)
      if (Buffer.byteLength(input.canonicalJson, 'utf8') > 4 * 1024 * 1024 ||
          input.signature.length > 8192 || !/^[A-Za-z0-9._:-]{3,128}$/u.test(input.keyId)) {
        throw new Error('POLICY_PUBLICATION_INVALID')
      }
      const id = randomUUID()
      const inserted = await client.query<PublishedPolicyRow>(`
        insert into policy_versions(id, generation, canonical_json, content_sha256, signature, key_id, published_by)
        values($1, $2, $3, $4, $5, $6, $7)
        returning id, generation, canonical_json, signature, key_id, published_at
      `, [
        id,
        generation,
        input.canonicalJson,
        createHash('sha256').update(input.canonicalJson, 'utf8').digest('hex'),
        input.signature,
        input.keyId,
        actorId,
      ])
      await client.query('commit')
      const row = inserted.rows[0]
      if (!row) throw new Error('POLICY_PUBLICATION_FAILED')
      return record(row)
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

  async findById(id: string): Promise<PublishedPolicy | null> {
    const result = await this.pool.query<PublishedPolicyRow>(`
      select id, generation, canonical_json, signature, key_id, published_at
      from policy_versions where id = $1
    `, [id])
    return result.rows[0] ? record(result.rows[0]) : null
  }

  async latest(): Promise<PublishedPolicy | null> {
    const result = await this.pool.query<PublishedPolicyRow>(`
      select id, generation, canonical_json, signature, key_id, published_at
      from policy_versions order by generation desc limit 1
    `)
    return result.rows[0] ? record(result.rows[0]) : null
  }
}
