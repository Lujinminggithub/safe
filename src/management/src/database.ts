import { readdir, readFile } from 'node:fs/promises'
import { join } from 'node:path'
import { Pool, type PoolClient } from 'pg'

export interface MigrationPool {
  connect(): Promise<PoolClient>
}

export function createDatabasePool(databaseUrl: string): Pool {
  return new Pool({
    connectionString: databaseUrl,
    max: 20,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 10_000,
    statement_timeout: 30_000,
    application_name: 'personalsafer-management',
  })
}

export async function runMigrations(pool: MigrationPool, directory: string): Promise<void> {
  const files = (await readdir(directory)).filter((name) => /^\d+_[a-z0-9_]+\.sql$/u.test(name)).sort()
  const client = await pool.connect()
  try {
    await client.query('begin')
    const migrationTable = await client.query<{ present: boolean }>(`
      select exists(
        select 1 from information_schema.tables
        where table_schema = 'public' and table_name = 'schema_migrations'
      ) as present
    `)
    if (!migrationTable.rows[0]?.present) await client.query(`
      create table schema_migrations (
        name text primary key,
        applied_at timestamptz not null default now()
      )
    `)
    for (const name of files) {
      const existing = await client.query<{ name: string }>('select name from schema_migrations where name = $1', [name])
      if (existing.rowCount) continue
      await client.query(await readFile(join(directory, name), 'utf8'))
      await client.query('insert into schema_migrations(name) values($1)', [name])
    }
    await client.query('commit')
  } catch (error) {
    await client.query('rollback')
    throw error
  } finally {
    client.release()
  }
}
