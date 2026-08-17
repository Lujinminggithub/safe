import { randomUUID } from 'node:crypto'

import { hashBootstrapPassword } from './passwords.ts'

export interface BootstrapAdminQueryResult {
  rows: Array<{ present?: boolean }>
}

export interface BootstrapAdminClient {
  query(sql: string, values?: unknown[]): Promise<BootstrapAdminQueryResult>
  release(error?: Error | boolean): void
}

export interface BootstrapAdminPool {
  connect(): Promise<BootstrapAdminClient>
}

export async function ensureBootstrapAdmin(pool: BootstrapAdminPool): Promise<void> {
  const client = await pool.connect()
  let discardClient = false
  try {
    await client.query('begin')
    await client.query('lock table admin_users in share row exclusive mode')
    const existingUsers = await client.query('select exists(select 1 from admin_users) as present')
    if (!existingUsers.rows[0]?.present) {
      const passwordHash = await hashBootstrapPassword('admin123')
      await client.query(`
        insert into admin_users(
          id, username, password_hash, role, must_change_password, must_enroll_totp
        )
        values($1, 'admin', $2, 'system_admin', true, false)
        on conflict (username) do nothing
      `, [randomUUID(), passwordHash])
    }
    await client.query('commit')
  } catch (error) {
    try {
      await client.query('rollback')
    } catch {
      discardClient = true
      // Preserve the original database error when rollback itself fails.
    }
    throw error
  } finally {
    client.release(discardClient || undefined)
  }
}
