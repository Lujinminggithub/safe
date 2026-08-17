import { DataType, newDb, type IMemoryDb } from 'pg-mem'

export function newPostgresTestDb(): IMemoryDb {
  const memory = newDb({ autoCreateForeignKeyIndices: true })
  memory.public.registerOperator({
    operator: '~', left: DataType.text, right: DataType.text, returns: DataType.bool,
    implementation: (value: string, pattern: string) => new RegExp(pattern, 'u').test(value),
  })
  return memory
}
