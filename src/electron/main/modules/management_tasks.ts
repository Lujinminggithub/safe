import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'

type TaskStatus = 'running' | 'succeeded' | 'failed'
interface TaskRecord { taskId: string; nonce: string; status: TaskStatus; result: Record<string, unknown>; updatedAt: string }
interface TaskDocument { version: 1; tasks: TaskRecord[] }

export class ManagementTaskStore {
  private document: TaskDocument
  constructor(private readonly path: string) { this.document = this.load() }
  begin(taskId: string, nonce: string): 'new' | 'running' | 'completed' {
    if (!/^[A-Za-z0-9._:-]{1,128}$/u.test(taskId) || !/^[A-Za-z0-9._:-]{1,128}$/u.test(nonce)) {
      throw new Error('MANAGEMENT_TASK_ID_INVALID')
    }
    const existing = this.document.tasks.find((task) => task.taskId === taskId)
    if (existing) {
      if (existing.nonce !== nonce) throw new Error('MANAGEMENT_TASK_IDEMPOTENCY_CONFLICT')
      return existing.status === 'running' ? 'running' : 'completed'
    }
    this.document.tasks.push({ taskId, nonce, status: 'running', result: {}, updatedAt: new Date().toISOString() })
    this.trim(); this.persist(); return 'new'
  }
  complete(taskId: string, nonce: string, status: Exclude<TaskStatus, 'running'>, result: Record<string, unknown>): void {
    const task = this.document.tasks.find((item) => item.taskId === taskId)
    if (!task || task.nonce !== nonce) throw new Error('MANAGEMENT_TASK_NOT_RUNNING')
    if (Buffer.byteLength(JSON.stringify(result), 'utf8') > 64 * 1024) throw new Error('MANAGEMENT_TASK_RESULT_TOO_LARGE')
    task.status = status; task.result = structuredClone(result); task.updatedAt = new Date().toISOString(); this.persist()
  }
  result(taskId: string): TaskRecord | null {
    const task = this.document.tasks.find((item) => item.taskId === taskId)
    return task ? structuredClone(task) : null
  }
  private trim(): void { if (this.document.tasks.length > 4096) this.document.tasks.splice(0, this.document.tasks.length - 4096) }
  private load(): TaskDocument {
    try { const value = JSON.parse(readFileSync(this.path, 'utf8')) as TaskDocument
      return value.version === 1 && Array.isArray(value.tasks) ? value : { version: 1, tasks: [] }
    } catch { return { version: 1, tasks: [] } }
  }
  private persist(): void { mkdirSync(dirname(this.path), { recursive: true }); const temporary = `${this.path}.tmp-${process.pid}`
    writeFileSync(temporary, JSON.stringify(this.document), { encoding: 'utf8', mode: 0o600 }); renameSync(temporary, this.path) }
}
