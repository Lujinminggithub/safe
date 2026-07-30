export type TaskPoolStart = (label: string, waitMs: number, active: number, concurrency: number) => void

type QueuedTask<T> = {
  label: string
  queuedAt: number
  run: () => Promise<T>
  resolve: (value: T) => void
  reject: (error: unknown) => void
}

export class IndependentTaskPool {
  private active = 0
  private readonly queue: QueuedTask<any>[] = []

  constructor(private readonly concurrency: number, private readonly onStart?: TaskPoolStart) {
    if (!Number.isInteger(concurrency) || concurrency < 1) throw new Error('TASK_POOL_CONCURRENCY_INVALID')
  }

  enqueue<T>(label: string, run: () => Promise<T>): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      this.queue.push({ label, queuedAt: Date.now(), run, resolve, reject })
      this.pump()
    })
  }

  status(): { active: number; queued: number; concurrency: number } {
    return { active: this.active, queued: this.queue.length, concurrency: this.concurrency }
  }

  private pump(): void {
    while (this.active < this.concurrency && this.queue.length > 0) {
      const task = this.queue.shift()!
      this.active++
      this.onStart?.(task.label, Date.now() - task.queuedAt, this.active, this.concurrency)
      void task.run().then(task.resolve, task.reject).finally(() => {
        this.active--
        this.pump()
      })
    }
  }
}
