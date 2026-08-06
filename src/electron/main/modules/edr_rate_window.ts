export interface EdrTimedValue<T> {
  timestampMs: number
  value: T
}

export class EdrRateWindow<T> {
  private readonly windows = new Map<string, EdrTimedValue<T>[]>()

  constructor(private readonly maxKeys = 8192, private readonly maxValuesPerKey = 10_000) {}

  add(key: string, timestampMs: number, windowMs: number, value: T): EdrTimedValue<T>[] {
    const cutoff = timestampMs - windowMs
    const values = (this.windows.get(key) || []).filter((item) => item.timestampMs >= cutoff && item.timestampMs <= timestampMs)
    values.push({ timestampMs, value })
    if (values.length > this.maxValuesPerKey) values.splice(0, values.length - this.maxValuesPerKey)
    this.windows.delete(key)
    this.windows.set(key, values)
    while (this.windows.size > this.maxKeys) {
      const oldest = this.windows.keys().next().value
      if (typeof oldest !== 'string') break
      this.windows.delete(oldest)
    }
    return values
  }

  clear(key?: string): void {
    if (key === undefined) this.windows.clear()
    else this.windows.delete(key)
  }
}
