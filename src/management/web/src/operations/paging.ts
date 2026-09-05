export interface PageOptions { limit?: number; cursor?: string | null; [key: string]: string | number | null | undefined }

export function pageUrl(path: string, options: PageOptions = {}): string {
  const limit = options.limit ?? 100
  if (!Number.isInteger(limit) || limit < 1 || limit > 200) throw new Error('PAGE_LIMIT_INVALID')
  const parameters = new URLSearchParams({ limit: String(limit) })
  for (const [key, value] of Object.entries(options)) {
    if (key !== 'limit' && value !== undefined && value !== null && value !== '') parameters.set(key, String(value))
  }
  return `${path}?${parameters}`
}
