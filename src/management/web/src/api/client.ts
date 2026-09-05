export class ApiError extends Error {
  readonly status: number
  readonly code: string

  constructor(status: number, code: string) {
    super(code)
    this.status = status
    this.code = code
  }
}

let csrfToken: string | null = null

export function setCsrfToken(value: string | null): void {
  csrfToken = value
}

export async function apiResponse(path: string, init: RequestInit = {}): Promise<Response> {
  const method = (init.method ?? 'GET').toUpperCase()
  const headers = new Headers(init.headers)
  headers.set('accept', 'application/json')
  if (init.body !== undefined && !headers.has('content-type')) headers.set('content-type', 'application/json')
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method) && csrfToken) headers.set('x-csrf-token', csrfToken)
  const response = await fetch(path, { ...init, method, headers, credentials: 'include' })
  if (!response.ok) {
    const body = await response.json().catch(() => ({ error: 'REQUEST_FAILED' })) as { error?: string }
    throw new ApiError(response.status, body.error ?? 'REQUEST_FAILED')
  }
  return response
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await apiResponse(path, init)
  if (response.status === 204) return undefined as T
  return response.json() as Promise<T>
}

export function uploadForm<T>(path: string, body: FormData, onProgress: (percent: number) => void): Promise<T> {
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest()
    request.open('POST', path)
    request.withCredentials = true
    request.setRequestHeader('accept', 'application/json')
    if (csrfToken) request.setRequestHeader('x-csrf-token', csrfToken)
    request.upload.onprogress = (event) => {
      if (event.lengthComputable && event.total > 0) onProgress(Math.min(99, Math.round(event.loaded * 100 / event.total)))
    }
    request.onerror = () => reject(new ApiError(0, 'MANAGEMENT_UNAVAILABLE'))
    request.onload = () => {
      let result: unknown
      try { result = JSON.parse(request.responseText) } catch { result = undefined }
      if (request.status < 200 || request.status >= 300) {
        const code = typeof result === 'object' && result !== null && 'error' in result ? String(result.error) : 'REQUEST_FAILED'
        reject(new ApiError(request.status, code)); return
      }
      onProgress(100); resolve(result as T)
    }
    request.send(body)
  })
}
