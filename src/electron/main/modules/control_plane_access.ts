type ManagementEndpoints = {
  readonly endpoints?: readonly {
    readonly httpsUrl?: string
    readonly websocketUrl?: string
  }[]
}

function normalizedControlPlaneOrigin(value: unknown): string | null {
  if (typeof value !== 'string') return null
  try {
    const url = new URL(value)
    if (url.protocol !== 'https:' && url.protocol !== 'wss:') return null
    if (url.username || url.password) return null
    return url.origin
  } catch {
    return null
  }
}

export function collectControlPlaneOrigins(management: ManagementEndpoints): string[] {
  const origins = new Set<string>()
  for (const endpoint of management.endpoints || []) {
    for (const value of [endpoint.httpsUrl, endpoint.websocketUrl]) {
      const origin = normalizedControlPlaneOrigin(value)
      if (origin) origins.add(origin)
    }
  }
  return [...origins]
}

export function isControlPlaneTarget(target: URL | string, origins: readonly string[]): boolean {
  let targetOrigin: string
  try {
    targetOrigin = (target instanceof URL ? target : new URL(target)).origin
  } catch {
    return false
  }
  return origins.includes(targetOrigin)
}

export function matchesControlPlaneAuthority(
  host: string,
  port: number,
  origins: readonly string[],
): boolean {
  const normalizedHost = host.trim().replace(/^\[|\]$/g, '').toLowerCase()
  return origins.some((origin) => {
    try {
      const url = new URL(origin)
      const expectedPort = Number(url.port || 443)
      return (url.protocol === 'https:' || url.protocol === 'wss:') &&
        url.hostname.toLowerCase() === normalizedHost && expectedPort === port
    } catch {
      return false
    }
  })
}
