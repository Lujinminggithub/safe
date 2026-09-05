const MAX_DEPTH = 64

function encode(value: unknown, depth: number, ancestors: Set<object>): string {
  if (depth > MAX_DEPTH) throw new Error('CANONICAL_JSON_DEPTH_EXCEEDED')
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value)
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('CANONICAL_JSON_VALUE_INVALID')
    return JSON.stringify(value)
  }
  if (typeof value !== 'object' || ancestors.has(value)) throw new Error('CANONICAL_JSON_VALUE_INVALID')
  ancestors.add(value)
  try {
    if (Array.isArray(value)) return `[${value.map((item) => encode(item, depth + 1, ancestors)).join(',')}]`
    const prototype = Object.getPrototypeOf(value)
    if (prototype !== Object.prototype && prototype !== null) throw new Error('CANONICAL_JSON_VALUE_INVALID')
    const source = value as Record<string, unknown>
    return `{${Object.keys(source).sort().map((key) => `${JSON.stringify(key)}:${encode(source[key], depth + 1, ancestors)}`).join(',')}}`
  } finally {
    ancestors.delete(value)
  }
}

export function canonicalJson(value: unknown): string {
  return encode(value, 0, new Set<object>())
}
