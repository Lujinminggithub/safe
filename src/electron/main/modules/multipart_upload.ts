import { basename } from 'node:path'

export type MultipartFilePart = { fieldName: string; fileName: string; contentType: string; data: Buffer }

export function parseMultipartFileParts(contentType: string, body: Buffer): MultipartFilePart[] {
  const boundaryMatch = /(?:^|;)\s*boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(contentType)
  const boundary = boundaryMatch?.[1] || boundaryMatch?.[2]
  if (!boundary || boundary.length > 200) return []
  const delimiter = Buffer.from(`--${boundary}`)
  const separator = Buffer.from(`\r\n--${boundary}`)
  const headerTerminator = Buffer.from('\r\n\r\n')
  const parts: MultipartFilePart[] = []
  const findNextBoundary = (start: number): number => {
    let candidate = body.indexOf(separator, start)
    while (candidate >= 0) {
      const suffix = candidate + separator.length
      const marker = body.subarray(suffix, suffix + 2)
      if (marker.equals(Buffer.from('--')) || marker.equals(Buffer.from('\r\n'))) return candidate
      candidate = body.indexOf(separator, candidate + separator.length)
    }
    return -1
  }
  let cursor = body.indexOf(delimiter)
  while (cursor >= 0 && parts.length < 64) {
    cursor += delimiter.length
    if (body.subarray(cursor, cursor + 2).equals(Buffer.from('--'))) break
    if (body.subarray(cursor, cursor + 2).equals(Buffer.from('\r\n'))) cursor += 2
    const headerEnd = body.indexOf(headerTerminator, cursor)
    if (headerEnd < 0) break
    const next = findNextBoundary(headerEnd + headerTerminator.length)
    if (next < 0) break
    const headers = body.subarray(cursor, headerEnd).toString('latin1')
    const disposition = headers.split('\r\n').find((line) => /^content-disposition:/i.test(line)) || ''
    const nameMatch = /(?:^|;)\s*name="([^"]*)"/i.exec(disposition)
    const fileMatch = /(?:^|;)\s*filename="([^"]*)"/i.exec(disposition)
    const encodedFileMatch = /(?:^|;)\s*filename\*=UTF-8''([^;\s]+)/i.exec(disposition)
    let fileName = fileMatch?.[1] || ''
    if (encodedFileMatch?.[1]) {
      try { fileName = decodeURIComponent(encodedFileMatch[1]) } catch {}
    }
    if (fileName) {
      const typeLine = headers.split('\r\n').find((line) => /^content-type:/i.test(line)) || ''
      parts.push({
        fieldName: nameMatch?.[1] || '',
        fileName: basename(fileName.replace(/\\/g, '/')),
        contentType: typeLine.slice(typeLine.indexOf(':') + 1).trim(),
        data: body.subarray(headerEnd + headerTerminator.length, next),
      })
    }
    cursor = next + 2
  }
  return parts
}
