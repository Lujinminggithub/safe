const assert = require('node:assert/strict')
const { mkdtempSync, rmSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join } = require('node:path')
const { buildSync } = require('../src/electron/node_modules/esbuild')

const outputDirectory = mkdtempSync(join(tmpdir(), 'ps-upload-test-'))
const output = join(outputDirectory, 'multipart.cjs')

try {
  buildSync({
    entryPoints: [join(__dirname, '..', 'src', 'electron', 'main', 'modules', 'multipart_upload.ts')],
    bundle: true,
    platform: 'node',
    format: 'cjs',
    outfile: output,
    logLevel: 'silent',
  })
  const { parseMultipartFileParts } = require(output)
  const boundary = 'PersonalSaferBoundary'
  const first = Buffer.concat([Buffer.from([0, 1, 2, 13, 10, 255]), Buffer.from(`\r\n--${boundary}X-not-a-boundary`)])
  const second = Buffer.from('机密 upload text', 'utf8')
  const body = Buffer.concat([
    Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="metadata"\r\n\r\nvalue\r\n`),
    Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="file1"; filename="binary.bin"\r\nContent-Type: application/octet-stream\r\n\r\n`),
    first,
    Buffer.from(`\r\n--${boundary}\r\nContent-Disposition: form-data; name="file2"; filename*=UTF-8''%E6%9C%BA%E5%AF%86.txt\r\nContent-Type: text/plain\r\n\r\n`),
    second,
    Buffer.from(`\r\n--${boundary}--\r\n`),
  ])
  const parts = parseMultipartFileParts(`multipart/form-data; boundary="${boundary}"`, body)
  assert.equal(parts.length, 2)
  assert.equal(parts[0].fileName, 'binary.bin')
  assert.deepEqual(parts[0].data, first)
  assert.equal(parts[1].fileName, '机密.txt')
  assert.deepEqual(parts[1].data, second)
  assert.deepEqual(parseMultipartFileParts('multipart/form-data', body), [])
  console.log('Multipart upload parsing gate passed.')
} finally {
  rmSync(outputDirectory, { recursive: true, force: true })
}
