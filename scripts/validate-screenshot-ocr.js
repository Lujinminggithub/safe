const { app, nativeImage } = require('electron')
const { existsSync, mkdirSync, readFileSync, writeFileSync } = require('node:fs')
const { resolve } = require('node:path')
const { Worker } = require('node:worker_threads')

const fileName = process.env.PS_SCREENSHOT_OCR_SAMPLE
const keyword = process.env.PS_SCREENSHOT_OCR_KEYWORD || '机密'
if (!fileName || !existsSync(fileName)) throw new Error('PS_SCREENSHOT_OCR_SAMPLE is required')

function variants(image) {
  const { width, height } = image.getSize()
  const bandHeight = Math.min(48, height)
  const lastStart = Math.max(0, height - bandHeight)
  const positions = []
  for (let y = 0; y <= lastStart && positions.length < 47; y += 32) positions.push(y)
  if (positions.at(-1) !== lastStart) positions.push(lastStart)
  const scale = 3
  const output = []
  let totalBytes = 0
  for (const y of positions) {
    const currentHeight = Math.min(bandHeight, height - y)
    const source = image.crop({ x: 0, y, width, height: currentHeight }).toBitmap()
    const scaledWidth = width * scale
    const bitmap = Buffer.allocUnsafe(scaledWidth * currentHeight * scale * 4)
    const row = Buffer.allocUnsafe(scaledWidth * 4)
    for (let sourceY = 0; sourceY < currentHeight; sourceY++) {
      for (let sourceX = 0; sourceX < width; sourceX++) {
        const pixel = source.readUInt32LE((sourceY * width + sourceX) * 4)
        for (let repeatX = 0; repeatX < scale; repeatX++) {
          row.writeUInt32LE(pixel, (sourceX * scale + repeatX) * 4)
        }
      }
      for (let repeatY = 0; repeatY < scale; repeatY++) {
        row.copy(bitmap, (sourceY * scale + repeatY) * scaledWidth * 4)
      }
    }
    const value = nativeImage.createFromBitmap(bitmap, {
      width: scaledWidth, height: currentHeight * scale,
    }).toPNG()
    if (!value.length || totalBytes + value.length > 16 * 1024 * 1024) break
    output.push(Buffer.from(value))
    totalBytes += value.length
  }
  return output
}

const image = nativeImage.createFromBuffer(readFileSync(fileName))
const imageVariants = variants(image)
if (process.env.PS_SCREENSHOT_OCR_DUMP_DIR) {
  mkdirSync(process.env.PS_SCREENSHOT_OCR_DUMP_DIR, { recursive: true })
  imageVariants.forEach((value, index) => writeFileSync(
    resolve(process.env.PS_SCREENSHOT_OCR_DUMP_DIR, `band-${String(index).padStart(2, '0')}.png`), value))
}
if (process.env.PS_SCREENSHOT_OCR_DUMP_ONLY === '1') {
  process.stdout.write(`wrote ${imageVariants.length} OCR bands\n`)
  process.exit(0)
}
const worker = new Worker(resolve(__dirname, '../src/electron/dist-electron/main/content_scan_worker.js'), {
  workerData: {
    fileName,
    limits: {
      maxSourceBytes: 16 * 1024 * 1024, maxExpandedBytes: 32 * 1024 * 1024,
      maxExtractedTextChars: 1024 * 1024, maxArchiveEntries: 32, maxArchiveDepth: 2,
      maxCompressionRatio: 100, maxPdfPages: 10, maxImageBytes: 16 * 1024 * 1024,
    },
    rules: {
      keywords: [keyword], regexPatterns: [], dictionaries: [], edmRecords: [],
      idmHashes: [], labels: [],
    },
    ocr: { enabled: true, languages: ['eng', 'chi_sim'], minConfidence: 0 },
    ocrImageVariants: imageVariants,
    runtimeResourcesPath: resolve(__dirname, '../src/electron'),
  },
})

worker.once('message', (message) => {
  if (!message.success) throw new Error(message.error || 'SCREENSHOT_OCR_FAILED')
  const matched = message.result.matches.some((item) => item.kind === 'keyword' && item.ruleId === keyword)
  process.stdout.write(`${JSON.stringify(message.result, null, 2)}\n`)
  app.exit(matched ? 0 : 1)
})
worker.once('error', (error) => {
  process.stderr.write(`${error?.stack || error}\n`)
  app.exit(1)
})
