const { createHash } = require('node:crypto')
const { createWriteStream, mkdtempSync, rmSync, writeFileSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const { Worker } = require('node:worker_threads')
const { execFileSync } = require('node:child_process')

const electronRoot = resolve(__dirname, '..', 'src', 'electron')
const workerPath = process.env.PS_CONTENT_WORKER_PATH || join(electronRoot, 'dist-electron', 'main', 'content_scan_worker.js')
const ZipStream = require(join(electronRoot, 'node_modules', 'zip-stream'))

const limits = {
  maxSourceBytes: 8 * 1024 * 1024,
  maxExpandedBytes: 16 * 1024 * 1024,
  maxExtractedTextChars: 1024 * 1024,
  maxArchiveEntries: 32,
  maxArchiveDepth: 2,
  maxCompressionRatio: 100,
  maxPdfPages: 10,
  maxImageBytes: 4 * 1024 * 1024,
}

function scan(fileName, rules) {
  return new Promise((resolveScan, reject) => {
    const worker = new Worker(workerPath, {
      workerData: {
        fileName,
        limits,
        rules,
        ocr: { enabled: false, languages: ['eng'], minConfidence: 50 },
        runtimeResourcesPath: process.env.PS_SCAN_RESOURCES_PATH,
      },
    })
    worker.once('message', (message) => message.success ? resolveScan(message.result) : reject(new Error(message.error)))
    worker.once('error', reject)
  })
}

function scanWithOcr(fileName) {
  return new Promise((resolveScan, reject) => {
    const worker = new Worker(workerPath, {
      workerData: {
        fileName,
        limits,
        rules: { keywords: [], regexPatterns: [], dictionaries: [], edmRecords: [], idmHashes: [], labels: [] },
        ocr: { enabled: true, languages: ['eng', 'chi_sim'], minConfidence: 0 },
        runtimeResourcesPath: process.env.PS_SCAN_RESOURCES_PATH,
      },
    })
    worker.once('message', (message) => message.success ? resolveScan(message.result) : reject(new Error(message.error)))
    worker.once('error', reject)
  })
}

function createOfficeArchive(path, entryName, text) {
  return new Promise((resolveZip, reject) => {
    const output = createWriteStream(path)
    const archive = new ZipStream({ level: 6 })
    output.once('close', resolveZip)
    output.once('error', reject)
    archive.once('error', reject)
    archive.pipe(output)
    archive.entry(
      `<?xml version="1.0"?><w:document xmlns:w="urn:test"><w:body><w:p><w:r><w:t>${text}</w:t></w:r></w:p></w:body></w:document>`,
      { name: entryName },
      (error) => error ? reject(error) : archive.finish(),
    )
  })
}

function createPdf(path, text) {
  const escaped = text.replace(/([\\()])/g, '\\$1')
  const stream = `BT /F1 18 Tf 72 720 Td (${escaped}) Tj ET`
  const objects = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    `<< /Length ${Buffer.byteLength(stream)} >>\nstream\n${stream}\nendstream`,
  ]
  let pdf = '%PDF-1.4\n'
  const offsets = [0]
  objects.forEach((object, index) => {
    offsets.push(Buffer.byteLength(pdf))
    pdf += `${index + 1} 0 obj\n${object}\nendobj\n`
  })
  const xref = Buffer.byteLength(pdf)
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`
  for (let index = 1; index <= objects.length; index++) pdf += `${String(offsets[index]).padStart(10, '0')} 00000 n \n`
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`
  writeFileSync(path, pdf, 'binary')
}

async function main() {
  const directory = mkdtempSync(join(tmpdir(), 'personalsafer-content-'))
  try {
    const disguised = join(directory, 'quarterly-report.dll')
    const content = 'CONFIDENTIAL customer ACME-001 account 6222021234567890'
    writeFileSync(disguised, content, 'utf8')
    const idmHash = createHash('sha256').update(content).digest('hex')
    const rules = {
      keywords: ['confidential'],
      regexPatterns: ['ACME-[0-9]+'],
      dictionaries: [{ id: 'financial', name: 'Financial', terms: ['account', 'customer'], minMatches: 2 }],
      edmRecords: [{ id: 'customer-acme', fields: ['ACME-001', '6222021234567890'], minFieldMatches: 2 }],
      idmHashes: [idmHash],
      labels: [{ id: 'restricted', name: 'Restricted', level: 4, patterns: ['CONFIDENTIAL'], minMatches: 1 }],
    }
    const textResult = await scan(disguised, rules)
    if (textResult.detectedType.family !== 'text') throw new Error('magic/heuristic type did not override extension')
    if (BigInt(textResult.sourceIdentity.size) !== BigInt(Buffer.byteLength(content)) ||
        BigInt(textResult.sourceIdentity.lastWriteFileTime) <= 116444736000000000n) {
      throw new Error('source identity was not captured')
    }
    for (const kind of ['keyword', 'regex', 'dictionary', 'edm', 'idm', 'label']) {
      if (!textResult.matches.some((match) => match.kind === kind)) throw new Error(`${kind} rule did not match`)
    }
    if (textResult.classification?.label !== 'Restricted') throw new Error('classification was not assigned')

    const docx = join(directory, 'sample.bin')
    await createOfficeArchive(docx, 'word/document.xml', 'Office Secret Project-Orchid')
    const docxResult = await scan(docx, { ...rules, keywords: ['Project-Orchid'], idmHashes: [] })
    if (docxResult.detectedType.extension !== 'docx') throw new Error('DOCX container was not identified')
    if (!docxResult.matches.some((match) => match.kind === 'keyword')) throw new Error('DOCX XML text was not scanned')
    if (docxResult.metrics.archiveEntries < 1) throw new Error('archive metrics were not recorded')

    for (const [officeType, entryName] of [['xlsx', 'xl/sharedStrings.xml'], ['pptx', 'ppt/slides/slide1.xml']]) {
      const officePath = join(directory, `${officeType}.data`)
      await createOfficeArchive(officePath, entryName, `${officeType.toUpperCase()}-SECRET-BETA`)
      const officeResult = await scan(officePath, { ...rules, keywords: [`${officeType.toUpperCase()}-SECRET-BETA`], idmHashes: [] })
      if (officeResult.detectedType.extension !== officeType) throw new Error(`${officeType} container was not identified`)
      if (!officeResult.matches.some((match) => match.kind === 'keyword')) throw new Error(`${officeType} XML text was not scanned`)
    }

    const sevenZipInput = join(directory, 'seven-secret.txt')
    const sevenZipArchive = join(directory, 'sample.7z')
    writeFileSync(sevenZipInput, 'SEVENZIP-CONTENT-SECRET', 'utf8')
    const sevenZipExe = join(electronRoot, 'node_modules', '7zip-bin', 'win', 'x64', '7za.exe')
    execFileSync(sevenZipExe, ['a', '-bd', '-y', sevenZipArchive, 'seven-secret.txt'], { cwd: directory, stdio: 'ignore' })
    const sevenZipResult = await scan(sevenZipArchive, { ...rules, keywords: ['SEVENZIP-CONTENT-SECRET'], idmHashes: [] })
    if (sevenZipResult.detectedType.extension !== '7z') throw new Error('7z magic type was not identified')
    if (!sevenZipResult.matches.some((match) => match.kind === 'keyword')) throw new Error('7z content was not scanned')

    const ratioBomb = join(directory, 'ratio-bomb.zip')
    await createOfficeArchive(ratioBomb, 'payload.txt', 'A'.repeat(1024 * 1024))
    let ratioRejected = false
    try { await scan(ratioBomb, { ...rules, idmHashes: [] }) }
    catch (error) { ratioRejected = String(error.message).includes('ARCHIVE_RATIO_LIMIT') }
    if (!ratioRejected) throw new Error('high-ratio archive was not rejected')

    const pdf = join(directory, 'sample.data')
    createPdf(pdf, 'PDF-SECRET-ALPHA')
    const pdfResult = await scan(pdf, { ...rules, keywords: ['PDF-SECRET-ALPHA'], idmHashes: [] })
    if (pdfResult.detectedType.extension !== 'pdf' || pdfResult.metrics.pdfPages !== 1) throw new Error('PDF was not decoded')
    if (!pdfResult.matches.some((match) => match.kind === 'keyword')) throw new Error('PDF text was not scanned')

    if (process.env.PS_OCR_TEST_IMAGE) {
      const ocrResult = await scanWithOcr(process.env.PS_OCR_TEST_IMAGE)
      if (ocrResult.detectedType.family !== 'image' || ocrResult.metrics.extractedTextChars < 1) {
        throw new Error('OCR did not extract text from the supplied image')
      }
    }

    process.stdout.write('Content scanner tests passed.\n')
  } finally {
    rmSync(directory, { recursive: true, force: true })
  }
}

main().catch((error) => {
  process.stderr.write(`${error.stack || error.message}\n`)
  process.exitCode = 1
})
