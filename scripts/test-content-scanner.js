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

function scanWithOcr(fileName, keywords = []) {
  return new Promise((resolveScan, reject) => {
    const worker = new Worker(workerPath, {
      workerData: {
        fileName,
        limits,
        rules: { keywords, regexPatterns: [], dictionaries: [], edmRecords: [], idmHashes: [], labels: [] },
        ocr: { enabled: true, languages: ['eng', 'chi_sim'], minConfidence: 0 },
        runtimeResourcesPath: process.env.PS_SCAN_RESOURCES_PATH,
      },
    })
    worker.once('message', (message) => message.success ? resolveScan(message.result) : reject(new Error(message.error)))
    worker.once('error', reject)
  })
}

async function expectScanFailure(fileName, scanAction, expectedCode) {
  try {
    await scanAction(fileName)
  } catch (error) {
    if (String(error.message).toLowerCase().includes(expectedCode.toLowerCase())) return
    throw new Error(`${fileName} failed with an unexpected error: ${error.message}`)
  }
  throw new Error(`${fileName} was accepted; expected ${expectedCode}`)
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

    const corruptZip = join(directory, 'corrupt-office.docx')
    writeFileSync(corruptZip, Buffer.from([0x50, 0x4b, 0x03, 0x04, 0xff, 0xff]))
    await expectScanFailure(corruptZip, (fileName) => scan(fileName, rules), 'end of central directory record signature not found')

    const corruptSevenZip = join(directory, 'corrupt.7z')
    writeFileSync(corruptSevenZip, Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0, 0, 0, 0]))
    await expectScanFailure(corruptSevenZip, (fileName) => scan(fileName, rules), 'SEVEN_ZIP_EXIT_')

    const corruptPdf = join(directory, 'corrupt.pdf')
    writeFileSync(corruptPdf, '%PDF-1.4\ntruncated', 'ascii')
    await expectScanFailure(corruptPdf, (fileName) => scan(fileName, rules), 'Invalid PDF structure')

    const oversizedImage = join(directory, 'oversized.png')
    const oversizedImageContent = Buffer.alloc(limits.maxImageBytes + 1)
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(oversizedImageContent)
    writeFileSync(oversizedImage, oversizedImageContent)
    await expectScanFailure(oversizedImage, scanWithOcr, 'OCR_IMAGE_LIMIT')

    const goldenRules = {
      keywords: ['M2-SENSITIVE'],
      regexPatterns: [],
      dictionaries: [],
      edmRecords: [],
      idmHashes: [],
      labels: [],
    }
    const goldenSamples = [
      ['sensitive-1.txt', 'M2-SENSITIVE payroll export', true],
      ['sensitive-2.txt', 'customer record: m2-sensitive', true],
      ['sensitive-3.txt', 'prefix M2-SENSITIVE suffix', true],
      ['sensitive-4.txt', 'M2-SENSITIVE', true],
      ['benign-1.txt', 'public product documentation', false],
      ['benign-2.txt', 'quarterly meeting schedule', false],
      ['benign-3.txt', 'M2 sensitivity review without the marker', false],
      ['benign-4.txt', 'customer support handbook', false],
    ]
    let truePositive = 0
    let falsePositive = 0
    let falseNegative = 0
    for (const [name, sampleContent, expectedSensitive] of goldenSamples) {
      const samplePath = join(directory, name)
      writeFileSync(samplePath, sampleContent, 'utf8')
      const result = await scan(samplePath, goldenRules)
      const detectedSensitive = result.matches.some((match) => match.kind === 'keyword')
      if (detectedSensitive && expectedSensitive) truePositive++
      else if (detectedSensitive) falsePositive++
      else if (expectedSensitive) falseNegative++
    }
    const precision = truePositive / Math.max(truePositive + falsePositive, 1)
    const recall = truePositive / Math.max(truePositive + falseNegative, 1)
    if (precision !== 1 || recall !== 1) {
      throw new Error(`synthetic golden corpus baseline failed: precision=${precision}, recall=${recall}`)
    }

    if (process.env.PS_OCR_TEST_IMAGE) {
      const expectedText = process.env.PS_OCR_EXPECT_TEXT || ''
      const ocrResult = await scanWithOcr(
        process.env.PS_OCR_TEST_IMAGE,
        expectedText ? [expectedText] : [],
      )
      if (ocrResult.detectedType.family !== 'image' || ocrResult.metrics.extractedTextChars < 1) {
        throw new Error('OCR did not extract text from the supplied image')
      }
      if (!ocrResult.warnings.includes('OCR_COMPLETED')) {
        throw new Error('OCR completion evidence is missing')
      }
      if (expectedText && !ocrResult.matches.some((match) =>
        match.kind === 'keyword' && match.ruleId === expectedText)) {
        throw new Error(`OCR did not recognize expected text: ${expectedText}`)
      }
    }

    process.stdout.write(`Synthetic golden corpus baseline: precision=${precision.toFixed(2)}, recall=${recall.toFixed(2)}.\n`)
    process.stdout.write('Content scanner tests passed.\n')
  } finally {
    rmSync(directory, { recursive: true, force: true })
  }
}

main().catch((error) => {
  process.stderr.write(`${error.stack || error.message}\n`)
  process.exitCode = 1
})
