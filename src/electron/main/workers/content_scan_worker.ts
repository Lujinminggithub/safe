import { parentPort, workerData } from 'node:worker_threads'
import { createHash } from 'node:crypto'
import { access, readFile, stat } from 'node:fs/promises'
import { extname, join } from 'node:path'
import { spawn } from 'node:child_process'
import { pathToFileURL } from 'node:url'
import * as yauzl from 'yauzl'
import { DOMParser } from '@xmldom/xmldom'
import type {
  ContentMatch,
  ContentScanRequest,
  ContentScanResult,
  DetectedFileType,
} from '../modules/content_scan_types'

const request = workerData as ContentScanRequest
const startedAt = Date.now()
let expandedBytes = 0
let archiveEntries = 0
let pdfPages = 0
let ocrLanguagesUsed: string[] = []
let ocrConfidence: number | null = null
const warnings = new Set<string>()

function resourcesRoot(): string | null {
  return request.runtimeResourcesPath ||
    (typeof (process as any).resourcesPath === 'string' ? (process as any).resourcesPath : null)
}

function assertLimit(condition: boolean, code: string): void {
  if (!condition) throw new Error(code)
}

function hasPrefix(buffer: Buffer, bytes: number[]): boolean {
  return bytes.every((value, index) => buffer[index] === value)
}

function detectMagic(buffer: Buffer): DetectedFileType {
  if (buffer.subarray(0, 5).toString('ascii') === '%PDF-') return { extension: 'pdf', mime: 'application/pdf', family: 'pdf', confidence: 'magic' }
  if (hasPrefix(buffer, [0x50, 0x4b, 0x03, 0x04]) || hasPrefix(buffer, [0x50, 0x4b, 0x05, 0x06])) return { extension: 'zip', mime: 'application/zip', family: 'archive', confidence: 'magic' }
  if (hasPrefix(buffer, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return { extension: '7z', mime: 'application/x-7z-compressed', family: 'archive', confidence: 'magic' }
  if (hasPrefix(buffer, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return { extension: 'png', mime: 'image/png', family: 'image', confidence: 'magic' }
  if (hasPrefix(buffer, [0xff, 0xd8, 0xff])) return { extension: 'jpg', mime: 'image/jpeg', family: 'image', confidence: 'magic' }
  if (buffer.subarray(0, 6).toString('ascii') === 'GIF87a' || buffer.subarray(0, 6).toString('ascii') === 'GIF89a') return { extension: 'gif', mime: 'image/gif', family: 'image', confidence: 'magic' }
  if (buffer.subarray(0, 2).toString('ascii') === 'BM') return { extension: 'bmp', mime: 'image/bmp', family: 'image', confidence: 'magic' }
  if (hasPrefix(buffer, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) return { extension: 'ole', mime: 'application/x-ole-storage', family: 'office', confidence: 'magic' }
  if (buffer.subarray(0, 5).toString('ascii') === '{\\rtf') return { extension: 'rtf', mime: 'application/rtf', family: 'text', confidence: 'magic' }
  const sample = buffer.subarray(0, Math.min(buffer.length, 8192))
  let controls = 0
  for (const value of sample) if (value === 0 || (value < 9 || (value > 13 && value < 32))) controls++
  if (sample.length === 0 || controls / sample.length < 0.02) return { extension: 'txt', mime: 'text/plain', family: 'text', confidence: 'heuristic' }
  return { extension: extname(request.fileName).slice(1).toLowerCase() || 'bin', mime: 'application/octet-stream', family: 'binary', confidence: 'heuristic' }
}

function decodeXml(xml: string): string {
  const document = new DOMParser().parseFromString(xml, 'application/xml')
  const values: string[] = []
  const visit = (node: any): void => {
    if (node.nodeType === 3 || node.nodeType === 4) values.push(String(node.nodeValue || ''))
    for (let child = node.firstChild; child; child = child.nextSibling) visit(child)
  }
  visit(document)
  return values.join(' ')
}

function decodeText(buffer: Buffer): string {
  if (buffer.length >= 2 && buffer[0] === 0xff && buffer[1] === 0xfe) return buffer.subarray(2).toString('utf16le')
  if (buffer.length >= 2 && buffer[0] === 0xfe && buffer[1] === 0xff) {
    const swapped = Buffer.allocUnsafe(buffer.length - 2)
    for (let i = 2; i + 1 < buffer.length; i += 2) {
      swapped[i - 2] = buffer[i + 1]
      swapped[i - 1] = buffer[i]
    }
    return swapped.toString('utf16le')
  }
  return buffer.toString('utf8')
}

function boundedText(value: string): string {
  return value.slice(0, request.limits.maxExtractedTextChars)
}

function readEntry(zip: yauzl.ZipFile, entry: yauzl.Entry): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    zip.openReadStream(entry, (error, stream) => {
      if (error || !stream) return reject(error || new Error('ZIP_ENTRY_STREAM_UNAVAILABLE'))
      const chunks: Buffer[] = []
      let length = 0
      stream.on('data', (chunk: Buffer) => {
        length += chunk.length
        if (length > request.limits.maxExpandedBytes) stream.destroy(new Error('ARCHIVE_EXPANDED_LIMIT'))
        else chunks.push(Buffer.from(chunk))
      })
      stream.once('error', reject)
      stream.once('end', () => resolve(Buffer.concat(chunks)))
    })
  })
}

async function extractZip(buffer: Buffer, depth = 0): Promise<{ text: string; type: DetectedFileType }> {
  assertLimit(depth <= request.limits.maxArchiveDepth, 'ARCHIVE_DEPTH_LIMIT')
  const zip = await new Promise<yauzl.ZipFile>((resolve, reject) => {
    yauzl.fromBuffer(buffer, { lazyEntries: true, decodeStrings: true, validateEntrySizes: true }, (error, value) => error || !value ? reject(error || new Error('ZIP_OPEN_FAILED')) : resolve(value))
  })
  const text: string[] = []
  let officeKind: 'docx' | 'xlsx' | 'pptx' | null = null
  await new Promise<void>((resolve, reject) => {
    zip.once('error', reject)
    zip.once('end', resolve)
    zip.on('entry', (entry: yauzl.Entry) => {
      void (async () => {
        archiveEntries++
        assertLimit(archiveEntries <= request.limits.maxArchiveEntries, 'ARCHIVE_ENTRY_LIMIT')
        const name = entry.fileName.replace(/\\/g, '/')
        assertLimit(!name.startsWith('/') && !name.split('/').includes('..'), 'ARCHIVE_PATH_TRAVERSAL')
        if (name.startsWith('word/')) officeKind = 'docx'
        else if (name.startsWith('xl/')) officeKind = 'xlsx'
        else if (name.startsWith('ppt/')) officeKind = 'pptx'
        if (name.endsWith('/')) return zip.readEntry()
        assertLimit(!entry.isEncrypted(), 'ARCHIVE_ENCRYPTED')
        const ratio = entry.compressedSize === 0 ? entry.uncompressedSize : entry.uncompressedSize / entry.compressedSize
        assertLimit(ratio <= request.limits.maxCompressionRatio, 'ARCHIVE_RATIO_LIMIT')
        assertLimit(expandedBytes + entry.uncompressedSize <= request.limits.maxExpandedBytes, 'ARCHIVE_EXPANDED_LIMIT')
        const lower = name.toLowerCase()
        const useful = /\.(xml|rels|txt|csv|json|md|log)$/i.test(lower)
        const nested = /\.(zip|docx|xlsx|pptx)$/i.test(lower) && depth < request.limits.maxArchiveDepth
        if (useful || nested) {
          const content = await readEntry(zip, entry)
          expandedBytes += content.length
          if (nested) {
            const nestedResult = await extractZip(content, depth + 1)
            text.push(nestedResult.text)
          } else {
            text.push(lower.endsWith('.xml') || lower.endsWith('.rels') ? decodeXml(decodeText(content)) : decodeText(content))
          }
        }
        zip.readEntry()
      })().catch((error) => {
        zip.close()
        reject(error)
      })
    })
    zip.readEntry()
  })
  if (officeKind) return {
    text: boundedText(text.join('\n')),
    type: {
      extension: officeKind,
      mime: officeKind === 'docx' ? 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
        : officeKind === 'xlsx' ? 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
          : 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
      family: 'office',
      confidence: 'container',
    },
  }
  return { text: boundedText(text.join('\n')), type: { extension: 'zip', mime: 'application/zip', family: 'archive', confidence: 'container' } }
}

async function extractPdf(buffer: Buffer): Promise<string> {
  const pdfjs = await import('pdfjs-dist/legacy/build/pdf.mjs')
  pdfjs.GlobalWorkerOptions.workerSrc = pathToFileURL(join(__dirname, 'pdf_worker.js')).href
  const resources = resourcesRoot()
  const standardFontDirectory = resources
    ? join(resources, 'pdf-runtime', 'standard_fonts')
    : join(__dirname, '..', '..', 'node_modules', 'pdfjs-dist', 'standard_fonts')
  const loadingTask = pdfjs.getDocument({
    data: new Uint8Array(buffer),
    isEvalSupported: false,
    useSystemFonts: false,
    standardFontDataUrl: `${standardFontDirectory}${process.platform === 'win32' ? '\\' : '/'}`,
  })
  const document = await loadingTask.promise
  pdfPages = Math.min(document.numPages, request.limits.maxPdfPages)
  if (document.numPages > request.limits.maxPdfPages) warnings.add('PDF_PAGE_LIMIT_REACHED')
  const values: string[] = []
  for (let pageNumber = 1; pageNumber <= pdfPages; pageNumber++) {
    const page = await document.getPage(pageNumber)
    const content = await page.getTextContent()
    values.push(content.items.map((item: any) => typeof item.str === 'string' ? item.str : '').join(' '))
    if (values.join('\n').length >= request.limits.maxExtractedTextChars) break
  }
  await document.destroy()
  return boundedText(values.join('\n'))
}

function sevenZipPath(): string {
  const resources = resourcesRoot()
  return resources
    ? join(resources, 'scan-runtime', 'tools', '7za.exe')
    : join(__dirname, '..', '..', 'node_modules', '7zip-bin', 'win', 'x64', '7za.exe')
}

function runSevenZip(arguments_: string[], maxOutputBytes: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const child = spawn(sevenZipPath(), arguments_, { windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] })
    const output: Buffer[] = []
    const errors: Buffer[] = []
    let outputBytes = 0
    child.stdout.on('data', (chunk: Buffer) => {
      outputBytes += chunk.length
      if (outputBytes > maxOutputBytes) child.kill()
      else output.push(Buffer.from(chunk))
    })
    child.stderr.on('data', (chunk: Buffer) => {
      if (errors.reduce((sum, item) => sum + item.length, 0) < 64 * 1024) errors.push(Buffer.from(chunk))
    })
    child.once('error', reject)
    child.once('exit', (code) => {
      if (outputBytes > maxOutputBytes) return reject(new Error('ARCHIVE_EXPANDED_LIMIT'))
      if (code !== 0) return reject(new Error(`SEVEN_ZIP_EXIT_${code}:${Buffer.concat(errors).toString('utf8').slice(0, 256)}`))
      resolve(Buffer.concat(output))
    })
  })
}

async function extractSevenZip(fileName: string, depth = 0): Promise<string> {
  assertLimit(depth <= request.limits.maxArchiveDepth, 'ARCHIVE_DEPTH_LIMIT')
  const listing = (await runSevenZip(['l', '-slt', '-ba', '-bd', '-y', fileName], 4 * 1024 * 1024)).toString('utf8')
  const entries = listing.split(/\r?\n\r?\n/).map((block) => {
    const fields: Record<string, string> = {}
    for (const line of block.split(/\r?\n/)) {
      const separator = line.indexOf(' = ')
      if (separator > 0) fields[line.slice(0, separator)] = line.slice(separator + 3)
    }
    return fields
  }).filter((entry) => entry.Path)
  const text: string[] = []
  for (const entry of entries) {
    if (String(entry.Attributes || '').includes('D')) continue
    archiveEntries++
    assertLimit(archiveEntries <= request.limits.maxArchiveEntries, 'ARCHIVE_ENTRY_LIMIT')
    assertLimit(entry.Encrypted !== '+', 'ARCHIVE_ENCRYPTED')
    const size = Number(entry.Size || 0)
    const packed = Number(entry['Packed Size'] || 0)
    const ratio = packed === 0 ? size : size / packed
    assertLimit(Number.isFinite(size) && size >= 0, 'ARCHIVE_INVALID_SIZE')
    assertLimit(ratio <= request.limits.maxCompressionRatio, 'ARCHIVE_RATIO_LIMIT')
    assertLimit(expandedBytes + size <= request.limits.maxExpandedBytes, 'ARCHIVE_EXPANDED_LIMIT')
    const lower = entry.Path.toLowerCase()
    const useful = /\.(xml|rels|txt|csv|json|md|log)$/i.test(lower)
    const nested = /\.(zip|docx|xlsx|pptx)$/i.test(lower) && depth < request.limits.maxArchiveDepth
    if (!useful && !nested) continue
    const content = await runSevenZip(['e', '-so', '-bd', '-y', '-spd', fileName, entry.Path], Math.min(size + 4096, request.limits.maxExpandedBytes))
    expandedBytes += content.length
    if (nested) text.push((await extractZip(content, depth + 1)).text)
    else text.push(lower.endsWith('.xml') || lower.endsWith('.rels') ? decodeXml(decodeText(content)) : decodeText(content))
    if (text.join('\n').length >= request.limits.maxExtractedTextChars) break
  }
  return boundedText(text.join('\n'))
}

async function extractOcr(buffer: Buffer): Promise<string> {
  if (!request.ocr.enabled) return ''
  assertLimit(buffer.length <= request.limits.maxImageBytes, 'OCR_IMAGE_LIMIT')
  const { createWorker, PSM } = await import('tesseract.js')
  const languages = request.ocr.languages.filter((value) => ['eng', 'chi_sim'].includes(value))
  const resources = resourcesRoot()
  const runtimeRoot = resources
    ? join(resources, 'scan-runtime', 'node_modules')
    : join(__dirname, '..', '..', 'node_modules')
  const langPath = resources
    ? join(resources, 'ocr')
    : join(__dirname, '..', '..', 'ocr')
  const configuredText = [
    ...request.rules.keywords,
    ...request.rules.regexPatterns,
    ...request.rules.dictionaries.flatMap((item) => item.terms),
    ...request.rules.edmRecords.flatMap((item) => item.fields),
    ...request.rules.labels.flatMap((item) => item.patterns),
  ].join('\n')
  const hasHanRules = /\p{Script=Han}/u.test(configuredText)
  const selectedLanguages = (languages.length ? languages : ['eng']).sort((left, right) =>
    Number(right === (hasHanRules ? 'chi_sim' : 'eng')) -
    Number(left === (hasHanRules ? 'chi_sim' : 'eng')))
  ocrLanguagesUsed = [...selectedLanguages]
  const workerPath = join(runtimeRoot, 'tesseract.js', 'src', 'worker-script', 'node', 'index.js')
  try {
    await access(workerPath)
    for (const language of selectedLanguages) {
      await access(join(langPath, `${language}.traineddata.gz`))
    }
  } catch (error: any) {
    throw new Error(`OCR_RUNTIME_MISSING:${error?.path || error?.message || String(error)}`)
  }

  const recognizedText: string[] = []
  let minimumConfidence = 100
  const variants = (request.ocrImageVariants || []).map((value) => Buffer.from(value))
  const variantBytes = variants.reduce((total, value) => total + value.length, 0)
  assertLimit(variants.length <= 48 && variantBytes <= 16 * 1024 * 1024, 'OCR_VARIANTS_LIMIT')
  const hasKeywordMatch = () => request.rules.keywords.some((keyword) =>
    countOccurrences(recognizedText.join('\n'), keyword, true) > 0)
  const trace = (...values: unknown[]) => {
    if (process.env.PS_OCR_TRACE === '1') console.error('[ocr-trace]', ...values)
  }
  trace('languages', selectedLanguages, 'keywords', request.rules.keywords, 'variants', variants.length)
  try {
    for (const language of selectedLanguages) {
      const worker = await createWorker(language, undefined, {
        workerPath,
        langPath,
        gzip: true,
        cacheMethod: 'none',
      })
      try {
        const languageHasConfiguredKeywords = request.rules.keywords.some((keyword) =>
          language === 'chi_sim' ? /\p{Script=Han}/u.test(keyword) : /[a-z0-9]/i.test(keyword))
        if (variants.length > 0 && languageHasConfiguredKeywords) {
          await worker.setParameters({ tessedit_pageseg_mode: PSM.SINGLE_LINE })
          for (let variantIndex = 0; variantIndex < variants.length; variantIndex++) {
            const variant = variants[variantIndex]
            const variantStartedAt = Date.now()
            const result = await worker.recognize(variant)
            minimumConfidence = Math.min(minimumConfidence, Number(result.data.confidence || 0))
            recognizedText.push(result.data.text || '')
            trace('variant', variantIndex, 'ms', Date.now() - variantStartedAt,
              'text', JSON.stringify(result.data.text || ''), 'matched', hasKeywordMatch())
            if (hasKeywordMatch()) break
          }
        }
        if (!hasKeywordMatch()) {
          for (const pageSegMode of [PSM.AUTO, PSM.SINGLE_BLOCK]) {
            await worker.setParameters({ tessedit_pageseg_mode: pageSegMode })
            const result = await worker.recognize(buffer)
            minimumConfidence = Math.min(minimumConfidence, Number(result.data.confidence || 0))
            recognizedText.push(result.data.text || '')
          }
        }
      } finally {
        await worker.terminate()
      }
      if (hasKeywordMatch()) break
    }
    ocrConfidence = minimumConfidence
    if (minimumConfidence < request.ocr.minConfidence) warnings.add('OCR_LOW_CONFIDENCE')
    warnings.add('OCR_MULTIPASS')
    if (variants.length > 0) warnings.add('OCR_TILED')
    warnings.add('OCR_COMPLETED')
    return boundedText(recognizedText.join('\n').normalize('NFKC')
      .replace(/([\p{Script=Han}])\s+(?=[\p{Script=Han}])/gu, '$1'))
  } catch (error: any) {
    throw new Error(`OCR_FAILED:${error?.message || String(error)}`)
  }
}

function countOccurrences(content: string, value: string, allowOcrFuzzy = false): number {
  if (!value) return 0
  let count = 0
  let offset = 0
  const haystack = content.toLocaleLowerCase()
  const needle = value.toLocaleLowerCase()
  while ((offset = haystack.indexOf(needle, offset)) >= 0) {
    count++
    offset += Math.max(needle.length, 1)
  }
  if (count === 0 && /\p{Script=Han}/u.test(needle)) {
    const compact = (input: string) => input.normalize('NFKC').toLocaleLowerCase()
      .replace(/[\p{White_Space}\p{Punctuation}\p{Symbol}]+/gu, '')
    const compactHaystack = compact(content)
    const compactNeedle = compact(value)
    offset = 0
    while (compactNeedle && (offset = compactHaystack.indexOf(compactNeedle, offset)) >= 0) {
      count++
      offset += compactNeedle.length
    }
    if (count === 0 && allowOcrFuzzy && /^\p{Script=Han}{2,}$/u.test(compactNeedle)) {
      for (const run of compactHaystack.match(/\p{Script=Han}+/gu) || []) {
        for (let start = 0; start + compactNeedle.length <= run.length; start++) {
          const candidate = run.slice(start, start + compactNeedle.length)
          let differences = 0
          for (let index = 0; index < compactNeedle.length; index++) {
            if (candidate[index] !== compactNeedle[index] && ++differences > 1) break
          }
          if (differences === 1) count++
        }
      }
    }
  }
  return count
}

function evaluate(text: string, sha256: string, ocr = false): { matches: ContentMatch[]; classification: { label: string; level: number } | null } {
  const matches: ContentMatch[] = []
  for (const keyword of request.rules.keywords) {
    const exactCount = countOccurrences(text, keyword)
    const count = exactCount || countOccurrences(text, keyword, ocr)
    if (!exactCount && count) warnings.add('OCR_FUZZY_KEYWORD')
    if (count) matches.push({ kind: 'keyword', ruleId: keyword, count })
  }
  request.rules.regexPatterns.forEach((pattern, index) => {
    const expression = new RegExp(pattern, 'giu')
    let count = 0
    for (const _ of text.matchAll(expression)) if (++count >= 1000) break
    if (count) matches.push({ kind: 'regex', ruleId: `regex-${index + 1}`, count })
  })
  for (const dictionary of request.rules.dictionaries) {
    const count = dictionary.terms.reduce((sum, term) => sum + countOccurrences(text, term), 0)
    if (count >= dictionary.minMatches) matches.push({ kind: 'dictionary', ruleId: dictionary.id, count })
  }
  for (const record of request.rules.edmRecords) {
    const count = record.fields.filter((field) => countOccurrences(text, field) > 0).length
    if (count >= record.minFieldMatches) matches.push({ kind: 'edm', ruleId: record.id, count })
  }
  if (request.rules.idmHashes.some((hash) => hash.toLowerCase() === sha256)) matches.push({ kind: 'idm', ruleId: sha256, count: 1 })
  let classification: { label: string; level: number } | null = null
  for (const label of request.rules.labels) {
    const count = label.patterns.reduce((sum, pattern) => sum + countOccurrences(text, pattern), 0)
    if (count >= label.minMatches) {
      matches.push({ kind: 'label', ruleId: label.id, count, level: label.level })
      if (!classification || label.level > classification.level) classification = { label: label.name, level: label.level }
    }
  }
  return { matches, classification }
}

async function run(): Promise<ContentScanResult> {
  const fileInfo = await stat(request.fileName, { bigint: true })
  assertLimit(fileInfo.isFile(), 'SOURCE_NOT_REGULAR_FILE')
  assertLimit(fileInfo.size <= BigInt(request.limits.maxSourceBytes), 'SOURCE_SIZE_LIMIT')
  const buffer = await readFile(request.fileName)
  assertLimit(buffer.length <= request.limits.maxSourceBytes, 'SOURCE_SIZE_LIMIT')
  const verifiedInfo = await stat(request.fileName, { bigint: true })
  assertLimit(verifiedInfo.size === fileInfo.size && verifiedInfo.mtimeNs === fileInfo.mtimeNs,
    'SOURCE_CHANGED_DURING_SCAN')
  const sha256 = createHash('sha256').update(buffer).digest('hex')
  let detectedType = detectMagic(buffer)
  let text = ''
  if (detectedType.extension === 'zip') {
    const extracted = await extractZip(buffer)
    detectedType = extracted.type
    text = extracted.text
  } else if (detectedType.family === 'pdf') text = await extractPdf(buffer)
  else if (detectedType.family === 'image') text = await extractOcr(buffer)
  else if (detectedType.family === 'text') text = boundedText(decodeText(buffer))
  else if (detectedType.extension === 'ole') warnings.add('LEGACY_OFFICE_TEXT_EXTRACTION_UNAVAILABLE')
  else if (detectedType.extension === '7z') text = await extractSevenZip(request.fileName)
  const evaluation = evaluate(text, sha256, detectedType.family === 'image')
  const ocrKeywordMatches = detectedType.family === 'image'
    ? evaluation.matches.filter((match) => match.kind === 'keyword').length
    : 0
  return {
    sha256,
    detectedType,
    matches: evaluation.matches,
    classification: evaluation.classification,
    warnings: [...warnings],
    metrics: {
      sourceBytes: buffer.length,
      expandedBytes,
      extractedTextChars: text.length,
      archiveEntries,
      pdfPages,
      durationMs: Date.now() - startedAt,
      ocrLanguages: ocrLanguagesUsed,
      ocrConfidence,
      ocrKeywordRules: detectedType.family === 'image' ? request.rules.keywords.length : 0,
      ocrKeywordMatches,
    },
    sourceIdentity: {
      size: verifiedInfo.size.toString(),
      lastWriteFileTime: (verifiedInfo.mtimeNs / 100n + 116444736000000000n).toString(),
    },
  }
}

void run().then(
  (result) => parentPort?.postMessage({ success: true, result }),
  (error: any) => parentPort?.postMessage({ success: false, error: error?.message || String(error) }),
)
