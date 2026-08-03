export type ContentMatchKind = 'keyword' | 'regex' | 'dictionary' | 'edm' | 'idm' | 'label'

export interface ContentMatch {
  kind: ContentMatchKind
  ruleId: string
  count: number
  level?: number
}

export interface DetectedFileType {
  extension: string
  mime: string
  family: 'text' | 'archive' | 'office' | 'pdf' | 'image' | 'binary' | 'unknown'
  confidence: 'magic' | 'container' | 'heuristic'
}

export interface ContentScanMetrics {
  sourceBytes: number
  expandedBytes: number
  extractedTextChars: number
  archiveEntries: number
  pdfPages: number
  durationMs: number
  ocrLanguages?: string[]
  ocrConfidence?: number | null
  ocrKeywordRules?: number
  ocrKeywordMatches?: number
}

export interface ContentScanResult {
  sha256: string
  detectedType: DetectedFileType
  matches: ContentMatch[]
  classification: { label: string; level: number } | null
  warnings: string[]
  metrics: ContentScanMetrics
  sourceIdentity: { size: string; lastWriteFileTime: string }
}

export interface ContentScanLimits {
  maxSourceBytes: number
  maxExpandedBytes: number
  maxExtractedTextChars: number
  maxArchiveEntries: number
  maxArchiveDepth: number
  maxCompressionRatio: number
  maxPdfPages: number
  maxImageBytes: number
}

export interface ContentScanRules {
  keywords: string[]
  regexPatterns: string[]
  dictionaries: Array<{ id: string; name: string; terms: string[]; minMatches: number }>
  edmRecords: Array<{ id: string; fields: string[]; minFieldMatches: number }>
  idmHashes: string[]
  labels: Array<{ id: string; name: string; level: number; patterns: string[]; minMatches: number }>
}

export interface ContentScanRequest {
  fileName: string
  limits: ContentScanLimits
  rules: ContentScanRules
  ocr: { enabled: boolean; languages: string[]; minConfidence: number }
  ocrImageVariants?: Uint8Array[]
  runtimeResourcesPath?: string
}
