export interface UsnCheckpoint { journalId: string; nextUsn: string }
export interface UsnChange { path: string; usn: string; reason: number }

interface NativeUsnApi {
  readChanges(input: { volume: string; journalId: string; nextUsn: string; maxRecords: number }): {
    available: boolean
    reset: boolean
    win32Error: number
    details: string
    journalId: string
    nextUsn: string
    records: UsnChange[]
    truncated?: boolean
  }
}

export class UsnJournalReader {
  constructor(private readonly api?: NativeUsnApi) {}

  readSince(volume: string, checkpoint?: UsnCheckpoint, maxRecords = 4096): {
    fallbackToFull: boolean
    reason: string
    paths: string[]
    checkpoint: UsnCheckpoint
    truncated: boolean
  } {
    if (!this.api) return { fallbackToFull: true, reason: 'MALWARE_USN_UNAVAILABLE', paths: [], checkpoint: { journalId: '0', nextUsn: '0' }, truncated: false }
    const result = this.api.readChanges({ volume, journalId: checkpoint?.journalId || '0', nextUsn: checkpoint?.nextUsn || '0',
      maxRecords: Math.max(1, Math.min(4096, maxRecords)) })
    if (!result.available || result.reset) {
      return { fallbackToFull: true, reason: result.reset ? 'MALWARE_USN_JOURNAL_RESET' : result.details,
        paths: [], checkpoint: { journalId: result.journalId, nextUsn: result.nextUsn }, truncated: false }
    }
    return { fallbackToFull: false, reason: '', paths: result.records.map((record) => record.path),
      checkpoint: { journalId: result.journalId, nextUsn: result.nextUsn }, truncated: result.truncated === true }
  }
}
