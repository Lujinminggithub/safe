declare module 'yauzl' {
  import type { Readable } from 'node:stream'

  export interface Entry {
    fileName: string
    compressedSize: number
    uncompressedSize: number
    isEncrypted(): boolean
  }

  export class ZipFile {
    openReadStream(entry: Entry, callback: (error: Error | null, stream?: Readable) => void): void
    readEntry(): void
    close(): void
    once(event: 'error', listener: (error: Error) => void): this
    once(event: 'end', listener: () => void): this
    on(event: 'entry', listener: (entry: Entry) => void): this
  }

  export function fromBuffer(buffer: Buffer, options: {
    lazyEntries?: boolean
    decodeStrings?: boolean
    validateEntrySizes?: boolean
  }, callback: (error: Error | null, zipFile?: ZipFile) => void): void
}
