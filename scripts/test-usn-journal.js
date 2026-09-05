const { strict: assert } = require('node:assert')
const { existsSync, readFileSync } = require('node:fs')
const { join, resolve } = require('node:path')

const root = resolve(__dirname, '..')

function main() {
  const sourcePath = join(root, 'src', 'native', 'src', 'edr', 'usn_journal.cpp')
  const adapterPath = join(root, 'src', 'electron', 'main', 'modules', 'usn_journal.ts')
  assert(existsSync(sourcePath), 'native USN journal reader is missing')
  assert(existsSync(adapterPath), 'USN journal adapter is missing')
  const source = readFileSync(sourcePath, 'utf8')
  const adapter = readFileSync(adapterPath, 'utf8')
  for (const symbol of ['FSCTL_QUERY_USN_JOURNAL', 'FSCTL_ENUM_USN_DATA', 'OpenFileById', 'GetFinalPathNameByHandleW']) {
    assert(source.includes(symbol), `USN implementation omits ${symbol}`)
  }
  assert(source.includes('MALWARE_USN_MAX_RECORDS'), 'USN reads have no record bound')
  assert(source.includes('GetLogicalDriveStringsW'), 'fixed-volume enumeration is missing')
  assert(source.includes('enumerateFixedVolumes'), 'fixed-volume enumeration is not exported')
  assert(adapter.includes('MALWARE_USN_JOURNAL_RESET'), 'journal reset does not trigger full-enumeration fallback')
  process.stdout.write('USN journal incremental scan contract passed.\n')
}

main()
