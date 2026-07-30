const assert = require('node:assert/strict')
const { readFileSync } = require('node:fs')
const { resolve } = require('node:path')

const root = resolve(__dirname, '..')
const logger = readFileSync(resolve(root, 'src/electron/main/modules/logger.ts'), 'utf8')
const events = readFileSync(resolve(root, 'src/electron/main/modules/dlp_events.ts'), 'utf8')
const adjudicator = readFileSync(
  resolve(root, 'src/electron/main/modules/file_content_adjudicator.ts'), 'utf8')

assert.match(logger, /ProgramData[^\n]+PersonalSafer[^\n]+log/,
  'packaged logs must use ProgramData')
assert.doesNotMatch(logger, /dirname\(runtimePath\('exe'\)\)/,
  'packaged logs must not use the protected install directory')
assert.match(events, /event\.type !== 'content_scan' && event\.type !== 'file_outbound_ready'/,
  'generic file protection events must not be labelled as sensitive content')
assert.match(events, /isPersonalSaferProcess\(processName\)/,
  'self-generated internal file events must be suppressed')
assert.match(adjudicator, /reason: 'internal-runtime-file'/,
  'internal runtime reads must receive an explicit allow verdict')
assert.match(adjudicator, /!identityImage \|\| normalizedWindowsPath\(identityImage\)/,
  'the self-read bypass must validate the process image path')

console.log('startup log isolation tests passed')
