const assert = require('node:assert/strict')
const { readFileSync } = require('node:fs')
const { join, resolve } = require('node:path')

const root = resolve(__dirname, '..')
const installer = readFileSync(join(root, 'src/electron/build/installer.nsh'), 'utf8')

assert.match(installer, /!macro PS_INSTALL_PROGRESS position message/u,
  'installer does not define an explicit progress helper')
assert.match(installer, /GetDlgItem \$1 \$0 1004/u,
  'progress helper does not target the standard InstFiles progress bar')
assert.match(installer, /SendMessage \$1 0x0402 \$\{position\} 0/u,
  'progress helper does not set the progress bar position')
assert.match(installer, /GetDlgItem \$1 \$0 1006/u,
  'progress helper does not update the InstFiles status label')

const customInstall = installer.slice(installer.indexOf('!macro customInstall'),
  installer.indexOf('!macro customUnInit'))
const positions = [...customInstall.matchAll(/!insertmacro PS_INSTALL_PROGRESS (\d+) /gu)]
  .map((match) => Number(match[1]))
assert(positions.length >= 5, 'long-running install phases do not expose enough progress milestones')
assert.deepEqual(positions, [...positions].sort((left, right) => left - right),
  'installer progress milestones regress')
assert.equal(positions.at(-1), 100, 'installer progress does not finish at 100 percent')

for (const phase of ['Installing driver', 'Securing deployment configuration',
  'Starting protection service', 'Registering client startup', 'Installation complete']) {
  assert(customInstall.includes(`"${phase}"`), `installer progress is missing phase: ${phase}`)
}

process.stdout.write('Installer progress contract passed.\n')
