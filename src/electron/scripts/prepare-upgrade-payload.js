const { cpSync, existsSync, mkdirSync, rmSync } = require('node:fs')
const { join } = require('node:path')

const root = join(__dirname, '..')
const output = join(root, 'upgrade-payload')
rmSync(output, { recursive: true, force: true })
const copy = (source, destination) => {
  const from = join(root, source)
  if (!existsSync(from)) throw new Error(`UPGRADE_PAYLOAD_SOURCE_MISSING:${from}`)
  const to = join(output, destination)
  mkdirSync(to.substring(0, to.lastIndexOf('\\')), { recursive: true })
  cpSync(from, to, { recursive: true })
}
copy('dist-electron', 'app/dist-electron')
copy('dist', 'app/dist')
copy('package.json', 'app/package.json')
for (const name of ['native', 'driver', 'broker', 'rules', 'scan-runtime', 'malware-runtime', 'ocr', 'pdf-runtime']) {
  copy(name, `resources/${name}`)
}
copy('dist-electron/main', 'resources/broker-runtime')
copy('dist-electron/maintenance/offline-uninstall-public-keys.json',
  'resources/maintenance/offline-uninstall-public-keys.json')
copy('build/icon.png', 'resources/assets/icon.png')
copy('build/icon.ico', 'resources/assets/icon.ico')
copy('build/install-broker-service.ps1', 'resources/installer/install-broker-service.ps1')
console.log(`[prepare-upgrade-payload] staged ${output}`)
