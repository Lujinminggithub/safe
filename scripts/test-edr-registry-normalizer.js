const { strict: assert } = require('assert')
const { rmSync } = require('fs')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const outputRoot = join(electronRoot, '.edr-registry-normalizer-test-build')
const compiler = join(electronRoot, 'node_modules', 'typescript', 'bin', 'tsc')
const source = join(electronRoot, 'main', 'modules', 'edr_registry_normalizer.ts')

try {
  rmSync(outputRoot, { recursive: true, force: true })
  const result = spawnSync(process.execPath, [compiler, '--target', 'ES2022', '--module', 'commonjs',
    '--moduleResolution', 'node', '--strict', '--skipLibCheck', '--outDir', outputRoot, source],
  { cwd: electronRoot, encoding: 'utf8' })
  if (result.status !== 0) throw new Error(`registry normalizer compilation failed:\n${result.stdout}${result.stderr}`)
  const { normalizeRegistryTarget } = require(join(outputRoot, 'edr_registry_normalizer.js'))

  const cases = [
    ['\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\BadDrv', 'ImagePath', 'service_driver'],
    ['HKLM\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run', 'Updater', 'run'],
    ['HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon', 'Shell', 'logon'],
    ['HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\notepad.exe', 'Debugger', 'ifeo'],
    ['HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SilentProcessExit\\notepad.exe', 'MonitorProcess', 'silent_process_exit'],
    ['HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows', 'AppInit_DLLs', 'appinit'],
    ['HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCertDlls', 'x', 'appcert'],
    ['HKLM\\SOFTWARE\\Microsoft\\Active Setup\\Installed Components\\{A}', 'StubPath', 'active_setup'],
    ['HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa', 'Authentication Packages', 'authentication_package'],
    ['HKU\\S-1-5-21-1-1001_Classes\\CLSID\\{A}\\InprocServer32', '', 'com_hijack'],
    ['HKCU\\Software\\Classes\\demo\\shell\\open\\command', '', 'protocol_hijack'],
    ['HKLM\\SYSTEM\\CurrentControlSet\\Services\\PersonalSafer', 'Start', 'product'],
  ]
  for (const [path, valueName, family] of cases) {
    const normalized = normalizeRegistryTarget(path, valueName, 'S-1-5-21-1-1001')
    assert.equal(normalized.family, family, `${path} was classified as ${normalized.family}`)
    assert(!normalized.canonicalKey.includes('wow6432node'), 'WOW64 alias leaked into canonical key')
    assert(!/controlset\d{3}/.test(normalized.canonicalKey), 'ControlSet alias leaked into canonical key')
  }

  const wow = normalizeRegistryTarget('HKLM\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run', 'x')
  assert.equal(wow.view, 'wow64_32')
  const user = normalizeRegistryTarget('HKCU\\Software\\Classes\\demo\\shell\\open\\command', '', 'S-1-5-21-1-1001')
  assert.equal(user.scope, 'user')
  assert(user.canonicalKey.startsWith('hku\\s-1-5-21-1-1001\\'))
  assert.equal(normalizeRegistryTarget('HKLM\\Software\\Vendor\\RunHistory', 'x').family, 'other',
    'substring-only Run match caused a false positive')
  assert.equal(normalizeRegistryTarget('HKLM\\SYSTEM\\CurrentControlSet\\ServicesBackup\\x', 'ImagePath').family, 'other',
    'service prefix boundary was not enforced')
  process.stdout.write('EDR registry normalizer tests passed.\n')
} finally {
  rmSync(outputRoot, { recursive: true, force: true })
}
