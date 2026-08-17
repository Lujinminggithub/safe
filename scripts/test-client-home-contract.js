const { strict: assert } = require('node:assert')
const { existsSync, readFileSync } = require('node:fs')
const { join, resolve } = require('node:path')

const root = resolve(__dirname, '..')
const renderer = join(root, 'src', 'electron', 'renderer', 'src')
const paths = {
  app: join(renderer, 'App.vue'),
  home: join(renderer, 'components', 'home', 'SecurityHome.vue'),
  orb: join(renderer, 'components', 'home', 'LiquidScanOrb.vue'),
  system: join(renderer, 'components', 'device', 'ComputerInfo.vue'),
  tools: join(renderer, 'components', 'tools', 'SecurityTools.vue'),
  scanner: join(renderer, 'stores', 'scanner.ts'),
  results: join(renderer, 'components', 'home', 'ScanResultsTable.vue'),
}

for (const [name, path] of Object.entries(paths)) assert(existsSync(path), `${name} is missing`)
const app = readFileSync(paths.app, 'utf8')
const orb = readFileSync(paths.orb, 'utf8')
const scanner = readFileSync(paths.scanner, 'utf8')
const home = readFileSync(paths.home, 'utf8')
const results = readFileSync(paths.results, 'utf8')
for (const label of ['安全首页', '病毒扫描', '计算机信息', '安全工具']) {
  assert(app.includes(label), `client navigation is missing ${label}`)
}
for (const hidden of ['DLP', 'EDR rule', 'policy JSON', '策略配置', '规则 ID']) {
  assert(!app.includes(hidden), `professional configuration remains visible: ${hidden}`)
}
assert(orb.includes('scan.displayProgress'), 'liquid level is not bound to persisted Broker progress')
assert(orb.includes('useId'), 'liquid clip path is not unique per component instance')
assert(orb.includes('progressKind'), 'liquid orb does not distinguish estimated and exact progress')
assert(orb.includes('prefers-reduced-motion'), 'liquid animation ignores reduced motion')
assert(orb.includes('cubic-bezier'), 'wave is not smoothly animated')
assert(!orb.includes('progress-bar'), 'legacy progress bar remains inside the orb')
for (const action of ['startQuick', 'startFull', 'pause', 'resume', 'cancel']) {
  assert(scanner.includes(`function ${action}`), `scanner store is missing ${action}`)
}
for (const action of ['loadFindings', 'reviewFinding', 'restoreFinding', 'deleteFinding']) {
  assert(scanner.includes(`function ${action}`), `scanner store is missing ${action}`)
}
assert(home.includes('ScanResultsTable'), 'completed scans do not expose a dedicated results table')
for (const token of ['threatName', 'filePath', 'status', 'restoreFinding', 'deleteFinding', 'reviewFinding']) {
  assert(results.includes(token), `scan results omit ${token}`)
}
assert(results.includes('window.confirm'), 'destructive scan result actions have no second confirmation')
assert(scanner.includes('MALWARE_ENGINE_UNAVAILABLE'), 'scanner does not explain an unavailable Defender/AMSI engine')
assert(scanner.includes('errorCode'), 'scanner drops the broker scan failure code')
assert(!scanner.includes("code === 'MALWARE_ENGINE_UNAVAILABLE' || code === 'MALWARE_DEFENDER_SCAN_FAILED'"),
  'generic engine failure is still mislabeled as a Microsoft Defender failure')
assert(scanner.includes("if (code === 'MALWARE_ENGINE_UNAVAILABLE')"),
  'scanner does not provide a provider-neutral engine failure message')
assert(scanner.includes('其他安全软件'), 'scanner does not explain third-party antivirus conflicts')
process.stdout.write('Client home contract passed.\n')
