const { strict: assert } = require('assert')
const { readFileSync } = require('fs')
const { resolve } = require('path')
const ts = require(resolve(__dirname, '../src/electron/node_modules/typescript'))

const root = resolve(__dirname, '..')
const sourcePath = resolve(root, 'src/electron/renderer/src/utils/user_alert.ts')

function loadUtility() {
  const source = readFileSync(sourcePath, 'utf8')
  const compiled = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      strict: true,
    },
    reportDiagnostics: true,
    fileName: sourcePath,
  })
  const diagnostics = compiled.diagnostics || []
  assert.equal(diagnostics.length, 0, diagnostics.map((item) => item.messageText).join('\n'))
  const module = { exports: {} }
  new Function('exports', 'module', compiled.outputText)(module.exports, module)
  return module.exports
}

function main() {
  const { buildUserAlert } = loadUtility()
  assert.equal(typeof buildUserAlert, 'function', 'user alert utility does not export buildUserAlert')

  const safeFallback = '设备已按安全要求处理该操作。'
  const internalMessages = [
    'ATT&CK T1003 凭据访问',
    'ATTCK attack technique T1055 detected',
    'policy generation 17 requires attention',
    'sensor capabilities degraded: process_snapshot',
    'capabilityId process_handle_sensor',
    'ruleId EDR-CRED-001 evidence private',
    '普通前缀 {"status":"blocked"} 普通后缀',
    '数组详情 ["process_snapshot","active"] 已更新',
  ]
  for (const message of internalMessages) {
    assert.equal(buildUserAlert({ title: '安全提示', message }).message, safeFallback,
      `internal alert content was displayed: ${message}`)
  }
  assert.equal(buildUserAlert({ title: 'ATT&CK T1003', message: '设备状态已更新。' }).title, '安全提示',
    'internal title was displayed')
  assert.equal(buildUserAlert({ title: '安全提示', details: 'event_transport capability ID degraded' }).message,
    safeFallback, 'internal details were displayed')

  assert.deepEqual(buildUserAlert({
    title: '文件访问已阻止',
    message: '已阻止应用读取受保护文件。',
    details: '这条安全详情不应覆盖主要消息。',
  }), {
    title: '文件访问已阻止',
    message: '已阻止应用读取受保护文件。',
  }, 'normal Chinese alert text was not preserved')

  assert.equal(buildUserAlert({
    title: '安全提示',
    message: 'ruleId EDR-PROC-001',
    details: '已阻止不安全的应用行为。',
  }).message, '已阻止不安全的应用行为。', 'safe details did not replace an unsafe message')

  const controlled = buildUserAlert({ title: '安\u0000全\u0007提示', message: '设备\u0001已保护' })
  assert(!/[\u0000-\u001f\u007f]/u.test(controlled.title + controlled.message), 'control characters remain')
  assert.equal(controlled.title, '安 全 提示')
  assert.equal(controlled.message, '设备 已保护')

  const bounded = buildUserAlert({ title: '标'.repeat(100), message: '状态正常。'.repeat(100) })
  assert.equal(bounded.title.length, 80, 'alert title is not bounded')
  assert.equal(bounded.message.length, 320, 'alert message is not bounded')
  assert(bounded.title.endsWith('...') && bounded.message.endsWith('...'), 'bounded text lacks an ellipsis')

  assert.deepEqual(buildUserAlert(null), { title: '安全提示', message: safeFallback })
  assert.deepEqual(buildUserAlert(new Proxy({}, { get() { throw new Error('private error') } })),
    { title: '安全提示', message: safeFallback }, 'property access error leaked or escaped')
  process.stdout.write('User alert sanitizer contract passed.\n')
}

main()
