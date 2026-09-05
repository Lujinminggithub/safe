const { strict: assert } = require('assert')
const { existsSync, readFileSync } = require('fs')
const { resolve } = require('path')
const ts = require(resolve(__dirname, '../src/electron/node_modules/typescript'))

const root = resolve(__dirname, '..')
const sourcePath = resolve(root, 'src/electron/renderer/src/utils/user_alert.ts')
const sharedCapabilitiesPath = resolve(root, 'src/electron/shared/edr_capabilities.ts')
const sharedTextPath = resolve(root, 'src/electron/shared/user_visible_text.ts')

function loadTypeScriptModule(modulePath, dependencies = {}) {
  const source = readFileSync(modulePath, 'utf8')
  const compiled = ts.transpileModule(source, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      strict: true,
    },
    reportDiagnostics: true,
    fileName: modulePath,
  })
  const diagnostics = compiled.diagnostics || []
  assert.equal(diagnostics.length, 0, diagnostics.map((item) => item.messageText).join('\n'))
  const module = { exports: {} }
  const localRequire = (request) => {
    if (Object.prototype.hasOwnProperty.call(dependencies, request)) return dependencies[request]
    throw new Error(`Unexpected dependency ${request} from ${modulePath}`)
  }
  new Function('exports', 'module', 'require', compiled.outputText)(module.exports, module, localRequire)
  return module.exports
}

function main() {
  assert(existsSync(sharedCapabilitiesPath), 'shared EDR capability source is missing')
  assert(existsSync(sharedTextPath), 'shared user-visible text boundary is missing')
  const shared = loadTypeScriptModule(sharedCapabilitiesPath)
  const sharedText = loadTypeScriptModule(sharedTextPath, {
    './edr_capabilities': shared,
  })
  const utility = loadTypeScriptModule(sourcePath, {
    '../../../shared/user_visible_text': sharedText,
  })
  const { buildUserAlert } = utility
  assert.equal(typeof buildUserAlert, 'function', 'user alert utility does not export buildUserAlert')
  assert(Array.isArray(shared.EDR_CAPABILITY_IDS), 'shared capability IDs are unavailable')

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
  for (const capabilityId of shared.EDR_CAPABILITY_IDS) {
    assert.equal(buildUserAlert({ title: '安全提示', message: `状态 ${capabilityId} 已更新` }).message,
      safeFallback, `shared capability ID was displayed: ${capabilityId}`)
  }

  for (const message of [
    'E\u200bDR-PROC-001',
    'process\u200b_snapshot active',
    'ATT\u200b&CK T1003',
    'policy\u2060 generation 17',
    'capab\u200dility ID process_snapshot',
    'E\u2065DR-PROC-001',
    'process\ufff0_snapshot active',
    'capab\ufff8ility ID process_snapshot',
  ]) {
    assert.equal(buildUserAlert({ title: '安全提示', message }).message, safeFallback,
      `default-ignorable character bypassed filtering: ${JSON.stringify(message)}`)
  }

  const invisibleOutput = buildUserAlert({ title: '文件\u202e访问\u2065提示', message: '设备\ufe0f已\ufff0保\ufff8护' })
  assert(!/[\u200b\u200c\u200d\u2060\u2065\ufeff\ufff0\ufff8\u202a-\u202e\u2066-\u2069\ufe00-\ufe0f]/u.test(
    invisibleOutput.title + invisibleOutput.message), 'default-ignorable characters remain in output')

  for (const message of ['请检查文件 [副本]。', '版本 [2026]', '{草稿}']) {
    assert.equal(buildUserAlert({ title: '安全提示', message }).message, message,
      `ordinary bracketed text was rejected: ${message}`)
  }
  for (const message of [
    '前缀 {"raw":"secret"} 后缀',
    '前缀 {"outer":{"items":[1,{"secret":true}]}} 后缀',
    '详情 ["safe",{"raw":[1,2,3]}] 完成',
    '干扰 ["未闭合，前缀 {"raw":"secret"} 后缀',
  ]) {
    assert.equal(buildUserAlert({ title: '安全提示', message }).message, safeFallback,
      `embedded JSON was displayed: ${message}`)
  }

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
  assert.equal(buildUserAlert({ title: '安全提示', message: '正常'.repeat(9000) }).message, safeFallback,
    'over-limit scan input was not rejected')

  assert.deepEqual(buildUserAlert(null), { title: '安全提示', message: safeFallback })
  assert.deepEqual(buildUserAlert(new Proxy({}, { get() { throw new Error('private error') } })),
    { title: '安全提示', message: safeFallback }, 'property access error leaked or escaped')
  process.stdout.write('User alert sanitizer contract passed.\n')
}

main()
