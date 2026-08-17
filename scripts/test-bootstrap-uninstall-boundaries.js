const assert = require('node:assert/strict')
const { existsSync, readFileSync } = require('node:fs')
const { join } = require('node:path')

const root = join(__dirname, '..')
const read = (...parts) => readFileSync(join(root, ...parts), 'utf8')

const auth = read('src', 'management', 'src', 'auth', 'admin_auth_service.ts')
const adminUninstall = read('src', 'management', 'src', 'routes', 'admin_uninstall.ts')
const uninstallService = read('src', 'management', 'src', 'uninstall', 'uninstall_authorization_service.ts')
const offlineKeyPackager = read('src', 'electron', 'scripts', 'prepare-offline-uninstall-keys.js')
const installer = read('src', 'electron', 'build', 'installer.nsh')
const packageJson = read('src', 'electron', 'package.json')
const nativeVerifier = read('src', 'electron', 'scripts', 'verify-native-broker.js')
const nativeService = read('src', 'native', 'src', 'broker', 'service_main.cpp')
const uninstallVerifier = read('src', 'electron', 'main', 'modules', 'uninstall_authorization.ts')
const upgradeVerifier = read('src', 'electron', 'main', 'modules', 'upgrade_authorization.ts')

assert.match(auth,
  /bootstrapOnly\s*\|\|\s*session\.bootstrap\.mustChangePassword/,
  'bootstrap-only sessions are not rejected by privileged permission checks')
assert.doesNotMatch(auth,
  /bootstrapOnly\s*\|\|\s*session\.bootstrap\.mustChangePassword\s*\|\|\s*session\.bootstrap\.mustEnrollTotp/,
  'privileged permission checks still depend on the retired TOTP enrollment flow')
assert.match(auth, /mustEnrollTotp:\s*false/,
  'password-only bootstrap state must explicitly keep TOTP enrollment disabled')
assert.match(adminUninstall, /requireRequestPermission\(request,\s*'uninstall\.authorize'\)/,
  'uninstall authorization route bypasses the privileged permission check')

assert.match(uninstallService, /const codeHash = this\.fingerprint\(authorizationId, code\)/,
  'online uninstall codes are not reduced to a keyed fingerprint before persistence')
assert.doesNotMatch(uninstallService,
  /appendAudit\([\s\S]{0,500}(?:details|JSON\.stringify)\s*[:(][\s\S]{0,160}\bcode\b/,
  'online uninstall bearer code may enter the audit log')

assert.match(offlineKeyPackager, /createPublicKey/,
  'offline uninstall packaging does not parse a public key document')
assert.doesNotMatch(offlineKeyPackager, /createPrivateKey|privateKeyPem|PRIVATE KEY/,
  'offline recovery private-key material is accepted by the client packager')
assert.match(packageJson, /prepare-offline-uninstall-keys/,
  'client build does not use the public-only offline uninstall key packager')

assert.match(installer, /IfSilent[\s\S]*Abort/,
  'ordinary silent uninstall can bypass the authorization page')
assert.match(installer, /--consume-trusted-upgrade[\s\S]*StrCmp \$3 "0" 0 \+2[\s\S]*UninstallAuthorizationCompleted "1"/,
  'trusted silent upgrade does not require successful one-shot receipt consumption')
assert.match(installer, /customUnInstall[\s\S]*UninstallAuthorizationCompleted "1"[\s\S]*Abort/,
  'uninstall mutation can start without a completed authorization gate')

assert.match(uninstallVerifier, /scope:\s*'product_uninstall'/,
  'uninstall tickets do not use the product_uninstall scope')
assert.match(uninstallVerifier, /value\.scope !== 'product_uninstall'/,
  'uninstall verifier does not reject crossed scopes')
assert.match(upgradeVerifier, /scope:\s*'product_repair'/,
  'upgrade tickets do not use the product_repair scope')
assert.doesNotMatch(upgradeVerifier, /product_uninstall/,
  'upgrade verifier accepts the uninstall authorization scope')

const readmePath = join(root, 'src', 'management', 'README.md')
assert.equal(existsSync(readmePath), true, 'Chinese management deployment and maintenance README is missing')
const readme = readFileSync(readmePath, 'utf8')
for (const phrase of ['首次登录', 'admin', 'admin123', '受控卸载', '在线授权码', '离线恢复令牌',
  '双文件', '.psup', '历史基线']) {
  assert.ok(readme.includes(phrase), `management README does not document: ${phrase}`)
}

assert.match(installer, /--trusted-upgrade-capability-contract-test[\s\S]*UPGRADE_BASELINE_REINSTALL_REQUIRED/,
  'installed stale brokers do not fail closed to the controlled baseline migration')
assert.match(packageJson, /verify-upgrade-signing-environment/,
  'client build does not fail closed when upgrade signing inputs are absent')
assert.match(nativeService, /#error PS_UPGRADE_SIGNER_SHA256_REQUIRED/,
  'native broker can be compiled without a pinned trusted installer signer')
assert.match(nativeVerifier, /--payload-hash-contract-test/,
  'native artifact verification does not reject a stale broker lacking the payload hash contract')

process.stdout.write('Bootstrap and uninstall boundary contract passed.\n')
