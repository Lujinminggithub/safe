const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
const { mkdtempSync, readFileSync, rmSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { join, resolve } = require('node:path')
const native = require(resolve(__dirname, '../src/native/build/Release/personal_safer.node')).im_text
const root = mkdtempSync(join(tmpdir(), 'ps-bootstrap-acl-'))
const sidText = execFileSync('whoami.exe', ['/user', '/fo', 'csv', '/nh'], { encoding: 'utf8', windowsHide: true })
const userSid = /"(S-[0-9-]+)"/u.exec(sidText)[1]
const path = join(root, 'bootstrap.json')
try {
  assert.equal(native.writeBootstrap({ path, userSid, content: Buffer.from('{"fixture":true}') }), true)
  assert.equal(readFileSync(path, 'utf8'), '{"fixture":true}')
  assert.throws(() => native.writeBootstrap({ path, userSid, content: Buffer.from('replacement') }),
    /IM_BOOTSTRAP_CREATE_FAILED/, 'bootstrap write overwrote an existing object')
  const sddl = execFileSync('powershell.exe', ['-NoProfile', '-Command',
    '[System.IO.File]::GetAccessControl($env:PS_IM_ACL_TEST_PATH).GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)'], {
    encoding: 'utf8', windowsHide: true, env: { ...process.env, PS_IM_ACL_TEST_PATH: path } })
  assert(sddl.includes('D:P'), 'bootstrap inherited a broad DACL')
  assert(!/;;;WD\)|;;;AU\)|;;;BU\)/u.test(sddl), 'bootstrap is readable by unrelated users')
  console.log('Native bootstrap creation/ACL tests passed.')
} finally {
  // Parent-directory delete-child permission permits cleanup; this is not a production Agent deletion path.
  rmSync(root, { recursive: true, force: true })
}
