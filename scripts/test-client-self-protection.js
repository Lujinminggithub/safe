const assert = require('node:assert/strict')
const { readFileSync } = require('node:fs')
const { join } = require('node:path')

const root = join(__dirname, '..')
const filter = readFileSync(join(root, 'src/kernel/filter/fltmgr.c'), 'utf8')
const protect = readFileSync(join(root, 'src/kernel/core/protect.c'), 'utf8')
const service = readFileSync(join(root, 'src/native/src/broker/service_main.cpp'), 'utf8')

for (const callback of ['PreCreate', 'PreWrite', 'PreSetInformation']) {
  const start = filter.indexOf(`\n${callback}(`)
  assert.notEqual(start, -1, `${callback} is missing`)
  const body = filter.slice(start, start + 1800)
  assert.match(body, /BlockProtectedProductMutation/,
    `${callback} does not enforce product protection before generic bypasses`)
  const protection = body.indexOf('BlockProtectedProductMutation')
  const userMode = body.indexOf('RequestorMode != UserMode')
  const bypass = body.indexOf('ShouldBypassFileOperation')
  if (userMode >= 0) assert(protection < userMode, `${callback} still lets kernel-mode mutations bypass protection`)
  if (bypass >= 0) assert(protection < bypass, `${callback} still lets trusted/product processes mutate protected files`)
}

assert.match(filter, /FileEndOfFileInformation|FileAllocationInformation/,
  'truncate operations are not covered by product self-protection')
assert.match(filter, /FileLinkInformation|FileLinkInformationEx/,
  'hard-link operations are not covered by product self-protection')
assert.match(filter, /PreAcquireForSectionSynchronization[\s\S]*BlockProtectedProductMutation/,
  'writable section mappings do not enforce product self-protection')

assert.match(protect,
  /protectedTarget[\s\S]{0,180}!ProtectIsMaintenanceProcess\(sourcePid\)/,
  'a protected product process can still terminate another protected product process')
assert.doesNotMatch(protect,
  /protectedTarget &&\s*!ProtectIsProcessProtected\(sourcePid\)/,
  'product-process membership is still treated as a process-protection bypass')

const control = service.slice(
  service.indexOf('DWORD WINAPI ServiceControlHandler'),
  service.indexOf('void WINAPI ServiceMain'),
)
assert.match(control, /control == SERVICE_CONTROL_STOP && ProtectionMaintenanceWindowIsOpen\(\)/,
  'SCM stop is not gated by the authorized driver maintenance window')
assert.match(control, /Broker service stop rejected while protection is locked/,
  'ordinary SCM stop has no fail-closed rejection path')
assert.match(control, /control == SERVICE_CONTROL_SHUTDOWN/,
  'system shutdown no longer stops the broker cleanly')

const main = service.slice(service.indexOf('void WINAPI ServiceMain'), service.indexOf('\n}\n\n} // namespace'))
assert.match(main, /LaunchClientInActiveSession/,
  'SYSTEM broker service does not supervise the interactive client')
assert.match(main, /kClientWatchdogStableMs/,
  'client watchdog has no stable-run reset window')
assert.match(main, /kClientWatchdogBackoffMs/,
  'client watchdog has no bounded crash backoff')

process.stdout.write('Client self-protection contract passed.\n')
