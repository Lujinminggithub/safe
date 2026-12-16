const assert = require('node:assert/strict')
const { buildSync } = require('../src/electron/node_modules/esbuild')
const { mkdtempSync, rmSync } = require('node:fs')
const { join, resolve } = require('node:path')
const { tmpdir } = require('node:os')
const root = resolve(__dirname, '..'); const output = mkdtempSync(join(tmpdir(), 'ps-im-supervisor-'))
try {
  const outfile = join(output, 'supervisor.cjs')
  buildSync({ entryPoints: [join(root, 'src/electron/main/modules/im_session_supervisor.ts')], outfile,
    bundle: true, platform: 'node', format: 'cjs', logLevel: 'silent' })
  const { ImSessionSupervisor, ImSessionSupervisorFleet } = require(outfile)
  let now = 0; let alive = false; let launches = 0; const registered = []
  const supervisor = new ImSessionSupervisor({ executablePath: 'PersonalSafer.exe', entryPath: 'im_agent_entry.js' }, {
    now: () => now, activeSession: () => ({ success: true, sessionId: 3, userSid: 'S-1-5-21-1000' }),
    processAlive: identity => alive && identity.processId === 99 && identity.processCreateTimeMs === 500,
    writeBootstrap: value => { assert.equal(value.token.length, 64); return 'C:\\ProgramData\\PersonalSafer\\im\\session.json' },
    launch: input => { launches++; assert(input.arguments.includes('--im-session-bootstrap-file=')); alive = true;
      return { success: true, processId: 99, processCreateTimeMs: 500 } },
    registerAuth: value => registered.push(value), revokeAuth: () => {}, terminate: () => { alive = false },
  })
  assert.equal(supervisor.tick().state, 'active')
  assert.equal(launches, 1)
  assert.equal(supervisor.tick().state, 'active')
  assert.equal(launches, 1)
  alive = false
  assert.equal(supervisor.tick().state, 'degraded')
  now = 999; supervisor.tick(); assert.equal(launches, 1)
  now = 1000; supervisor.tick(); assert.equal(launches, 2)
  supervisor.pause(); alive = false; now = 10000; assert.equal(supervisor.tick().state, 'maintenance')
  assert.equal(launches, 2)
  assert.equal(registered[0].sessionId, 3)
  const managed = []
  let leaseNow = 0
  let sessions = [{ sessionId: 1, userSid: 'S-1-5-21-1' }, { sessionId: 2, userSid: 'S-1-5-21-2' }]
  const fleet = new ImSessionSupervisorFleet(() => sessions, session => {
    const item = { stopped: false, tick: () => { managed.push(session.sessionId); return { state: 'active',
      sessionId: session.sessionId, processId: 100 + session.sessionId, restartCount: 0, errorCode: null } },
      stop() { this.stopped = true }, pause() { this.stopped = true }, resume() {},
      snapshot: () => ({ state: 'active', sessionId: session.sessionId, processId: 100 + session.sessionId,
        restartCount: 0, errorCode: null }) }
    return item
  }, () => true, () => leaseNow)
  fleet.tick()
  assert.deepEqual(managed, [1, 2], 'RDP/secondary session was not supervised')
  sessions = [sessions[1]]
  fleet.tick()
  assert.equal(fleet.snapshots().length, 1)
  fleet.pause(1000)
  assert.equal(fleet.tick().state, 'maintenance')
  leaseNow = 1001
  assert.equal(fleet.tick().state, 'active', 'expired maintenance lease did not resume protection')
  process.stdout.write('IM session supervisor tests passed.\n')
} finally { rmSync(output, { recursive: true, force: true }) }
