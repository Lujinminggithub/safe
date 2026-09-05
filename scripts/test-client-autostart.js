const fs = require('node:fs')
const path = require('node:path')

const root = path.resolve(__dirname, '..')
const read = (relative) => fs.readFileSync(path.join(root, relative), 'utf8')
const installer = read('src/electron/build/installer.nsh')
const builder = read('src/electron/electron-builder.yml')
const serviceInstaller = read('src/electron/build/install-broker-service.ps1')
const native = fs.existsSync(path.join(root, 'src/native/src/broker/client_autostart.cpp'))
  ? read('src/native/src/broker/client_autostart.cpp') : ''
const serviceHost = read('src/native/src/broker/service_main.cpp')
const main = read('src/electron/main/index.ts')
const nativeEntry = read('src/native/src/native_entry.cpp')

function requireText(source, text, message) {
  if (!source.includes(text)) throw new Error(message)
}

requireText(serviceInstaller, '-StartupType Automatic', 'Broker is not configured for SCM AUTO_START')
requireText(serviceInstaller, 'DelayedAutoStart -Type DWord -Value 0', 'Broker delayed auto start is not disabled')
requireText(native, 'TASK_TRIGGER_LOGON', 'native logon trigger is missing')
requireText(native, 'TASK_RUNLEVEL_LUA', 'interactive task must run without highest privileges')
requireText(native, 'TASK_INSTANCES_IGNORE_NEW', 'autostart task does not prevent duplicate launches')
requireText(native, 'TASK_CREATE_OR_UPDATE', 'autostart task registration is not idempotent')
requireText(native, 'LaunchClientInActiveSession', 'active-session launch entry is missing')
requireText(native, 'WTSGetActiveConsoleSessionId', 'active console session is not resolved')
requireText(native, 'WTSQueryUserToken', 'interactive user token is not acquired')
requireText(native, 'ResolveActiveConsoleUserSid', 'autostart user is not resolved from the active console session')
requireText(native, 'DuplicateTokenEx', 'a primary interactive token is not created')
requireText(native, 'CreateEnvironmentBlock', 'interactive environment block is not created')
requireText(native, 'CreateProcessAsUserW', 'client is not launched as the interactive user')
requireText(native, 'ProcessIdToSessionId', 'same-session duplicate detection is missing')
requireText(native, 'QueryFullProcessImageNameW', 'same-session duplicate detection does not verify the full image path')
requireText(native, 'GetFinalPathNameByHandleW', 'target executable path is not canonicalized before duplicate detection')
if (installer.includes('--register-client-autostart')) {
  throw new Error('installer directly registers autostart without the LocalSystem execution context')
}
if (installer.includes('--launch-client-active-session')) {
  throw new Error('installer directly launches the client without the LocalSystem execution context')
}
requireText(installer, '--configure-client-session',
  'installer does not delegate client session setup to a LocalSystem worker')
requireText(builder, '"requestedExecutionLevel": "asInvoker"',
  'desktop client manifest still requires elevation and cannot start in the interactive user session')
requireText(installer, '!define PS_INSTALL_LOG "$APPDATA\\PersonalSafer\\log\\installer.log"',
  'installer failures are not written to the persistent ProgramData log')
requireText(installer, 'CreateDirectory "$APPDATA\\PersonalSafer\\log"',
  'installer does not create the persistent ProgramData log directory')
if (installer.includes('$TEMP\\PersonalSafer-install-error.log')) {
  throw new Error('installer still reports a volatile per-user temporary log path')
}
const setupEntry = serviceHost.slice(
  serviceHost.indexOf('if (argc >= 2 && _wcsicmp(argv[1], L"--configure-client-session")'),
  serviceHost.indexOf('if (argc >= 2 && _wcsicmp(argv[1], L"--remove-client-autostart")'))
requireText(setupEntry, 'RunClientSessionSetupThroughScm(clientExecutable, clientArguments)',
  'client session setup entry does not delegate to SCM')
const setupService = serviceHost.slice(serviceHost.indexOf('void WINAPI ClientSessionSetupServiceMain'),
  serviceHost.indexOf('bool CreateMaintenanceServiceName'))
for (const marker of ['IsRunningAsLocalSystem()', 'EnablePrivilege(L"SeTcbPrivilege")',
  'ResolveActiveConsoleUserSid(userSid)', 'RegisterClientAutostart({',
  'LaunchClientInActiveSession(clientExecutable, L"--ui-autostart")']) {
  requireText(setupService, marker, `LocalSystem client session worker is missing ${marker}`)
}
requireText(nativeEntry, 'ResolveActiveConsoleUserSid(userSid)',
  'native addon autostart registration still calls the removed current-user resolver')
requireText(installer, '--remove-client-autostart', 'uninstaller does not remove the interactive client task')
requireText(main, 'requestSingleInstanceLock', 'Electron client does not enforce a single instance')
requireText(main, "process.argv.includes('--ui-autostart')", 'fast UI autostart path is missing')
requireText(installer, 'enrollment-bootstrap.json', 'installer does not stage the management bootstrap')
requireText(installer, '/inheritance:r', 'management enrollment token ACL is not restricted')

if (installer.includes('ExecShell') && installer.includes('PersonalSafer.exe')) {
  throw new Error('installer directly launches the client with its elevated token')
}

console.log('Client autostart contract passed.')
