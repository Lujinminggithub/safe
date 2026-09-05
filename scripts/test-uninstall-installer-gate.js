const assert = require('node:assert/strict')
const { readFileSync } = require('node:fs')
const { join } = require('node:path')

const root = join(__dirname, '..')
const installer = readFileSync(join(root, 'src', 'electron', 'build', 'installer.nsh'), 'utf8')
const service = readFileSync(join(root, 'src', 'native', 'src', 'broker', 'service_main.cpp'), 'utf8')
const authorization = readFileSync(join(root, 'src', 'native', 'src', 'broker', 'uninstall_authorization.cpp'), 'utf8')
const binding = readFileSync(join(root, 'src', 'native', 'binding.gyp'), 'utf8')

assert.match(installer, /!include\s+"nsDialogs\.nsh"/, 'uninstaller has no native authorization page')
assert.match(installer, /PageEx\s+un\.custom[\s\S]*un\.UninstallAuthorizationPageCreate[\s\S]*un\.UninstallAuthorizationPageLeave[\s\S]*PageExEnd/,
  'uninstaller does not register an authorization page for normal and silent entry points')
assert.match(installer, /online[\s\S]*offline[\s\S]*\.psua/i,
  'authorization page does not offer online, pasted offline and .psua input')
assert.match(installer, /--authorize-uninstall[\s\S]*--mode=\$UninstallAuthorizationMode[\s\S]*--input-file="\$UninstallAuthorizationInputFile"[\s\S]*--install-dir="\$INSTDIR"/,
  'uninstaller does not call the native authorized uninstall entry')
assert.match(installer, /icacls\.exe[\s\S]*\*S-1-5-18:F[\s\S]*\*S-1-5-32-544:R/,
  'temporary authorization input is not protected for SYSTEM and read-only Administrators')
assert.match(installer,
  /GetTempFileName\s+\$UninstallAuthorizationTemporaryInput\s+"\$PLUGINSDIR"[\s\S]*CopyFiles\s+\/SILENT\s+"\$UninstallAuthorizationInputFile"\s+"\$UninstallAuthorizationTemporaryInput"[\s\S]*StrCpy\s+\$UninstallAuthorizationInputFile\s+\$UninstallAuthorizationTemporaryInput/,
  'selected .psua input is not copied to a unique plugin-directory bearer file')
assert.doesNotMatch(installer,
  /GetTempFileName\s+\$UninstallAuthorizationTemporaryInput[\s\S]{0,160}Delete\s+"\$UninstallAuthorizationTemporaryInput"/,
  'unique temporary authorization file is deleted before the bearer copy, reopening a name race')
assert.doesNotMatch(installer, /selected \.psua bearer file is read in place/i,
  'selected .psua bearer file must never be read in place')
assert.match(installer, /IfSilent[\s\S]*Abort/,
  'silent uninstall can bypass interactive authorization')
assert.match(installer,
  /File\s+\/oname=\$PLUGINSDIR\\PersonalSaferCurrentUninstaller\.exe\s+"\$\{UNINSTALLER_OUT_FILE\}"/,
  'installer does not embed its current authorized uninstaller for legacy replacement')
assert.match(installer,
  /ExecWait\s+'"\$PLUGINSDIR\\PersonalSaferCurrentUninstaller\.exe"\s+_\?=\$R0'/,
  'legacy replacement does not execute the current authorized uninstaller')
assert.doesNotMatch(installer,
  /ExecWait\s+'\$R1\s+_\?=\$R0'/,
  'legacy replacement still executes the installed version\'s obsolete maintenance broker')

const uninit = installer.slice(installer.indexOf('!macro customUnInit'), installer.indexOf('!macro customUnInstall'))
assert.ok(installer.indexOf('--authorize-uninstall') < installer.indexOf('--remove-client-autostart'),
  'client autostart is removed before uninstall authorization succeeds')
assert.doesNotMatch(uninit, /--maintenance-stop/, 'uninstaller still exposes the unauthenticated maintenance entry')
assert.match(installer, /Delete\s+"\$UninstallAuthorizationTemporaryInput"/, 'temporary authorization input is not deleted')

assert.match(service, /--authorize-uninstall/, 'native broker has no authorized uninstall entry')
assert.match(service, /--maintenance-stop[\s\S]*ERROR_ACCESS_DENIED/,
  'legacy maintenance-stop entry remains callable without authorization')
assert.match(service, /RunAuthorizedMaintenanceThroughScm[\s\S]*RequestPendingUninstallAuthorization[\s\S]*RunMaintenanceThroughScm/,
  'authorized launcher is not connected to the SCM maintenance worker')
assert.match(service, /ConsumeUninstallMaintenanceSession[\s\S]*ConsumePendingUninstallAuthorization[\s\S]*RunMaintenanceStopAsSystem/,
  'SYSTEM worker can enter maintenance before consuming the one-shot session')
assert.match(service, /ConsumePendingUninstallAuthorization[\s\S]*maintenance\.uninstall\.consume/,
  'SYSTEM worker does not ask the broker for final authorization before maintenance')

assert.match(authorization, /launcherProcessId[\s\S]*launcherCreationTime[\s\S]*transactionNonce[\s\S]*expiresAt[\s\S]*pendingHandle/,
  'maintenance session is not bound to launcher identity, random transaction and short expiry')
assert.doesNotMatch(authorization, /maintenanceHandle/,
  'maintenance session persists an already-consumed maintenance handle')
assert.match(authorization, /D:P\(A;;FA;;;SY\)/,
  'maintenance session is not SYSTEM-only')
assert.match(authorization, /D:P\(A;;FA;;;SY\)\(A;;0x00000006;;;BA\)/,
  'session directory does not limit Administrators to creating child entries')
assert.match(authorization, /MoveFileExW[\s\S]*MOVEFILE_WRITE_THROUGH/,
  'maintenance session is not published atomically')
assert.match(authorization, /DeleteFileW/, 'maintenance session is not consumed or cleaned')
assert.match(authorization, /CreateFileW\([\s\S]*GENERIC_READ \| DELETE,\s*0,[\s\S]*FILE_FLAG_DELETE_ON_CLOSE/,
  'maintenance session is not atomically claimed by one worker')
assert.match(authorization, /expectedSuffix[\s\S]*_wcsicmp\(fileName\.c_str\(\), expectedSuffix\.c_str\(\)\)/,
  'worker transaction nonce is not bound to the session file name')
assert.match(authorization,
  /QueryProcessCreationTime\(processId,\s*currentLauncherCreationTime\)[\s\S]*currentLauncherCreationTime\s*==\s*expectedCreationTime[\s\S]*MatchesLiveProcessIdentity\(stored\.launcherProcessId,\s*stored\.launcherCreationTime\)/,
  'session consumption does not prove that the original launcher PID is still alive and unreused')
assert.match(authorization,
  /UninstallMaintenanceLauncherIdentityContractKnownAnswer[\s\S]*GetCurrentProcessId[\s\S]*QueryProcessCreationTime[\s\S]*0xffffffff/i,
  'launcher identity has no executable contract for live, mismatched and nonexistent processes')
assert.match(service,
  /StartServiceW\(service[\s\S]*QueryServiceStatusEx\([\s\S]*SERVICE_STOPPED[\s\S]*ERROR_SERVICE_REQUEST_TIMEOUT/,
  'authorized launcher does not wait for the SCM worker to complete')
assert.match(authorization, /SecureZeroMemory/, 'authorization secret memory is not cleared')
assert.doesNotMatch(authorization, /LogServiceMessage[\s\S]{0,200}(maintenanceHandle|input|code|token)/,
  'authorization secrets may be written to service logs')
assert.match(binding, /src\/broker\/uninstall_authorization\.cpp/,
  'native authorization implementation is missing from broker build')

process.stdout.write('Uninstall installer authorization gate contract passed.\n')
