const assert = require('node:assert/strict')
const { readFileSync } = require('node:fs')
const { join } = require('node:path')

const root = join(__dirname, '..')
const driver = readFileSync(join(root, 'src', 'kernel', 'driver.c'), 'utf8')
const protect = readFileSync(join(root, 'src', 'kernel', 'core', 'protect.c'), 'utf8')
const maintenance = readFileSync(
  join(root, 'src', 'native', 'src', 'broker', 'service_main.cpp'),
  'utf8',
)

assert.match(
  driver,
  /FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP/,
  'the minifilter still allows an administrator to bypass self-protection with an SCM stop',
)

assert.match(
  protect,
  /volatile LONG UnloadAuthorized/,
  'maintenance unlock has no explicit one-shot unload authorization',
)
assert.match(
  protect,
  /BOOLEAN ProtectCanUnload\(VOID\)[\s\S]*ProtectShouldEnforce\(\)[\s\S]*InterlockedCompareExchange\(\s*&gProtect\.UnloadAuthorized,\s*0,\s*1\s*\)/,
  'filter unload authorization is still bound to the callback thread process id',
)
assert.doesNotMatch(
  protect,
  /BOOLEAN ProtectCanUnload\(VOID\)[\s\S]{0,300}PsGetCurrentProcessId/,
  'Filter Manager callback context must not be treated as the maintenance requestor identity',
)

const maintenanceStop = maintenance.slice(
  maintenance.indexOf('int RunMaintenanceStopAsSystem'),
  maintenance.indexOf('void WINAPI MaintenanceServiceMain'),
)
const maintenanceAuthBuilder = maintenance.slice(
  maintenance.indexOf('bool IsMaintenanceUninstallMethod'),
  maintenance.indexOf('std::wstring ServiceLogPath'),
)

assert.match(
  maintenance,
  /PersonalSafer\\\\maintenance\\\\host-auth\.bin/,
  'native maintenance still reuses the broker internal-auth token path',
)
assert.match(
  maintenance,
  /PS_BROKER_MAINTENANCE_AUTH_TOKEN_PATH/,
  'the broker child is not given the independent maintenance host token path',
)
assert.match(
  maintenance,
  /D:P\(A;;FA;;;SY\)\(A;;FR;;;BA\)/,
  'maintenance host authentication is not restricted to SYSTEM and Administrators',
)
assert.match(
  maintenance,
  /maintenance_host/,
  'native maintenance requests are not signed with the maintenance_host role',
)
assert.match(
  maintenanceAuthBuilder,
  /ComputeBrokerAuthSignature\(\s*g_maintenanceAuthToken/,
  'native maintenance signing does not use its independent host token',
)
assert.doesNotMatch(
  maintenanceAuthBuilder,
  /g_brokerAuthToken/,
  'native maintenance signing still reuses the service internal token',
)
assert.match(
  maintenanceAuthBuilder,
  /maintenance\.uninstall\.redeem[\s\S]*maintenance\.uninstall\.verifyOffline[\s\S]*maintenance\.uninstall\.consume/,
  'native maintenance authentication is not limited to uninstall maintenance methods',
)
assert.doesNotMatch(
  maintenanceAuthBuilder,
  /protection\.unlock|driver\.|service\.|policy\./,
  'maintenance_host authentication can be used for non-uninstall protection methods',
)
assert.match(
  maintenance,
  /DWORD RequestPendingUninstallAuthorization\([\s\S]*maintenance\.uninstall\.redeem[\s\S]*maintenance\.uninstall\.verifyOffline/,
  'native launcher is not connected to the pending uninstall authorization flow',
)
assert.doesNotMatch(
  maintenance.slice(
    maintenance.indexOf('DWORD RequestPendingUninstallAuthorization'),
    maintenance.indexOf('DWORD ConsumePendingUninstallAuthorization'),
  ),
  /maintenance\.uninstall\.consume/,
  'launcher consumes uninstall authorization before the SYSTEM worker claims its session',
)
assert.match(
  maintenance,
  /DWORD ConsumePendingUninstallAuthorization\([\s\S]*maintenance\.uninstall\.consume/,
  'SYSTEM worker has no production-callable final broker authorization flow',
)
assert.match(
  maintenance,
  /--maintenance-service[\s\S]*--maintenance-session=/,
  'SCM maintenance worker is not given an authorization session',
)
assert.match(
  maintenance,
  /BCryptGenRandom\([\s\S]*PersonalSaferMaintenance-[\s\S]*--maintenance-service-name=/,
  'maintenance still reuses one fixed SCM service name that can remain marked for deletion',
)
assert.match(
  maintenance,
  /maintenanceServiceNamePrefix[\s\S]*g_maintenanceServiceName\s*=[\s\S]*SERVICE_TABLE_ENTRYW/,
  'SCM worker does not register under the unique service name supplied by its launcher',
)
assert.doesNotMatch(
  maintenance.slice(maintenance.indexOf('int RunMaintenanceThroughScm'),
    maintenance.indexOf('int RunAuthorizedMaintenanceThroughScm')),
  /CreateServiceW\(\s*scm,\s*kMaintenanceServiceName/,
  'maintenance CreateService still uses the collision-prone fixed service name',
)
assert.match(
  maintenance,
  /ConsumeUninstallMaintenanceSession\([\s\S]*ConsumePendingUninstallAuthorization\([\s\S]*SecureZeroMemory\([\s\S]*RunMaintenanceStopAsSystem/,
  'maintenance actions can run before the one-shot authorization session is consumed',
)
assert.match(
  maintenance,
  /--maintenance-stop[\s\S]{0,180}ERROR_ACCESS_DENIED/,
  'legacy direct maintenance stop can bypass uninstall authorization',
)
assert.match(
  maintenance,
  /--authorize-uninstall-contract-test[\s\S]*MaintenanceUninstallAuthorizationContractKnownAnswer/,
  'native uninstall authorization flow has no executable known-answer contract',
)
assert.match(
  maintenanceStop,
  /FilterUnload\(kDriverServiceName\)[\s\S]*kFilterDoNotDetach[\s\S]*StopServiceNative\(kDriverServiceName, false\)/,
  'the current maintenance host cannot unload a legacy driver with callback-context authorization',
)
assert.match(
  maintenanceStop,
  /IsFilterLoaded\(\)[\s\S]*ERROR_SUCCESS_REBOOT_REQUIRED/,
  'a genuinely pending legacy unload is still misreported as SCM timeout 1053',
)

process.stdout.write('Native maintenance unload contract passed.\n')
