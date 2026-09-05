# Broker-Owned Client Startup Design

## Problem

The NSIS installer launches `PersonalSaferBroker.exe --register-client-autostart` and
`--launch-client-active-session` as an elevated administrator. Both operations call
`WTSQueryUserToken`, which requires the LocalSystem execution context and fails with
Win32 error 1314 from an administrator process.

## Design

The installed Broker executable creates a random-named, demand-start Windows service
for client-session setup. That short-lived worker runs as LocalSystem and will:

1. resolve the active console user's SID;
2. register the scheduled autostart task for that SID;
3. launch the desktop client in that active session, treating an existing matching
   process as success.

Any failure removes the scheduled task and reports the exact Win32 service exit code
to the elevated launcher. NSIS then uses its existing complete rollback path. The
ordinary, auto-start Broker service remains independent of whether an interactive
user is logged on and retains ownership of the subsequent watchdog.

## Security Boundaries

- No privilege is added to the NSIS installer.
- The active user is resolved from the console session, not from the administrator
  credential used for UAC elevation.
- Autostart registration and process creation occur only in the one-shot LocalSystem
  worker; the elevated installer can only request that worker through SCM.
- Existing broker authentication, uninstall authorization, and driver protection are
  unchanged.

## Verification

- Static contract proves NSIS has no direct registration/launch commands.
- Static contract proves the one-shot worker validates LocalSystem, enables
  `SeTcbPrivilege`, registers autostart, and launches the client.
- Native Broker rebuild must complete with zero errors.
- Existing client autostart, installer, uninstall, managed deployment, and Broker
  executable contracts must remain green.
