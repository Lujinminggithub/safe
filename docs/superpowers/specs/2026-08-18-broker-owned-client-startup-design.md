# Broker-Owned Client Startup Design

## Problem

The NSIS installer launches `PersonalSaferBroker.exe --register-client-autostart` and
`--launch-client-active-session` as an elevated administrator. Both operations call
`WTSQueryUserToken`, which requires the LocalSystem execution context and fails with
Win32 error 1314 from an administrator process.

## Design

The installed `PersonalSaferBroker` Windows service already runs as LocalSystem and
already owns the active-session watchdog. During `ServiceMain` startup, after the
privileged broker child is ready but before reporting `SERVICE_RUNNING`, it will:

1. resolve the active console user's SID;
2. register the scheduled autostart task for that SID;
3. launch the desktop client in that active session, treating an existing matching
   process as success.

Any failure removes the scheduled task, stops the broker child, and reports the exact
Win32 service exit code. The existing installer service-health gate then fails and
uses the existing complete rollback path. The installer no longer invokes either
privileged client-session command directly.

## Security Boundaries

- No privilege is added to the NSIS installer.
- The active user is resolved from the console session, not from the administrator
  credential used for UAC elevation.
- Autostart registration and process creation occur only in LocalSystem `ServiceMain`.
- Existing broker authentication, uninstall authorization, and driver protection are
  unchanged.

## Verification

- Static contract proves NSIS has no direct registration/launch commands.
- Static contract proves `ServiceMain` performs registration before `SERVICE_RUNNING`.
- Native Broker rebuild must complete with zero errors.
- Existing client autostart, installer, uninstall, managed deployment, and Broker
  executable contracts must remain green.

