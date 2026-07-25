# Outbound staging implementation (1.0.0.1)

Network-share and removable-media writes now use a strict local staging flow when
file content inspection is enabled. Local writes and inbound copies are not sent
to the content engine.

## Runtime flow

1. The minifilter classifies a mutating create as `outbound` on `network_share`
   or `removable`.
2. Process bypass, process allow-list, and process block-list decisions run first.
3. The original create is reparsed to a unique file below
   `C:\ProgramData\PersonalSafer\Quarantine`. No target file is created yet.
4. The staging stream keeps the original target, process, direction, and channel.
5. `IRP_MJ_CLEANUP` emits one `file_outbound_ready` event after all application
   writes for that handle are complete.
6. The LocalSystem broker writes an atomic transaction journal and scans the
   complete staging file in an isolated Worker.
7. `allow` and `log` verdicts are delivered through the native asynchronous
   delivery worker. Network shares use the originating process session token;
   removable media uses the broker token.
8. Delivery writes a temporary target, flushes it, then commits with
   `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`. A successful commit
   deletes the local staging file.
9. `block` and `quarantine` verdicts retain the file below the managed `Blocked`
   evidence directory. Failed operations remain journaled for bounded restart
   recovery.

## Persistence and audit

- Journals: `C:\ProgramData\PersonalSafer\OutboundTransactions\<id>.json`
- Blocked evidence: `C:\ProgramData\PersonalSafer\Quarantine\Blocked`
- Terminal states: `delivered`, `blocked`
- Recoverable states: `staged`, `scanning`, `approved`, `delivering`, `failed`
- Recovery is limited to three attempts; errors include the native Win32 code.
- The kernel event queue reserves 32 slots for completed outbound transactions.

## Validation

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\validate-outbound-staging.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-kernel.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-native.ps1
cd src\electron
npx vue-tsc --noEmit
npx vite build
```

The cross-volume reparse and SMB impersonation paths must also be exercised in
the Windows test VM with Driver Verifier enabled before production rollout.
