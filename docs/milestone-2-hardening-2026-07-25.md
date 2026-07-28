# Milestone 2 production hardening (2026-07-25)

Target version: `1.0.0.1`

## Completed

- Network-share and removable-media writes use per-file outbound staging. The
  kernel persists recovery metadata in the `:PersonalSafer.Outbound` ADS before
  returning success to the source application.
- The SYSTEM broker journals scan, block, approve, delivery, and terminal states.
  Orphan staging files are reconstructed after restart and delivery retries are
  idempotent.
- Managed staging, blocked-evidence, and transaction directories receive explicit
  SYSTEM and Administrators-only ACLs. LocalSystem identity is verified from the
  process token SID reported by `whoami`, not from environment variables.
- Content inspection defaults to enabled and fail-closed for VMware outbound,
  network-share, and removable-media channels. Local writes remain audit-only.
- VMware inbound staging paths remain inbound and are not content-blocked.
  Outbound first reads publish a required scan event and wait for a bounded kernel
  verdict; broker-unavailable, queue-full, identity-query, and scan-timeout cases
  use the configured per-channel failure action.
- Kernel verdicts are bound to policy generation, normalized path, file size, and
  last-write time. The content worker checks the source identity before and after
  reading so a changed file cannot reuse a stale allow verdict.
- Realtime VMware scans use a bounded two-worker lane independent of staged-file
  delivery. Duplicate scans for the same path, size, modification time, and policy
  generation share one in-flight result.
- The content worker checks source size before allocation and retains archive,
  extraction, PDF, OCR, regex, EDM, IDM, and classification resource limits.
- Upgrade and uninstall maintenance is handled by the native broker host. It
  launches a one-shot LocalSystem maintenance service, registers its maintenance
  PID with the existing driver and directly unlocks protection, stops interactive
  clients before the broker and driver, unloads the minifilter through FltLib,
  and removes an existing installation before the new payload is written.
- Driver unload now signals a dedicated kernel event before removing the control
  device link, so event-wait IOCTLs release their remove locks before teardown.
  If an older installed driver is already loaded without its control device, the
  maintenance service returns reboot-required, schedules the old driver image for
  boot-time removal, and the installer resumes from ProgramData through RunOnce.

## Automated evidence

The following gates passed on Windows x64:

```powershell
node scripts/test-content-scanner.js
node scripts/test-outbound-recovery.js
node scripts/test-broker-protocol.js
powershell -File scripts/validate-m1-boundaries.ps1
powershell -File scripts/validate-m2-content-engine.ps1
powershell -File scripts/validate-outbound-staging.ps1
```

The gates were rerun after rebuilding the Electron main process on 2026-07-25.
The malformed-content cases now include truncated ZIP/Office, 7z and PDF inputs,
plus an image above the OCR byte limit. A small synthetic sensitive/benign corpus
is fixed at precision 1.00 and recall 1.00 as a regression gate; it is not a
replacement for the endpoint business corpus.

Release driver and native addon builds passed. The signed driver passed Force
Integrity and packaged-driver hash verification. The NSIS installer was generated
at `dist/PersonalSafer Setup 1.0.0.1.exe` with SHA-256
`63DDE2D889D0A6C2ACAC91789C58643C4F7651E9667E8F23A2101BDC30F1D59C`.

## Remaining acceptance evidence

Code completion does not replace endpoint acceptance. Before production release,
run the VM matrix with Driver Verifier enabled: concurrent VMware host/guest copy,
SMB disconnect and reconnect, removable-media removal during delivery, broker kill
at every journal state, malformed archives/PDF/images, and power-loss recovery.
