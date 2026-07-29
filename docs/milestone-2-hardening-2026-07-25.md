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
- VMware staging paths retain their VMware channel after Explorer takes over.
  Both inbound and outbound staging-file reads publish a required scan event and
  wait for a bounded kernel verdict; broker-unavailable, queue-full,
  identity-query, and scan-timeout cases use the configured VMware failure action.
- VMware inbound staging recognition covers user and system VMware temporary
  roots. Release drivers expose runtime-gated DebugView policy/block diagnostics
  through `HKLM\SYSTEM\CurrentControlSet\Services\PersonalSafer\Parameters\DebugMask`.
  Kernel records use `[PS][driver|fltmgr|netmgr|policy|device|comm]` module tags;
  application records use `[broker]`, `[fileaudit]`, and `[netproxy]` tags.
- Explicit blocked-domain and blocked-URL rules now have the same block semantics
  in the kernel and local proxy. The interactive client installs the enforcing
  proxy while DLP is active, restores the previous user proxy configuration on
  shutdown, and rejects blocked HTTPS hosts directly at CONNECT. UDP/443 is also
  rejected while domain rules exist so QUIC/HTTP3 clients retry over TCP.
- The SYSTEM broker creates its control pipe before attempting startup policy and
  driver restore, preventing a slow restore from surfacing as pipe `ENOENT`.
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
`F5662A872B731859CD3783001C25E00B3143F13A28E1F5FEAFEB510EE70B067B`.

The VMware inbound path now covers direct destination writes as well as drag-and-drop
staging reads. Completed VMware writes emit `EventFileInboundReady`; the SYSTEM broker
scans the closed file and removes a blocked target. Blocked file and domain events are
forwarded to the themed client alert dialog, and application decisions are emitted to
DebugView through `OutputDebugString` with `[fileaudit]` or `[netproxy]` module tags.
The packaged SYSTEM broker now passes its resource root into the content worker so
offline Tesseract, WASM, and language data resolve under `resources`. English and
Simplified Chinese OCR run independently, and whitespace between recognized Han
characters is normalized before keyword matching.
Each OCR language now runs both automatic-page and single-block segmentation;
this covers dense screenshots and short labels. OCR diagnostics report language,
confidence, and keyword match counts without logging extracted content. Native
DebugView output uses Unicode so Chinese rule names are no longer mojibake.

## Remaining acceptance evidence

Code completion does not replace endpoint acceptance. Before production release,
run the VM matrix with Driver Verifier enabled: concurrent VMware host/guest copy,
SMB disconnect and reconnect, removable-media removal during delivery, broker kill
at every journal state, malformed archives/PDF/images, and power-loss recovery.
