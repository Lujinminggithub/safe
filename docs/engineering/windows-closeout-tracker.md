# Windows product closeout

The 2026-12-16 review is the acceptance baseline. Changes run in `codex/im-hook-hardening`; existing draft Hook changes are retained and must compile before integration.

- [x] IM clock uses native `GetTickCount64`, matching Hook expiry.
- [x] Disabled policy with no profiles stays running without installing Hooks.
- [x] Session bootstrap is protected at creation; only Broker deletes it after authenticated acknowledgement.
- [x] Supervisor binds PID, creation time, image and session; native termination revalidates identity and waits for exit.
- [x] Policy/profile changes revoke removed targets and refresh discovery. Active console/RDP sessions have independent supervisors.
- [x] Native Hook handles only validated target input; a native mutation epoch prevents stale snapshots from restoring an allow. Strict failure mode, real Ctrl state, nested-editor Delete/Undo and button input are covered.
- [x] x64 and x86 target paths have real integration tests; x86 uses a dedicated helper. Virtual UIA controls without an independent cancellable input surface are explicitly unsupported.
- [x] User-session clipboard/screenshot and SYSTEM USB/print have separate owners and authenticated policy/event transport.
- [x] IM status is registered in the actual product IPC registry and shown read-only. Evaluation audit is labeled separately from native input-interception counters.
- [x] EDR concurrent requests are serialized per response; timed-out uncertain side effects are not retried.
- [x] Recovery quarantine binds detection evidence to the moved file; duplicate requests revalidate recorded identity and content.
- [x] Integration tests exercise production clocks, idle renewal, strict fast sends, disabled configuration, and unrelated-process isolation.
- [x] File-content cache includes device/file ID/change time and rejects results when the source changes during scanning.
- [x] Bounded maintenance leases resume agents only after the protection state is locked; transient snapshot failures retry; departed unsupported targets do not accumulate health entries.

Release acceptance still requires approved driver/signing/uninstall-key inputs, packaged Win10/11 VM tests, real IM accessibility/input evidence, RDP/session switching, and leak/latency/performance measurements. No code-only test marks those external checks as passed.

## Capability limits requiring explicit release decisions

- Clipboard, print, and USB controls remain polling based. They are not a proof of zero-byte/zero-page pre-operation blocking.
- Only one supported compose target per process is selected. Multi-window private IM semantics require application-specific adapters and tests.
- Windowless Electron/Chromium editor/send controls sharing one host window are not enabled for enforcement. UIA readability alone is insufficient proof of cancellable sending.
- Scheduled-task/WMI/account inventory remains periodic detection; this release does not represent it as kernel inline blocking or full object rollback.
- Formal driver trust, HTTPS application compatibility, first-transfer leakage, RDP behavior and long-run stability require packaged VM evidence. They remain unverified, not passed.

## Verification commands

`scripts/test-im-agent-native-e2e.js` runs the actual Agent, Windows adapter, UIA/cache and Hook with native clocks. Set `PS_IM_TEST_ARCH=x86` to exercise the helper. `scripts/test-im-bootstrap-native.js` inspects the real file DACL. `scripts/test-endpoint-session-ownership.js`, `test-edr-response-coordinator.js`, `test-edr-recovery.js` and `test-product-handler-registry.js` cover the corrected production boundaries.
