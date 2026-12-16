# IM Hook Hardening Design

## Scope

Harden the Windows IM text interception path without global hooks or application binary patching. Improve real input interception, modifier handling, strict-policy race behavior, UI Automation text support, and Electron/Chromium capability probing.

## Isolation

Hooks are installed only after validating the configured process name, trusted publisher, process creation time, architecture, top-level window, editor, send control, and UI thread. `SetWindowsHookEx` always receives the validated UI thread ID. No system-wide thread ID `0` hook is permitted. A target exit or identity change removes the hook and cache entries.

## Send Interception

`WH_GETMESSAGE` intercepts queued user input before an application converts it into a synchronous command:

- editor Enter/Ctrl+Enter according to the configured send gesture;
- send-control mouse button down/up;
- send-control Enter/Space keyboard activation;
- legacy posted `WM_COMMAND` for compatible applications and tests.

`WH_CALLWNDPROC` may observe synchronous command delivery for capability evidence but is not treated as a cancellable enforcement point. The implementation does not subclass application windows or patch application code.

Real modifier state comes from `GetKeyState(VK_CONTROL/VK_SHIFT/VK_MENU)`. The synthetic marker remains test-only compatibility and is not required in production.

## Verdict Race Behavior

Hook context carries policy failure mode:

- audit mode: missing, stale, invalid, expired, or over-budget verdict permits the send;
- block mode: a changed editor with no exact current verdict blocks the send until the current verdict arrives or policy changes.

An exact allow verdict always permits. An exact block verdict always blocks. The Hook performs only fixed-size shared-memory work with a 20 ms budget.

Managed `fileContentInspection.failureMode=closed` maps to IM block mode; `open` maps to audit mode.

## UI Automation and Electron

Snapshots support, in priority order:

1. standard Edit with bounded `SendMessageTimeoutW`;
2. UIA `ValuePattern`;
3. UIA `TextPattern.DocumentRange.GetText`.

All paths reject password editors, cap output at 32 KiB, and validate PID/create-time ownership before and after the read. UIA reads execute through a bounded worker facility; timeout or ambiguity yields degraded/unsupported rather than an empty success.

Electron/Chromium applications are supported only when accessibility exposes a unique non-password editable control and a unique send control, and the configured keyboard/input gesture is cancellable on the validated UI thread. Windowless or ambiguous controls remain unsupported. No guessed WeChat/QQ selectors enter production.

## Tests

- Prove the Hook host rejects thread ID 0 and wrong PID/create time.
- Prove unrelated processes and UI threads receive no hook.
- Prove real Ctrl state differentiates send and newline gestures.
- Prove mouse and keyboard activation of the send control are blocked.
- Prove strict mode blocks stale/missing verdicts while audit mode permits.
- Prove standard Edit, ValuePattern, TextPattern, password, timeout, ambiguity, and destroyed-window behavior.
- Prove an Electron-like accessibility fixture is supported only with unique capabilities.
