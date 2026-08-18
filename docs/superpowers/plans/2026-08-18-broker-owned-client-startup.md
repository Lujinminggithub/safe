# Broker-Owned Client Startup Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Eliminate installer error 1314 by executing client autostart registration and initial active-session launch inside the LocalSystem Broker service.

**Architecture:** NSIS asks the installed Broker executable to create a random-named, demand-start LocalSystem service. This one-shot worker resolves the active-console SID, registers Task Scheduler autostart, launches the client, and returns an exact Win32 status. The ordinary auto-start Broker remains independent of interactive logon state.

**Tech Stack:** C++17 Win32 service host, WTS APIs, Task Scheduler COM, NSIS, Node.js contract tests, MSBuild.

---

### Task 1: Lock the execution-context boundary

**Files:**
- Modify: `scripts/test-client-autostart.js`
- Test: `scripts/test-client-autostart.js`

- [ ] Add assertions that the installer contains neither `--register-client-autostart` nor `--launch-client-active-session`.
- [ ] Add assertions that NSIS delegates through `--configure-client-session` and the
  one-shot worker calls `ResolveActiveConsoleUserSid`, `RegisterClientAutostart`, and
  `LaunchClientInActiveSession` as LocalSystem.
- [ ] Run `node scripts/test-client-autostart.js` and confirm it fails because the installer still invokes the privileged commands.

### Task 2: Move startup ownership to LocalSystem

**Files:**
- Modify: `src/native/src/broker/service_main.cpp`
- Modify: `src/electron/build/installer.nsh`

- [ ] Add a random-named demand-start LocalSystem worker for client-session setup.
- [ ] Resolve the active console SID and register `PersonalSaferClientAutostart` in the worker.
- [ ] Launch the active-session client and accept `ERROR_ALREADY_EXISTS` as success.
- [ ] On failure, remove the task and report the exact Win32 status to NSIS.
- [ ] Remove both direct client-session CLI invocations and their intermediate NSIS labels.
- [ ] Run the focused contract and confirm it passes.

### Task 3: Verify and release

**Files:**
- Modify version fields in `src/electron/package.json`, `src/electron/electron-builder.yml`, and client version constants.

- [ ] Run the client-autostart, managed deployment, simple distribution, installer authorization, and native maintenance contracts.
- [ ] Run `tsc -p src/electron/tsconfig.main.json --noEmit`.
- [ ] Rebuild `PersonalSaferBroker.vcxproj` with MSBuild and run executable contracts.
- [ ] Build the next NSIS package, verify its packaged Broker hash, publish it through `SimplePackageService`, and download the fixed public URL to verify the ZIP hash and exact entries.
- [ ] Commit only source, tests, design, and plan; clean temporary build/deployment scripts.
