# IM Hook Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. Every task uses RED-GREEN-REFACTOR.

**Goal:** Harden Windows IM input interception and extend capability-based support to accessible Electron applications without affecting unrelated processes.

**Architecture:** Extend the fixed Hook context with gesture and failure-mode flags, keep enforcement thread-scoped, add bounded UIA Value/Text snapshots, and require capability proof before installation.

**Tech Stack:** C++17 Win32 Hooks/UI Automation, N-API, TypeScript, Node contract tests, MSBuild.

**Spec:** `docs/superpowers/specs/2026-12-16-im-hook-hardening-design.md`

## Tasks

### Task 1: Gesture and Strict-Failure Hook Protocol

- Add failing native tests for real modifier state, send-control mouse/keyboard input, audit fail-open, strict fail-closed, and exact allow/block.
- Extend fixed protocol with send gesture and failure mode enums.
- Update Hook callback and host context atomically.
- Build x86/x64 and run Hook/cache regressions.
- Commit `feat: harden IM send interception`.

### Task 2: Bounded UIA Value/Text Snapshots

- Add failing provider fixtures for ValuePattern, TextPattern, password, oversized text, timeout, and ownership change.
- Implement bounded UIA snapshot worker and post-read identity check.
- Preserve standard Edit fast path.
- Build native and run provider/Hook regressions.
- Commit `feat: read accessible IM editor text`.

### Task 3: Capability-Based Electron Discovery

- Add failing discovery tests for unique accessibility editor/send controls, ambiguity, windowless non-cancellable controls, untrusted process, and unrelated process isolation.
- Extend candidate probing and Windows adapter capability state.
- Keep unsupported targets out of application discovery.
- Run TypeScript/native tests.
- Commit `feat: probe accessible Electron IM clients`.

### Task 4: Policy Mapping and Full Regression

- Add failing policy projection test for `open`/`closed` mapping and gesture configuration.
- Wire failure mode and gesture through application ports, Windows adapter, Hook install/update, and managed policy projection.
- Run all IM, Broker, self-protection, managed-policy, TypeScript, Vite, native, x86/x64, and diff gates.
- Update VM validation and engineering memory.
- Commit `test: validate hardened IM hooks`.
