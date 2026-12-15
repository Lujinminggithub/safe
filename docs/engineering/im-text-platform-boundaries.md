# IM Text DLP Platform Boundaries

## Dependency Direction

The supported dependency direction is:

```text
platform adapters -> application -> domain
bootstrap/factory -> platform adapters + application
```

`domain` and `application` must not import Electron, the native loader, platform adapters, or inspect the host operating system.

## Ownership

- `im_text/domain` owns policies, protocol validation, normalization, classification, verdicts, health, and opaque identities.
- `im_text/application` owns session lifecycle, target limits, capability gating, debounce, revisions, evaluation, publication, and cleanup.
- `im_text/platform/windows` owns the native addon contract, Windows process/window records, UI Automation translation, Hook selection, shared-cache credentials, Windows error normalization, and opaque-ID registries.
- `im_text/platform/factory.ts` is the only IM module that selects an adapter from a runtime platform.
- `im_text/bootstrap.ts` validates bounded launch data and assembles an adapter with the application agent.

## Stable Ports

- `TargetDiscoveryPort` publishes validated neutral targets and process-instance exits.
- `EditorTextPort` probes, snapshots, watches, and unwatches an opaque editor identity.
- `SendInterceptionPort` installs, updates, and removes an opaque interception handle.
- `VerdictStorePort` opens per session, publishes redacted verdicts, removes target entries, and closes resources.
- `ImPlatformAdapter` groups the four ports and exposes bounded platform health.

## Windows Native Boundary

The TypeScript contract for `addon.im_text` is `im_text/platform/windows/native_contract.ts`. HWND values, UI thread IDs, process creation timestamps, user SID, UIA runtime IDs, Hook DLL paths, shared mapping names, nonces, command IDs, and native numeric errors must remain inside `im_text/platform/windows` or the native C++ implementation.

Windows arm64 is modeled by the domain but is unsupported until an arm64 Hook artifact and corresponding end-to-end gate exist. Unsupported targets must not be published to the application layer.

## Linux and macOS

Linux and macOS currently select an honest unsupported adapter. The adapter emits no targets, installs no interception, publishes no verdict, and reports `IM_PLATFORM_UNSUPPORTED`. Adding either platform requires a separate design and real capability evidence.

## Raw Text Lifetime

Compose text may exist only in the bounded editor snapshot, the temporary evaluation buffer, and the policy evaluator call. The temporary buffer is overwritten after evaluation. Raw text is prohibited from verdict storage, interception context, shared memory, bootstrap data, logs, health, audit, and management transport.

## Required Verification

Before changing domain or application behavior, run:

```powershell
node scripts/test-im-domain-boundaries.js
node scripts/test-im-application-boundaries.js
node scripts/test-im-text-protocol.js
node scripts/test-im-text-policy.js
```

Before changing the Windows adapter, native provider, cache, or Hook, also run:

```powershell
node scripts/test-im-windows-adapter.js
node scripts/test-im-platform-factory.js
node scripts/test-im-uia-provider.js
node scripts/test-im-hook-native.js
node scripts/test-im-hook-protocol.js
```

## Windows Closeout Review

After this layering is merged, review Windows delivery separately for:

- production target discovery and supported real-application descriptors;
- Broker authentication, per-session launch, policy delivery, audit, and supervision;
- real application capability probes and version compatibility;
- package inclusion and verification of x86/x64 Hook DLLs and agent entry;
- self-protection registration and maintenance shutdown ordering;
- upgrade/uninstall cleanup and rollback;
- client and management-console health presentation;
- installation and VM end-to-end validation;
- performance, crash recovery, and raw-text leakage tests.
