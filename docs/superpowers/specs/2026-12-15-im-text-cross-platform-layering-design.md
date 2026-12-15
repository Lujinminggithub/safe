# IM Text DLP Cross-Platform Layering Design

## Objective

Restructure the existing Windows IM text DLP subsystem so business policy and session orchestration no longer depend on Win32 concepts. Preserve current Windows behavior and security properties. Establish explicit platform ports that later Linux and macOS implementations can satisfy without changing the domain or application layers.

This phase implements and validates the Windows layering only. Linux and macOS receive type-level platform identifiers and adapter registration boundaries, but no simulated monitoring or blocking capability.

## Current State

The subsystem already has four useful foundations:

- strict protocol and policy parsing;
- in-memory text normalization and evaluation;
- a Windows shared verdict cache and x86/x64 message Hook;
- a Windows UIA/standard Edit provider plus a session agent runtime.

The main coupling problem is that `ImTextAgent` directly understands Windows implementation details: HWND-shaped strings, SID, UI thread IDs, Hook DLL paths, send command IDs, UIA objects, cache mapping names, nonces, and Win32 errors. The protocol also models only x86/x64 Windows applications. This prevents a Linux or macOS adapter from implementing the same business workflow without imitating Windows.

## Architectural Decision

Use a ports-and-adapters structure inside the existing Electron main-process code. Do not introduce a new package manager workspace, a second runtime, or a new native language.

The dependency direction is fixed:

```text
platform adapters -> application -> domain
bootstrap/factory -> platform adapters + application
domain             -> no platform or Electron dependency
```

The domain and application layers must not import `native_loader`, Electron, Win32 types, platform adapter files, or Node process-platform APIs.

## Target Structure

```text
src/electron/main/im_text/
  domain/
    types.ts
    protocol.ts
    policy.ts
  application/
    ports.ts
    agent.ts
  platform/
    factory.ts
    unsupported_adapter.ts
    windows/
      types.ts
      native_contract.ts
      target_discovery.ts
      editor_text.ts
      send_interception.ts
      verdict_store.ts
      adapter.ts
  bootstrap.ts

src/native/src/im_text/
  im_hook_host.cpp
  im_hook_protocol.h
  im_message_hook.cpp
  im_shared_cache.cpp
  im_uia_provider.cpp
  im_test_chat.cpp
```

The native C++ files remain in place during this phase. Their Windows-specific nature is made explicit by the TypeScript Windows adapter boundary. Moving native files into another directory does not improve runtime separation and would create unnecessary build churn.

## Domain Layer

The domain layer owns only stable business concepts:

- `ImTextPolicy`, dictionaries, labels, actions, classifications, and verdicts;
- policy validation and compilation;
- text normalization and bounded matching;
- redacted audit and adapter-health models;
- platform-neutral process, target, surface, and editor identities.

Platform-neutral identifiers are opaque bounded strings:

```ts
type ImPlatform = 'windows' | 'linux' | 'macos'
type ImArchitecture = 'x86' | 'x64' | 'arm64'

interface ImTargetIdentity {
  platform: ImPlatform
  processId: number
  processInstanceId: string
  targetId: string
  surfaceId: string
  editorId: string
}
```

`processInstanceId` distinguishes PID reuse. On Windows the adapter derives it from process creation time. Future Linux and macOS adapters may derive it from their native process-start identity. The domain never parses that value.

Verdicts contain opaque target identities, content SHA-256, policy generation, action, bounded rule IDs, and monotonic expiry. They never contain raw compose text.

Application descriptors retain product/application matching requirements but move platform selectors into an explicit per-platform section. Windows-only fields such as window class, automation ID, keyboard gesture, and command ID are represented only by the Windows descriptor extension.

## Application Layer

The application layer owns the session lifecycle:

- one agent per logical session;
- target start/exit handling;
- descriptor selection and capability gating;
- editor-change debounce and monotonic content revision;
- bounded snapshot evaluation;
- verdict publication and interception-context update;
- policy-generation changes;
- cleanup, health, and redacted logging.

It depends on these ports:

```ts
interface TargetDiscoveryPort {
  subscribe(handlers: TargetLifecycleHandlers): Unsubscribe
}

interface EditorTextPort {
  probe(target: ImTarget): EditorProbeResult
  snapshot(editor: ImEditor): EditorSnapshotResult
  watch(editor: ImEditor, changed: () => void): WatchHandle | null
  unwatch(handle: WatchHandle): boolean
}

interface SendInterceptionPort {
  install(target: ImTarget, editor: ImEditor, context: InterceptionContext): InstallResult
  update(handle: InterceptionHandle, context: VerdictBinding): boolean
  remove(handle: InterceptionHandle): RemoveResult
}

interface VerdictStorePort {
  open(session: ImSessionIdentity, capacity: number): VerdictStoreContext
  publish(verdict: ImTextVerdict): boolean
  remove(target: ImTargetIdentity): boolean
  close(): void
}

interface ImPlatformAdapter {
  readonly platform: ImPlatform
  readonly discovery: TargetDiscoveryPort
  readonly editors: EditorTextPort
  readonly interception: SendInterceptionPort
  readonly verdicts: VerdictStorePort
}
```

The agent receives one `ImPlatformAdapter`; it does not receive a raw native addon. Platform error details are converted to bounded product error codes by the adapter before entering application health or logs.

## Windows Adapter

The Windows adapter wraps the existing N-API namespaces:

- `im_text.uia` implements `EditorTextPort`;
- `im_text.hook` implements `SendInterceptionPort`;
- `im_text.cache` implements `VerdictStorePort`;
- Windows process/window discovery implements `TargetDiscoveryPort`.

The adapter privately owns these Windows details:

- HWND values and UI thread IDs;
- process creation timestamps;
- Windows user SID;
- UIA runtime IDs and control patterns;
- Hook DLL architecture selection and file paths;
- shared mapping names and nonces;
- send command IDs and Win32 error codes.

The application receives opaque identifiers and capabilities such as `readableText`, `cancelableSend`, and `passwordProtected`, not native handles.

Existing security properties remain mandatory:

- no global keyboard capture;
- no password editor reads;
- no raw text in shared memory, audit, logs, or health;
- fixed and bounded snapshot size;
- verdict binding includes process instance, target/editor identity, revision, content hash, generation, and expiry;
- missing, stale, invalid, or expired verdicts follow the configured fail-open/audit behavior;
- Hook callbacks perform no policy parsing, UIA, network, disk, or raw-text reads;
- Windows mapping ACLs remain restricted to LocalSystem and the target user.

## Platform Factory

`platform/factory.ts` is the only module that may select by runtime platform. It returns:

- a Windows adapter on `win32` when all required native capabilities are present;
- an explicit unsupported adapter for Linux and macOS during this phase;
- an explicit unsupported adapter when required Windows native components are absent.

Unsupported adapters expose stable health and never claim monitoring or blocking is active. They do not fabricate target events, empty snapshots, or successful interception.

Future implementations are expected to use:

- Linux: process identity plus AT-SPI/editor accessibility and an independently validated send-interception mechanism;
- macOS: Accessibility APIs plus a separately validated event interception mechanism and explicit TCC permission health.

Those mechanisms are not selected or promised by this refactor.

## Compatibility Migration

Migration is incremental and behavior-preserving:

1. Add platform-neutral domain types and ports with contract tests.
2. Move policy/protocol implementations behind compatibility re-export files at their current import paths.
3. Extract the application agent to consume `ImPlatformAdapter`.
4. Implement the Windows adapter over the current native addon.
5. Add the platform factory and unsupported adapter.
6. Switch the session-agent bootstrap to construct the adapter through the factory.
7. Remove compatibility re-exports only after all callers use the new paths.

Existing files `modules/im_text_protocol.ts`, `modules/im_text_policy.ts`, and `modules/im_text_agent.ts` initially remain as thin re-exports. This keeps unrelated branches and tests working while the repository transitions.

## Error Handling and Health

The platform boundary normalizes errors into bounded codes:

- `IM_PLATFORM_UNSUPPORTED`
- `IM_PLATFORM_CAPABILITY_MISSING`
- `IM_TARGET_IDENTITY_MISMATCH`
- `IM_EDITOR_UNSUPPORTED`
- `IM_EDITOR_PASSWORD_PROTECTED`
- `IM_EDITOR_SNAPSHOT_UNAVAILABLE`
- `IM_INTERCEPTION_INSTALL_FAILED`
- `IM_VERDICT_STORE_UNAVAILABLE`

Native numeric errors may be retained inside the Windows adapter for diagnostics but must not cross into domain objects or user-facing status.

Cleanup remains best-effort and independent: failure to unwatch must not prevent Hook removal, cache removal, or store closure. Start failure rolls back every resource already acquired.

## Testing Strategy

The refactor must preserve behavior through four test layers:

1. Domain tests run without native binaries and prove protocol, policy, normalization, classification, and redaction.
2. Application tests use a platform-neutral in-memory adapter and prove lifecycle, debounce, revisions, policy updates, failure handling, cleanup, and absence of Windows-shaped fields.
3. Windows adapter contract tests verify exact translation between neutral ports and the existing N-API contracts, including error normalization and architecture selection.
4. Existing native tests continue to build and execute x86/x64 Hook, shared cache, UIA, synthetic chat, Broker, self-protection, and managed-policy regressions.

Static boundary tests reject imports of `native_loader`, Windows adapter modules, Electron, `process.platform`, HWND, SID, Hook DLL paths, `win32Error`, or UIA terms from domain/application files.

## Windows Completion Review After Layering

After the layering branch is green, perform a separate evidence-based Windows completion review. It must check at least:

- production target discovery rather than only synthetic targets;
- Broker authentication, per-session launch, policy delivery, audit, and supervision;
- real application capability probes and version compatibility;
- packaging and verification of x86/x64 Hook DLLs and agent entry;
- self-protection registration and maintenance shutdown ordering;
- upgrade/uninstall cleanup and rollback;
- client and management-console health/status presentation;
- installation and VM end-to-end tests;
- performance, crash recovery, and raw-text leakage tests.

That review produces a prioritized Windows closeout list. It does not silently expand this layering refactor.

## Acceptance Criteria

- Domain and application code contain no Windows-native types or imports.
- Windows behavior remains unchanged in synthetic end-to-end tests.
- Existing import paths remain compatible during migration.
- Linux and macOS select an honest unsupported adapter rather than a Windows-shaped implementation.
- x86, x64, and arm64 are valid architecture model values; Windows build artifacts remain x86/x64 in this phase.
- Raw compose text remains transient and is absent from verdict storage, health, logs, audit, and bootstrap data.
- All IM tests, TypeScript compilation, native build, Broker authorization, client self-protection, and managed-policy contracts pass.
