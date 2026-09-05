# Security Hardening Proposal: Correlated endpoint behavior engine

## Decision

Decide whether PersonalSafer should add EDR as scattered callback rules, as a correlated
sensor and response layer over the current kernel/broker design, or as a separately
isolated endpoint security service.

## Executive Recommendation

The complete option set is:

- **Option 1: Static local guards.** Extend the existing policy structures and evaluate
  independent rules inside each current callback.
- **Option 2: Correlated sensor and response engine.** Keep kernel work bounded, publish a
  versioned event stream, maintain a stable process/object graph in the SYSTEM broker,
  and reserve synchronous kernel blocking for high-confidence rules.
- **Option 3: Isolated full EDR service.** Split EDR state, rules, retention and response
  from the Electron lifecycle into a dedicated protected service.

I recommend Option 2 for the next milestone. It reuses the current MiniFilter, WFP,
process notify, registry callback and broker while fixing the missing correlation
boundary. We should design its event and command protocol so Option 3 can later consume
the same contract without replacing the driver again.

## Evidence

I inspected the binary artifacts and the current kernel/user-mode boundaries directly.
The evidence most relevant to the diagnosis is that Galaxy records preserve actor,
target and relationship fields across registry, application and file activity, while
PersonalSafer currently normalizes mainly independent DLP file/network events.

| Evidence | Finding or document | What it establishes |
| --- | --- | --- |
| `GALAXY-001` | Galaxy HIPS behavior journal | 3,229 recoverable registry/application/file event trailers include actor-target relationships and, for some files, hashes. |
| `GALAXY-002` | Galaxy secondary header | The second file is empty in this snapshot and contributes no rules. |
| `PS-SRC-001` | Current process tracker | Process creation is observed but not emitted with command line, parent, token, signer or hash. |
| `PS-SRC-002` | Current protection callbacks | Process-handle and registry callbacks primarily protect the product and exact DLP targets. |
| `PS-SRC-003` | Current shared event schema | There are no first-class process, thread, image, handle, service, task, WMI or response events. |
| `PS-SRC-004` | Current MiniFilter | File create/read/write/delete/rename enforcement already exists and can support ransomware and payload rules. |
| `PS-SRC-005` | Current WFP layer | Network connect/stream enforcement can support command-and-control and isolation rules. |
| `PS-SRC-006` | Current persistent DLP delivery | Durable local/central delivery exists but lacks a process graph and EDR fields. |
| `PS-SRC-007` | Current registry policy | Eight exact key/value rows cannot model persistence families or actor/value predicates. |

The private `RD`, `AD`, and `FD` subtype values are observed facts but their meanings are
not. We should not encode rules such as `RD|80`; we should encode named operations and
normalized Windows objects that our own sensors can prove.

## Current Design And Failure Mode

PersonalSafer already intercepts privileged file and network operations and observes
process creation. Those capabilities are currently owned by separate DLP paths. A file
event generally carries a PID and basename; registry policy compares a small exact list;
process creation updates attribution state without producing a security event. This is
adequate for a file-outbound DLP decision, but an infection chain crosses those owners:
a document starts a script host, the script writes a payload, the payload creates a
service, opens LSASS, changes firewall state and contacts a remote endpoint.

The structural failure is not the absence of one registry key list. It is the absence of
a stable subject identity and one correlation owner. If PID reuse, parent/child lineage,
signer, command line, integrity level, file hash and network flow are not joined to the
same process instance, broad prevention rules will either miss the chain or block normal
installers and development tools.

## Desired Invariants

- Every event references a process instance by PID plus process creation time and an
  engine-issued process key; PID alone is never a durable identity.
- Process start captures image path, command line, parent process key, user/session,
  integrity, elevation, signer/publisher, file identity and SHA-256 before correlation.
- Kernel callbacks perform bounded, nonpageable work. They never parse unbounded command
  lines, compute full hashes, call the network, or synchronously wait on user mode for a
  common operation.
- Inline denial is limited to locally decidable high-confidence invariants. Sequence,
  reputation and rate rules run in the SYSTEM correlation engine and use suspend-first
  containment when available.
- File, registry, process, handle, module and network events share monotonic timestamps,
  policy generation, outcome, reason, actor and target identities.
- Every exception is narrower than its rule: signer and publisher alone are insufficient;
  path ownership, version/hash, parent, user/session and operation scope must also match.
- Event loss, queue pressure, engine unavailability and policy signature failure are
  explicit health states with defined fail-open/fail-closed behavior.
- Response actions are idempotent, audited and recoverable. Quarantine retains provenance;
  isolation preserves management connectivity; rollback never silently restores an
  untrusted persistence entry.

## Constraints And Non-Goals

The initial release should work offline and should not require cloud reputation to make a
high-confidence local decision. It should preserve signed software installation, Windows
Update, browsers, Office and developer workflows. This proposal does not attempt to build
an antivirus signature engine, hypervisor introspection, a complete SIEM, or automatic
remediation of every ATT&CK technique.

## Before Architecture

[Before architecture](../diagrams/correlated-edr-behavior-engine-before.mmd)

The important edge is that callbacks feed a DLP-oriented policy and event stream. There
is no component that owns a cross-event process graph or sequence decision.

## Options

### Option 1: Static local guards

This option adds process, persistence, credential and ransomware predicates directly to
the existing callbacks and expands `PS_POLICY_DATA`. Its strongest case is delivery speed:
we already have enforcement at MiniFilter, WFP, `CmRegisterCallbackEx`, process notify and
`ObRegisterCallbacks`, so a small set of exact high-confidence guards can ship without a
new service or protocol.

[Option 1 architecture](../diagrams/correlated-edr-behavior-engine-static-rules-after.mmd)

The cost is control drift. A callback can cheaply answer “is this unsigned process
opening LSASS with VM-read rights?” but it cannot safely answer “did this process arrive
from a document, write a payload, establish persistence and then beacon?” Expanding fixed
kernel policy structures also makes rule evolution, rollback and telemetry compatibility
harder. This option is reasonable only for the narrow P0 inline guards listed below; it
is not a sufficient EDR architecture.

| Change | Before | After | Security consequence | Cost |
| --- | --- | --- | --- | --- |
| Process/registry guards | Product self-protection and exact DLP targets | More callback-local deny tables | Blocks a few deterministic paths | Kernel complexity and fragmented exceptions |
| Event schema | DLP file/network events | Additional independent event types | Better visibility | Still lacks stable correlation |
| Deployment | Existing driver and broker | Same components | Minimal new attack surface | Future rule migrations remain ABI-bound |

Rollback is simple: withdraw the new policy generation and disable each guard. Residual
risk remains high for multi-step attacks and process identity races.

### Option 2: Correlated sensor and response engine

This option turns the current callbacks into a bounded sensor/enforcement layer and makes
the SYSTEM broker the first correlation owner. The driver emits versioned fixed-size
events to a loss-aware queue. The broker enriches process starts once, creates immutable
process keys, joins file/registry/handle/image/network objects, evaluates sequence and
rate rules, and sends authenticated response commands back to the driver.

[Option 2 architecture](../diagrams/correlated-edr-behavior-engine-correlated-sensor-after.mmd)

The attractive part is that it uses components already required for DLP while separating
hot-path enforcement from expensive identity and correlation. A 30-second graph window
can recognize an Office-to-script-to-payload chain without asking the process callback to
hash or query Authenticode synchronously. High-confidence pre-operation guards still run
when user mode is unavailable; correlation rules degrade to audit or a configured failure
mode.

What gives me pause is Electron lifecycle coupling. The correlation engine must execute
in the service-hosted SYSTEM broker path and must not depend on the renderer or an
interactive user. State snapshots and policy updates need authenticated, crash-consistent
storage. We should treat this as a service subsystem even if it initially ships inside
the existing broker executable.

| Change | Before | After | Security consequence | Cost |
| --- | --- | --- | --- | --- |
| Subject identity | PID and basename in most kernel events | PID, create time, process key, lineage and enriched identity | Prevents PID-reuse and weak-name bypass | Per-process graph state and enrichment work |
| Rule ownership | Per-module DLP checks | Central sequence/rate engine plus local inline guards | Detects multi-stage attacks consistently | New protocol, evaluator and health model |
| Event transport | DLP file/network queues | Versioned priority queues with loss counters | Critical events survive normal telemetry bursts | More nonpaged memory and backpressure logic |
| Response | Triggering operation block/quarantine | Suspend, terminate, quarantine, isolate and persistence rollback | Contains attacks after correlated evidence | Recovery and authorization complexity |

Rollout can keep every sequence rule in audit mode and activate only individual response
actions by signed policy. Rollback disables response policy while preserving telemetry,
then removes new sensor registrations in a later driver version.

### Option 3: Isolated full EDR service

This option moves correlation, durable storage, rules, content scanning, reputation and
response into a dedicated protected Windows service with an authenticated driver protocol.
The Electron client becomes a management UI only. Its strongest case is failure isolation:
a renderer crash, user logoff or DLP UI upgrade does not interrupt endpoint telemetry or
response. It also creates the cleanest boundary for long retention, remote containment and
future cloud analytics.

[Option 3 architecture](../diagrams/correlated-edr-behavior-engine-isolated-service-after.mmd)

The security boundary is stronger, but this is a product-level service redesign. We would
need service hardening, protocol authorization, upgrade compatibility, datastore recovery,
resource quotas and an independent health watchdog. A rushed split can be less reliable
than Option 2. This option becomes preferable when central SOC response, multi-day local
graphs or renderer-independent availability are first-release requirements.

| Change | Before | After | Security consequence | Cost |
| --- | --- | --- | --- | --- |
| Runtime boundary | Broker and Electron product lifecycle | Dedicated protected EDR service | Stronger availability and privilege separation | New service deployment and upgrade path |
| Storage | Bounded DLP journal | Durable indexed behavior graph | Longer correlation and forensic history | Disk, compaction, integrity and privacy burden |
| Engine updates | Product policy update | Independently signed rule/content packs | Faster defensive response | Compatibility and rollback governance |

Rollback must preserve the driver protocol version and allow the old broker to consume
basic telemetry while the dedicated service is disabled. That compatibility work is the
main reason not to begin here.

## Rule Portfolio

Rules use `observe -> correlate -> decide -> respond`. “Block” below means deny only the
specific triggering operation unless a response explicitly says suspend or terminate.
All P0/P1 rules must emit actor, user, process key, parent chain, image signer/hash, target,
rule version, evidence fields, decision and exception ID.

### P0 prevention and containment

| Rule | Observable logic | Default response | Required exception control | ATT&CK mapping |
| --- | --- | --- | --- | --- |
| `EDR-PROC-001` Suspicious user-writable execution | New executable/script or DLL from Temp, Downloads, browser/IM cache, archive extraction or other user-writable path; unsigned/unknown signer; unusual parent | Audit, then quarantine and block start at high confidence | Trusted signer + owned install root + installer lineage + version/hash | T1204, T1105 |
| `EDR-PROC-002` Office/browser/IM child abuse | Office, browser, PDF reader, mail, IM or archive process starts `powershell`, `cmd`, `wscript`, `cscript`, `mshta`, `rundll32`, `regsvr32` or a dropped executable | Block start unless a narrow enterprise workflow matches | Exact parent signer/path/version plus child path, command predicate and user scope | T1059, T1218 |
| `EDR-PROC-003` Encoded/download script chain | Script host command line contains encoded/hidden/noninteractive execution plus network/download or in-memory execution indicators | Suspend parent tree; block network; collect script metadata | Signed administration tool, approved script hash/path and management parent | T1059.001, T1105 |
| `EDR-MEM-001` Cross-process injection rights | Untrusted process requests VM write/operation, create-thread, duplicate-handle or executable section mapping into another process; stronger severity for security/system targets | Strip rights or deny; suspend source on repeated sequence | Debugger/developer allowlist scoped by signer, target and interactive session | T1055 |
| `EDR-CRED-001` Credential process access | Non-security process opens LSASS or credential-provider targets with VM read/write, duplicate handle or dump-capable rights | Deny handle rights; isolate/suspend source | Microsoft/security-tool signer plus protected install path and expected service SID | T1003.001 |
| `EDR-CRED-002` SAM/SECURITY/LSA hive access | Untrusted actor reads/exports protected hives, saves registry hives or accesses shadow copies containing them | Deny/export block; quarantine output | Backup service identity, signed binary, scheduled window and destination | T1003.002, T1003.004 |
| `EDR-PERSIST-001` Service or driver persistence | Create/change service image/start/account; driver path is user-writable, unsigned, revoked or not in approved inventory | Block registry/service operation and driver load | Signed approved installer transaction and catalog verification | T1543.003, T1547.006 |
| `EDR-PERSIST-002` High-risk logon persistence | Writes Run/RunOnce, Winlogon Shell/Userinit, IFEO Debugger, SilentProcessExit, AppInit/AppCert DLLs, Active Setup or startup entries to untrusted target | Block high-risk families; audit Run keys before promotion | Signed installer lineage plus target under owned program root | T1547.001, T1546.012 |
| `EDR-PERSIST-003` COM/protocol hijack | Per-user COM/CLSID/protocol/file-association handler points to user-writable or unsigned module; system COM changed outside installer | Block or revert; quarantine payload | Approved signed registration transaction with matching product ownership | T1546.015 |
| `EDR-DEF-001` Security control tampering | Stop/delete/disable PersonalSafer or security services; modify driver, policy, exclusions, firewall/proxy or event-log settings from untrusted actor | Deny synchronously; high-severity alert | Signed maintenance challenge with short TTL and operation scope | T1562.001, T1562.004 |
| `EDR-RANSOM-001` Destructive file burst | One process key writes/renames/deletes many protected user files across directories in a short window, with extension/entropy/content replacement evidence | Suspend process tree, deny further writes, quarantine newest payload, isolate optionally | Signed backup/sync tools with rate baselines and destination semantics | T1486 |
| `EDR-RANSOM-002` Recovery inhibition | Untrusted process invokes shadow-copy/catalog/recovery deletion or disables backup/recovery services | Block process/operation and suspend parent tree | Approved backup administrator workflow with interactive confirmation | T1490 |
| `EDR-DRV-001` Untrusted/vulnerable driver load | Driver image lacks valid catalog/signature, is revoked/expired, hashes to vulnerable-driver inventory, or originates user-writable path | Block load and quarantine; alert on attempted BYOVD | Signed policy exception with exact SHA-256 and expiry | T1068, T1547.006 |

### P1 broad behavior coverage

| Rule family | Detection/correlation | Initial mode |
| --- | --- | --- |
| Scheduled task persistence | Task registration/update plus action path, author, principal, trigger and originating process; flag hidden or user-writable actions | Audit, block high-confidence untrusted actions |
| WMI permanent event subscription | Join filter, consumer and binding creation; flag command/script consumers and remote namespaces | Audit then block non-admin/untrusted actors |
| DLL side-loading/search-order abuse | Image-load event where trusted executable loads unsigned DLL from user-writable/current directory or mismatched publisher | Audit; quarantine on known vulnerable host pattern |
| Script and macro content | Consume AMSI/script metadata where available; correlate document origin, macro child process and network/file effects | Audit; block known malicious content or P0 chain |
| Browser/DPAPI credential access | Non-browser/non-approved process reads Login Data, Cookies, key stores, DPAPI master keys or browser memory | Audit then deny high-confidence access |
| Security account/group changes | Local/domain admin group membership, new service account, RDP enablement and authentication-package changes | Audit with high-severity alert; block where locally authoritative |
| Remote execution/lateral movement | Correlate SMB admin shares, remote service creation, WMI/WinRM, scheduled tasks, RDP and unusual inbound listener creation | Audit; isolate on multi-signal chain |
| Archive-and-exfil sequence | High-volume sensitive reads followed by archive creation and new external network/IM/cloud flow from same process tree | DLP block plus EDR incident correlation |
| Command-and-control behavior | Rare unsigned process destination, periodic beaconing, new DNS/SNI/domain, proxy bypass, DoH/QUIC fallback and binary download | Audit; WFP isolate/block on reputation or chain evidence |
| Persistence inventory drift | Baseline services, drivers, autoruns, COM handlers, Office add-ins, browser extensions and firewall rules; alert on unexplained deltas | Audit with signed-baseline reconciliation |
| Mass discovery/collection | Rapid reads of credential, browser, SSH, cloud-token, source-code and document stores plus host/domain discovery commands | Audit; raise severity when followed by archive/network activity |

### P2 advanced capabilities

- Memory and module scanning with bounded YARA-like rules outside the kernel.
- Cloud reputation, certificate prevalence and organization-wide process ancestry analytics.
- Deception/canary documents and credentials with high-confidence containment.
- Recovery journal for reversible registry/file persistence rollback.
- Kernel callback, boot configuration and security-service integrity attestation.
- Sandboxed detonation for unknown executables rather than blocking solely on novelty.

## Comparison

| Dimension | Option 1: Static guards | Option 2: Correlated sensor | Option 3: Isolated service |
| --- | --- | --- | --- |
| Security | Improves deterministic paths; weak sequences | Strong local multi-event coverage; broker remains trusted | Strongest isolation, retention and response boundary |
| Performance | Lowest user-mode overhead; kernel rule growth | Bounded kernel cost plus graph/enrichment CPU | Similar sensor cost plus IPC/service/storage overhead |
| Memory | Small fixed tables | Process/object graph and priority queues | Largest due to service, indexes and retention |
| Reliability | Few components but policy fragmentation | Explicit degradation and restartable correlation state | Best lifecycle isolation after substantial engineering |
| Operability | Simple deployment; difficult rule diagnosis | New rule health, loss and response telemetry | Full service monitoring, schema and upgrade governance |
| Migration | Fast but creates ABI debt | Incremental over existing callbacks | Largest product migration |

These directions are source-derived or hypothetical, not measured. Before promotion we
should replay at least 24 hours of representative endpoint telemetry, measure callback
p50/p95/p99 duration, dropped critical/normal events, broker CPU, graph memory per 10,000
processes and file-operation latency. The initial decision thresholds should include zero
critical-event loss in stress tests, no synchronous network/user-mode work in callbacks,
and an organization-approved false-block budget for each prevention rule.

## Recommendation

I recommend Option 2 with a narrow Option 1 subset for P0 inline guards. It gives us a
coherent EDR foundation without introducing a new Windows service in the same milestone.
Option 1 alone should win only if scope is restricted to product tamper protection,
credential-process handles, unsigned drivers and recovery inhibition. Option 3 should win
if the product must operate through user logoff, retain multi-day graphs locally, or offer
SOC-driven remote response in the first EDR release.

## Evidence Coverage And Residual Risk

| Evidence | Option 1 | Option 2 | Option 3 | Tactical protection still required |
| --- | --- | --- | --- | --- |
| `GALAXY-001` - behavior journal | Mitigates selected single events | Addresses actor-target correlation locally | Addresses correlation with stronger isolation | Yes; explicit named rules replace private subtype copying |
| `GALAXY-002` - empty secondary header | Unaffected | Unaffected | Unaffected | No |
| `PS-SRC-001` - weak process identity | Partly mitigates | Addresses with process keys and enrichment | Addresses in dedicated service | Yes; capture create time/parent in kernel event |
| `PS-SRC-002` - narrow protection callbacks | Mitigates | Addresses with inline/sequence split | Addresses with service-owned policy | Yes; retain self-protection throughout migration |
| `PS-SRC-003` - DLP-only schema | Mitigates | Addresses with versioned EDR schema | Addresses with service protocol | Yes; version old consumers explicitly |
| `PS-SRC-004` - available MiniFilter | Uses | Uses | Uses | Yes; add ransomware rate state outside hot callback |
| `PS-SRC-005` - available WFP | Uses | Uses with correlation | Uses with service correlation | Yes; preserve management bypass during isolation |
| `PS-SRC-006` - DLP persistence | Partly mitigates | Mitigates with EDR journal extension | Addresses with durable graph store | Yes; protect integrity and privacy of local evidence |
| `PS-SRC-007` - exact registry targets | Mitigates by adding tables | Addresses with normalized families/predicates | Addresses with service rules | Yes; deterministic P0 registry deny set remains kernel-local |

Residual risks include kernel compromise, signed malicious or stolen-certificate software,
direct disk attacks below the filesystem, attacks before driver initialization, event loss
under resource exhaustion, and false negatives in encrypted/private network protocols.
EDR reduces blast radius; it does not replace patching, application control, backups or
identity controls.

## Migration And Rollout

- Introduce an additive versioned event protocol and preserve existing DLP consumers.
- Ship process/image/handle/service/task events in audit-only mode with loss telemetry.
- Build stable process keys and graph correlation; validate PID reuse and boot/session reset.
- Add P0 inline guards behind individually signed feature flags and explicit failure modes.
- Replay production telemetry to build scoped exceptions; never auto-allow only by filename.
- Promote one rule at a time from audit to block, with endpoint cohorts and rollback policy.
- Add response actions in order: deny operation, quarantine, suspend, terminate, network
  isolate, persistence rollback. Each action requires an idempotency and recovery test.

## Validation Plan

- Unit-test normalization and matching for registry aliases, DOS/NT paths, process keys,
  signer states, command-line tokenization and exception precedence.
- Stress PID reuse, process storms, registry storms, file bursts, WFP flows and queue
  saturation under Driver Verifier; assert critical-event reservation and drop counters.
- Run benign compatibility suites for Windows Update, Office, browsers, signed installers,
  Visual Studio/VS Code, debuggers, build tools, backup, sync, IM and endpoint management.
- Run atomic defensive simulations for every P0/P1 family in an isolated VM and verify the
  exact event, rule, response, audit and recovery outcome.
- Exercise broker crash/restart, user logoff, service restart, policy downgrade, malformed
  event frames, disk-full, clock changes and network isolation management bypass.
- Measure callback latency and nonpaged pool usage separately from broker CPU, graph memory,
  journal write amplification and central-delivery backlog.

## Implementation Work Packages

- EDR event/schema protocol and compatibility contract.
- Stable process identity, lineage and enrichment cache.
- New process, image, thread/handle, registry-family, service/task and response sensors.
- Priority event transport with loss/backpressure health.
- Correlation graph, declarative predicates, sequence/rate windows and exception engine.
- P0 rule pack with audit/block feature flags and signed update/rollback.
- Response coordinator for quarantine, suspend/terminate and WFP isolation.
- Durable EDR audit model, UI incident grouping and central delivery mapping.
- Compatibility, attack simulation, performance, Driver Verifier and recovery matrices.

## Open Questions

- Required local retention duration and maximum disk budget.
- Whether process suspension/termination is acceptable in the first release.
- Whether central reputation is advisory or may authorize blocking.
- Required management endpoints that must survive host network isolation.
- Organization-specific trusted installers, debuggers, backup and administration tools.
- Privacy policy for command lines, registry values, file paths and content-derived metadata.
