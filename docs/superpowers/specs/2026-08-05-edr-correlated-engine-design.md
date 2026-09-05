# PersonalSafer Correlated EDR Engine Design

## Decision and scope

This design implements the recommended `correlated-sensor` option from
`docs/hardening/galaxy-edr-2026-08-05/proposals/correlated-edr-behavior-engine.md`.
The first production slice keeps the current MiniFilter, WFP, registry callback,
SYSTEM broker, identity resolver, quarantine, persistent delivery and self-protection
as enforcement primitives. It adds a separate EDR event model, process-instance graph,
correlation rules, incident aggregation, response state and EDR UI.

The DLP and audit pages are hidden from navigation and are not initialized by the
renderer. Their backend code remains available because EDR file, network, quarantine and
delivery behavior depends on it. This is a product-mode change, not deletion of DLP.

## Architecture

### Sensor adapters

The SYSTEM broker normalizes existing file and network events into EDR observations. A
native process snapshot API supplies PID, parent PID, creation time, executable path and
basename. The broker compares snapshots to emit process-start and process-exit events and
uses `PID:createTime` as the process key. Existing identity resolution enriches the graph
with user, session, integrity, signer, publisher and SHA-256 without placing expensive
work in a kernel callback.

The first slice does not claim synchronous process-start prevention. Process rules produce
an EDR block decision and containment request only when the actor and evidence are stable.
Inline file/network/registry/self-protection blocks continue to be enforced by the driver.

### Correlation engine

`edr_engine.ts` owns bounded process nodes, rolling file mutation windows, incident
deduplication and rule evaluation. Input and output are plain versioned values so the
engine can be tested without Electron or native dependencies.

Rules are declarative metadata plus focused evaluators. Every finding records rule ID,
severity, mode, actor process key, target, evidence, policy generation and response. Rule
exceptions match multiple attributes; filename-only or publisher-only exceptions are not
accepted.

### Initial rule pack

- `EDR-PROC-001`: unsigned or unknown executable from a user-writable execution path.
- `EDR-PROC-002`: Office, browser, PDF, mail, IM or archive parent starts a script host,
  LOLBin or dropped executable.
- `EDR-DEF-001`: activity against PersonalSafer protected paths, service or policy state.
- `EDR-RANSOM-001`: one process instance performs a configurable burst of writes,
  renames or deletes across distinct protected files/directories.
- `EDR-EXFIL-001`: sensitive/quarantined file evidence followed by an external network
  event from the same process instance.
- `EDR-NET-001`: unknown/untrusted executable from a user-writable path opens an external
  connection after a suspicious process or file event.

Rules requiring generic kernel handle telemetry, command-line capture, image-load events,
scheduled task/WMI sensors, vulnerable-driver inventory or recovery-command capture remain
explicitly `unsupported` in capability status until their sensors exist. They must not be
represented as active protection.

### Response model

Responses are `observe`, `alert`, `block_operation`, `quarantine`, or `isolate_network`.
The first slice never terminates a process automatically. Existing driver decisions remain
authoritative for operation blocking and quarantine. Correlated user-mode findings request
network isolation only when the policy enables it and preserve broker/management traffic.

### Storage and API

EDR findings use a dedicated append-only journal under the existing managed application
data root. The journal is bounded and compacted independently of the legacy DLP delivery
queue. Broker protocol methods expose status, recent findings and policy updates. Renderer
IPC exposes the same read-only status/findings view and a policy update operation.

### UI

The header contains `System posture` and `EDR` tabs only. DLP and audit components/stores
are not imported or mounted by `App.vue`. The EDR page shows protection health, sensor
capabilities, finding counts by severity, active incidents, recent findings and rule mode.
It does not expose DLP configuration or raw audit delivery controls.

## Failure behavior

- Process snapshot failure marks the process sensor degraded and emits one health finding;
  it does not invent process lineage.
- Event queue loss and broker restart are visible in capability status.
- Correlation rules fail open for an unprovable user-mode sequence while existing kernel
  self-protection and explicit DLP enforcement retain their configured behavior.
- A malformed EDR policy is rejected atomically and the last valid generation remains
  active.
- Persistence errors retain findings in memory, surface degraded status and never crash
  the broker event pump.

## Testing and acceptance

- Unit tests prove stable process keys, PID reuse handling, parent lineage, rule matching,
  exception precedence, ransomware windows, incident deduplication and bounded state.
- Protocol tests prove allowlisted EDR broker methods and reject invalid policy/schema.
- UI source tests prove DLP/audit imports, tabs and mounts are absent and EDR is present.
- Regression gates for broker protocol, content scanning, network refresh, screenshot,
  policy store and TypeScript remain green.
- Capability status distinguishes active, degraded and unsupported sensors/rules.

## Rollout

All behavior rules default to `audit`. `EDR-DEF-001` may block through existing
self-protection immediately. Ransomware and network containment require explicit policy
promotion after telemetry review. Disabling EDR response leaves sensors and findings
available; switching the product UI mode back restores the hidden pages without a data
migration.
