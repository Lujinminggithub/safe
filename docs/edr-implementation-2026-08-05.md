# PersonalSafer EDR implementation evidence

Date: 2026-08-05
Branch: `codex/edr`
Architecture: correlated sensor and response engine, first production slice

## Delivered

- Versioned TypeScript EDR observation, process, policy, capability and finding schemas.
- Bounded process graph keyed by `PID:createTimeMs`, with lifecycle-aware delayed-event attribution,
  PID reuse rejection and parent lineage handling.
- Native Windows process inventory using Toolhelp, full image path and process creation time.
- One-time signer, publisher, user/session, integrity and SHA-256 enrichment for new process keys.
- Correlation rules for user-writable execution, risky parent/child chains, product tampering,
  destructive file bursts, sensitive-file/network sequences and untrusted user-writable network activity.
- Multi-attribute rule exceptions, policy-generation rollback/conflict rejection and incident cooldowns.
- SYSTEM Broker-owned one-second process polling plus MiniFilter/WFP file and network adapters.
- Bounded JSONL finding journal and redundant atomic EDR policy persistence under ACL-managed
  application data. Corrupt primary policy recovers from backup; two corrupt copies fail startup.
- Broker and renderer APIs for EDR status, read-only findings and validated policy updates.
- EDR product UI with capability health, severity totals, rule modes and recent findings.
- DLP and audit pages/stores are no longer imported or mounted by the product entry point.
  DLP, proxy and audit IPC namespaces are not exposed by the renderer preload. Their broker-side
  enforcement and event adapters remain available to EDR.

The first process snapshot establishes a baseline and does not generate startup findings. Later process
instances are evaluated and their identity is verified against the expected creation time before signer/hash
data is accepted. Event-time snapshots narrow the polling gap. Journal failures retain findings in memory
and mark `finding_store` degraded.

## Capability state

| Capability | State | Evidence |
| --- | --- | --- |
| Process snapshot and stable keys | Degraded | Native polling source is stable-keyed, but very short-lived processes can be missed until a kernel process event contract is added |
| Process identity enrichment | Active | Existing native identity resolver joined to new process keys |
| MiniFilter file adapter | Active when driver event pump is connected | Broker raw event adapter |
| WFP network adapter | Active when driver event pump is connected | Broker raw event adapter |
| Finding journal | Active, explicit degraded state on write failure | Runtime persistence tests; renderer has no evidence-deletion API |
| Policy store | Active, degraded on single-copy recovery | Redundant atomic files, structural validation and corrupt-copy tests |
| Process handle/injection sensor | Unsupported | No generic kernel handle event contract yet |
| Image/driver load sensor | Unsupported | No image-load event contract or vulnerable-driver inventory yet |
| Scheduled task/WMI sensor | Unsupported | No task/WMI sensor yet |
| EDR response actions | Unsupported in this slice | Every EDR rule is audit-only and the UI offers no block promotion; an existing kernel self-protection denial is preserved as `operationBlocked` evidence, not claimed as an EDR response |

Unsupported capabilities are exposed as such in `edr.status`; they are not presented as active
protection. The remaining P0/P1 families from the proposal require additive kernel event contracts,
response authorization and compatibility/attack-simulation matrices before promotion.

## Verification

Passing focused gates:

- `test-edr-engine.js`
- `test-edr-process-sensor.js`, including native smoke
- `test-edr-runtime.js`
- `test-edr-ui-mode.js`
- `test-broker-protocol.js`
- Packaged `personal_safer.node` EDR process-sensor smoke
- Main-process `tsc --noEmit`
- Renderer `vue-tsc --noEmit`

Passing regression gates:

- Clipboard direction
- Content scanner, synthetic golden corpus precision `1.00`, recall `1.00`
- File-classification cache
- Independent mixed-file scan batch
- M3/M4 identity matrix and signed policy source
- Network policy refresh
- Outbound recovery
- Screenshot content control
- Startup log isolation
- Multipart upload parsing

Build verification:

- Release x64 kernel build passed.
- Kernel project stack-frame verification passed with a 1024-byte project limit.
- Vite renderer/main/preload production build passed.
- NSIS per-machine installer build passed.
- Packaged driver verification passed.
- EDR UI rendered without horizontal overflow at 1024x768 and 390x844.

Not executed in this workspace: Driver Verifier stress, attack simulations for every P0/P1 family,
multi-day telemetry replay, queue saturation, disk-full OS-level injection, VM compatibility and
signed production-driver validation. These remain release-promotion gates, not unit-test substitutes.

## Artifacts

| Artifact | Size | SHA-256 |
| --- | ---: | --- |
| `dist/PersonalSafer Setup 1.0.0.1.exe` | 161,746,844 | `C909095BC7E71D1289F1FC87A8B68B17991688E6DABC1AAF5763F005F7C481E7` |
| Packaged `personal_safer.node` | 391,168 | `1B4086443511524BFF5E96F530F643840D3F64E5B7545F35311F3810E79FDDCB` |
| Packaged `PersonalSaferBroker.exe` | 199,168 | `5160E713203053AEF3C5580B2DF17D8E2AA0F201599D67419F3185072C9A2F92` |
| Packaged `PersonalSafer.sys` | 147,200 | `F5D438E34A46530157AAB40259348E1BFDF0CF48B5FF5CC80C04C4B74B1DB870` |

The driver signature gate reports `UnknownError (pinned test signer)` and verifies Force Integrity.
This is a test-signed artifact, not a production certificate claim.
