# Security Hardening Review: PersonalSafer EDR capability

> Implementation status (2026-08-05): the recommended correlated-sensor first slice is implemented
> on `codex/edr`. See [implementation evidence](../../edr-implementation-2026-08-05.md) for active,
> degraded and unsupported capabilities, verification results and artifact hashes.

## Evidence Basis

We inspected the two local Galaxy files as read-only evidence and compared their
observable behavior fields with PersonalSafer revision
`92b8a19e73c3a59066731f14acd43bf6b8f81401`. `galaxy.dat` is an active HIPS behavior
journal rather than a static malware rule file; `galaxy2.dat` is effectively empty.
The useful lesson is therefore the event model and correlation breadth, not the private
360 subtype numbers.

## Constraints

We assume a balanced endpoint profile: prevention for high-confidence attack paths,
audit-first rollout for broad behavior rules, bounded kernel work, offline operation,
and compatibility with development tools, signed installers, browsers, Office, IM and
cloud-drive clients. No measured CPU, memory, latency, or event-volume budget was supplied.

## Opportunity Portfolio

| Opportunity | Evidence | Options | Recommendation | Proposal |
| --- | --- | --- | --- | --- |
| Correlated endpoint behavior engine | Galaxy HIPS behavior journal (`GALAXY-001`) plus current process, registry, file, network and audit boundaries (`PS-SRC-001` to `PS-SRC-007`) | 1. Static local rules; 2. Kernel sensors plus user-mode correlation; 3. Isolated full EDR service | Build Option 2 now with P0 rules; preserve a protocol path to Option 3 | [Detailed proposal](proposals/correlated-edr-behavior-engine.md) |

## Recommendation Summary

I recommend Option 2 under the current product constraints. PersonalSafer already owns
the expensive enforcement points: MiniFilter, WFP, process notification, registry
callback, broker identity resolution and a persistent delivery path. The missing layer
is a stable process identity and a behavior correlation engine. Adding isolated static
checks directly to callbacks would ship faster, but it would repeat the exact control
drift visible in the current DLP-specific policy model and would create false-positive
risk around installers and developer tooling.

The first release should implement the P0 rules in audit mode, except for narrowly
defined credential theft, unsigned driver load, product tampering, known recovery
deletion and high-confidence ransomware sequences. Prevention should be promoted only
after signed-baseline and enterprise exception telemetry is available.

## Next Decisions

- The first implementation slice only reports a block when the existing kernel self-protection
  path actually denied the operation. Suspend, terminate and isolate remain explicitly unsupported.
- Set event-retention and central-delivery requirements; the proposed process graph needs
  more durable state than the current 5,000-event DLP view.
- Option 2 has been selected and its broker-owned correlation foundation is implemented on
  `codex/edr`; kernel process/image/handle event contracts and response coordination remain
  separate promotion work packages.
