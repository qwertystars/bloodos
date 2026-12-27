# ADR-0007: Evidence, claim levels, and change control (no ABI freeze)

- **Status:** Proposed meta-decision applying across the provisional architecture.
- **Related:** [../GATES.md](../GATES.md), [../EXPERIMENTS.md](../EXPERIMENTS.md),
  [../INTERFACES.md](../INTERFACES.md), [../REFERENCES.md](../REFERENCES.md).

## Context and evidence

- The evaluation framework currently proves only that host-process workloads/sandboxes/mock agent
  accounting work; its own reports label results `host-process-baseline`, `os_boot_measured=false`,
  `host_baseline_only=true`, not comparative OS evidence. VM/SSH adapters are deferred and refuse
  to pretend they ran ([evaluation/README.md](../../evaluation/README.md),
  [evaluation/ADAPTERS.md](../../evaluation/ADAPTERS.md),
  [evaluation/results/initial-host-baseline/report.md](../../evaluation/results/initial-host-baseline/report.md)).
- T3OS's published performance claims have no reproducible public evaluation artifacts; independent
  checks verified mechanisms only ([research/t3os/REPORT.md](../../research/t3os/REPORT.md)).
- The Ubuntu inventory's historical verification report preserves earlier findings;
  [verification/inventory/RECHECK.md](../../verification/inventory/RECHECK.md) records recheck
  evidence while residual trust-anchor/architectural gaps are tracked in
  [coordination/status.json](../../coordination/status.json) and
  [coordination/root-causes.json](../../coordination/root-causes.json). Historical explicit
  offline verification was provided by now-retired `inventory/scripts/verify_external_trust.py`
  with preserved `inventory/trust/external-anchor.json` and now-retired tests, with host
  ubuntu-keyring/dpkg provenance and trusted gpg/gpgv limits, while the historical default
  fetch/build flow used repo-local keyring/lock and manifest/list side files remained
  unsigned/lock-only. Inventory outputs are not pending regeneration. Inventory, compatibility,
  and architecture Python scripts/tests were retired on 2026-12-27 (archived under
  `.bloodos/work/python-retired/trust-research/`); preserved outputs/locks/JSON/evidence remain
  historical records and no active in-repo Python rebuild/recheck command remains.
- Preserved v2 archival static review + independent warm heavy rerun + source snapshot, current v3
  integration handoff/initial own checks + independent static 95/0 and gated warm runtime
  88/0/81/81 report/evidence, historical v1 report, recent host-model
  IPC/journal/VM/scheduler/VFS reports, updated memory storage/fixture rechecks, recovery
  REPORT/RECHECK/D2-RECHECK, sessions REPORT/RECHECK, introspection REPORT/RECHECK/VERDICT, and
  compatibility REPORT/RECHECK/SERVICE-PROVIDERS
  ([verification/boot/REPORT.md](../../verification/boot/REPORT.md),
  [verification/boot/V2-STATIC-REVIEW.md](../../verification/boot/V2-STATIC-REVIEW.md),
  [verification/boot/V2-HEAVY-RERUN.md](../../verification/boot/V2-HEAVY-RERUN.md),
  [verification/boot/V2-HEAVY-VERIFY.md](../../verification/boot/V2-HEAVY-VERIFY.md),
  [boot/V3-INTEGRATION-HANDOFF.md](../../boot/V3-INTEGRATION-HANDOFF.md),
  [boot/evidence/v3-acceptance/SUMMARY.md](../../boot/evidence/v3-acceptance/SUMMARY.md),
  [verification/boot/v3/REPORT.md](../../verification/boot/v3/REPORT.md),
  [verification/memory/REPORT.md](../../verification/memory/REPORT.md),
  [verification/memory/RECHECK.md](../../verification/memory/RECHECK.md),
  [verification/memory/RECHECK-UPDATE.md](../../verification/memory/RECHECK-UPDATE.md),
  [verification/recovery/REPORT.md](../../verification/recovery/REPORT.md),
  [verification/recovery/RECHECK.md](../../verification/recovery/RECHECK.md),
  [verification/recovery/D2-RECHECK.md](../../verification/recovery/D2-RECHECK.md),
  [verification/ipc/README.md](../../verification/ipc/README.md),
  [verification/journal/README.md](../../verification/journal/README.md),
  [verification/vm/REPORT.md](../../verification/vm/REPORT.md),
  [verification/scheduler/README.md](../../verification/scheduler/README.md),
  [verification/vfs/README.md](../../verification/vfs/README.md),
  [verification/sessions/REPORT.md](../../verification/sessions/REPORT.md),
  [verification/sessions/RECHECK.md](../../verification/sessions/RECHECK.md),
  [verification/introspection/REPORT.md](../../verification/introspection/REPORT.md),
  [verification/introspection/RECHECK.md](../../verification/introspection/RECHECK.md),
  [verification/introspection/VERDICT.md](../../verification/introspection/VERDICT.md),
  [verification/compatibility/REPORT.md](../../verification/compatibility/REPORT.md),
  [verification/compatibility/RECHECK.md](../../verification/compatibility/RECHECK.md),
  [verification/compatibility/SERVICE-PROVIDERS.md](../../verification/compatibility/SERVICE-PROVIDERS.md))
  preserve historical evidence and confirm narrow fixture/model/static/independent-probe behaviors
  while disclosing residual scope limits (preserved v2 archive vs current v3 candidate;
  independent v3 static 95/0 + gated warm runtime 88/0/81/81 on warm toolchain only; cold
  provisioning and booted-guest early-map rejection harness pending; offline early-map 15/15
  model-only; memory boot-owner/kernel limits, host-model integration/non-enforcement/I3/I5 gaps,
  static compatibility behavioral/provider-closure limits). Mutable finding/fix dispositions live
  in [coordination/status.json](../../coordination/status.json) and
  [coordination/root-causes.json](../../coordination/root-causes.json); model/fixture/probe/own-check
  evidence is not kernel/OS or cold-provisioning evidence.
- Research says no tested architecture is Ubuntu-equivalent, and microbenchmark/component evidence
  does not establish desktop/OS performance or security composition
  ([research/systems/README.md](../../research/systems/README.md),
  [research/systems/historical-os.md](../../research/systems/historical-os.md)).
- Prematurely freezing an ABI/interface before implementation/compatibility evidence risks
  locking in unvalidated assumptions and recreating legacy coupling; no implementation evidence
  exists yet for a BloodOS ABI.

## Decision (provisional)

1. **Gate every claim.** Use [../GATES.md](../GATES.md) G0–G8 and central release criteria
   [coordination/release-criteria.json](../../coordination/release-criteria.json) (owned by the
   coordination lane) as the minimum evidence for equivalence, independence, all-Blood coverage,
   security, hardware, usability, or performance. A boot marker, host baseline, metadata count,
   research note, mock agent or prototype is not an implemented OS result.
2. **No performance assumption or extrapolation.** Do not assume/claim IPC latency, microkernel
   overhead, language-safety speed, boot speed, GPU/latency/power/update/build/install times, or
   compatibility-domain cost. Measure on named artifacts/hardware/workloads with paired baselines
   only after correctness gates (E14); report variance/limits; define targets only from measured
   baselines/declared UX requirements.
3. **No ABI freeze.** Interfaces I1–I5 are versioned logical contracts with capability negotiation
   and explicit failures. Serialization, syscall numbers, binary layouts, token formats, filesystem/
   package formats and schema registry remain experimental. Any ABI/format freeze requires a new
   ADR with implementation, compatibility and migration evidence; minor evolution is negotiated
   and tested for unknown/unsupported fields/capabilities.
4. **Evidence labels and anti-mixing rules.** Preserve harness labels (`host-process-baseline`,
   `mock`, `target-os-boot`, etc.), keep missing accounting `null`, report skips as skips, require
   sealed external holdout for final selection and real provider/human records for human/agent
   claims; comparisons refuse mismatched plan/scope/hardware/profile/repeats/split or mock-real
   mixing. Never estimate boot from host or count VM pass as hardware qualification.
5. **Six-rule/cheapest-first operation.** Order work by true dependencies; one writer per shared
   artifact/interface; scope guards to root cause/exact location; re-check decisions each wave for
   duplicates/contradictions; reuse pinned/finished work; put time/process/fault/provider boundaries
   behind virtual clocks/deterministic models/injected faults where possible; run static/link/type
   → targeted unit/model → integration → guest → real hardware/human checks in that order and stop
   at first failure.
6. **Change/contradiction control.** Keep claims as pointers to authoritative artifacts, not
   duplicated live counts or mutable verdicts. When documents conflict with verified artifacts,
   record both, correct/deprecate the weaker claim, and update references/tests. Prefer stable
   links to [coordination/status.json](../../coordination/status.json) and
   [coordination/root-causes.json](../../coordination/root-causes.json) (and latest verification
   reports) for current mutable dispositions; preserve historical reports/rechecks and never cite
   their superseded findings as current. Any experiment falsifying an ADR triggers a written ADR
   revision/reopen rather than silent scope change; provisional decisions expire/review after
   their gates.
7. **Failure honesty.** Unknown causes stop/report affected units; no widening guards to hide
   symptoms; no retries/caps that silently turn failures into pass. Failed/pending/uncertain states
   remain distinct.

## Alternatives considered

| Alternative | Why not provisional choice |
|---|---|
| Select/freeze final architecture, ABI and performance targets now | Research explicitly leaves alternatives unranked and no implementation/guest evidence exists; premature freeze locks in untested assumptions/coupling |
| Let each service define its own interface/versioning | Fragmentation and accidental de facto ABI; shared logical contracts I1–I5 with one owner/versioning rule are needed for parity/ports/recovery |
| Treat host-process/mock/VM as sufficient evidence | Misleading labels and false OS claims; VM/host evidence cannot establish hardware/real-user/real-agent/performance equivalence |
| Assume microkernel/Blood/capability performance from literature | Microbenchmarks/prototypes don't establish desktop workloads; measurement required before claims; design may still be revised |
| Copy live inventory/status counts or mutable verdicts into every doc/index | Generated artifacts/finding dispositions can change; stale duplicates become contradictions; point to coordination status/root causes and authoritative report paths while preserving historical evidence |
| Allow scope widening when a check fails | Hides root cause and invalidates evidence; guards must be root-cause/exact-place scoped and failures reported |

## Falsifiable tests (meta-tests and gate enforcement)

- Historical pre-retirement check: `architecture/check_references.py` passed in its declared
  payload mode: public metadata-only mode in a public clone without ignored `.deb` files reported
  BLOCKED payload byte/hash checks + RETRIEVAL.md commands and still verified metadata/reports;
  hydrated mode required/hashed all baseline+provider `.deb` payloads and failed on
  missing/mismatch; lightweight mode deferred full inventory scans explicitly. It verified
  preserved v2 archival artifacts/source snapshot (`boot/evidence/v2-source/SHA256SUMS`) + static
  review/`V2-HEAVY-RERUN.md` against current v3 candidate
  `boot/out/v3/`/`expected-sha256sums.v3` + `V3-INTEGRATION-HANDOFF.md` + W^X spec/initial
  own-check labels + independent `verification/boot/v3/REPORT.md` static 95/0 and gated warm
  runtime 88/0 + 81/81 evidence/logs (offline early-map 15/15 distinct; cold provisioning
  pending), historical v1, inventory current invariants/trust artifacts, recently verified
  host-model IPC/journal/VM/scheduler/VFS reports, memory/recovery/sessions/introspection report
  chains, compatibility recheck/service-provider evidence, stable coordination status links, and
  recorded evidence pointers. It separately pinned
  `verification/VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json` and every exact public file
  listed there to manifest `new_bytes`/`new_sha256`, rejecting tamper while accepting preserved
  historical `old_sha256` claims only for those exact paths. Authorized path-migration edits were
  pinned separately through lane-local `privacy-redaction-transitions.json` manifests with exact
  old/new hashes/sizes, cross-checked against the global manifest for shared evidence paths,
  requiring exact enumerated authorized paths with no directory-prefix bypass (8 scripts plus 2
  explicitly enumerated `components/introspection` docs), and requiring current targets to equal
  transition `new_sha256`/`new_bytes`. Any broken link/hash/invariant, unpinned/tampered redacted
  evidence, missing/reverted/unenumerated/tampered transition, legacy boot wording, or stale open
  verdict failed. Historical reports/claims are not overwritten; latest
  rechecks/verdicts/status links carry current disposition. **Current coverage is reduced:** the
  Python checker and lane-local Python scripts/tests were retired on 2026-12-27 (copies archived
  under `.bloodos/work/python-retired/trust-research/`); no active in-repo command now performs
  these checks, so a Blood or other non-Python replacement must pass them before fresh G0-style
  verification may be claimed.
- Historical coordination/evaluation Python validators rejected mismatched evidence:
  `compare.py` refused mixed scopes/mocks/hardware/plans; deferred target adapters were not
  reported as executed; reports carry explicit non-claims. Those Python validators were retired in
  their owning lanes (see their README/retirement notes for reduced coverage); any accepted false
  claim fails regardless, and fresh enforcement requires their replacement tooling.
- Every architecture claim in review maps to a gate and evidence artifact; claims without a gate
  are flagged. No "Ubuntu-equivalent", "independent", "all-Blood", "secure", "performance/better",
  or "hardware-supported" statement may bypass G8/G7/G6/G1 evidence.
- Interface evolution test: adding a minor field/capability or receiving an unknown optional field
  follows the declared negotiation/error rules; breaking major change triggers explicit migration/
  version failure. A hidden layout dependency frozen in tests fails.
- Experiment/gate workflow audit: failing cheap check stops promotion; guard scope recorded; skipped
  capabilities reported; contradiction log updated; ADR revision recorded when decision changes.
- Sealed holdout contract: final selection requires external/sealed key fingerprint; unsealed local
  key is marked procedural/unsealed. Mock or host baseline never promoted to real-model/OS evidence.

## Consequences and reopen triggers

- **Costs:** more documentation/gates/test discipline and potentially slower decision cadence;
  experiments may invalidate architecture direction, requiring rework.
- **Reopen if:** any evidence label is violated; gate tests cannot be enforced; hidden ABI/layout
  commitments accumulate contrary to this ADR; coordination/release criteria change; or a cheaper
  evidence path proves a gate property without losing rigor. Provisional architecture must be
  re-reviewed after each gate wave and before any ABI freeze or release claim.
- **Gates:** applies to all gates G0–G8; not itself a substitute for OS evidence.
