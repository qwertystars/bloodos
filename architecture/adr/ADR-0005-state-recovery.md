# ADR-0005: State, updates, recovery, and structured introspection

- **Status:** Proposed provisionally for experiments; depends on G3/G4/G6.
- **Related:** [ADR-0001](ADR-0001-architecture-shape.md),
  [ADR-0002](ADR-0002-boot-and-platform.md), [../INTERFACES.md](../INTERFACES.md) I3/I5,
  [../GATES.md](../GATES.md) G3/G4/G6.

## Context and evidence

- NixOS's own paper distinguishes atomic generation **selection** from imperative activation;
  switch-to-configuration stops units/runs activation/restarts and can leave mixed/failed units
  after the profile/bootloader points to a new generation (P26; PP-3). Omarchy's withdrawn Nix plan
  made the same correction and proposed reboot staging, boot transaction, home snapshots and a
  clean-network/offline-rebuild CI gate; it was withdrawn, not proven solved (S6; research systems).
- Omarchy snapshots restore root, not `/home`/`~/.config`; user schema/migration markers persist
  after root rollback, causing broken configs and silently skipped/reapplied migrations (S7/S8;
  PP-4). nixarchy documents runtime git themes/plugins, mutable profiles, self-updaters and stale
  session PATH/environment after rebuilds (S1–S3; PP-3/PP-6/PP-11). T3OS first-boot uses file step
  stamps with retries/no rollback; its update path is manual/LLM-mediated with backups (research
  t3os; PP-1/PP-3/PP-4).
- Evaluation currently tests only process-level timeout and SIGKILL checkpoint resume on the host;
  there is no OS reboot/power-loss/kernel-panic/state-migration/recovery evidence
  ([evaluation/README.md](../../evaluation/README.md); GATES MGE-6).
- Inventory manifests/metadata are not installed state/closure. Historical verification and
  [verification/inventory/RECHECK.md](../../verification/inventory/RECHECK.md) preserve evidence
  while the residual trust-anchor caveat (`G-TRUST-01`) and architectural gaps remain tracked in
  coordination status/root causes; explicit offline trust verification exists with host-provisioned
  ubuntu-keyring/dpkg provenance limits (not a signed offline root). Structured state/diagnostics/
  agent stale-doc failures are documented pain points PP-2/PP-11.
- Independent verification of `components/recovery`
  ([verification/recovery/REPORT.md](../../verification/recovery/REPORT.md),
  [RECHECK.md](../../verification/recovery/RECHECK.md), and current
  [D2-RECHECK.md](../../verification/recovery/D2-RECHECK.md)) preserves the historical/recheck
  chain and unchanged probe hashes while verifying only serialized frame/checksum,
  interrupted-transition fallback, rollback/re-upgrade record selection, torn-write, replay
  identity, and explicit-recovery gating at model scope on host runs. Independent
  [verification/journal/README.md](../../verification/journal/README.md) adds 5/5 gated host Blood VM
  byte-model tests for sequence ownership over actual recovery frames (stale writers, sequence
  exhaustion, rollback, bounded two-slot eviction, every-byte tears). Still absent: durable device/
  storage/fs/journal-file/fsync/atomic-sector/real concurrency/guest power-cut, migration receipts,
  checkpoints, schema data migration/invariants, service handoff, structured reports/actions, most
  I3 operations, cryptographic tamper evidence, unbounded identity-reuse protection, and kernel/
  service integration; FNV-1a is non-cryptographic. Current mutable disposition is linked from
  [coordination/status.json](../../coordination/status.json) and
  [coordination/root-causes.json](../../coordination/root-causes.json). Memory storage/fixture
  rechecks ([verification/memory/RECHECK.md](../../verification/memory/RECHECK.md),
  [RECHECK-UPDATE.md](../../verification/memory/RECHECK-UPDATE.md)) verify host storage/fixtures;
  preserved v2 archive and independent v3 static 95/0 + gated warm runtime 88/0/81/81 review
  observe probe/handoff/bitmap/fault samples on warm toolchain only (cold provisioning and
  booted-guest early-map rejection harness pending; offline 15/15 early-map model distinct),
  while boot-owner mapping/alias/loader-trust/partial-reservation/guard obligations and lack of
  kernel memory management/guest recovery remain.
- Introspection model verification ([verification/introspection/VERDICT.md](../../verification/introspection/VERDICT.md),
  with historical [REPORT.md](../../verification/introspection/REPORT.md) and
  [RECHECK.md](../../verification/introspection/RECHECK.md) preserved) confirms R1-R4/F1-F3 model
  scope for structured query/snapshot/diagnostics/docs/evidence/pagination/audit over the sessions
  model, but not OS enforcement, authentication, secret broker, durable audit, actions/watch/explain/
  persistence, or full I5/I2 conformance.

## Decision (provisional)

1. **Immutable, content-addressed system generations.** Code, libraries, service definitions,
   config schemas, docs/indexes, and compatibility metadata are composed into immutable,
   hash-identified generations; mutate by producing a new generation, not editing live system
   files. File/ownership conflicts are prevented by composition, not quarantine scripts.
2. **Explicit boot/activation transactions.** Boot slot selection is atomic; activation is an
   explicit journaled sequence with preconditions, affected services/sessions, checkpoints, health/
   readiness verification, bounded rollback, and commit. Default boot advances only after verified
   readiness; risky changes use reboot staging. Service/session handoff is explicit; do not claim
   all-service live activation atomicity.
3. **Partitioned, versioned mutable state.** Separate immutable system generations; machine/system
   mutable state; principal/user data; app/service state; and runtime session state. Every mutable
   schema declares version/compatible ranges/invariants/migrations/checkpoint policy. Migration
   receipts record actual observed invariant checks/evidence, not just marker files. Runtime
   extensions/plugins/themes have declared provenance, authority, and lifecycle; self-updaters are
   policy-contained/mediated rather than assumed absent.
4. **Recovery preserves user data and surfaces conflicts.** Rollback across schema boundaries uses
   compatible code, checkpoint restore with explicit conflict/merge report, or refusal — never
   silent mixed formats or wiping user data. Interrupted/completed migrations can be rechecked and
   reapplied; post-checkpoint writes are preserved/reported per policy. Recovery is an independent
   boot path/services-enabled surface with structured report, usable by humans and agents when
   normal root/auth/services are broken.
5. **Structured state is the OS truth interface.** Services expose schema-versioned declared/
   desired, observed/actual, and running/session state separately; diagnostics carry stable codes,
   explanations, evidence, and suggested fixes; actions declare inputs/required capabilities/
   preconditions/preview/apply/verify/idempotency/undo-or-irreversibility. Query/watch events are
   invalidation, not full state; staleness/generation/schema mismatch is explicit. Docs/option/
   package indexes are pinned to the running generation and derived/checked from it.
6. **Local-first consistency, no impossible promises.** Local state transitions are explicit/
   local-first; remote sync/shared home/cross-machine agent state names consistency/conflict/offline
   semantics and failure model (CAP/FLP; P13–P16) rather than looking like synchronous local calls.
7. **No frozen storage/journal/wire ABI.** Filesystem, copy-on-write/snapshot, journal encoding,
   serialization, schema registry and generation ID representation are chosen/measured by
   experiments. I3/I5 fix semantics/invariants, not layouts.

## Alternatives considered

| Alternative | Why not provisional choice |
|---|---|
| Imperative packages + package scripts + root snapshots (Ubuntu/Arch/Omarchy) | Root cause of file conflicts, non-atomic activation, `/home` schema drift; snapshots only approximate rollback; not selected |
| Declarative immutable closures + mutable `/home` without schema model (NixOS shape) | Adopt immutable generations; incomplete because sessions, home/app schema, runtime extensions and activation escape the closure; must add versioned state/receipts/journal/readiness |
| EROS-style whole-machine capability persistence/checkpoints | Strong idea for persistence but dependencies/whole-system snapshots and user-data causal ordering are complex; not needed as sole mechanism; could inform checkpoint primitives later |
| VM snapshots as update/rollback | Coarse, stateful-external-writes/clipboard/host seams, incompatible with native core; optional compat-domain tool only |
| In-place update with backups/manual review (T3OS) | No bounded atomic/readiness recovery, marker drift and manual failure modes; backups are not a transaction |
| **Immutable generations + boot/activation journal + versioned state schemas/checkpoints + structured observed state** | **Selected provisional**; directly addresses PP-1/3/4/6/11 with testable invariants; requires deterministic model, fault injection, guest and human/agent evidence |
| Distributed/replicated state database for home/system | Adds consensus/partial-failure complexity; local-first with explicit sync semantics is sufficient first and avoids CAP trap |

## Falsifiable tests

- **Power-loss/fault matrix (E05/E09):** deterministic model with virtual clock + injected failure
  at every durable write and activation step, then QEMU/guest (later hardware) crash/reboot; every
  outcome is old, fully verified new, or recovery — never unbootable/unknown/silent mixed. Failed
  readiness never advances boot default; attempt exhaustion falls back; recovery needs no normal root.
- **Schema lifecycle (E09):** create v1 user/app state, upgrade to v2 with real migration/invariant
  checks, roll back to v1, upgrade again; interrupted migration, marker-present-but-invariant-false,
  checkpoint restore plus post-checkpoint writes, and incompatible schema all yield correct
  data/conflict/refusal behavior. Any silent mixed format, data loss, or marker-only acceptance fails.
- **Session/service truth (E07/E08/E09):** after generation update, service kill/hang, or state
  change, stale sessions report mismatch; actions preview/apply/verify match observed postcondition;
  idempotent replay returns original outcome; stop/restart service handoff preserves/recovers state
  or reports failure; runtime extension/GC dangling reference is detected. Any false success fails.
- **Observed-state/diagnostics (E07):** declared-only config, observed degradation, unavailable
  capability, partial scope, and secret redaction are reported truthfully with stable codes/evidence;
  human UI and agent API see the same underlying facts; docs/index point to generation actually
  running. Skipped/unavailable never appears healthy/passed.
- **Sync consistency (if added):** partition/crash/reorder simulation with virtual network/latency
  exposes conflict/offline/uncertain states; no test assumes always-available strong consistency.
- **Human/agent recovery (E12):** both can diagnose/roll back/recover in booted guest trials with
  accessible errors and structured diagnostics; human/agent completion/recovery measured, not mock.

## Consequences and reopen triggers

- **Costs:** content-addressed build/store, transaction/journal, schema registry, checkpoints and
  docs/index generation are substantial machinery; cross-service activation is inherently
  sequential; storage/checkpoint overhead must be measured later (not assumed).
- **Reopen if:** fault injection shows unavoidable silent mixed states; schema/checkpoint mechanism
  cannot preserve user data across required rollbacks; structured state cannot remain truthful
  without unacceptable complexity; performance/storage overhead measured in E14 fails a defined
  baseline; simpler design passes same tests with fewer moving parts.
- **Gates:** G3, G4, G6; hardware/power tests additionally G7. No "atomic update/rollback/recovery"
  or agent-observability claim before these pass. Current recovery/introspection model verification
  covers only record/selection/replay and query/snapshot model subsets; full I3/durability/migration/
  checkpoint/ordering, device/fs/fsync/power-cut/integration, and I5 actions/watch/explain/
  persistence/enforcement remain absent/unmodeled; v2 archive and v3 independent static/warm
  probe review (88/0 boot/test, 81/81 runtime checks, warm toolchain only) remain freestanding
  probe/model evidence with cold provisioning and booted-guest early-map rejection harness
  pending; offline 15/15 early-map tests remain model-only and boot-owner obligations remain.
  Host model/static/probe evidence never counts as satisfying these gates. Current mutable
  dispositions live in coordination status/root causes.
