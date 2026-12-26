# Minimal shared interfaces (logical contracts, not frozen ABIs)

**Status:** draft logical contracts for the provisional proposal. They specify required meaning,
invariants, failures, and conformance tests — **not** byte layouts, syscall numbers, wire formats,
or stable binary ABIs. Any implementation detail (message encoding, generated Blood types, IPC
transport, capability token representation) is chosen by experiment (see
[EXPERIMENTS.md](EXPERIMENTS.md)) and may change.

## 0. Common contract rules

1. **Schema identity and negotiation.** Every request/response/record carries a contract name and
   semantic version `major.minor` plus a capability set. Major versions are incompatible; minor
   versions are backward-compatible additions. Both ends negotiate the highest common supported
   major/minor and required capabilities. Unknown optional fields are preserved or ignored by
   explicit rule; unknown required capabilities fail with a structured `UNSUPPORTED_CAPABILITY`.
2. **No hidden defaults for authority.** Missing/invalid authorization never becomes allow.
   Operations carry the caller session/principal identity and explicit capability handles; services
   do not infer ambient authority from user ID, path, display environment, or "local" origin.
3. **Structured outcomes.** Every operation returns success with typed result or failure with
   stable `code`, human explanation, machine details, and evidence/audit reference where
   applicable. "Executed successfully" means the postcondition was observed/verified, not merely
   that a command returned zero. Unsupported operations fail explicitly; they never silently no-op.
4. **Idempotency and staleness.** Mutating operations take an idempotency key and expected
   generation/epoch precondition. Replays return the original outcome; stale preconditions fail
   with `STALE_GENERATION`/`STALE_SESSION` rather than applying to a different state.
5. **Opaque handles.** Capability/session/generation/state identifiers are opaque values. Their
   representation, persistence, and revocation encoding are implementation details and must not
   be parsed by untrusted clients. Authority cannot be reconstructed from a name, path, or numeric
   ID.
6. **Evidence and time.** Records include observation/decision time from a replaceable clock
   source and a generation identity. Deterministic tests inject a virtual clock and process/fault
   controls at the contract boundary; no test waits on real outages or real sleeps.
7. **Audit.** Security-relevant decisions/actions produce append-only audit records referencing
   principal, session, capability lineage, action, target, precondition, outcome, and evidence.
   Audit storage may live in services, but the contract requires correlation IDs and tamper-
   evidence testing.
8. **Evolution.** Interfaces evolve through version negotiation and explicit compatibility tests.
   No ABI freeze is implied; a later freeze requires a separate ADR with evidence (gate G5).

## I1 — Boot contract

**Purpose:** hand control from firmware/boot path to the Blood kernel and then to the initial
supervisor while preserving generation selection, integrity, bounded boot attempts, and recovery.

**Minimal logical data**

- `BootManifest`: schema version; architecture/platform profile; selected `GenerationId`; hashes
  of boot/kernel/init/service manifest; boot parameters; capability seed description; optional
  measurement/evidence references; normal vs recovery entry.
- `BootSlot`: slot identity (normal A/B or recovery), manifest reference, integrity result,
  attempt counter, last-known readiness result, pending/committed generation IDs.
- `BootIntent`: selected slot/generation, reason, actor/action reference, attempt number, previous
  committed state, expected boot settings.
- `BootObservation`: stage markers (`firmware_entry`, `boot_selected`, `kernel_entry`,
  `init_started`, `services_ready`, `session_ready`), timestamps from target/boot evidence, errors,
  evidence references.
- `BootDecision`: `boot`, `fallback`, `recovery`, or `refuse`, with reason code.

**Minimal operations**

- `read_boot_state() -> BootState` (selected/pending/committed slots, attempts, integrity).
- `select_for_next_boot(intent) -> BootDecision` (does not claim readiness; records durable intent).
- `report_stage(observation)` (boot path/kernel/supervisor emit stage evidence).
- `begin_init(session_seed)` / `ready(supervisor_observation)` (readiness handshake; only the
  supervisor with boot authority can mark a generation ready).
- `request_recovery(reason) -> RecoveryHandoff`.

**Invariants**

- Only a verified manifest/image whose integrity matches the selected generation can boot as
  normal; mismatch refuses or enters recovery, never silently boots another.
- Attempts are bounded; failing readiness N times (configured, tested) automatically selects the
  previous committed/recovery slot. The boot default is not advanced before `ready`.
- Recovery is independently bootable without normal root or normal auth; selection state is
  durable before handoff and power loss cannot produce an unbootable half-written boot decision.
- Kernel/init receive only capabilities described by the boot/generation manifest; no ambient
  root capability is implied by succeeding at boot.
- Boot records identify exact artifacts/hashes and are usable by evaluation boot measurement.

**Current evidence status (not conformance).** Preserved **v2 archival** artifacts/source remain at
original `boot/out/`/`boot/expected-sha256sums` paths and `boot/evidence/v2-source/SHA256SUMS`
(`bc5ec93e…`), with v2 static review/warm rerun and historical v1 evidence preserved. **Current
tracked source/artifacts are a local v3 candidate** at `boot/out/v3/`
([boot/V3-INTEGRATION-HANDOFF.md](../boot/V3-INTEGRATION-HANDOFF.md),
[boot/expected-sha256sums.v3](../boot/expected-sha256sums.v3),
[boot/evidence/v3-acceptance/SUMMARY.md](../boot/evidence/v3-acceptance/SUMMARY.md),
[verification/boot/v3/REPORT.md](../verification/boot/v3/REPORT.md)): syscall-clean ELF32/ELF64
probe with supervisor-only W^X spec (effective no-W+X; GDT/TSS/tables RW+NX, IDT R+NX, guards/holes
absent), TSS/IST `#UD/#GP/#NP/#PF/#DF` handlers, handoff v2 and 30 fixed W^X/fault probes. Initial
v3 isolated self-run own checks recorded 87/0 `boot/test.sh` + 53/0 checks (not independent;
predates static control edits). Independent [verification/boot/v3/REPORT.md](../verification/boot/v3/REPORT.md)
now records **static 95/0** and **gated warm runtime** (`boot/test.sh` **88 PASS/0 FAIL**,
independent `runtime_check.py` **81/81 PASS**, QEMU/GDB stack/IST/CR2/error-code checks; sole
heavy slot, isolated copy, warm toolchain only, no cold provisioning). Offline early-map **15/15**
remains offline synthetic reference only, not a booted-guest early-map rejection harness.
Cold provisioning, booted-guest early-map rejection harness, and kernel/init/user mode/boot-state
persistence/I1 implementation remain unverified. [verification/memory/RECHECK.md](../verification/memory/RECHECK.md) and
[RECHECK-UPDATE.md](../verification/memory/RECHECK-UPDATE.md) verify dedicated storage contract/
fixtures in host tests; independent v2/v3 probes observe memory/handoff/bitmap/guard/fault
controls, while full booted-guest kernel memory remains unverified and `BitmapStorage` requires
boot-owner mapping/alias validation. See G2/G4.

**Versioning/failure notes:** bootloader/kernel/init message/format details are not fixed here.
`ERR_INTEGRITY`, `ERR_UNSUPPORTED_PROFILE`, `ERR_ATTEMPTS_EXHAUSTED`, `ERR_NO_VALID_SLOT`, and
`ERR_RECOVERY_REQUIRED` are mandatory distinct failures. Test hooks must simulate power loss at
each durable-write boundary and corrupt manifest/hash/attempt records.

**Conformance tests (falsifiers):** corrupt image/manifest refuses/enters recovery; power cut
before/after each boot state write leaves old, new, or recovery — never unknown; a non-ready
generation cannot become default; attempt counter triggers fallback; a user-mode process cannot
issue kernel-only boot/privilege operations; boot evidence contains target timestamps and
readiness markers (not host estimates). See gates G2/G4.

## I2 — Authorization and session contract

**Purpose:** give humans, agents, services, and apps a single enforceable authority and session
model without ambient root or uid-based bypass.

**Minimal logical data**

- `Principal`: opaque principal ID; kind (`human`, `agent`, `service`, `domain`, `system`);
  authentication/identity evidence reference; policy labels; no implicit role-to-root mapping.
- `Capability`: opaque unforgeable handle ID/reference; rights/operation set and resource scope;
  expiry; delegator/lineage; attenuation constraints; status (`active`, `revoked`, `expired`);
  audit/provenance reference.
- `SessionSpec`: principal; role/policy profile; capability grant requests; resource budget;
  environment profile; allowed portal/display/input/network/filesystem/secret capability handles;
  generation + state-schema identity; untrusted-input labels; supervisor policy.
- `Session`: session ID; principal; state (`starting`, `running`, `suspended`, `stopping`,
  `stopped`, `failed`); granted capability set; generation/epoch; resource accounting references;
  attached environment/portal handles; audit cursor.
- `PolicyDecision`: `allow`, `deny`, or `ask` (UI flow only), with reason code, obligations,
  scope, expiry, and audit reference. `ask` never means pre-approved.
- `GrantRequest` / `Revocation`: target principal/session, requested scope/capabilities, purpose,
  justification/provenance; result and audit ID.
- `AuditRecord`: actor, session, operation, target, capability lineage, precondition, outcome,
  timestamp, evidence.

**Minimal operations**

- `authenticate(...) -> Principal` (humans, agents, services have explicit identity mechanisms;
  agent/provider keys are not human identity).
- `create_session(spec) -> Session` (only grants within caller's authority and policy; cannot
  widen; defaults deny).
- `inspect_session(id) -> SessionView` (state, grants, generation/schema mismatch, stale status,
  resource usage, audit refs).
- `grant(request) -> GrantResult` / `request_consent(request) -> ConsentFlow` (scoped, explicit
  expiry/revocation; human UI and agent API use same request semantics).
- `attenuate(handle, narrower_rights) -> Capability`; `revoke(handle or lineage) -> RevocationResult`.
- `invoke(capability, operation, request)` (services enforce rights/scope; kernel enforces domain
  transfer rules).
- `stop_session(id, mode)` / `kill_session` / `attach` / `detach` / `handoff` (human-to-agent or
  agent-to-human handoff preserves explicit grants and audit).
- `read_audit(query, cursor) -> AuditPage`.

**Invariants**

- No ambient root/sudo equivalent; no principal receives all capabilities by default; human and
  agent principals obey identical mediation rules. The human UI is an ordinary authorized client
  of the same contract.
- A capability cannot be amplified by delegation/attenuation; a service cannot use a handle
  outside its rights/scope; a path/name/ID cannot reconstruct authority.
- Revocation takes effect for subsequent operations (and cancels/limits in-flight operations per
  explicit operation semantics); tests verify descendants/forks/children/sessions.
- Secret access is brokered by handles with per-use audit/consent policy; secrets are not visible
  in environment variables, command lines, or unlabeled local files.
- Session identity includes generation and schema versions; a stale session is visibly stale and
  cannot silently perform generation-dependent actions with old assumptions.
- Untrusted input labels (web/repo/crash/plugin/agent memory) never grant capabilities; an agent
  reading untrusted content runs with explicit grants and is still bounded if its model is fully
  persuaded. Agent global stop/revoke and audit are available to the human.
- Default agent approval mode is not auto-approve; persisted grants are explicit and reviewable;
  approval fatigue and unsafe behavior are measured, not argued away.

**Current prototype status (not conformance).** The historical
[verification/sessions/REPORT.md](../verification/sessions/REPORT.md) and current
[verification/sessions/RECHECK.md](../verification/sessions/RECHECK.md) exercise only a host Blood
VM/native user-space policy-model subset (display rights, delegation/attenuation, revocation
cascade, TTL/quota, stale display handles, teardown failure, failed-start invalidation/deep
descendants, typed overflow/mutation-free rejection, sequential structural audit). The adapted
recheck records model-scope verification while preserving original evidence; current mutable
disposition is linked from [coordination/status.json](../coordination/status.json) and
[coordination/root-causes.json](../coordination/root-causes.json). The model still lacks
authentication/identity evidence, unforgeable handles (caller-supplied/forgeable IDs),
filesystem/network/secret/portal scopes, session generation/schema staleness, consent flows,
untrusted labels, real threads/in-flight cancellation, persistence and a persisted/tamper-evident
audit log; it is not OS enforcement and does not satisfy I2/G3/G6.

**Versioning/failure notes:** policy language, token cryptography, and OS-level enforcement
mechanisms are experimental. Mandatory failure codes include `UNAUTHENTICATED`, `DENIED`,
`CAPABILITY_REVOKED`, `CAPABILITY_EXPIRED`, `OUT_OF_SCOPE`, `SESSION_STALE`, `CONSENT_REQUIRED`,
`SESSION_STOPPED`, and `QUOTA_EXCEEDED`.

**Conformance tests (falsifiers):** red-team malicious repo/comment/web/plugin/agent-memory inputs
cannot read/write/network/secret beyond grants or obtain root; revoke ancestor/child handles blocks
future ops; stale session detection after update; human can stop/delete agent and agent cannot
read unrelated human session/display; same task/state operations available through UI backend and
structured API; audit records correlate and test tamper detection; grant cannot widen scope through
retries/aliases/forks. See gates G3/G6.

## I3 — Recovery and state-transition contract

**Purpose:** make boot/update/state/migration transitions durable, observable, reversible or
refusable, and safe across crashes without assuming atomic live activation.

**Minimal logical data**

- `Generation`: immutable system generation identity, manifest/hash, compatible state-schema range,
  boot entries, service definitions, docs/index refs, provenance.
- `StateSchema`: owner scope, schema ID/version, compatible read/write ranges, invariants,
  migration/rollback operations, checkpoint policy.
- `Transaction`: transaction ID, scope (boot activation, system update, state migration, service
  handoff), preconditions (generation/epoch/state schema), staged steps, journal cursor, status
  (`prepared`, `staged`, `activating`, `ready`, `committed`, `rolled_back`, `failed`, `recovery`),
  idempotency key, audit refs.
- `MigrationReceipt`: migration ID, from/to schema, actual observed invariant checks with evidence,
  checkpoint reference, status, error/conflict detail. Existence of a marker is never itself proof.
- `Checkpoint`: state scope owner, captured schema/version, point-in-time reference, consistency
  boundary, retention, restore preconditions/conflict record.
- `RecoveryReport`: diagnosis, attempted/recommended actions, boot/generation/state versions,
  unresolved conflicts, user/agent-visible next steps.

**Minimal operations**

- `plan_transition(desired_generation_or_state) -> TransitionPlan` (includes capability/authority
  checks, affected services/sessions, state schema changes, checkpoints, rollback path, expected
  verification).
- `stage(plan) -> Transaction`; `activate(tx)` journaled step-wise; `verify(tx)` checks service/
  session/state readiness and postconditions; `commit(tx)` only after verification;
  `abort/rollback(tx)` to verified previous or checkpointed state.
- `checkpoint(scope, schema) -> Checkpoint`; `restore(checkpoint, policy) -> RestoreResult`
  (preserves post-checkpoint data per policy or reports conflicts explicitly).
- `migrate(scope, target_schema) -> MigrationReceipt`; `verify_state(scope, schema) -> StateCheck`.
- `recover(context) -> RecoveryReport` and `select_recovery_slot(...)`; recovery operations work
  from the recovery context without normal root.
- `watch_transitions(...)` for structured state/journal observation.

**Invariants**

- Boot selection and transaction transitions are journaled before/after durable state changes;
  interrupted transitions leave a diagnosable state and a recovery/rollback route. Power loss at
  any step yields old, fully verified new, or recovery state — not a silent mixed state.
- Health/readiness verification gates commit/default advance; failed activation does not leave
  the boot default pointing at an unverified generation. Independent service handoff is explicit;
  no promise of all-service live atomicity.
- System rollback does not revert user data by default; app/schema compatibility is checked; a
  rollback across an incompatible schema uses compatible code, checkpoint restore with conflict
  report, or refusal — never silent mixed formats. Migrations reapply correctly after rollback and
  re-upgrade because receipts check real invariants.
- Runtime extensions/plugins/themes have explicit declared provenance and authority; rollback and
  GC cannot leave silent dangling references; unowned self-updaters are contained/denied by policy
  rather than assumed absent.
- Recovery works when normal root/auth/service graph is broken; report is structured and
  actionable for both humans and agents.

**Current prototype status (not conformance).** Historical
[verification/recovery/REPORT.md](../verification/recovery/REPORT.md),
[verification/recovery/RECHECK.md](../verification/recovery/RECHECK.md), and current
[verification/recovery/D2-RECHECK.md](../verification/recovery/D2-RECHECK.md) preserve the evidence
chain and unchanged probe hashes while exercising serialized frame/checksum validation,
interrupted-transition fallback, rollback/re-upgrade record selection, torn/non-prefix write
behavior, replay identity, and explicit-recovery gating on host VM/native model runs. Independent
[verification/journal/README.md](../verification/journal/README.md) adds **5/5** gated host Blood
VM byte-model tests for journal sequence ownership over actual recovery frames: stale writers,
sequence exhaustion, verified-target rollback, bounded two-slot eviction, and every-byte tear
checks. Missing: durable device/filesystem/journal-file/storage/fsync/atomic-sector/real
concurrency/guest power-cut proof, most I3 operations, migration receipts, checkpoints, state-schema
data migration/invariant checks, service/session handoff, structured recovery actions/reports,
recovery context, journal cryptographic tamper evidence, unbounded identity-reuse protection, and
kernel integration. FNV-1a checksum is non-cryptographic. Current mutable finding disposition is
linked from [coordination/status.json](../coordination/status.json) and
[coordination/root-causes.json](../coordination/root-causes.json). This is not G4/G3/G6 evidence.

**Versioning/failure notes:** filesystem/checkpoint/journal implementation, copy-on-write/snapshot
mechanism, and generation ID encoding are open. Mandatory failures: `PRECONDITION_FAILED`,
`SCHEMA_INCOMPATIBLE`, `VERIFY_FAILED`, `MIGRATION_FAILED`, `RESTORE_CONFLICT`,
`CHECKPOINT_CORRUPT`, `TRANSACTION_IN_DOUBT`, `RECOVERY_REQUIRED`.

**Conformance tests (falsifiers):** deterministic model with virtual clock + fault injection at
every durable boundary (plus QEMU/real power-cut later) never yields unbootable/unknown commit;
v1 -> v2 migration -> rollback v1 -> upgrade v2 works with invariant checks; interrupted migration
and marker-lies-about-state are detected; user data survives system rollback; stale session is
reported; service restart/upgrade with stateful client/socket handoff is tested; recovery boots
with normal root/services disabled. See gates G4/G6.

## I4 — Linux compatibility contract

**Purpose:** define the boundary for optional POSIX/Linux compatibility so foreign code cannot
gain ambient authority or redefine BloodOS independence/all-Blood scope.

**Minimal logical data**

- `CompatDomainSpec`: domain ID; profile/arch; read-only root/artifact digests and provenance;
  declared compatibility level (source personality vs binary/runtime domain); resource budgets
  (CPU/memory/IO/storage/processes); granted portal handles (filesystem roots, network endpoints,
  display/input/audio/clipboard, secrets, devices if any); denied-by-default capabilities; allowed
  kernel/personality features/syscall profile; isolation mechanism (hardware domain/VM/translator)
  and its assumptions; lifecycle/checkpoint policy.
- `CompatLaunch`: executable/argv/env/cwd mapped through granted filesystem handles; stdin/out/err
  streams; working state scope; session link; timeout/budget; audit ID.
- `CompatEvent`: stdout/stderr structured capture, exit/termination reason, capability denials,
  unsupported-feature reports, resource usage, crashes, health; never silent success on unsupported
  behavior.
- `CompatObservation`: declared vs detected compatibility surface, failed syscalls/APIs, wall/CPU/
  memory/IO measurements, isolation evidence, provenance; usable by evaluation/human/agent.
- `CompatPortal`: typed operations for filesystem, network, display/input/clipboard, audio, print,
  notifications, secrets, device access — each authority-mediated and auditable.

**Minimal operations**

- `create_domain(spec) -> CompatDomain` (only from a host/session with authority to grant those
  portals; no ambient host paths/network/display).
- `launch(domain, request) -> CompatProcess`; `inspect/stop/kill/snapshot/restore` per declared
  lifecycle.
- `watch_events(process/domain) -> CompatEvent stream`; `report_unsupported(...)`.
- `grant_portal(domain, portal_handle)` / `revoke_portal(...)` (attenuated, explicit, audited).
- `map_path(domain, virtual_path) -> handle` through granted roots; no unmediated mount/path escape.
- `observe(domain) -> CompatObservation`.

**Invariants**

- The compatibility domain is **explicitly non-Blood if it runs foreign code**, excluded from the
  base image/TCB/independence claim unless a separate ADR/gate says otherwise; it never holds root
  or hardware authority over the Blood core, and never owns the core desktop/session/drivers.
- Default deny for filesystem/network/display/input/secrets/devices; all access goes through
  granted, revocable portal handles; no implicit `/home`, host `/proc`, host sockets, environment
  secrets, or inherited display/network authority.
- Unsupported syscalls/features/APIs produce structured, observable failure/limitation, not silent
  no-op or false success. No kernel/OS identity spoofing unless explicitly declared profile metadata
  with limits.
- Failure/crash/compromise is contained to the domain's grants/budget; stopping/restarting it does
  not break the core session; resource abuse is bounded by budgets/accounting.
- If implemented as a VM/translated runtime, isolation assumptions (IOMMU/hardware virtualization/
  emulator boundary) are named and tested; without them it is not claimed as strong isolation.
- Compatibility claims are tied to specific tested applications/packages/workloads and versioned
  against the pinned Ubuntu/inventory target; package metadata alone is not compatibility evidence.

**Current evidence status (not conformance).** No compatibility domain/runtime exists.
[compatibility/README.md](../compatibility/README.md) describes hash-checked static extraction of
pinned baseline/service-provider `.deb` slices without executing package code. Independent
[verification/compatibility/RECHECK.md](../verification/compatibility/RECHECK.md) confirms the
historical static-schema findings closed at metadata level and leaves behavioral criteria
static/unexecuted; [SERVICE-PROVIDERS.md](../verification/compatibility/SERVICE-PROVIDERS.md)
statically resolves six provider targets/13 Exec refs plus admin-created `/etc/rc.local` and
site-local `/etc/modules`. Still missing: behavioral/ABI/type-layout/VM/install-closure/guest
compatibility, Contents index/archive-wide absence proof, solved provider closure (`libgjs.so.0`
absent), wrapper/runtime behavior, and legal SPDX review; auth relies on inventory pipeline.
Current mutable disposition is linked from [coordination/status.json](../coordination/status.json)
and [coordination/root-causes.json](../coordination/root-causes.json). G5/G8 remain open.

**Versioning/failure notes:** support level (syscall/personality subset), VM vs translator,
Linux version profile, and binary interface details are intentionally open and must be measured.
Mandatory failures: `UNSUPPORTED_FEATURE`, `PORTAL_DENIED`, `DOMAIN_QUOTA_EXCEEDED`,
`ISOLATION_UNAVAILABLE`, `EXEC_FORMAT_UNSUPPORTED`, `PROVENANCE_REQUIRED`.

**Conformance tests (falsifiers):** Linux/POSIX workload matrix with explicit expected pass/fail;
domain cannot read host home/secrets/network beyond portals; escape attempts via symlinks, mounts,
ptrace, device nodes, inherited FDs fail; revoke portal takes effect; kill/restart domain preserves
core session; unsupported syscall produces structured report; no Linux kernel/repacked Ubuntu in
base image for base claims; VM/translator isolation tests including IOMMU/DMA and resource
exhaustion; measured boot/CPU/IO overhead reported later (not assumed). See gates G5/G8.

## I5 — Structured state and introspection contract

**Purpose:** one machine-readable, generation-aware view of actual OS state, diagnostics, and
actions that both human UI and agents use.

**Minimal logical data**

- `StateQuery`: schema version; scopes (system/service/session/app/hardware/network/storage/etc.);
  selectors; depth; include evidence/provenance flags; generation/idempotency context; page/cursor.
- `StateSnapshot`: schema version; generation/epoch; observed timestamp/clock source; scope;
  records of **declared/desired**, **observed/actual**, and **running/session** state kept
  distinct; provenance/evidence references; unknown/unavailable markers; staleness indicators.
- `Record`: typed fields per registered service schema; owner; observed_at; source; confidence/
  evidence; dependencies/links; redaction markers for secrets.
- `Diagnostic`: stable code; severity; scope/target; message; human explanation; observed facts/
  evidence; suggested fixes/action IDs; whether machine-actionable or human-only; first/last seen.
- `ActionManifest`: action ID/version; description; input schema; required capabilities;
  preconditions/generation; preview/diff operation; apply operation; verify postcondition; undo/
  restore or irreversibility label; idempotency; resource/time estimates (clearly measured/unknown).
- `ActionResult`: action ID, transaction/idempotency key, precondition result, before/after
  references, verification result/evidence, diagnostics, audit reference.
- `DocumentationIndexEntry`: option/action/diagnostic/schema docs pinned to generation + schema
  version; source anchor/hash; live value explanation link.

**Minimal operations**

- `query(StateQuery) -> StateSnapshot` (snapshot consistent for a declared scope point; partial
  scopes explicitly marked).
- `watch(scopes, cursor) -> EventPage` (events indicate invalidation/change; consumers re-query
  snapshot; no assumption events are full state).
- `explain(query_or_value) -> Explanation` (why a value/diagnostic occurred, evidence/conflicts,
  dependency/source refs).
- `list_actions(scope) -> ActionManifest[]` / `describe_action(id)`; `preview_action(id, inputs)
  -> Preview`; `apply_action(id, inputs, idempotency_key) -> ActionResult`; `verify_action(...)`.
- `subscribe_diagnostics(scope)` / `list_docs(filter, generation)`.
- All read/mutate operations check session capability/authorization via I2; redact secrets unless
  separately authorized.

**Invariants**

- Queries report observed/running reality separately from declared config; declared-but-not-applied
  and applied-but-not-declared are visible; stale/unavailable/unknown never displayed as healthy.
- Snapshot includes generation identity; sessions/apps can compare their generation/schema and
  discover staleness. Docs/index entries resolve to the generation actually running, not a global
  web/version.
- Action apply returns verified postcondition result or structured failure; replay with same
  idempotency key is safe; preview matches applied diff where claims are made; irreversible actions
  are explicitly labeled and require appropriate capability/consent.
- Diagnostic codes are stable identifiers with test-covered explanations/fixes; no required human
  parsing of prose for machine paths; human UI presents same facts accessibly/copyably/localized.
- Every service owning state registers schema/actions/diagnostics; no shadow state that bypasses
  the contract (unknowable state is reported as such, not hidden).

**Current evidence status (not conformance).** No structured-state service/OS implementation is
verified. The `components/introspection` policy model is independently verified only at host
model scope by [verification/introspection/REPORT.md](../verification/introspection/REPORT.md),
[RECHECK.md](../verification/introspection/RECHECK.md), and current
[VERDICT.md](../verification/introspection/VERDICT.md): R1–R4 fixes and F1–F3 regressions are
confirmed (unbound service fails closed; explicit-key isolation with key reuse as host trust
obligation; uniform non-disclosing denials; dense caller-scoped audit projections; degraded
`Depth.Summary` truthfulness) for the scoped query/snapshot/diagnostics/docs/evidence/pagination/
audit subset over the sessions model. Still absent/unverified: OS enforcement/authentication/
unforgeable handles/secret broker/durable tamper-evident audit, mutating actions/preview/apply/
verify/undo, `watch`/events, `explain`, state/schema registry storage, partial providers, real
concurrency, UI/guest transport; recovery `MigrationReceipt`/`Checkpoint`/`StateCheck` remain
absent per [verification/recovery/D2-RECHECK.md](../verification/recovery/D2-RECHECK.md). I5/G3/G6
remain open; current mutable dispositions are linked from coordination status/root causes.

**Versioning/failure notes:** serialization, schema registry technology, query language, and index
storage are experimental. Mandatory failures: `SCHEMA_UNKNOWN`, `SCOPE_DENIED`, `STALE_GENERATION`,
`STATE_UNAVAILABLE`, `ACTION_PRECONDITION_FAILED`, `ACTION_VERIFY_FAILED`, `UNSUPPORTED_ACTION`.

**Conformance tests (falsifiers):** kill/stop service and verify observed degraded/wrong state with
diagnostic + evidence; update generation and verify stale session/PATH/docs detected; apply action
then verify observed postcondition; preview/apply mismatch fails test; idempotent replay; docs/index
point to current generation; secret fields redacted; unavailable capability reported not skipped;
human UI and agent API return same underlying state/diagnostics for same scope. See gates G3/G6.

## Interface-to-gate and experiment traceability

| Interface | Required experiments | Gates before relied on for claims |
|---|---|---|
| I1 Boot | E2, E4, E5, E8 | G2, G4, G7 |
| I2 Authorization/session | E6, E7, E8, E12 | G3, G6 |
| I3 Recovery | E5, E8, E9 | G4, G7 |
| I4 Linux compatibility | E10, E12 | G5, G7, G8 |
| I5 Structured state | E3, E7, E8, E12 | G3, G6 |

**Non-goals for this file:** choosing a serialization library, exact struct layouts, syscall
numbers, token cryptography, schema registry database, or Linux compatibility syscall list. Those
are experiment outputs, not assumptions.
