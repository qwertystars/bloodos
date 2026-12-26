# components/introspection — structured query prototype over the real session policy model

Status: runnable native/VM Blood **policy-model query prototype** for a subset of the logical
[I5 structured state/introspection contract](../../architecture/INTERFACES.md), composed over
the real [`components/sessions/`](../sessions/README.md) policy model. It is **not** OS
enforcement, a booted guest result, an authentication mechanism, a secret broker, a durable or
tamper-evident audit log, or I5/G3/G6 conformance evidence. No kernel, syscall, compositor, or
architecture commitment is added here.

Owned lane: `components/introspection/` only. No central coordination, architecture, research,
sessions lane, root README, or shared toolchain cache was modified by this work; see
[AGENTS.md](AGENTS.md).

## What is implemented

`introspection.blood` (package `introspection`, namespace `introspection`, `caps: []`) wraps
one real `sessions.Realm` in a `Service` and exposes one structured query contract used by
both human and agent callers:

1. **Scoped human/agent discovery and trusted-issued caller identity.** A human discovers
   its own session and headless agent sessions (supervision) but not other human sessions; a
   headless agent discovers only itself and session owners whose current display it can access
   through a live `View` capability validated by `sessions.Realm.use_capability`. Direct target
   selectors cannot widen visibility. `Service.new_with_key(config, manifest, key)` requires an
   explicit host-issued unique service identity key; the unbound `Service.new` constructor
   carries no identity and fails closed (`Unauthenticated`) on `bind`, caller-bound mutations,
   caller-scoped audit, and foreign queries. No config/manifest/catalog/history hash is used
   as identity. `Service.bind(session)` explicitly issues an opaque `Caller` binding the
   service key, session, generation, and epoch; a caller from another keyed service fails
   `Unauthenticated` even when raw ids or histories match.
2. **Structured query/failure contract.** `StateQuery` carries schema major/minor, scope,
   selector, depth, include-evidence flag, required-capability bits, expected-generation
   precondition, and page/cursor; there is no caller, role, privilege, or override field.
   Failures are typed `QueryError` values with stable `FailureCode`, scope/target/capability
   detail, precondition/current generation, observation tick, pinned `DocKey`, and audit
   reference. Wrong major schema yields `SchemaUnknown`, unknown required capability bits yield
   `UnsupportedCapability`, unsupported scopes yield `StateUnavailable`, and selector/scope or
   authorization violations yield `ScopeDenied`; newer minor schema additions are ignored as
   optional unknown fields. Unauthorized target and capability-selector denials are uniform
   (`ScopeDenied`, `detail=0`, `capability=None`, same doc key) so absent, hidden, revoked,
   expired, stale-display-associated, and foreign ids are non-disclosing and metadata-uniform
   apart from the caller-echoed selector target and per-actor audit ref.
3. **Monotonic generation checks.** Every response carries the provider generation, a
   generation epoch derived from caller-visible state, the observation tick from the session
   realm's virtual logical clock, schema version, and pinned docs generation. An
   expected-generation mismatch fails `StaleGeneration`; a caller session bound to an older
   provider generation/epoch fails `SessionStale`; older visible sessions are reported with
   `generation_stale` + a `SessionGenerationStale` diagnostic rather than hidden as healthy.
   `advance_generation` records used generation ids and ignores reuse as a no-op while
   incrementing a monotonic epoch, so old callers/registrations/docs cannot be revived by
   generation-id reuse. Docs index entries are stamped with the running generation.
4. **Declared vs observed vs running state.** `DeclaredRecord` comes from the provider
   manifest, `ObservedRecord` from the real `Realm.config()` and scoped observations, and
   `RunningRecord` per authorized session from `Realm.session()`/`display_status()`. They are
   separate arrays; mismatch produces `DeclaredObservedMismatch` diagnostics with field,
   declared/observed values, pinned doc key, and action ID. Observed session counts and memory
   are scoped to visible sessions so totals do not leak hidden sessions; the snapshot epoch is
   derived only from caller-visible state so hidden session creation/other-caller audit activity
   does not move it.
5. **Denial/redaction, stale authority, and depth projection.** Unrelated targets are omitted
   from lists and denied with uniform `ScopeDenied` on direct query (no snapshot returned);
   `authorize_target` never reports whether a revoked/expired/stale/Input-only capability matches
   a hidden target display, closing hidden display-association oracles. Authorized shared
   views omit foreign capability identifiers and expose only redaction mask bits/markers; a
   provider-registered sensitive placeholder is never emitted. Stale authority remains visible
   to the authority holder through its own capability records' `AuthorityState` and as caller
   session `SessionStale`/`SessionStopped`/`SessionFailed` failures, while target denials do
   not disclose stale-authority reasons. `Depth.Summary` is a documented projection returning
   declared/observed aggregates, identity, and totals but no per-record arrays/evidence/docs
   (`next_cursor=None`); if Full would have Error/Critical diagnostics, Summary reports
   `Completeness.Degraded { error_diagnostics, critical_diagnostics }` rather than
   `Complete`, preserving degraded truthfulness. `Depth.Full` returns the detailed records.
6. **Diagnostics, docs, evidence, pagination, audit.** Stable diagnostics include severity,
   scope/target, pinned doc key, observed facts, machine-actionable flag, action ID, and
   evidence when requested. A generation-pinned docs index maps stable keys to live-value
   links and deterministic non-cryptographic anchor digests. Evidence references flow from the
   manifest/realm/diagnostics/records into `StateSnapshot.evidence` when `include_evidence` or
   the `CAP_EVIDENCE` required capability is requested. Page/cursor slicing applies to the
   scope's ordered visible items and rejects out-of-range cursors; session/display pages also
   scope returned diagnostics, redactions, and evidence to the paged records (plus policy-wide
   diagnostics/base evidence). Each query decision appends one in-memory audit record
   (`AuditRecord`) with per-actor `id`, host insertion `sequence`, actor/action/scope/target/
   capability/precondition/generation/outcome/code/tick and correlates with
   `snapshot.audit_ref`/`error.audit_ref`. Shared-list queries attribute the first authorizing
   capability; `audit_records_for(caller)` validates the caller binding and returns only that
   actor's records with `id` and `sequence` projected densely (`1..N`) for the caller view so
   other callers' activity creates no sequence gaps, while `audit_records()` remains the
   trusted-host unfiltered audit view with global insertion sequences.

Not implemented: mutating I5 actions (`list_actions`/`preview_action`/`apply_action`/
`verify_action`), `watch`/event cursors, `explain`, schema/state registry storage, or partial
scope injection. Diagnostic action IDs are labels for suggested machine paths, not executable
actions.

## Composition: real session policy model, no duplicated policy

`package.blood` declares `deps: [Dep { name: "sessions" }]` and the source calls
`sessions.Realm` public APIs directly. The lane's `Service` keeps only the adapter metadata
that `sessions` does not currently expose:

- a **catalog** of sessions/capabilities created through the `Service` pass-through methods
  (the sessions model has no all-sessions/all-capabilities enumeration API), and
- a **provider generation binding** per registered session plus pinned docs/declared manifest
  metadata (the sessions model currently lacks session generation/schema staleness).

Every authorization decision delegates to the real model: target/display ownership/state via
`Realm.session`/`display_status`/`display_of`, capability liveness/attenuation/revocation/
expiry/display-generation checks via `Realm.use_capability`, capability visibility via
`Realm.capabilities_of`/`capability` plus owner/issuer/holder membership, and structural
invariants via `Realm.audit`. Mutating helpers (`create_session`, `open_display`, `grant`,
`delegate`, `revoke`, `close_session`, fault injection, clock advance) delegate rules to the
real `Realm`. Generation-aware adapter guards reject stale-generation participants on
`open_display` and legacy `grant`/`delegate` with `sessions.Failure.SessionFailed` (no new
session-policy rule), and explicit caller-bound `grant_for`/`delegate_for` validate the bound
caller + current target generation and return structured `QueryError`; `revoke`/`close_session`
remain allowed as cleanup/revocation operations. Caller issuance requires the explicit
trusted service key supplied to `Service.new_with_key`; unbound `Service.new` services fail
closed and no config/catalog/history hash is used as identity.

Blood only accepts a path/workspace package dependency inside a workspace containing both
packages, and Blood rejects symlinked package directories. Repository ownership forbids
creating a workspace file outside `components/introspection/`, so [`test.sh`](test.sh) stages an
isolated scratch workspace by copying this lane plus the **unmodified** real
`components/sessions/` sources, then runs the compiler there. The policy model is never copied
into this lane; the evidence log records input hashes of the real sessions sources used.

## Interfaces (experiment model, no frozen ABI)

Source: [`introspection.blood`](introspection.blood). Tests: [`introspection_tests.blood`](introspection_tests.blood).
Smoke entry: [`demo.blood`](demo.blood) (`introspection.demo.main`).

| Type / operation | Meaning |
|---|---|
| `GenerationId`, `SchemaVersion`, `Page`, `StateQuery` | Opaque provider generation, schema `major.minor`, page limit/cursor, and query fields (no privilege fields). |
| `Scope`, `Selector`, `Depth` | Supported scopes: `.System`, `.Sessions`, `.Displays`, `.Capabilities`, `.Diagnostics`, `.Docs`; other I5 scope names (`.App`, `.Hardware`, `.Network`, `.Storage`) fail `StateUnavailable`. Selectors: `.AllVisible`, `.Session(id)`, `.Capability(id)`. `Depth.Full` returns detailed records/evidence/docs; `Depth.Summary` returns policy aggregates/identity/totals with per-record arrays cleared and `next_cursor=None`. |
| `FailureCode`, `QueryError` | Stable failure codes plus structured detail, generations, observation tick, doc key, audit ref. |
| `Caller` | Opaque binding with private fields issued only by `Service.bind(session)` on a keyed service: explicit service identity key, session id, generation, and monotonic epoch. `Caller.session_id` exposes only the bound session id; external packages cannot construct or read fields. |
| `Service.new(config, manifest)` | Builds an **unbound** service over a fresh real `sessions.Realm`; no caller can be issued and caller-facing operations fail `Unauthenticated`. |
| `Service.new_with_key(config, manifest, key)` | Builds a trusted-issued keyed service with explicit host-supplied unique service key; required for caller issuance/query. |
| `Service.bind(session)` | Explicit trusted host issuance; succeeds only on a keyed service for a registered live session. Unbound services fail closed `Unauthenticated`. |
| `Service.query(caller, query)` | Returns `StateSnapshot` with audit ref or structured `QueryError`; writes one per-actor audit record. |
| `Service.create_session/open_display/grant/delegate/revoke/close_session/advance/tick/fail_next_*` | Pass-throughs to the real realm (plus catalog/revision updates); open/grant/delegate reject stale-generation participants. |
| `Service.grant_for(caller, target, display, rights, ttl)` / `Service.delegate_for(caller, parent, target, rights, ttl)` | Explicit trusted Caller-bound issuance with structured `QueryError` (`SessionStale`, `Unauthenticated`, mapped realm failures); delegates actual rules to `sessions.Realm`. |
| `Service.advance_generation(gen)` | Advances generation+epoch when unused; reusing a generation id is a no-op; old bindings/sessions/docs stay stale/re-pinned. |
| `Service.set_sensitive_record(session, digest)` | Registers a synthetic sensitive placeholder to verify redaction markers/masks; never returned. |
| `Service.display_of`, `Service.capability_record`, `Service.generation`, `Service.now` | Trusted-host read-through helpers over the real realm (not caller-authorized query APIs). |
| `Service.audit_records_for(caller)` / `Service.audit_records()` | Caller-scoped validated audit read (own actor records only; `id` and `sequence` projected densely `1..N` for that caller) / trusted-host unfiltered audit read (global insertion sequence). |
| `Service.audit_records` record fields | `AuditRecord` has per-actor `id`, host insertion `sequence` (caller view projects dense sequence), actor/action/scope/target/capability/precondition/generation/outcome/code/tick. |
| `StateSnapshot` | Schema/generation/epoch/observed tick/clock source/scope/completeness (`.Complete`, `.Partial`, `.Degraded { error_diagnostics, critical_diagnostics }` for degraded Summary); separate `declared`, `observed`, `running`, `capabilities`, `diagnostics`, `redactions`, `evidence`, `docs`; docs generation, totals/cursor, audit ref. |
| `Manifest`, `DeclaredRecord`, `ObservedRecord`, `RunningRecord`, `CapabilityRecord`, `Diagnostic`, `DocumentationIndexEntry`, `RedactionMarker`, `EvidenceRef`, `AuditRecord` | Structured I5 records/diagnostics/action labels/redaction/evidence/audit values. |
| `Rights`, `SessionKind`, `SessionState`, `SessionFailure`, `Display`, `SessionId`, `CapId` | Reused from the real `sessions` package. |

### Stable diagnostic/explanation keys

Human explanations and suggested fixes live in the pinned `DocKey` table below; machine paths
never parse prose. `DocumentationIndexEntry.anchor_digest` is a deterministic non-cryptographic
model digest of the key (pinned in tests), not a signature of repository documentation bytes.

| Code / key | Explanation | Suggested fix / action |
|---|---|---|
| `SchemaUnknown` / `SchemaNegotiation` | Requested schema major is unsupported; minor additions within major 1 are ignored as optional. | Negotiate a supported major (`1.x`) and retry. |
| `UnsupportedCapability` / `SchemaNegotiation` | Required-capability bits include a feature this provider does not support. | Drop unknown required capabilities or use a supporting provider. |
| `Unauthenticated` / `QueryAuthorization` | Bind/query referenced a session not present in the service catalog/realm. | Use a registered live session; real transport must authenticate it. |
| `InvalidPage` / `QueryAuthorization` | Page limit is outside `1..=64` or cursor exceeds the scope's visible item count. | Request a valid limit/cursor from `total_items`/`next_cursor`. |
| `ScopeDenied` / `ScopeDenied` | Caller cannot observe the requested target/capability/scope within its self, supervision, or live `View` capability scope; all absent/hidden/revoked/expired/stale-associated targets and foreign/absent capability ids use this same code with `detail=0`, `capability=None`, and this doc key. | Request an explicit grant or use a visible target; do not retry with guessed ids. |
| `StaleGeneration` / `StaleGeneration` | Query expected generation differs from the provider's current generation. | Re-read current snapshot generation and re-query with current assumptions. |
| `SessionStale` / `SessionStale` | Caller session was bound to an older provider generation. | Restart/create a session on the current generation; old session cannot silently act. |
| `SessionStopped` / `SessionStopped` | Caller session is closed in the real realm. | Stop querying; create a new live session if authorized. |
| `SessionFailed` / `SessionFailed` | Caller session is in an explicit `Failed` state. | Clean up/recover the failed session per model operations; never treat as healthy. |
| `AuthorityRevoked` / `AuthorityRevoked` | Capability or an ancestor in its lineage is revoked; reported via the authority holder's own capability record `AuthorityState` and mapped for explicit caller-bound mutations, never as a hidden-target query oracle. | Re-acquire an explicit grant; do not cache stale authority. |
| `AuthorityExpired` / `AuthorityExpired` | Capability is at/past expiry on the logical clock; reported via own capability records and explicit mutations, not hidden-target query errors. | Request renewal/consent; no ambient fallback. |
| `AuthorityStale` / `AuthorityStale` | Authority references a stale display generation or inactive holder/issuer/session; reported via own capability records/explicit mutations, not hidden-target query errors. | Re-establish authority against the current display generation/live session. |
| `StateUnavailable` / `StateUnavailable` | Scope is unsupported or underlying observed record is unavailable. | Query a supported scope; explicit unavailable, never a silent healthy/skip result. |
| `DeclaredObservedMismatch` / `DeclaredObservedPolicy` | Provider manifest field differs from observed real realm config. | `ReconcileDeclaredPolicy` (machine-actionable label; action execution not implemented). |
| `SessionGenerationStale` / `SessionStale` | Visible session's binding generation differs from current provider generation. | `RestartStaleSession`; session is explicitly marked stale in snapshots. |
| `SessionDisplayStartFailed` / `SessionFailed` | Session failed during display start (explicit `Failed` state, rolled-back allocation). | `CleanupFailedSession`; inspect before retry. |
| `SessionTeardownIncomplete` / `SessionFailed` | Session teardown failed and display remains explicitly `Held`. | `CleanupFailedSession`; retry cleanup, memory remains accounted. |
| `StructuralInvariantViolation` / `QueryAuthorization` | Real `sessions.Realm.audit()` reports invariant issues. | `InspectAuthority`; investigate model/state integrity. |
| Capability identifiers redacted / `ForeignCapabilityRedaction` | Shared-view caller lacks authority to see another holder's/issuer's capability ids. | Request only needed grants; identifiers are omitted, marker explains redaction. |
| Sensitive record redacted / `SecretRedaction` | Provider-owned sensitive placeholder is always withheld; only marker/mask appears. | No secret access path exists in this model; a real secret broker is out of scope. |
| `GenerationPinnedDocs` | Docs/index entries are stamped for the running generation + negotiated schema. | Re-query docs after a generation change; stale docs are not returned as current. |

## Trust assumptions and explicit boundaries

- **Host trust and explicit trusted issuance:** `Service.new_with_key(config, manifest, key)`
  requires the host to supply a trusted unique service identity key; `Service.new` creates an
  **unbound** service with no identity and fails closed for `bind`, `grant_for`,
  `delegate_for`, `audit_records_for`, and any query presenting a foreign caller. Uniqueness
  of the key is a host trust obligation (no global registry or cryptographic derivation); the
  key is an ordinary model `u64`, not a secret or authentication proof, and reusing one key
  across two services intentionally shares identity. `Service.bind(session)` is the model's
  stand-in for an authenticated transport/channel: it accepts only a `SessionId`, has no
  privilege/role/generation override, and issues a `Caller` bound to the explicit service key,
  session, generation, and epoch. External packages cannot construct a `Caller` or read its
  fields. There is **no real authentication**, and session/capability ids remain forgeable
  model values (`sessions` gap). No config/manifest/catalog/history hash is used for service
  identity.
- **No caller-supplied privilege bypass:** query structs contain no actor/role/admin/override
  fields; selectors only narrow/select targets and are re-authorized against the bound caller.
  A caller from another service fails `Unauthenticated` before catalog/reg lookup (the audit
  actor is `None`), and foreign/stale capability handles cannot grant visibility because
  holder/issuer/display-owner membership and `Realm.use_capability` are checked against the
  real realm. Stale-generation participants cannot issue grants/delegates/open displays.
- **Non-disclosing denials tradeoff:** F2/F3 fixes intentionally remove detailed stale-authority
  codes and capability ids from hidden-target/capability query errors. An unauthorized caller
  cannot distinguish an absent id, hidden plain session, hidden display owner with a
  revoked/expired/stale/Input-only capability, or reused display generation. The caller still
  sees its own capability records (including `AuthorityState.Revoked/Expired/StaleDisplay`) and
  its own session's `SessionStale`/`SessionStopped`/`SessionFailed` failures. This is a
  deliberate security tradeoff against the older structured-target-error behavior.
- **Provider-layer staleness, catalog, and generation epochs:** the real `sessions` model has
  no session generation/schema/staleness concept and no enumeration API. The generation
  binding/epoch, explicit-key service identity, docs pinning, and registration/capability
  catalogs here are adapter-layer metadata, not changes to or enforcement by `sessions`; both
  service and caller live in one trusted host process. `advance_generation` refuses already
  used generation ids as a no-op (silent, because the legacy signature is non-failing) and
  increments a monotonic epoch so old caller/session authority cannot be revived by id reuse;
  a real generation-aware state service must persist/generate these identities. Host
  pass-through mutators (`revoke`, `close_session`, `create_session`, `advance`, fault
  injection, `display_of`, `capability_record`) remain trusted-host operations and do not
  authenticate a Caller; only `query`, `audit_records_for`, `grant_for`, and `delegate_for`
  validate caller bindings. Capability records themselves have no generation field; stale
  issuance is blocked at mutation/query time and stale holders cannot query.
- **Pagination/audit/epoch scope residuals:** session/display pages now slice diagnostics,
  redactions, and evidence to paged records plus policy-wide diagnostics/base evidence;
  declared/observed aggregate counts still summarize the full visible scope, and there is no
  cross-cursor snapshot consistency under concurrent changes (deterministic sequential model).
  Audit ids are per actor; `audit_records_for(caller)` is caller-scoped/validated and projects
  both `id` and `sequence` densely (`1..N`) for that caller so no cross-caller gaps leak,
  while trusted-host `audit_records()` remains unfiltered with global insertion sequences (and
  would leak if exposed directly to an untrusted caller). Shared-list audit attribution
  records the first authorizing capability only; there is one `Option<CapId>` field, so
  multi-capability lineage cannot be fully attributed. Audit reads are not audited, bind
  failures are not audited, and audit storage is in-memory only.
- **Depth projection:** `Depth.Summary` deliberately omits per-record arrays (`running`,
  `capabilities`, `diagnostics`, `redactions`, `evidence`, `docs`) and `next_cursor`, retaining
  policy aggregates/identity/totals plus a conservative `Completeness.Degraded` marker with
  counts whenever Full diagnostics include Error/Critical severity; callers needing detailed
  stale/failed/diagnostic records must use `Depth.Full`. This is a documented projection, not
  an event/watch stream.
- **Real model, not OS enforcement:** no kernel, syscall, IPC, session manager, compositor,
  filesystem/network/secret/portal scope, process isolation, LSM/cgroup, or boot integration.
  Native/VM Blood test runs are host user-space policy-model tests; native output links host
  libc via the cached Clang/LLD toolchain path ([`research/blood/REPORT.md`](../../research/blood/REPORT.md) §4),
  not an all-Blood runtime or booted OS. Service identity keys are ordinary model tokens and
  catalog epochs are deterministic non-cryptographic model state, not authentication or
  tamper-evident cryptography.
- **Secrets:** there is no secret broker or secret value in this prototype.
  `set_sensitive_record` stores a synthetic opaque placeholder only to prove that snapshots
  emit a redaction marker/mask and never the value; real secret authorization/consent is not
  modeled.
- **Clock:** observations use the real realm's virtual logical clock (`Realm.now`), advanced
  by deterministic tests/`Service.advance`; no wall-clock injection or real waits are used.
  First/last-seen diagnostic times equal the current observation tick because there is no
  persisted history.
- **Independent verification context:** [`verification/introspection/REPORT.md`](../../verification/introspection/REPORT.md)
  recorded F1–F3 and [`verification/introspection/RECHECK.md`](../../verification/introspection/RECHECK.md)
  recorded R1–R4 against revisions of this lane. This revision fixes R1/R2 by removing
  config/history-derived default identity (trusted `new_with_key` required; unbound `Service.new`
  fails closed), R3 by dense caller-local `sequence` projection in `audit_records_for`, and R4
  by `Completeness.Degraded` in `Depth.Summary`. The lane's own regression tests and
  API-adapted scratch reruns of the historical F1–F3 probes are the recorded evidence
  ([`evidence/test-run.txt`](evidence/test-run.txt),
  [`evidence/conformance-probes.txt`](evidence/conformance-probes.txt)). Historical verification
  test/probe sources that still call unbound `Service.new` for positive caller issuance, or
  that expected the pre-fix default-key collision / global sequence / healthy Summary behavior,
  are superseded by this trusted-issuance contract and require verifier-side API updates; they
  are not claimed as currently green.
- **Out of scope/unverified:** I5 actions/preview/verify/undo, `watch`/incremental events,
  `explain`, partial-scope providers, schema registry persistence, human UI/agent API transport
  parity in a guest, real concurrency/thread safety, consent flows, untrusted-input labels, and
  any G3/G6/I5 conformance claim. `Completeness.Partial` is defined for the response shape but
  no public fault injector creates partial state in this model; unavailable scopes fail
  explicitly instead.

## Tests and reproducible evidence

Harness:

```sh
./components/introspection/test.sh
```

The harness stages the unmodified real `components/sessions/` sources plus this lane into a
private scratch workspace under `<checkout>/.bloodos/tmp/bloodos-introspection-work-<pid>/`
with per-job cache under `<checkout>/.bloodos/cache/` (`chmod 700`, `TMPDIR`/`TMP`/`TEMP`
set before work); `BLOODOS_WORKSPACE_ROOT` must be this checkout or an isolated checkout
under `.bloodos/`, and `BLOODOS_TOOLCHAIN`/work/cache overrides are rejected if external,
private, symlinked, or traversing. Direct `blood` commands must source
`<checkout>/.bloodos/toolchains/bloodos-toolchain/env.sh` or set `BLOODOS_TOOLCHAIN`,
`BLOOD_CACHE_DIR`, and `TMPDIR` under `.bloodos/`. Uses the pinned cached Blood v0.0.23
compiler read-only and
the temporary extracted Clang/LLD on `PATH` for native link, and runs in order: `check .`,
`lint .`, `test --engine vm .`, `test --engine native .`, then builds/runs the native demo. It
prints input hashes and ends with the recorded scope label.

Observed run captured in [`evidence/test-run.txt`](evidence/test-run.txt) (reproduce by
redirecting `test.sh` output there; scratch directories are cleaned after capture). The
historical independent F1–F3 conformance probes are rerun on VM and native with
[`conformance-probes.sh`](conformance-probes.sh) in private scratch (read-only verification
probes; scratch copies are adapted for the new trusted-issuance API by replacing
`Service.new(...)` with explicit distinct `Service.new_with_key(..., key)` calls; output in
[`evidence/conformance-probes.txt`](evidence/conformance-probes.txt)). Tests in
[`introspection_tests.blood`](introspection_tests.blood) cover:

1. scoped human/agent discovery over the real realm, including direct-target denial and no
   sibling/unrelated-session leak in lists/counts;
2. shared `View` capability discovery, foreign-capability omission/redaction, human
   owner/issuer view, and Input-only non-discovery;
3. structured failures for schema major, newer minor compatibility, unknown required
   capability bits, page bounds/cursors, unsupported scope, selector/scope mismatch,
   no-snapshot denial, and audit correlation;
4. declared/observed separation, mismatch diagnostics with action IDs/doc keys, evidence, and
   generation-pinned docs;
5. generation precondition `StaleGeneration`, caller `SessionStale` (including rebinding),
   new-generation session success, stale visible sessions/diagnostics, docs re-pinning, and
   generation-id reuse non-revival;
6. revocation, expiry, delegated ancestor revocation, own capability authority state, uniform
   hidden-target denial, and caller session liveness failure paths;
7. stopped/failed caller sessions, display-start failure, teardown-failure held display, and
   truthful diagnostics;
8. no caller-supplied privilege bypass/foreign capability selector denial, forged session bind
   failure, F1 cross-service caller rejection (including explicit service keys), sensitive/
   foreign redaction markers, own revoked capability visibility, and human self view;
9. pagination bounds across the visible set, empty final page, invalid cursor, page-scoped
   diagnostics/evidence, and required evidence capability;
10. scoped diagnostics query and machine action metadata;
11. schema/page/clock/generation identity in snapshots and failure metadata;
12. F2/F3 non-disclosing, metadata-uniform denied targets/capabilities and display reuse;
13. stale-generation grant/delegate/open-display rejection and `grant_for` structured issuance;
14. caller-scoped audit reads, per-actor audit ids and dense caller-local `sequence` projection,
    host-global audit sequence, scoped epoch stability, and shared-list capability attribution;
15. `Depth.Summary` vs `Depth.Full` projection semantics and `Completeness.Degraded` for
    error/critical diagnostics;
16. R1/R2 unbound `Service.new` fail-closed behavior and explicit-key isolation across identical
    histories and differing omitted config/manifest policy fields.

The native demo (`introspection.demo.main`) exercises human/agent discovery, a denied agent
query, explicit grant/shared discovery, revocation denial, generation-staleness denial, and
audit correlation; exit 0 means the smoke scenario held.
