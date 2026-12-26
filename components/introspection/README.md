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

1. **Scoped human/agent discovery.** A human discovers its own session and headless agent
   sessions (supervision) but not other human sessions; a headless agent discovers only itself
   and session owners whose current display it can access through a live `View` capability
   validated by `sessions.Realm.use_capability`. Direct target selectors cannot widen visibility.
2. **Structured query/failure contract.** `StateQuery` carries schema major/minor, scope,
   selector, depth, include-evidence flag, required-capability bits, expected-generation
   precondition, and page/cursor; there is no caller, role, privilege, or override field.
   Failures are typed `QueryError` values with stable `FailureCode`, scope/target/capability
   detail, precondition/current generation, observation tick, pinned `DocKey`, and audit
   reference. Wrong major schema yields `SchemaUnknown`, unknown required capability bits yield
   `UnsupportedCapability`, unsupported scopes yield `StateUnavailable`, and selector/scope or
   authorization violations yield `ScopeDenied`. Newer minor schema additions are ignored as
   optional unknown fields.
3. **Generation checks.** Every response carries the provider generation, epoch, observation
   tick from the session realm's virtual logical clock, schema version, and pinned docs
   generation. An expected-generation mismatch fails `StaleGeneration`; a caller session bound
   to an older provider generation fails `SessionStale`; older visible sessions are reported
   with `generation_stale` + a `SessionGenerationStale` diagnostic rather than hidden as
   healthy. Docs index entries are stamped with the running generation.
4. **Declared vs observed vs running state.** `DeclaredRecord` comes from the provider
   manifest, `ObservedRecord` from the real `Realm.config()` and scoped observations, and
   `RunningRecord` per authorized session from `Realm.session()`/`display_status()`. They are
   separate arrays; mismatch produces `DeclaredObservedMismatch` diagnostics with field,
   declared/observed values, pinned doc key, and action ID. Observed session counts and memory
   are scoped to visible sessions so totals do not leak hidden sessions.
5. **Denial/redaction and stale authority.** Unrelated targets are omitted from lists and
   denied with `ScopeDenied` on direct query (no snapshot returned). Authorized shared-session
   views omit foreign capability identifiers and expose only redaction mask bits/markers, not
   redacted values; a provider-registered sensitive placeholder is likewise never emitted.
   Revoked, expired, ancestor-revoked, display-generation-stale, stopped, and failed authority
   fails closed with distinct structured codes (`AuthorityRevoked`, `AuthorityExpired`,
   `AuthorityStale`, `SessionStopped`, `SessionFailed`) by calling `Realm.use_capability` and
   reading live session state.
6. **Diagnostics, docs, evidence, pagination, audit.** Stable diagnostics include severity,
   scope/target, pinned doc key, observed facts, machine-actionable flag, action ID, and
   evidence when requested. A generation-pinned docs index maps stable keys to live-value
   links and deterministic non-cryptographic anchor digests. Evidence references flow from the
   manifest/realm/diagnostics/records into `StateSnapshot.evidence` when `include_evidence` or
   the `CAP_EVIDENCE` required capability is requested. Page/cursor slicing applies to the
   scope's ordered visible items and rejects out-of-range cursors. Each query decision appends
   one in-memory audit record (`AuditRecord`) with actor/action/scope/target/capability/
   precondition/generation/outcome/code/observation tick and correlates with
   `snapshot.audit_ref`/`error.audit_ref`.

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
`delegate`, `revoke`, `close_session`, fault injection, clock advance) are thin pass-throughs to
the real `Realm` and add no policy rules.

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
| `Scope`, `Selector`, `Depth` | Supported scopes: `.System`, `.Sessions`, `.Displays`, `.Capabilities`, `.Diagnostics`, `.Docs`; other I5 scope names (`.App`, `.Hardware`, `.Network`, `.Storage`) fail `StateUnavailable`. Selectors: `.AllVisible`, `.Session(id)`, `.Capability(id)`. |
| `FailureCode`, `QueryError` | Stable failure codes plus structured detail, generations, observation tick, doc key, audit ref. |
| `Caller` | Opaque binding with private fields issued only by `Service.bind(session)`; `Caller.session_id` exposes the bound session id. |
| `Service.new(config, manifest)` | Builds over a fresh real `sessions.Realm`; manifest declares expected policy generation/fields. |
| `Service.bind(session)` | Host-boundary identity binding; succeeds only for a registered live session. No privilege parameter. |
| `Service.query(caller, query)` | Returns `StateSnapshot` with audit ref or structured `QueryError`; writes one audit record. |
| `Service.create_session/open_display/grant/delegate/revoke/close_session/advance/tick/fail_next_*` | Thin pass-throughs to the real realm (plus catalog/revision updates). |
| `Service.advance_generation(gen)` | Updates provider generation/manifest/docs pin; old session bindings become stale. |
| `Service.set_sensitive_record(session, digest)` | Registers a synthetic sensitive placeholder to verify redaction markers/masks; never returned. |
| `Service.display_of`, `Service.capability_record`, `Service.generation`, `Service.now`, `Service.audit_records` | Read-through/query helpers over the real realm and in-memory audit log. |
| `StateSnapshot` | Schema/generation/epoch/observed tick/clock source/scope/completeness; separate `declared`, `observed`, `running`, `capabilities`, `diagnostics`, `redactions`, `evidence`, `docs`; docs generation, totals/cursor, audit ref. |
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
| `ScopeDenied` / `ScopeDenied` | Caller cannot observe the requested target/capability/scope within its self, supervision, or live `View` capability scope. | Request an explicit grant or use a visible target; do not retry with guessed ids. |
| `StaleGeneration` / `StaleGeneration` | Query expected generation differs from the provider's current generation. | Re-read current snapshot generation and re-query with current assumptions. |
| `SessionStale` / `SessionStale` | Caller session was bound to an older provider generation. | Restart/create a session on the current generation; old session cannot silently act. |
| `SessionStopped` / `SessionStopped` | Caller session is closed in the real realm. | Stop querying; create a new live session if authorized. |
| `SessionFailed` / `SessionFailed` | Caller session is in an explicit `Failed` state. | Clean up/recover the failed session per model operations; never treat as healthy. |
| `AuthorityRevoked` / `AuthorityRevoked` | Capability or an ancestor in its lineage is revoked. | Re-acquire an explicit grant; do not cache stale authority. |
| `AuthorityExpired` / `AuthorityExpired` | Capability is at/past expiry on the logical clock. | Request renewal/consent; no ambient fallback. |
| `AuthorityStale` / `AuthorityStale` | Authority references a stale display generation or inactive holder/issuer/session. | Re-establish authority against the current display generation/live session. |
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

- **Host trust and identity:** `Service.bind(session)` is the model's stand-in for an
  authenticated transport/channel. It takes only a `SessionId` and has no privilege/role/
  generation override, and callers cannot construct a `Caller` or modify its private fields
  from outside the package. However, the model has **no real authentication**: host code that
  can call `bind` on a live registered session is trusted to have authenticated that session.
  Session/capability ids remain ordinary forgeable model values (`sessions` gap), not
  unforgeable descriptors; a real system needs kernel/broker-issued handles and peer identity.
- **No caller-supplied privilege bypass:** query structs contain no actor/role/admin/override
  fields; selectors only narrow/select targets and are re-authorized against the bound caller.
  Supplying a foreign capability id cannot grant visibility because holder/issuer/display-owner
  membership is checked against the real realm. Supplying a higher-generation or stale
  capability cannot bypass revocation/expiry/lineage/display-generation validation.
- **Provider-layer staleness and catalog:** the real `sessions` model has no session generation/
  schema/staleness concept and no enumeration API. The generation binding, docs pinning, and
  registration/capability catalogs here are adapter-layer metadata, not changes to or
  enforcement by `sessions`; both service and caller live in one trusted host process. A real
  generation-aware state service must persist/generate these identities and bind them into
  sessions.
- **Real model, not OS enforcement:** no kernel, syscall, IPC, session manager, compositor,
  filesystem/network/secret/portal scope, process isolation, LSM/cgroup, or boot integration.
  Native/VM Blood test runs are host user-space policy-model tests; native output links host
  libc via the cached Clang/LLD toolchain path ([`research/blood/REPORT.md`](../../research/blood/REPORT.md) §4),
  not an all-Blood runtime or booted OS.
- **Secrets:** there is no secret broker or secret value in this prototype.
  `set_sensitive_record` stores a synthetic opaque placeholder only to prove that snapshots
  emit a redaction marker/mask and never the value; real secret authorization/consent is not
  modeled.
- **Audit:** query decisions append to an in-memory `Vec<AuditRecord>` with monotonic ids and
  correction ids; there is no durable storage, tamper evidence, cryptographic integrity,
  rotation, or persistence/replay. `sessions` also has no persisted audit log.
- **Clock:** observations use the real realm's virtual logical clock (`Realm.now`), advanced
  by deterministic tests/`Service.advance`; no wall-clock injection or real waits are used.
  First/last-seen diagnostic times equal the current observation tick because there is no
  persisted history.
- **Redaction:** foreign capability identifiers and the synthetic sensitive placeholder are
  omitted with markers; no separately authorized secret disclosure path is implemented.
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
private scratch workspace under `~/.cache/tmp/opencode/bloodos-introspection-work/` (private
cache/db/pkgcache, `chmod 700`), uses the pinned cached Blood v0.0.23 compiler read-only and
the temporary extracted Clang/LLD on `PATH` for native link, and runs in order: `check .`,
`lint .`, `test --engine vm .`, `test --engine native .`, then builds/runs the native demo. It
prints input hashes and ends with the recorded scope label.

Observed run captured in [`evidence/test-run.txt`](evidence/test-run.txt) (reproduce by
redirecting `test.sh` output there; scratch directories are cleaned after capture). Tests in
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
   new-generation session success, stale visible sessions/diagnostics, and docs re-pinning;
6. revocation, expiry, delegated ancestor revocation, capability authority state, and
   display/session liveness failure paths;
7. stopped/failed caller sessions, display-start failure, teardown-failure held display, and
   truthful diagnostics;
8. no caller-supplied privilege bypass/foreign capability selector denial, forged session bind
   failure, sensitive/foreign redaction markers, own revoked capability visibility, and human
   self view;
9. pagination bounds across the visible set, empty final page, invalid cursor, and required
   evidence capability;
10. scoped diagnostics query and machine action metadata;
11. schema/page/clock/generation identity in snapshots and failure metadata.

The native demo (`introspection.demo.main`) exercises human/agent discovery, a denied agent
query, explicit grant/shared discovery, revocation denial, generation-staleness denial, and
audit correlation; exit 0 means the smoke scenario held.
