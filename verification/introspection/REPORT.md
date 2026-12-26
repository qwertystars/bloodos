# Independent verification: `components/introspection/` against I5/I2 and `components/sessions/`

**Scope owner:** `verification/introspection/` only. No edits were made to
`components/introspection/`, `components/sessions/`, `coordination/`, `architecture/`,
the shared toolchain cache, or the host system; no commits, package installs, or
delegation were performed. All builds/tests ran in a private scratch workspace under
`~/.cache/tmp/opencode/bloodos-introspection-verify/` and were removed on exit.

**Evidence:** [`evidence/summary.txt`](evidence/summary.txt) is the run summary;
[`evidence/inputs-sha256.log`](evidence/inputs-sha256.log) pins the compiler, component
sources, verification tests/probes, and script hashes;
[`evidence/inputs-unchanged.log`](evidence/inputs-unchanged.log) shows every component
and verification input remained unchanged during the run.

**Result in one paragraph:** the component's own harness passes (check, lint 0 findings,
11/11 VM and 11/11 native tests, demo exit 0), and the independent verification package
passes 12/12 adversarial/conformance tests on both native and VM engines plus 9/9
observation/characterization tests on both engines. Two negative compile probes confirm
external packages cannot construct a `Caller` literal or read its private fields. Three
expected-fail conformance probes reproduce confirmed gaps: cross-service `Caller` reuse
(F1), capability-existence leakage through error metadata (F2), and hidden-session
display-association leakage through revoked/stale capability error codes (F3). Additional
model-boundary assumptions/gaps are characterized in observation tests (generation-id
reuse, stale-actor pass-through grants, per-page diagnostics/evidence slicing, global
audit/metadata exposure, missing shared-list audit capability, inert `Depth`). The
component remains a host user-space structured-query policy model over the real
`components/sessions/` model; it is **not** OS enforcement, authentication, a secret
broker, durable/tamper-evident audit, or I5/I2/G3/G6 conformance, and the full I5/I2
surfaces remain incomplete.

## Reproduction

```sh
./verification/introspection/test.sh
```

The harness:

1. records the pinned compiler (`blood 0.0.23`, SHA-256 `94a976ef...`) and SHA-256
   hashes of all component/verification inputs;
2. statically scans the lane for `caps: []`, `deps` on `sessions`, forbidden
   `Libc`/`extern`/`ffi`/`asm` patterns, and `let mut`, and records the public surface;
3. runs the component's own `components/introspection/test.sh` with a private
   `BLOODOS_INTROSPECTION_WORK`;
4. stages an isolated workspace containing the unmodified `components/introspection/`
   and `components/sessions/` sources plus a separate verification package depending on
   both, then runs the independent suite on VM and native;
5. runs the observation/characterization suite on VM and native;
6. runs negative compile probes expecting rejection of private `Caller` construction
   and field access;
7. runs three conformance probes separately, each expected to fail with one assertion on
   the current component;
8. verifies all recorded input hashes are unchanged and writes logs under
   [`evidence/`](evidence/).

Native test/demo linking uses the cached Clang/LLD extraction on `PATH`; native output
links host libc per `research/blood/REPORT.md` §4. VM runs use the Blood VM engine.
Scratch/cache/database directories are private (`chmod 700`) and removed by trap.

## Observed results

| Check | Observed result | Evidence |
|---|---|---|
| Component `check .` / `lint .` | `ok: check`; `0 lint findings` | [`baseline-component-harness.log`](evidence/baseline-component-harness.log) |
| Component VM tests | 11 executed, 11 passed | [`baseline-component-harness.log`](evidence/baseline-component-harness.log) |
| Component native tests | 11 executed, 11 passed | [`baseline-component-harness.log`](evidence/baseline-component-harness.log) |
| Component demo | build ok, process exit 0 | [`baseline-component-harness.log`](evidence/baseline-component-harness.log) |
| Independent adversarial suite check + inventory | ok; 12 tests listed | [`adversarial-check.log`](evidence/adversarial-check.log), [`adversarial-list.log`](evidence/adversarial-list.log) |
| Independent adversarial VM tests | 12 executed, 12 passed | [`adversarial-test-vm.log`](evidence/adversarial-test-vm.log) |
| Independent adversarial native tests | 12 executed, 12 passed | [`adversarial-test-native.log`](evidence/adversarial-test-native.log) |
| Observation/characterization VM tests | 9 executed, 9 passed | [`observation-test-vm.log`](evidence/observation-test-vm.log) |
| Observation/characterization native tests | 9 executed, 9 passed | [`observation-test-native.log`](evidence/observation-test-native.log) |
| Private `Caller` literal compile probe | rejected: `privacy_violation` | [`private_caller_construct_probe.log`](evidence/private_caller_construct_probe.log) |
| Private `Caller` field-read compile probe | rejected: `sealed_field_read` | [`private_caller_field_probe.log`](evidence/private_caller_field_probe.log) |
| Conformance F1 cross-service caller | **failed as expected** (exit 1, 1 assertion) | [`cross_service_caller_conformance-test.log`](evidence/cross_service_caller_conformance-test.log) |
| Conformance F2 capability-existence metadata | **failed as expected** (exit 1, 1 assertion) | [`capability_existence_metadata_conformance-test.log`](evidence/capability_existence_metadata_conformance-test.log) |
| Conformance F3 hidden-display association | **failed as expected** (exit 1, 1 assertion) | [`hidden_display_oracle_conformance-test.log`](evidence/hidden_display_oracle_conformance-test.log) |
| Static boundary scan | caps/deps clean; no forbidden libc/asm/ffi; no `let mut` | [`static-boundary-scan.log`](evidence/static-boundary-scan.log) |
| Input preservation | all component and verification hashes `OK` | [`inputs-unchanged.log`](evidence/inputs-unchanged.log) |

## Independent adversarial/conformance coverage

All green tests are in [`tests/adversarial_tests.blood`](tests/adversarial_tests.blood),
use only the public `introspection` and `sessions` APIs from a separate package, and run
on both VM and native engines.

| Requested area | Independent test | What is checked |
|---|---|---|
| Trusted binding assumptions | `independent trusted binding rejects forged and non-live sessions` | Binding future/unknown/closed/failed sessions fails with structured codes; previously issued callers fail after close/failure; bind performs no query audit; a caller from another realm with no colliding id is rejected. Compile probes confirm private `Caller` sealing. |
| Capabilities / sharing | `independent capability discovery enforces view rights and hides foreign ids` | `View` capability enables shared-display discovery; Input-only/Share-only/Delegate-only rights do not; capability scope exposes only holder/issuer/display-owner-authorized records; foreign display capability ids are omitted; shared-view records carry capability-redaction mask/marker; human supervisor vs issuer visibility checked. |
| Revocation / expiry / lineage | `independent revocation expiry and lineage fail closed with structured codes` | Immediate revocation returns `AuthorityRevoked` and removes discovery; exact-tick expiry returns `AuthorityExpired` distinct from revocation; ancestor revocation cascades to descendant (`AuthorityRevoked`) and authority records report `Revoked`/`Expired`. |
| Delegation clip / display reuse | `independent delegation clipped expiry and display reuse fail closed` | Delegated TTL clips to ancestor expiry; exact expiry denies; recycling a private display number at the next generation yields `AuthorityStale` with the stale capability id, and the revoked cap record reflects `Revoked`. |
| Stale generation | `independent generation advance makes callers stale and re-pins docs` | Expected-generation mismatch `StaleGeneration`; old caller and rebinding fail `SessionStale`; new-generation human sees old agent with `generation_stale`, `bound_generation`, `SessionGenerationStale` diagnostic and `RestartStaleSession`; docs re-pinned to new generation/schema and stable non-crypto anchors. |
| Pagination | `independent pagination bounds cover sessions capabilities docs and hidden sets` | Deterministic slices/no duplicates across session pages; cursor `== total` valid empty final page; cursor `> total`, limit `0`/`65` rejected; limit `64` accepted; agent totals exclude hidden sessions and foreign caps; filtered `.Capabilities .Session(human)` respects visible/authorized caps; docs 21-entry pagination boundaries. |
| Declared/observed + evidence + docs | `independent declared and observed state stay separate with evidence and pinned docs` | All four manifest/observed mismatches produce separate records and `DeclaredObservedMismatch` diagnostics with pinned doc key/action/severity; no evidence by default, evidence with `CAP_EVIDENCE` or `include_evidence`; docs pinned with nonzero anchors; structural diagnostic absent on clean realm. |
| Failed/held session truthfulness | `independent failed and held sessions stay explicit with diagnostics` | Display-start failure and teardown-incomplete held display are explicit `Failed` records with truthful status/memory; diagnostics and action ids; closed/failed callers and binds fail; display scope excludes displayless failed session. |
| Secret/foreign redaction | `independent redaction masks and sensitive placeholders never emit values` | Shared-view record sets both redaction mask bits/markers; synthetic sensitive digests never appear in running records/evidence fields; foreign cap id omitted from capability list; human self view marks sensitive field without foreign-cap bit. |
| Error metadata / audit / non-distinction | `independent error metadata audit correlation and session non-distinction` | Schema major/minor negotiation, unknown capability mask, four unsupported scopes `StateUnavailable`, selector/scope denial details, structured failure fields/doc keys; audit correlation for allowed and denied queries; hidden registered session vs nonexistent session errors match in code/doc/detail/capability/generation/time apart from echoed target/audit id. |
| Diagnostics scope | `independent diagnostics scope is visible-set scoped and machine actionable` | Human sees mismatch + visible failed-session diagnostics; agent sees global policy mismatch but not hidden session diagnostic; diagnostic first/last/observed timestamps; diagnostic pagination boundaries. |
| Clock / evidence / UI-agent parity | `independent logical clock evidence and human agent parity share observed state` | Virtual clock drives snapshot/error/evidence timestamps; `CAP_EVIDENCE`/include-evidence semantics; human self and agent shared-view return identical underlying `RunningRecord` fields and capability-record authority/rights/lineage fields (relations differ), and identical mismatch diagnostic facts. |

## Confirmed findings (expected-fail conformance probes)

### F1 — Cross-service `Caller` reuse is accepted when raw ids/generation collide

**Where:** `components/introspection/introspection.blood`: `Caller` stores only
`session` and `bound_generation` (lines 507–515), `Service.bind` issues it from only a
session id (lines 703–722), and `Service.query`/`evaluate` resolve `caller.session`
against the receiving `Service`'s own catalog and realm (lines 725+, 1648–1690).
`Caller` carries no service/realm identity.

**Observed:** Service A creates human id 1, agent id 2, and binds a caller for id 2;
Service B creates agent id 1 and human id 2. Passing A's agent-bound caller to B's
`query` succeeds and is treated as B's human id 2 (`SelfSession`, sees both B sessions).
Probe:

[`probes/cross_service_caller_conformance.blood`](probes/cross_service_caller_conformance.blood)
(expected `Unauthenticated`) fails with one assertion; log
[`evidence/cross_service_caller_conformance-test.log`](evidence/cross_service_caller_conformance-test.log).
Characterization test:
`observation finding: cross-service Caller reuse maps to another service's session`
in [`tests/observation_tests.blood`](tests/observation_tests.blood).

**Impact / expected fix:** a host-bound caller can escalate/confuse principal identity
across independent `Service` instances that share id/generation numbering. This is
within one trusted host process and there is no authentication, but it contradicts the
documented binding assumption that `Service.bind` issues a binding for a session in
that service. Bind a per-service identity/nonce into `Caller` (or a service instance
token) and reject mismatches as `Unauthenticated`; alternatively document explicitly
that `Caller` values are only meaningful within one `Service` and are forgeable by host
code. Not fixed in this lane.

### F2 — Foreign capability existence leaks through `QueryError.detail`

**Where:** `fill_capability_scope` `.Capability(cid)` in
`components/introspection/introspection.blood` lines 1995–2018: nonexistent capability
fails `ScopeDenied` with `detail = 0` (line 2003), while existing-but-unauthorized
capability fails `ScopeDenied` with `detail = 1` (line 2016). The `capability` field
echoes the requested id in both paths.

**Observed:** An agent with no authority over another holder's capability can query
`.Capabilities` + `.Capability(cap_b)` and receives `ScopeDenied, detail=1`; querying
`CapId.from_raw(999)` receives `ScopeDenied, detail=0`. Revoking `cap_b` does not
remove the oracle (still `detail=1` for the existing id). Probe
[`probes/capability_existence_metadata_conformance.blood`](probes/capability_existence_metadata_conformance.blood)
fails `1 != 0` on the detail comparison; log
[`evidence/capability_existence_metadata_conformance-test.log`](evidence/capability_existence_metadata_conformance-test.log).
Characterization:
`observation finding: foreign capability existence leaks through error detail`.

**Impact / expected fix:** capability ids are ordinary model values (`CapId.from_raw`)
but a caller cannot know whether an id exists; the detail channel acts as an existence
oracle across unrelated sessions. Use the same denial code/detail/metadata for absent
and unauthorized capabilities (keep the precise reason in internal/authorized audit).
Not fixed in this lane.

### F3 — Revoked/stale capability error distinguishes hidden target display association

**Where:** `authorize_target` in `components/introspection/introspection.blood`
lines 936–1035. For a headless-agent caller and a non-self target, it first scans the
caller's capabilities on the exact target display and maps `use_capability` failures to
`AuthorityRevoked`/`AuthorityExpired`/`AuthorityStale`/`ScopeDenied` (lines 953–1001),
then scans same-number/different-generation stale capabilities (lines 1003–1018); only
if no matching display association is found does it return `ScopeDenied`.

**Observed:** Observer agent holds a revoked capability on target A's display 101/1.
Direct query `.Session(A)` returns `AuthorityRevoked, capability=Some(cap)`; direct query
to hidden target B (no display) or hidden target C (different display) returns
`ScopeDenied, capability=None`. After A closes and a new session reuses display 101 at
generation 2, direct query to the replacement returns `AuthorityStale, capability=Some(cap)`
while B still returns `ScopeDenied`. Probe
[`probes/hidden_display_oracle_conformance.blood`](probes/hidden_display_oracle_conformance.blood)
fails its intended equal-denial assertion; log
[`evidence/hidden_display_oracle_conformance-test.log`](evidence/hidden_display_oracle_conformance-test.log).
Characterization:
`observation finding: revoked capability error reveals hidden display association`.

**Impact / expected fix:** an unauthorized caller can learn whether an unrelated hidden
session owns a particular display handle (and detect display reuse) from the error code,
even though no snapshot is returned. This conflicts with scoped-visibility/no
unrelated-metadata exposure unless structured stale-authority codes are deliberately
accepted as an oracle; at minimum document the tradeoff, or return a generic
`ScopeDenied` for targets outside visibility while auditing the internal authority
reason. (The caller still cannot obtain target state or the foreign capability id.)
Not fixed in this lane.

## Observed assumptions and boundary gaps (passing characterization tests)

These are asserted as current behavior in
[`tests/observation_tests.blood`](tests/observation_tests.blood) and are not counted as
fixed defects because the component documents some of them as host/provider-layer
limits. They remain open for any I5/I2 claim.

| Observation | Current behavior / implication |
|---|---|
| **GenerationId reuse reactivates stale callers** | `advance_generation(1→2→1)` revalidates the old `Caller` and registration; no monotonicity/uniqueness guard exists. Host must supply never-reused generation ids. |
| **Pass-through grant accepts stale-generation actor** | After `advance_generation`, host `Service.grant` from the old generation's live session succeeds without generation check; a new-generation holder then queries a stale-generation session through that capability (`SharedDisplayView`), while the old caller itself gets `SessionStale`. Mutating helpers are raw `sessions.Realm` pass-throughs and do not carry `Caller`/generation; capability records have no generation binding. |
| **Session-scope pagination slices only `running`** | With `limit=1`, `diagnostics` and `evidence` still include visible-but-unpaged sessions (e.g., failed-session diagnostics/evidence targets outside the page). No hidden-session leak because `target_vis` remains caller-scoped, but page output is not internally sliced. |
| **Global audit and metadata counters cross caller scope** | `Service.audit_records()` has no `Caller` parameter and returns every actor/target record (including a human query on a session hidden from the agent). `epoch` increments on hidden session creation and `audit_ref` gaps reveal other callers' query count. This is a host-level API rather than a caller-scoped read-audit operation, but any caller-facing wrapper would leak cross-caller activity unless filtered/authorized. |
| **Shared-list audit omits authorizing capability** | An agent's `.Sessions .AllVisible` query includes the human via its `View` capability, but the appended `AuditRecord.capability` is `None` (only direct `.Session(target)` sets `authorizing_cap`); the same query as direct target records the capability id. |
| **Depth is inert** | `Depth.Summary` and `Depth.Full` produce identical record arrays/fields (`build_running_record` ignores `q`); no documented projection semantics. |
| **Host clock/audit semantics** | Observation tick is the realm's virtual logical clock; first/last seen equal current tick because history is not persisted; no real waits. Audit is in-memory, append-only by API, not tamper-evident or durable. |

## Comparison to I5 and I2

References: [`architecture/INTERFACES.md`](../../architecture/INTERFACES.md) §I2
(lines 103–190) and §I5 (lines 351–408); gates
[`architecture/GATES.md`](../../architecture/GATES.md) (no release gate is passed here).
The component itself disclaims I5/G3/G6 conformance.

### Implemented and independently exercised at model scope

- Structured query/snapshot/failure shapes with schema `1.x` major negotiation, ignored
  newer minor, unknown required-capability rejection, unsupported scope
  `StateUnavailable`, page/cursor bounds, selector/scope denial, and audited decisions.
- Scoped discovery using the real `sessions` policy model: human self + supervision of
  headless agents; headless agent self + shared-display discovery only when
  `Realm.use_capability(... View)` succeeds on a current owned display; direct selectors
  re-authorized; unsupported rights (Input/Share/Delegate-only) do not grant discovery.
- Capability liveness/visibility from real `Realm.capabilities_of`/`capability`/
  `use_capability`, including revocation, exact-tick expiry, ancestor revocation cascade,
  clipped delegation expiry, display-generation reuse, authority-state classification,
  and issuer/holder/display-owner visibility.
- Declared vs observed vs running record separation; manifest/realm mismatch diagnostics
  with pinned doc keys/action ids; evidence extraction via `include_evidence` or
  `CAP_EVIDENCE`; generation-pinned docs index; deterministic non-crypto anchor digests.
- Explicit failed/held session states and diagnostics; redaction masks/markers instead
  of secret values; in-memory audit correlation on allowed/denied queries; virtual clock.
- Human and agent queries over the same underlying state/capability/diagnostic facts
  match where both are authorized to observe the target.

### Gaps against I5 (explicit, not claimed as passed)

| I5 requirement | Model state / gap |
|---|---|
| `query` full scopes | Only System, Sessions, Displays, Capabilities, Diagnostics, Docs implemented; App/Hardware/Network/Storage return `StateUnavailable`. No service state registry/schema registration or partial-scope provider (`Completeness.Partial` unreachable). |
| `watch(scopes, cursor) -> EventPage` | Absent (no event/invalidation channel or event cursor). |
| `explain(query/value) -> Explanation` | Absent; doc keys + static `live_value` links exist, but no explanation/conflict query. No `list_docs(filter, generation)` or `subscribe_diagnostics` operation beyond `query` docs/diagnostics scopes. |
| Actions: manifest/describe/preview/apply/verify/undo/idempotency | Entire mutating action surface absent; `ActionId` values are advisory labels only, no `ActionManifest`/`ActionResult`, no preconditions/verify/idempotency, and I5 mandatory action failure codes absent. |
| `StateQuery` fields | No idempotency context; `Depth` is inert; no watch/diff/preview context. Generation context is only optional `expected_generation`. |
| Diagnostic contract | Stable codes/severity/doc key/action/first-last fields exist; no free-form message/localization fields and no independent human-UI presentation parity beyond model queries. Evidence is optional; no persisted first/last-seen history. |
| Docs/index | Non-cryptographic model `anchor_digest` is a deterministic key digest, not documentation-byte hash; docs entries are generated static list, not backed by schema/action registry storage. |
| Secret handling | No real secret broker/consent/authorization; `set_sensitive_record` stores a synthetic placeholder only and snapshots never emit it. Not an I5 secret-redaction implementation over real secret fields. |
| Security/authorization | I5 requires all read/mutate operations check I2 authorization; query read path uses bound `Caller`, but host pass-through mutations do not, `audit_records` is unscoped, and F1–F3 expose binding/metadata gaps. |

### Gaps against I2 (for the adapter's binding/authorization scope)

| I2 requirement | Model state / gap |
|---|---|
| `authenticate -> Principal`, identity evidence | No authentication/principal type; `Service.bind(session)` is a trusted host stand-in taking a forgeable `SessionId`. No service/domain/system principals or identity evidence. |
| Unforgeable capability handles; authority not reconstructible from IDs | `SessionId`/`CapId` expose `from_raw`/`raw`; `Caller` is private-field/Copy but not tied to a service instance (F1). IDs are ordinary forgeable model values. |
| Scoped grants/attenuation/default deny | Composed over `sessions` display rights; no filesystem/network/secret/portal/service scopes, no consent flow/`ask`, no untrusted-input labels, no environment/profile budgets. |
| Session generation/schema staleness | Adapter-layer generation binding only (real `sessions` lacks it); mismatch on query caller/expected generation works, but pass-through grants ignore generation, and generation ids can be reused. |
| Revocation effective for subsequent ops; descendants/in-flight | Sequential queries fail closed after revocation/cascade/expiry/display reuse; no in-flight/concurrent operations, threads, or cancellation. F3 shows structured stale-authority errors can reveal hidden display association. |
| Audit record/`read_audit` | In-memory `AuditRecord` with actor/scope/target/capability/precondition/generation/outcome/code/tick; no persistence/tamper evidence/query cursor/authorization; shared-list capability omission; no direct audit for bind failures. |
| Mandatory failure vocabulary | Analogue codes exist for many failures (`Unauthenticated`, `ScopeDenied`, `AuthorityRevoked/Expired`, `SessionStale/Stopped/Failed`, etc.) but not `CONSENT_REQUIRED`/`QUOTA_EXCEEDED`/I5 action codes; names are experimental model codes, not a frozen ABI. |
| Human/agent same operations/UI parity | Same `query` API/fields for both callers; human supervision of all headless agents is built-in model policy; no real UI backend or guest transport parity. |

## Scope and non-claims

- **Model only.** `components/introspection/` is a pure Blood (`caps: []`) user-space
  policy/query prototype over the in-memory `sessions.Realm`. It has no kernel, syscall,
  IPC, compositor, filesystem, network, secret-broker, portal, process-isolation,
  LSM/cgroup, or booted-guest binding or enforcement.
- **No authentication or unforgeable handles.** `Service.bind` assumes the host
  authenticated a session; `SessionId`/`CapId` are ordinary values. F1 is a binding
  gap inside this model, not a kernel/session-manager defect.
- **No durable/tamper-evident audit.** In-memory `Vec<AuditRecord>` copied on read;
  no persistence, rotation, cryptographic integrity, or access-controlled audit query.
- **No real-time/concurrency/durability.** Virtual logical clock, deterministic
  sequential operations, in-memory state only; no threads/races/in-flight cancellation.
- **No booted/all-Blood result.** Tests and demo ran on cached Blood v0.0.23 VM/native
  engines; native output links host libc/clang/lld from the cached toolchain per
  `research/blood/REPORT.md` §4. No guest boot, QEMU, or self-host claim.
- **Not I5/I2/G3/G6 conformance.** Passing the independent suites verifies the tested
  model-scope behavior; the explicit findings and unimplemented I5/I2 surfaces above
  remain open. No coordination/architecture/component files were edited.

## Evidence index

- Harness: [`test.sh`](test.sh)
- Independent tests: [`tests/adversarial_tests.blood`](tests/adversarial_tests.blood),
  [`tests/observation_tests.blood`](tests/observation_tests.blood)
- Probes: [`probes/cross_service_caller_conformance.blood`](probes/cross_service_caller_conformance.blood),
  [`probes/capability_existence_metadata_conformance.blood`](probes/capability_existence_metadata_conformance.blood),
  [`probes/hidden_display_oracle_conformance.blood`](probes/hidden_display_oracle_conformance.blood),
  [`probes/private_caller_construct_probe.blood`](probes/private_caller_construct_probe.blood),
  [`probes/private_caller_field_probe.blood`](probes/private_caller_field_probe.blood)
- Logs: [`evidence/summary.txt`](evidence/summary.txt),
  [`evidence/inputs-sha256.log`](evidence/inputs-sha256.log),
  [`evidence/inputs-unchanged.log`](evidence/inputs-unchanged.log),
  [`evidence/static-boundary-scan.log`](evidence/static-boundary-scan.log),
  [`evidence/baseline-component-harness.log`](evidence/baseline-component-harness.log),
  [`evidence/adversarial-check.log`](evidence/adversarial-check.log),
  [`evidence/adversarial-list.log`](evidence/adversarial-list.log),
  [`evidence/adversarial-test-vm.log`](evidence/adversarial-test-vm.log),
  [`evidence/adversarial-test-native.log`](evidence/adversarial-test-native.log),
  [`evidence/observation-check.log`](evidence/observation-check.log),
  [`evidence/observation-test-vm.log`](evidence/observation-test-vm.log),
  [`evidence/observation-test-native.log`](evidence/observation-test-native.log),
  [`evidence/private_caller_construct_probe.log`](evidence/private_caller_construct_probe.log),
  [`evidence/private_caller_field_probe.log`](evidence/private_caller_field_probe.log),
  [`evidence/cross_service_caller_conformance-test.log`](evidence/cross_service_caller_conformance-test.log),
  [`evidence/capability_existence_metadata_conformance-test.log`](evidence/capability_existence_metadata_conformance-test.log),
  [`evidence/hidden_display_oracle_conformance-test.log`](evidence/hidden_display_oracle_conformance-test.log)
