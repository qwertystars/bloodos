# introspection component agent rules

Read this and [`README.md`](README.md) before editing this lane.

## Scope and non-claims

- Own only `components/introspection/`. Do not edit `components/sessions/`,
  `architecture/`, `research/`, `coordination/`, other `components/`, or the root README.
- No commits, system changes, package installs, or delegation without explicit authorization.
- This is a **structured query / policy-model prototype** over the real `components/sessions/`
  model, not OS enforcement and not a booted guest result. Do not add kernel, syscall,
  compositor, or architecture commitments here.
- Preserve the honesty boundary: `Service.bind` stands in for authenticated host issuance and
  is not authentication; `SessionId`/`CapId` and service identity keys are ordinary model
  values, not unforgeable handles/secrets; the audit log is in-memory/non-tamper-evident;
  generation tags/epochs, explicit-key caller binding, docs pinning, and enumeration are
  provider-layer adapters over a model that lacks session generation/schema staleness.
  `Service.new` creates an unbound service that fails closed for caller issuance/query; hosts
  must use `Service.new_with_key` with a trusted unique service key (host uniqueness obligation,
  no config/history hash). No real secret broker, actions apply/preview/verify/undo,
  persistence, or I5/G3/G6 conformance is claimed.

## Invariants to preserve

- **One policy source:** never copy or reimplement session/display/capability policy in this
  lane. Compose the real `sessions` package through the supported workspace dependency and call
  its APIs (`Realm.session`, `display_status`, `capabilities_of`, `capability`, `audit`,
  `use_capability`, and thin pass-through mutations). The adapter may keep only the catalog and
  generation-binding metadata that `sessions` does not expose, and must not make policy
  decisions independent of `Realm`.
- **No caller-supplied privilege bypass / service-bound callers:** query structs have no
  role/privilege/override/actor fields; `Caller` fields are private and only `Service.bind`
  on a keyed service issues a binding for a registered live session, stamped with the explicit
  service key + bound session/generation/epoch. Unbound `Service.new` must fail closed
  (`Unauthenticated`) and never derive identity from config/history hashes; cross-service
  callers fail `Unauthenticated` even when raw ids or histories collide; trusted unique key
  issuance is required via `Service.new_with_key`. Access to another session requires self,
  human supervision of a headless agent, or a live `View` capability validated by
  `Realm.use_capability` on the target's current display generation. Revoked/expired/ancestor-revoked/display-generation-stale
  authority fails closed; target/capability denials must remain metadata-uniform and
  non-disclosing (no stale-reason or hidden-display-association oracle), while own capability
  records expose authority state. Monotonic generation epochs + used-generation history must
  prevent revival on id reuse, and stale-generation participants must not be granted/delegated
  to or open displays.
- **Scoped visibility only:** lists, counts, memory totals, diagnostics, evidence, redactions,
  and foreign capability identifiers must not leak unrelated sessions; session/display page
  slicing must scope diagnostics/evidence/redactions to the returned page (plus policy-wide
  diagnostics/base evidence). Do not emit redacted values; emit only mask bits and markers. A
  direct denied target/capability returns a uniform non-disclosing failure with no snapshot and
  no existence/oracle metadata differences. Snapshot epoch must derive from visible state, not
  hidden activity; audit ids and `audit_records_for` views must be per-actor/caller-scoped with
  dense caller-local `sequence` projection, while `audit_records()` is trusted-host only with
  global insertion sequence; shared-list audit attributes the authorizing capability where
  deterministic. `Depth.Summary` must remain a documented non-inert projection and preserve
  degraded truthfulness (`Completeness.Degraded` counts for Error/Critical Full diagnostics).
- **Generation and schema honesty:** wrong major schema fails `SchemaUnknown`; unknown required
  capability bits fail `UnsupportedCapability`; newer minor additions are ignored/optional;
  expected-generation mismatch fails `StaleGeneration`; a session bound to an old provider
  generation fails `SessionStale`; docs index entries are stamped for the running generation.
  These are provider-layer checks, not `sessions` model features.
- **Truthful state:** declared (manifest) and observed (`Realm.config()`/actual records) stay
  separate; mismatch raises a stable diagnostic with pinned doc key and action ID. Failed held
  displays remain explicit `Failed`/`Held` with diagnostics. Unsupported scopes return
  `StateUnavailable`, never an empty healthy snapshot. Audit every query decision and correlate
  failure/snapshot `audit_ref` with the in-memory audit record.
- **Tests:** cover scoped human/agent discovery, capability-gated sharing, structured failures,
  declared/observed mismatch, generation/docs staleness and generation-id reuse non-revival,
  revocation/expiry/descendant/own-authority-state, uniform non-disclosing target/capability
  denials/display reuse, redaction/foreign-capability denial, stopped/failed sessions, page-scoped
  diagnostics/evidence, audit scope/dense sequence projection/epoch/shared-list attribution,
  stale-generation grant/delegate/open-display rejection and `grant_for`, Depth projection and
  degraded Summary completeness, unbound fail-closed and explicit-key isolation (R1/R2), and
  no-bypass/F1 cases.
  Keep tests deterministic on the virtual logical clock; no real waits.

## Build and checks

The lane package uses `deps: [Dep { name: "sessions" }]`, which Blood only accepts inside a
workspace containing the unmodified `components/sessions/` package. Ownership forbids creating
a workspace at the repository root, so [`test.sh`](test.sh) copies this lane and the real
`components/sessions/` sources into a private scratch workspace and runs there. It never
modifies `components/sessions/` or copies the policy model into this lane.

```sh
./components/introspection/test.sh
```

The script uses the cached Blood v0.0.23 compiler read-only, a private cache/db/pkgcache under
`<checkout>/.bloodos/tmp/bloodos-introspection-work-<pid>/` with per-job cache under
`<checkout>/.bloodos/cache/`, and validates `BLOODOS_WORKSPACE_ROOT` (this checkout or
isolated checkout under `.bloodos/`), `BLOODOS_TOOLCHAIN`, and per-job `WORK`/`CACHE`/
`PKGCACHE` overrides strictly inside checkout `.bloodos/` (never private/symlink/
traversal/external). Direct `blood` commands must source
`<checkout>/.bloodos/toolchains/bloodos-toolchain/env.sh` or set
`BLOODOS_TOOLCHAIN`, `BLOOD_CACHE_DIR`, and `TMPDIR` under `.bloodos/`. It uses the
temporary extracted Clang/LLD on
`PATH` only for the native test/demo link (VM tests need no Clang). It runs cheapest-first:
`check .`, `lint .`, `test --engine vm .`, `test --engine native .`, then build/run the native
demo. `./components/introspection/conformance-probes.sh` reruns the independent F1–F3
conformance probes plus negative Caller compile probes in a separate private scratch workspace
on VM and native. Keep scratch under `.bloodos/` (never outside/private) and clean it after
capturing evidence. Native
output still links libc per `research/blood/REPORT.md` §4; do not claim an all-Blood runtime.
Heavy builds/tests must use the repository `coordination/scripts/heavy_job.py` runner when
applicable.

## Lint allowances (scoped)

`blood-lint.json` allows only two rule classes in this lane (the harness copies it to the
staged workspace root because workspace lint reads workspace-level config):

- `large_copy_struct`: immutable snapshot/failure/diagnostic values are intentionally passed
  by value in this pure model (`ObservedRecord` 72B, `QueryError` 88B, `AuditRecord` 96B,
  `Diagnostic` 128B, `CapabilityRecord` 152B, `RunningRecord` 160B; threshold 64B). Remove if
  they shrink or become owned handles.
- `unwired_export`: this is a library whose public adapters are exercised by
  `introspection_tests.blood` and `demo.blood`; remove if exports are wired elsewhere or
  narrowed.

Do not widen these allowances to other rules or add `#[allow]` equivalents without a new scoped
reason. Do not leave `let mut`, `__pycache__`, build outputs, or scratch files in this lane.
