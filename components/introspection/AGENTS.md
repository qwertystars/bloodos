# introspection component agent rules

Read this and [`README.md`](README.md) before editing this lane.

## Scope and non-claims

- Own only `components/introspection/`. Do not edit `components/sessions/`,
  `architecture/`, `research/`, `coordination/`, other `components/`, or the root README.
- No commits, system changes, package installs, or delegation without explicit authorization.
- This is a **structured query / policy-model prototype** over the real `components/sessions/`
  model, not OS enforcement and not a booted guest result. Do not add kernel, syscall,
  compositor, or architecture commitments here.
- Preserve the honesty boundary: `Service.bind` stands in for an authenticated host transport
  and is not authentication; `SessionId`/`CapId` are model values, not unforgeable handles;
  the audit log is in-memory/non-tamper-evident; generation tags, docs pinning, and directory
  enumeration are provider-layer adapters over a model that lacks session generation/schema
  staleness. No real secret broker, actions apply/preview/verify/undo, persistence, or I5/G3/G6
  conformance is claimed.

## Invariants to preserve

- **One policy source:** never copy or reimplement session/display/capability policy in this
  lane. Compose the real `sessions` package through the supported workspace dependency and call
  its APIs (`Realm.session`, `display_status`, `capabilities_of`, `capability`, `audit`,
  `use_capability`, and thin pass-through mutations). The adapter may keep only the catalog and
  generation-binding metadata that `sessions` does not expose, and must not make policy
  decisions independent of `Realm`.
- **No caller-supplied privilege bypass:** query structs have no role/privilege/override/actor
  fields; `Caller` fields are private and only `Service.bind` issues a binding for a registered
  live session. Access to another session requires self, human supervision of a headless agent,
  or a live `View` capability validated by `Realm.use_capability` on the target's current display
  generation. Stale/revoked/expired/ancestor-revoked/display-generation-stale authority fails
  closed with structured codes and is audited.
- **Scoped visibility only:** lists, counts, memory totals, diagnostics, and foreign capability
  identifiers must not leak unrelated sessions. Do not emit redacted values; emit only mask bits
  and redaction markers. A direct denied target returns a structured failure with no snapshot.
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
  declared/observed mismatch, generation/docs staleness, revocation/expiry/descendant/stopped
  authority, redaction/foreign-capability denial, stopped/failed sessions, pagination/evidence,
  and no-bypass cases. Keep the tests deterministic on the virtual logical clock; no real waits.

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
`~/.cache/tmp/opencode/bloodos-introspection-work/`, and the temporary extracted Clang/LLD on
`PATH` only for the native test/demo link (VM tests need no Clang). It runs cheapest-first:
`check .`, `lint .`, `test --engine vm .`, `test --engine native .`, then build/run the native
demo. Keep scratch outside the repo and clean it after capturing evidence. Native output still
links libc per `research/blood/REPORT.md` §4; do not claim an all-Blood runtime.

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
