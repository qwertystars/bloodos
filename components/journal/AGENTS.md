# components/journal/ agent rules

Read [`README.md`](README.md), [`../recovery/AGENTS.md`](../recovery/AGENTS.md),
root [`AGENTS.md`](../../AGENTS.md), and
[`verification/recovery/D2-RECHECK.md`](../../verification/recovery/D2-RECHECK.md)
before editing this lane.

## Scope and ownership

- Own only `components/journal/` (sources, tests, harness, evidence, docs).
  Do not edit `coordination/`, `architecture/`, `research/`,
  `components/recovery/`, `verification/`, other components, or root files.
- No commits, Git metadata changes, system/package changes, agent delegation, or
  live QEMU/guest runs without explicit authorization. Respect the serialized
  heavy-job slot and do not run compiler/heavy/live jobs without it.
- This is a **native Blood policy/model prototype over serialized bytes**, not
  enforcement, durable storage, guest boot, Ubuntu equivalence, G4/G3/G6, or an
  all-Blood OS result. Keep model/device and prototype/actual distinctions
  explicit in code, tests, and docs.
- `journal.blood`, `journal_tests.blood`, and `demo.blood` stay pure Blood
  (`caps: []`), with no C/assembly/FFI/`std.os.Libc` or host-service dependency.
  The manifest declares `caps: []` and the actual recovery package as a local
  `.Path` dependency; do not vendor or duplicate recovery source into this
  lane. The test harness may copy the unchanged `components/recovery` source
  into private `.bloodos` scratch only to resolve the local workspace edge and
  links the demo natively through the pinned temporary host Clang/LLD path.

## Scratch, compiler, and verification order

- Use only checkout `.bloodos/{tmp,work,cache,private,toolchains/...}` for
  scratch/cache. Resolve the checkout root dynamically and validate
  `BLOODOS_WORKSPACE_ROOT` is this checkout or an isolated checkout under
  `.bloodos` (never private/symlink/traversal/external); keep toolchain and
  `BLOODOS_JOURNAL_*` overrides inside `.bloodos/`.
- All heavy/compiler jobs must enter the serialized gate; run lane checks with:

  ```sh
  python3 -B coordination/scripts/heavy_job.py preflight
  python3 -B coordination/scripts/heavy_job.py run -- ./components/journal/test.sh
  ```

- `test.sh` creates a private workspace copy of actual `journal` + `recovery`
  package files and a private `BLOOD_CACHE_DIR` under checkout `.bloodos/cache`,
  with an empty scratch `.git` boundary marker inside the private work tree so
  the pinned v0.0.23 compiler's cache-outside-checkout check stays satisfied
  while all scratch/cache remains inside checkout `.bloodos`. This marker is
  scratch only; never create/modify `.git` markers in the real repository.
- Verify cheapest first: `blood check .`, then `blood lint .`, then
  `blood test --engine vm .`, then build/run `journal.demo.main`; stop at the
  first failure and fix the exact cause without widening skips or allowances.
  Never point `BLOOD_CACHE_DIR` at the shared toolchain cache and leave no
  `__pycache__`, build outputs, or scratch in the lane.
- Direct `blood` commands must source
  `.bloodos/toolchains/bloodos-toolchain/env.sh` or set `BLOODOS_TOOLCHAIN`,
  `BLOOD_CACHE_DIR`, and `TMPDIR` under `.bloodos/`.

## Invariants to preserve

- **No duplicate recovery code:** journal source must call
  `recovery.encode/decode/recover/check_replay` (and typed recovery values);
  never implement/redefine the 104-byte frame, checksum, slot health/classifier,
  effective recovery decision, or replay conflict rules locally. Candidate
  validation errors stay typed recovery errors.
- **Sequence ownership is monotonic and bounded:** every write is at
  `observed_head + 1`; overflow, gaps, stale claims, and identity claims
  mismatch fail without writing bytes. Only a `Prepared` new transaction may
  start after empty/terminal head; in-progress continuation requires the same
  transaction + idempotency; terminal `Committed`/`RolledBack`/`Failed` cannot
  continue.
- **Superseded transactions cannot continue:** if a newer valid head exists,
  any transaction identity matching another current slot record is refused as
  `SupersededTransaction`, **even when** actual `recovery.check_replay` would
  return `Fresh` (e.g. older `Recovery` marker + newer non-terminal). Keep the
  regression test that proves both facts together.
- **Bounded transition graph:** exact edges `Prepared -> Staged | Failed`,
  `Staged -> Activating | Failed`, `Activating -> Ready | Failed`,
  `Ready -> Committed | Failed`; no backward/skip/terminal transitions via
  `append`/`advance`. `Ready`/`Committed` unverified checks stay delegated to
  recovery encode. `Failed` is terminal for journal ownership but non-terminal
  for recovery boot selection (fallback to older terminal).
- **Concurrent claims:** `Claim` is non-persisted optimistic ownership; any
  stale base on append/advance/rollback fails `WriterConflict`; two claims on
  the same base do not both commit. Writer IDs are model identities, not
  authenticated tokens.
- **Explicit rollback only:** `RolledBack` is written only by `rollback` via a
  `claim_rollback`, requires a new identity/idempotency and an older verified
  terminal target record in the other slot matching `target_pair`, rejects
  current/missing/mismatched/unverified targets, and may supersede an active
  explicit `Recovery` marker or repair an interrupted non-terminal head. It
  selects a recorded pair only; never claim filesystem/user-data rollback,
  checkpoint restore, migration, or invariant proof.
- **Write-slot rotation preserves crash safety:** empty -> A; non-terminal,
  `Failed`, or `Recovery`-head continuation/repair overwrites the head slot to
  preserve the other slot's baseline; recovery-terminal head new writes go to
  the other slot to preserve the current terminal. Deterministic byte tests
  must exercise every `written` byte `0..=104` for first install, every status
  transition including `Failed`, second transaction, explicit rollback, next
  transaction, and interrupted-update rollback repair, asserting old verified
  pair (or `None`) for partials and new pair only for complete verified
  terminal frames, and `RecoveryBlocked` for malformed torn stores.
- **Trust boundary honesty:** no durable device/fsync/atomic-sector/power-cut/
  QEMU/hardware, no real lock/atomic concurrency, no cryptographic tamper
  evidence (FNV non-crypto), no unforgeable writer/transaction/authority IDs,
  no full I3 operations/migration/checkpoint/service handoff, and bounded
  two-slot history (overwritten identities are undetectable). Update docs if
  any of these change.

## Evidence and docs

- Evidence logs are produced by the owning `test.sh` command, never hand-edited.
  Regenerate [`evidence/test-run.log`](evidence/test-run.log) with the gate
  command above (redirect from checkout root), keep source hashes in the log,
  and update [`evidence/README.md`](evidence/README.md) if tests/harness/scope
  change. Do not overwrite recovery or verification evidence.
- Keep [`README.md`](README.md) ownership, interface, integration, trust
  boundary, and remaining real-device gaps current. Cite architecture,
  recovery/verification evidence, and gates by path instead of duplicating live
  coordination metrics. Do not edit coordination registers; report integration
  gaps instead.
- `blood-lint.json` allows only `large_copy_struct` (small immutable value
  snapshots in the model) and `unwired_export` (library public API exercised by
  tests/demo); do not widen allowances without a scoped reason.
