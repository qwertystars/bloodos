# sessions component agent rules

Read this and [`README.md`](README.md) before editing this lane.

## Scope and non-claims

- Own only `components/sessions/`. Do not edit `research/`, `evaluation/`,
  `inventory/`, `coordination/`, the root README, or other components from this lane.
- No commits, system changes, package installs, or delegation without explicit
  authorization.
- This is a **policy model prototype**, not enforcement and not a booted OS result.
  Do not add kernel, syscall, compositor, or architecture commitments here.
- Keep the distinction explicit in docs/tests: model records (`SessionId`, `CapId`)
  are not unforgeable capabilities, and `Realm` is not thread-safe/enforced.
- Pinned evidence lives in `research/t3os/` (T3OS v0.0.6) and `research/blood/`.
  Cite paths/symbols rather than copying live counts into new docs.

## Invariants to preserve

- Headless sessions start with no display; human sessions own the main display;
  owner access is implicit only for its own live display; ownership is not delegable.
- Every capability is holder-scoped, bounded by rights subset, TTL clipping to the
  parent, `max_delegation_depth` (root grant depth 1), `max_ttl_ticks`, and the live
  capability quota; revoke cascades to descendants; session end revokes its caps.
  Authorization enforces holder and issuer liveness along every capability lineage.
- Every transition to `SessionState.Failed` (display-start fault or teardown fault)
  atomically revokes all held/issued/display-targeted grants and descendants before
  observing the failed state; keep pre-failure validation ahead of mutation.
- Display handles are `(number, generation)`; reuse increments generation so stale
  handles/caps fail closed. Teardown faults leave an explicit `Failed` session with
  a `Held` display and accounted memory until retry. Startup faults roll back
  allocation without consuming a display generation.
- Logical time is fallible: `Realm.tick`/`Realm.advance` fail `ClockOverflow` before
  mutation, and expiry arithmetic fails `ExpiryOverflow` before allocating/revoking
  or consuming a capability ID; never wrap `now + ttl` or mutate on a failed step.
- Tests use the virtual logical clock, targeted one-shot fault injection, the
  adapted independent counterexample regressions, and the liveness-aware oracle in
  `sessions_tests.blood`; call `audit()` after operations. Do not edit
  `verification/sessions/` evidence; keep it unchanged.
- Package stays pure `caps: []` and tests run on both native and VM engines.

## Build and checks

Use the cached compiler **read-only** with a separate scratch cache/db. Direct `blood`
commands must source `.bloodos/toolchains/bloodos-toolchain/env.sh` or set
`BLOODOS_TOOLCHAIN`, `BLOOD_CACHE_DIR`, and `TMPDIR` under `.bloodos/`; keep
`BLOODOS_WORKSPACE_ROOT` limited to this checkout or an isolated checkout under `.bloodos/`
(never private/symlink/traversal/external overrides):

```sh
REPO="${BLOODOS_WORKSPACE_ROOT:-$(git rev-parse --show-toplevel)}"
TOOL="${BLOODOS_TOOLCHAIN:-$REPO/.bloodos/toolchains/bloodos-toolchain}"
SCR="$REPO/.bloodos/tmp/bloodos-sessions-work"
CACHE="$REPO/.bloodos/cache/bloodos-sessions-work"
mkdir -p "$SCR/cache" "$SCR/db" "$SCR/pkgcache" "$CACHE"
chmod 700 "$SCR" "$SCR/cache" "$SCR/db" "$SCR/pkgcache" "$CACHE"
export TMPDIR="$SCR" TMP="$SCR" TEMP="$SCR"
export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
export BLOOD="$TOOL/v0.0.23/blood"
export BLOODOS_TOOLCHAIN="$TOOL"
export BLOOD_CACHE_DIR="$CACHE" BLOOD_PKG_CACHE="$SCR/pkgcache"
cd components/sessions
"$BLOOD" --db "$SCR/db" check .
"$BLOOD" --db "$SCR/db" lint .
"$BLOOD" --db "$SCR/db" test --engine native .
"$BLOOD" --db "$SCR/db" test --engine vm .
"$BLOOD" --db "$SCR/db" test --engine native -k randomized --seeds 0:64 .
```

`--engine vm` needs no Clang; native build/test uses the cached temporary Clang/LLD
extraction on `PATH` (never install it system-wide). Keep scratch outside the repo
and clean it when done. Native binary output still links libc per
`research/blood/REPORT.md` §4; do not claim an all-Blood runtime.

## Lint allowances (scoped)

`blood-lint.json` allows only two rule classes in this lane:

- `unwired_export`: this is a library whose public API is exercised by
  `sessions_tests.blood` and the demo; remove the allowance if exports are wired
  elsewhere or narrowed.
- `large_copy_struct`: immutable `Config`/`Capability` snapshots are intentionally
  passed by value in the model (threshold 64B; these are 72B/88B). Remove if they
  shrink or become owned handles.

Do not widen these allowances to other rules or add `#[allow]` equivalents without
a new scoped reason. Do not leave `let mut`, `__pycache__`, build outputs, or scratch
files in this lane.
