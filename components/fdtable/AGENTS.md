# fdtable component agent rules

Read this, [`README.md`](README.md), [`INVARIANTS.md`](INVARIANTS.md),
[`UNREACHABLE.md`](UNREACHABLE.md), [`PRIMARY-SOURCE.md`](PRIMARY-SOURCE.md),
[`REFERENCES.md`](REFERENCES.md), [`PROVENANCE.md`](PROVENANCE.md), and
[`FAILURES.md`](FAILURES.md) before editing. Owned destination scope:
`components/fdtable/` once promoted; this public candidate lives in its
publication lane. Public snapshot manifests, historical provenance, preserved
failed evidence, and carried warm-only evidence are read-only pins; regenerate
only through their owning scripts.

## Scope and non-claims

- This is a **bounded no-heap process descriptor/open-file-description table
  model** over published `components/vfs` handles. It is not a kernel,
  syscall/ABI, file store/filesystem/devices, fork/multi-process/SCM_RIGHTS,
  `close_range`, signal/lock, concurrency/SMP, booted OS, security proof,
  performance result, or release evidence.
- Host model/static/trace checks are lightweight only. Carried warm-only host
  evidence records the single authorized corrected serial heavy run from the
  completed source lane and an independently reproduced run from the separate
  reproduction lane: pinned Blood `check`/`lint`/`test --engine vm` passed
  (`16/16` VM), and the corrected fixed-array demo passed standalone direct-x64
  build, deterministic rebuild hash equality, static ELF/host-run exit 0, and
  canonical demo binary hash validation. The prior F17 runtime failure and F19
  failed tested identity are preserved under `provenance/` and were not
  retried. This public publication lane performed no compiler/heavy rerun; no
  kernel/guest/native-test/hardware/security/release claim is made; **independent
  review pending**.
- Preserve the pinned VFS dependency (`components/vfs/vfs.blood` SHA-256
  `5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184`) and
  do not edit published VFS or other lanes from here.

## Invariants to preserve

- **No heap/ambient dependencies in core/demo:** `fdtable.blood` and
  `demo.blood` stay free of `std`, `Vec`/`Box`/`String`, heap allocation,
  FFI/libc/assembly/syscalls, writable static state, and test syntax in core.
  Keep `package.blood` pure `caps: []`, `ffi: Ffi { symbols: [] }`.
- **Bounded fixed tables and generations:** `MAX_FDS`/`MAX_OFDS = 16`, config
  `1..=16`, `FdId`/`OfdId` generations advance on every allocation/reuse and
  refuse `U64_MAX` with `GenerationExhausted` before mutation. No silent slot
  growth or stale-token aliasing.
- **Live ownership and teardown order:** one live published VFS handle per live
  OFD; `open` preflights table capacity/generations before `vfs.open_path`;
  `attach` rejects duplicate live handle binding; `dup2`/`dup3` preflight
  distinct open target backing even when target refcount > 1, then
  `next_generation`, then close target VFS handle only when last ref, then
  mutate table; `close` last ref releases VFS handle; `exec` preflights every
  live backing handle before closing any handle/fd and releases orphaned OFD
  handles once; failures leave table/VFS unchanged and propagate typed
  `FdError`/`vfs.VfsError`.
- **Dup/cloexec semantics:** descriptors share OFD offset/refcount; per-fd
  `FD_CLOEXEC` is independent; `dup`/`dup2` clear duplicate/target flag;
  `dup3` allows only `0`/`O_CLOEXEC`, rejects equal numbers, target range
  before source; `F_DUPFD*` source before range and lowest free >= min;
  `set_fd_flags` masks with `FD_CLOEXEC`; `dup2`/`dup3` over a distinct target
  already sharing the source OFD preserves refcount and advances target token.
- **Native tests public-API only:** no private-state access/backdoor; every
  test assertion and demo `need(...)` is traced by the host model
  (`scripts/native_assertions.py`), with fresh assertions added when behavior
  changes, never weakened. Unreachable cases stay documented in
  `UNREACHABLE.md`.
- **Shift-left guards:** keep pinned Blood conventions: `let` is mutable (no
  `let mut`), explicit `mut` params repeat as `mut <arg>` at call sites (dot
  receiver automatic), no `try` without catch over multi-failure functions
  (use explicit `try { ...? } catch { variant => true, e => fail e }` assertion
  blocks), no redundant `(try ...)?`, no silent wildcard catch default, no
  unused locals/private helpers, and **every call to a function with a
  non-empty `fails` row must carry explicit `?`/`??` or be a direct `try`
  operand** (including failing tail calls; F17). Keep `compile_conventions.py`,
  `unused_bindings_check.py`, `demo_contract.py`, `native_assertions.py`,
  `standalone_glue.py`, `make_reference.py`, `make_standalone_reference.py`,
  `static_check.py`, `reconcile_runtime.py`, `check_heavy.py`,
  `heavy_result.py`, `evidence_check.py`, `repro_check.py`, `privacy_check.py`,
  `check_paths.py`, and `negative_controls.py` green; never widen `blood-lint.json` allowances
  without a documented lane reason.
- **F17/F19 preservation/correction:** keep `provenance/runtime/`,
  `provenance/pre-propagation/`, and `provenance/failed-tested/` status and
  evidence intact (exact historical manifests under `provenance/manifests/`
  plus sanitized public manifests under `provenance/public-manifests/`). The
  corrected demo uses fixed `let demo_name: [u8; 1] = [102u8]` passed to both
  `create_file` and `Path.from_bytes`; reachable-path `standalone_glue.py`
  must remain zero byte/string literals and zero owning/heap/ambient tokens
  over `demo.blood`, `fdtable.blood`, and `stage/vfs.blood`, with the pinned
  direct-x64/VFS `references/standalone_glue.json` check green. Carried
  `evidence/warm-only/` and `evidence/independent-repro/` must stay intact as
  read-only evidence; the separate-lane independent reproduction is carried and
  bound by `scripts/repro_check.py`; no retry/rerun was performed by this
  public lane; independent review pending.
- **Exact heavy output/hash checks:** `test.sh` captures check/lint/test-list/
  VM/demo output and calls `scripts/check_heavy.py` to require exact
  `ok: check`, `ok: 0 lint findings`, exact 16 sorted qualified native test
  identities plus `ok listed=16 picked=16 executed=0 passed=0 failed=0 skipped=0
  refused=0`, exact VM `ok listed=0 picked=16 executed=16 passed=16 failed=0
  skipped=0 refused=0` with no failure lines, demo static/ELF markers and one
  canonical `sha256  fdtable-demo-x64` line matching the built binary hash,
  plus deterministic rebuild hash equality. `scripts/evidence_check.py` binds
  the sanitized carried log/preflight/ELF/source/stage/identities and rejects
  tampering/unsupported claims. Never weaken these to substring/
  exit-status-only checks.
- **Public safety:** no host home/checkout paths, account names, numeric
  scope/uid identifiers, raw lane temp PIDs, private keys, binaries, bytecode,
  symlinks, or temp clutter. Active files use upward `PROJECT.md` root
  discovery and relative paths; historical repository-relative internal labels
  are allowed only under `provenance/` and are documented in `PROVENANCE.md`.
  Keep `scripts/privacy_check.py`, `scripts/check_paths.py`, and
  `PROVENANCE.md` current; independent reproduction evidence is bound by
  `scripts/repro_check.py` and never claim independent review/approval without
  separate verified evidence.

## Checks and scratch

Lightweight checks (no compiler; cheapest first, pinned `TMPDIR` under
validated checkout `.bloodos`, cleaned on exit):

```sh
python3 -B scripts/make_pins.py --check
python3 -B scripts/preserve_inputs.py --check
python3 -B scripts/stage.py --verify-only
python3 -B scripts/static_check.py
python3 -B scripts/make_reference.py --check
python3 -B scripts/standalone_glue.py
python3 -B scripts/make_standalone_reference.py --check
python3 -B scripts/compile_conventions.py
python3 -B scripts/unused_bindings_check.py
python3 -B scripts/demo_contract.py
python3 -B scripts/native_assertions.py
python3 -B scripts/check_heavy.py selftest
python3 -B scripts/reconcile_runtime.py
python3 -B scripts/evidence_check.py
python3 -B scripts/repro_check.py
python3 -B scripts/privacy_check.py
python3 -B scripts/check_paths.py
python3 -B scripts/verify.py                 # read-only verification (isolated copy)
python3 -B scripts/verify.py --write-evidence # explicit owner evidence write
BLOODOS_FDTABLE_STATIC_ONLY=1 ./test.sh
```

Full warm-run checks only through the mandatory serial heavy gate from the
checkout root, warm pinned toolchain only, stop at first failure:
`python3 -B coordination/scripts/heavy_job.py preflight` then
`python3 -B coordination/scripts/heavy_job.py run -- <candidate>/test.sh`.
`test.sh` runs the cheap/public guards before any compiler check; scratch/build
outputs stay under checkout `.bloodos/` and are cleaned; leave no
`__pycache__`, binaries, symlinks, or temp files in the lane except
command-produced evidence.

## Publication boundary

Promotion, tracked integration, and commits are publisher/owner actions. This
candidate stays path-relocatable: scripts discover checkout root upward to
`PROJECT.md`; the minimal relocation dependency set is `PROJECT.md` and
`components/vfs/vfs.blood`; `stage/vfs.blood` is the only staged dependency.
