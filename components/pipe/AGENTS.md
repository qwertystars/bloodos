# components/pipe component agent rules

Read this, [`README.md`](README.md), [`INVARIANTS.md`](INVARIANTS.md), and
[`UNREACHABLE.md`](UNREACHABLE.md) before editing this candidate lane. Owned
destination scope: `components/pipe/` only. Preserved provenance under
`provenance/` and historical fixture bytes under `fixture/` are read-only pins.

## Scope and non-claims

- This is a **bounded no-heap mechanism model** and portable public candidate
  for a bounded byte pipe over published `components/ipc` concepts. It is not
  kernel enforcement, syscall/wire ABI, scheduler, real concurrency, booted OS,
  security proof, performance result, or release evidence.
- Carried evidence is **warm-only host** evidence from the recorded original
  run plus an **independently reproduced** warm-only host run in the separate
  reproduction lane (exact tested sources, pinned warm toolchain, exact 16
  identities, standalone ELF hash match); **independent review pending**.
  Runner differences are documented and mixed runs are rejected. No cold
  build, QEMU/guest, hardware, compatibility, or release claim is made.
- No private host paths, usernames, private logs, raw preflight scope
  identifiers, binaries, bytecode, or external scratch belong in this lane.
- Preserve `provenance/` manifests, frozen model, and failed evidence; do not
  rewrite history to hide failures.

## Invariants to preserve

- **No heap/ambient dependencies in core and demo:** `pipe.blood` and
  `demo.blood` stay free of `std`, `Vec`/`Box`/`String`, heap allocations,
  FFI/libc/assembly/syscalls, writable static state, and test syntax. Keep
  `package.blood` pure `caps: []`.
- **Fixed bounds and lineage:** `Pipe` owns fixed arrays; generations increment
  on reuse and never wrap; closed tombstones remain referenced while needed and
  reclaim with fresh generations; close preserves transitive lineage and
  revocation cascades to live descendants.
- **Demo root Send semantics:** `Pipe.new` returns a live all-rights root.
  `demo.blood` must close the creator root after granting `read_b`/`write_c`
  and before I/O, must not use the root afterward, must keep children usable
  through the root tombstone, and must retain the FIFO/backpressure/drain-EOF/
  broken-pipe/close-lineage/audit invariants. Keep `scripts/demo_contract.py`
  and its negative controls green.
- **Compiled-convention guards:** keep the `let next: Option<ipc.HandleId>`
  expected-type annotation, `Pipe.read` `mut p`/`mut out` signature, and all 38
  call-site `mut <out>` markers with mutable local `let` callers; keep
  `scripts/compile_conventions.py` and `scripts/unused_bindings_check.py`
  green.
- **Test reachability and audit:** native tests use public API only; no test
  backdoor and no private state mutation; unreachable cases stay documented in
  `UNREACHABLE.md`; every test ends with a clean audit; never weaken tests to
  pass.

## Checks and scratch

- Lightweight static/candidate checks (no compiler):
  ```sh
  python3 -B scripts/make_pins.py --check
  python3 -B scripts/stage.py --verify-only
  python3 -B scripts/static_check.py
  python3 -B scripts/compile_conventions.py
  python3 -B scripts/unused_bindings_check.py
  python3 -B scripts/demo_contract.py
  python3 -B scripts/privacy_check.py
  python3 -B scripts/check_paths.py
  python3 -B scripts/verify.py
  ```
  `verify.py` keeps `TMPDIR` under a validated checkout `.bloodos` scratch root
  and cleans temporary directories before exit. Keep generated evidence
  produced by its owning command, not hand-edited.
- Full compiler checks run only through the mandatory serial heavy gate from
  the checkout root with the warm pinned toolchain:
  `python3 -B coordination/scripts/heavy_job.py preflight`, then
  `python3 -B coordination/scripts/heavy_job.py run -- ./components/pipe/test.sh`.
  Stop at first failure; never weaken gates or add test backdoors.
- Scratch/build outputs stay under checkout `.bloodos/` and are cleaned; leave
  no `__pycache__`, binaries, or temp files in the lane except recorded
  evidence. Do not widen lint allowances in `blood-lint.json` without a
  documented lane reason.

## Publication boundary

Promotion, tracked promotion, and commits are publisher/owner actions. This
candidate stays self-contained and path-relocatable: scripts discover the
checkout root upward to `PROJECT.md`; `stage/ipc.blood` is the only staged
dependency; the minimal relocation dependency set is `PROJECT.md` and
`components/ipc/ipc.blood`.
