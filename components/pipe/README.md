# components/pipe — bounded no-heap Blood byte pipe candidate

Status: public publication candidate for `components/pipe`; **warm-only host
evidence** is carried from the recorded original run and now includes an
**independently reproduced** warm-only host run from the separate reproduction
lane (exact package/stage sources, pinned warm toolchain, exact 16 qualified
identities, standalone ELF hash match). **Independent review pending.** This is
a bounded no-heap in-memory mechanism prototype over published `components/ipc`
concepts, not a kernel, syscall/wire ABI, scheduler, blocking primitive, signal
implementation, security proof, performance result, booted-OS component, or
release result.

## Scope and non-claims

- The carried **warm-only host** run recorded: `blood check .` -> `ok: check`;
  `blood lint .` -> `ok: 0 lint findings`; `blood test --engine vm .` ->
  `picked=16 executed=16 passed=16 failed=0 skipped=0 refused=0`; standalone
  direct-x64 `pipe.demo.main` static ELF64 build and `standalone_run_exit=0`.
  The exact results are preserved under `evidence/warm-only/` with the source
  log hash and the single documented checkout-path sanitization.
- The separate independent reproduction lane reran the exact tested package/
  stage sources with the same pinned warm `blood 0.0.23 (#304e45c1, store
  vintage #ce5d0f30)` toolchain after preflight PASS (single heavy run, no
  retry): `blood check .` ok, `blood lint .` 0 findings, `blood test --list .`
  exact 16 qualified sorted identities, VM tests `16/16`, standalone
  direct-x64 build/run exit 0, standalone ELF SHA-256
  `17df51990ce71e5b0309e196dbd1c14112dc35869492508463bae55322002a31` equal to
  original. Sanitized evidence and exact identities are under
  `evidence/independent-repro/`; `scripts/repro_check.py` validates them.
- **Runner difference** is explicit: the original lane ran static-audit and
  labeled `pipe/test` without `blood test --list`; the reproduction lane ran
  `repro-ready` precheck, added `blood test --list .`, and labeled `repro/test`.
  Shared normalized outcomes have zero diffs; mixed-run evidence is rejected.
- **Independent review pending.** Blood `check`/`lint`/VM tests and standalone
  build are not rerun by lightweight scripts; any future rerun must use the
  mandatory serial `coordination/scripts/heavy_job.py` heavy gate, warm pinned
  toolchain only, private checkout `.bloodos` `tmp`/`cache`, stop at the first
  failure, and never weaken gates.
- This is **warm-only** host evidence, not cold build/provisioning evidence. It
  is **not booted-OS**, kernel enforcement, syscall ABI, signal delivery,
  blocking/scheduling, real concurrency/preemption, QEMU/guest, hardware,
  security, performance, compatibility, or release evidence.
- The host model, clean-room oracle, traces, and negative controls are
  lightweight Python/static checks; they do not replace independent review,
  native regression execution, or kernel enforcement. Controls reject mixed
  runs, binary/ELF-hash tampering, and summary tampering.

## Primary semantics

The bounded byte pipe follows POSIX/Linux pipe semantics where modeled:
`PIPE_BUF = MAX_PIPE_BYTES = 512`; FIFO byte stream with partial reads; atomic
small writes with `Backpressure` and no mutation; closing the last write handle
drains buffered bytes then reports zero-byte EOF; closing the last read handle
makes nonzero writes fail `BrokenPipe`; deterministic earliest failure ordering;
explicit `ipc` rights/attenuation/revocation with lineage-preserving close and
generation-qualified tombstone reclaim. See [`INVARIANTS.md`](INVARIANTS.md),
[`REFERENCES.md`](REFERENCES.md), and [`UNREACHABLE.md`](UNREACHABLE.md) for the
explicit **no test backdoor** public-API reachability boundary and `u64::MAX`
unreachable cases. Compile-convention guards cover the expected
`Option<ipc.HandleId>` annotation and all 38 call-site `mut <out>` markers.

## Provenance and preserved failed evidence

[`PROVENANCE.md`](PROVENANCE.md) records the reviewed/audit/failed-candidate/
runtime/compile-fix lineage with exact manifest hashes. The complete historical
trees are not duplicated here; their exact manifests are preserved under
`provenance/manifests/`, the frozen reviewed host model is pinned at
`provenance/frozen/pipe_model.py`, and key failure evidence (runtime compiler
refusal log, compile-fix heavy log, fix/next-fix patches, regression result,
and failure status/handoff records) is preserved under
`provenance/failed-evidence/` with source and sanitized hashes documented.
The compile-fix heavy log is sanitized only by replacing the host checkout
prefix with `<checkout>`; no host paths, usernames, private keys, raw preflight
scope identifiers, binaries, or bytecode are included.

## Files

| Path | Role |
|---|---|
| `pipe.blood`, `pipe_tests.blood`, `demo.blood`, `package.blood`, `blood-lint.json` | Corrected no-heap Blood pipe source, 16 public-API native tests, standalone demo, pure package `caps: []`, scoped lint allowances (verified hashes pinned) |
| `stage/` | Clean portable stage: lane sources + pinned published `ipc.blood` + `MANIFEST.sha256` + `stage.json` |
| `fixture/` | Pinned frozen close-lineage fixture (current vs intended semantics) |
| `references/compiler_language_reconciliation.json` | Sanitized public path labels with preserved pinned source hashes/excerpts |
| `scripts/` | Owning pins/stage/static/model/oracle/trace/reproduction/negative-control/privacy/script-path/verify scripts with upward `PROJECT.md` root discovery |
| `tests/test_pipe.py` | Lightweight model, scenario, pin, provenance, privacy, path, and static tests |
| `provenance/` | Exact historical manifests, frozen reviewed model, key failed evidence, and provenance narrative |
| `evidence/` | Command-produced lightweight evidence, whole-tree privacy/script-path results, sanitized original warm-only host evidence, and sanitized independently reproduced evidence with identity/comparison/runner-difference records |
| `pins.json` | Generated verified pins for sources, dependency, fixture, reference, frozen model, provenance, warm evidence, model and tests |

## Reproduce lightweight checks (no compiler)

From this package directory:

```sh
python3 -B scripts/verify.py
```

`verify.py` pins `TMPDIR`/`TMP`/`TEMP`/`XDG_CACHE_HOME` under a validated
checkout `.bloodos` scratch root and cleans it. It runs pins, stage, static
audit, independent-repro evidence binding checks, compile conventions, unused
bindings, demo contract, shell syntax, reproduction, earliest failures,
independent oracle/fixture checks, source traces, negative controls (including
mixed-run, binary/ELF-hash, summary, and privacy tamper controls), unit tests,
privacy scan, script-path checks, and portable relocation to both
`components/pipe` and a path with spaces (with only `PROJECT.md` and
`components/ipc/ipc.blood` as the minimal dependency set).

Static-only component entry: `BLOODOS_PIPE_STATIC_ONLY=1 ./test.sh`. Full
`./test.sh` requires an authorized serial heavy slot and was not rerun by this
public candidate; carried original and independently reproduced warm-only host
results are recorded above and under `evidence/warm-only/` and
`evidence/independent-repro/`.
