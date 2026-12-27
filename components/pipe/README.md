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
  `evidence/independent-repro/`; shell pin checks in `test.sh` validate the
  exact recorded hashes in `pins.json`.
- **Runner difference** is explicit: the original lane ran static-audit and
  labeled `pipe/test` without `blood test --list`; the reproduction lane ran
  `repro-ready` precheck, added `blood test --list .`, and labeled `repro/test`.
  Shared normalized outcomes have zero diffs; mixed-run evidence was rejected
  by the retired historical negative controls (preserved outside the lane).
- **Independent review pending.** Blood `check`/`lint`/VM tests and standalone
  build are not rerun by the shell static/pin checks; any future rerun must use
  the mandatory serial `coordination/scripts/heavy_job.py` heavy gate, warm
  pinned toolchain only, private checkout `.bloodos` `tmp`/`cache`, stop at the
  first failure, and never weaken gates.
- This is **warm-only** host evidence, not cold build/provisioning evidence. It
  is **not booted-OS**, kernel enforcement, syscall ABI, signal delivery,
  blocking/scheduling, real concurrency/preemption, QEMU/guest, hardware,
  security, performance, compatibility, or release evidence.
- The former lightweight host model, clean-room oracle, traces, and negative
  controls were Python checks; those active lane scripts/tests are retired and
  preserved outside the lane under `.bloodos/work/python-retired/pipe/`, and
  their recorded outputs remain historical evidence unchanged. Active
  lightweight verification is shell static/pin checking in `test.sh`; it does
  not replace independent review, compiler check/lint, native VM tests,
  standalone build/run, or kernel enforcement.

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
`Option<ipc.HandleId>` annotation and all 38 call-site mut `<out>` markers.

## Provenance and preserved failed evidence

[`PROVENANCE.md`](PROVENANCE.md) records the reviewed/audit/failed-candidate/
runtime/compile-fix lineage with exact manifest hashes. The complete historical
trees are not duplicated here; their exact manifests are preserved under
`provenance/manifests/`, the frozen reviewed host model is pinned at
the retired 2026-12-27 `provenance/frozen/pipe_model.py` archive, and key failure evidence (runtime compiler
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
| `test.sh` | Shell static/pin checks, then gated Blood check/lint, VM tests, and standalone direct-x64 build/run with checkout `.bloodos` workspace/scratch/toolchain guards |
| `stage/` | Clean portable stage: lane sources + pinned published `ipc.blood` + `MANIFEST.sha256` + `stage.json` |
| `fixture/` | Pinned frozen close-lineage fixture (current vs intended semantics) |
| `references/compiler_language_reconciliation.json` | Sanitized public path labels with preserved pinned source hashes/excerpts |
| `provenance/` | Exact historical manifests, frozen reviewed model, key failed evidence, and provenance narrative |
| `evidence/` | Preserved historical lightweight evidence, whole-tree privacy/script-path results, sanitized original warm-only host evidence, and sanitized independently reproduced evidence with identity/comparison/runner-difference records |
| `pins.json` | Verified pins for sources, dependency, fixture, reference, frozen model, provenance, warm evidence, and independent-repro evidence; no retired model/test Python entries |

The former active Python model/static/trace/verify scripts and test module were
retired out of the lane and preserved under
`.bloodos/work/python-retired/pipe/`; historical evidence and provenance bytes
stay unchanged and are not rewritten by the shell checks.

## Reproduce lightweight checks (no compiler)

From this package directory:

```sh
BLOODOS_PIPE_STATIC_ONLY=1 ./test.sh
```

`test.sh` pins `TMPDIR`/`WORK`/`CACHE` under a validated checkout `.bloodos`
scratch root and cleans them. The shell static/pin phase validates required files,
`pins.json` hashes, the clean portable `stage/` bytes/manifest, source hygiene
and delimiter balance without a compiler, compile conventions (Option
annotation, read signature, 38 call-site `mut` markers), the demo root-Send
contract, privacy/clutter boundaries, historical evidence hashes, and docs
boundaries. Full `./test.sh` requires an authorized serial heavy slot and was
not rerun by this public candidate; carried original and independently
reproduced warm-only host results are recorded above and under
`evidence/warm-only/` and `evidence/independent-repro/`.
