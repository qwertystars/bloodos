# STATUS — resume-pipe-compile-fix

Date: 2026-12-27. Owned scope: `.bloodos/work/resume-pipe-compile-fix/` only.
Reviewed `.bloodos/work/resume-pipe/`, audit `.bloodos/work/resume-pipe-audit/`,
failed `.bloodos/work/resume-pipe-ready/`, and runtime
`.bloodos/work/resume-pipe-runtime/` lanes are preserved read-only snapshots.
No Git writes, delegation, cold fallback, or nested gates used.

## Runtime failure preserved and reconciled

- Runtime heavy run stopped at earliest failure: `blood check .` refused 14
  definitions (1 ambiguous `Option.None` in `handle_referenced_by_live`; 13
  definitions with `convention_mismatch` for missing call-site `mut` on
  `Pipe.read` output arrays). Exact logs and isolated fix preserved under
  `preserved/runtime/`; failed candidate preserved byte-identically under
  `preserved/failed-candidate/`.
- Independently reconciled against pinned Blood language/compiler source:
  `let` is mutable, params are read borrows unless `mut`/`move`, call sites
  repeat `mut`, and dot receiver `mut` is automatic; unconstrained bare
  `Option.None` needs expected-type annotation. Actual callers: all 38
  `Pipe.read` call sites (7 demo + 31 tests) use mutable local `let` bindings
  in zero-parameter test/`demo.run` scopes, so no caller parameter needs `mut`
  signature propagation.
- Applied source-only fixes in this candidate: expected-type annotation
  `let next: Option<ipc.HandleId>`; all 38 `.read` calls marked `mut <arg>`;
  removed dead private helper `find_live_handle` after unused-binding review
  (no unused locals remain). Baseline reviewed/audit snapshots unchanged;
  reviewed `reviewed_source_pins` preserved; `package.blood` and
  `blood-lint.json` unchanged. Current corrected `pipe.blood`/`demo.blood`/
  `pipe_tests.blood` hashes are regenerated in pins/stage with the historical
  reviewed bytes still present under `baseline/reviewed-lane/`.
- Added permanent regression coverage: `scripts/compile_conventions.py`
  (Option annotation, read signature, 38 call-site mut markers, local mutable
  `let` callers/no caller array-mut params, pinned language excerpt
  reconciliation), `scripts/unused_bindings_check.py`, static audit wiring,
  unit tests, and negative controls for bare Option, missing call-site mut,
  unused private helper, reviewed drift, and private-state backdoor.

## Completed lightweight work

- Regenerated pins, clean portable `stage/`, preserved manifests, references,
  trace/independent/earliest/reproduction/negative/portability/unit evidence
  via owning scripts with lane-local `TMPDIR` cleaned on exit.
- Lightweight verification recorded in `evidence/lightweight.txt` and
  `evidence/ready.json` (see handoff for exact run result).

## Single heavy run result (slot used once, released; STOPPED at demo run)

- Mandatory preflight PASS (`evidence/heavy_preflight.log`), MemAvailable
  ~11.37 GiB, admission 9 GiB, reserve 5 GiB. One warm
  `heavy_job.py run -- bash .bloodos/work/resume-pipe-compile-fix/test.sh`
  executed (`evidence/heavy_run.log`, rc=1).
- `blood check .`: ok; `blood lint .`: 0 findings; `blood test --engine vm .`:
  listed=0 picked=16 executed=16 passed=16 failed=0 skipped=0 refused=0;
  standalone direct-x64 build: ok. The standalone demo binary then exited 1
  (`standalone_run_exit=1`); `test.sh` stopped at the run assertion before
  remaining post-run checks. No retry performed; heavy slot released.
- Diagnosed root cause as a demo assertion/order bug, not pipe semantics:
  `Pipe.new` returns a live all-rights root, and `demo.blood` closes only
  `write_c` before asserting `write_closed()`; the root still holds `Send`, so
  `write_closed()` is false. Model reproduction confirms failure at that exact
  assertion; all 16 VM tests and build passed.
- Isolated next fix (not applied to heavy-tested root; no retry):
  `next-fix/demo.patch` + `next-fix/files/demo.blood` insert
  `p.close(alice, root)?` after granting read/write children; model mirror and
  static regression PASS in `next-fix/evidence/regression_check.{txt,json}`.
  Next authorized heavy slot should apply that one-line demo fix in a new lane,
  regenerate pins/stage/evidence, lightweight verify, then run once.

## Deferred / open

- Independent review and tracked promotion remain open; no tracked files edited.
- Remaining heavy/standalone assertions after demo run failure and any next
  corrected run remain UNKNOWN until an authorized slot.
- Kernel enforcement, syscall ABI, signal delivery, blocking/scheduling,
  concurrency, guest boot merge, hardware, security, performance, and release
  claims remain outside this lane.

## Non-claims

Host-static/lightweight Python-model/staging/source checks only; not passing
Blood compiler/VM/native, booted-OS, kernel enforcement, syscall ABI, signal,
blocking, concurrency, security, performance, hardware, or release evidence.
