# Independent verification of orchestration engine and config

Date: 2026-12-26. Scope: independent read-only verification of
`coordination/scripts/orchestrate.py` and `coordination/orchestration.json`,
with scratch evidence written only under `verification/orchestration/`. Test
runs used only private scratch; no system packages were changed, nothing was
committed, and no subagents were used. `coordination/` was not modified.

## Verdict

The stable component subset, self-test, and `verify-boot` reproduce and pass on
the current tree, scratch directories are removed, and the traced stable runs
do not write to the shared Blood toolchain. The orchestrator still has
**configuration/integration defects** (incomplete `evaluation-tests` copy
inputs, broken `verification-memory` private-HOME setup, historical
`boot-milestone` source/artifact scope), and several **engine boundary defects**
(global/suite timeout can be exceeded by multi-step suites and still pass;
output cap is enforced only after exit; boot verification ignores unlisted
files; bounded failure tails can omit the actual failure diagnostics;
pre-existing scratch roots are deleted/chmodded).

Current source is moving concurrently by other lanes: during the snapshot
window (09:04:39Z to 09:12:21Z) other lanes changed `boot/kernel`,
`toolchain/boot_emit`, `components/memory`, `compatibility`, and added
`verification/elf` evidence. Results below record the exact time and source
hash from each run; findings about current source drift are distinguished from
engine defects.

## Observed runs (isolated scratch)

Every run reported `scratch_removed=True`, `run_dir_removed=true`, and
`source_integrity.unchanged=true` for all preserved paths. The documented
default scratch root `~/.cache/tmp/opencode/bloodos-coordination-orch` was
absent before and after runs.

| Suite / mode | Time (UTC) | Result | Duration | Notes / evidence |
|---|---|---:|---:|---|
| stable default subset | 09:04:59Z | pass 5/5 | ~12.4s | `sessions-model`, `recovery-model`, `memory-model`, `boot-artifacts`, `elf-model`; `evidence/stable/stable-subset.json` / `.log` |
| self-test | 09:05:06Z | pass 15/15 | ~0.4s timeout step | pass/failure/blocked/skipped/timeout/copy-isolation/boot-fault checks; `evidence/self-test/fault-injection.json` / `.log` |
| verify-boot | 09:04Z | pass | 1.4ms | `evidence/verify-boot.json` / `.txt` |
| evaluation-tests (opt-in) | 09:05:33Z | failure | 3.8s | exit 1; 3 failures in manual repro, first two from missing `boot/out` in scratch copy; `evidence/opt-in/evaluation-tests.json` |
| compatibility-tests (opt-in) | 09:05:41Z | failure | 8.1s | exit 1; 24 tests then, active compatibility lane edited tests at 14:37 local; `evidence/opt-in/compatibility-tests.json` |
| verification-sessions-recheck (opt-in) | 09:05:51Z | pass | 9.8s | exit 0; `evidence/opt-in/verification-sessions-recheck.json` |
| verification-recovery (opt-in) | 09:05:59Z | pass | 8.1s | exit 0; `evidence/opt-in/verification-recovery.json` |
| boot-milestone (opt-in) | 09:08:03Z | failure | 0.68s | `unbound_name: std.PhysRegion` while building current `boot/kernel` with pinned Blood; `evidence/opt-in/boot-milestone.json` |
| verification-memory (opt-in) | 09:08:03Z | failure | 0.036s | `mktemp: ... No such file or directory`; script assumes private HOME cache parent exists; `evidence/opt-in/verification-memory.json` |
| inventory-tests (opt-in) | 09:08:17–09:09:51Z | pass | 93.9s | 25 tests OK; `evidence/opt-in/inventory-tests.json` |
| verification-compatibility (opt-in) | 09:09:55–09:10:21Z | failure | 26.0s | `RESULT: FAIL (10 errors)` from active compatibility lane mismatches; compatibility hashes unchanged; `evidence/opt-in/verification-compatibility.json` |
| repeated stable suites (strace) | 09:13:35–09:14Z | pass | ~7s + ~11s | `sessions-model`, `memory-model`, `recovery-model`, `elf-model` still pass after concurrent `components/memory` update; `evidence/isolation/strace-*.json` |

`inventory-tests` (25 tests) and the failing opt-in runs are visible in full in
`evidence/opt-in/`; full diagnostic reproductions of the two confusing failures
are in `evidence/diagnostics/`.

## Defects and gaps

### D1 (high) Global/per-suite time budget is not enforced across steps; overrun can pass

`run_orchestration` computes `remaining = max_total - elapsed` before a suite and
clamps the suite timeout, but `_execute_suite` applies `suite_timeout` separately
to each step (`orchestrate.py:803-825`, `:648-651`) and never checks a cumulative
suite/global deadline. A multi-step suite can exceed both the suite timeout and
`max_total_duration_s`, finish all steps, and be reported `pass`, with the CLI
returning 0.

Reproduction: `python3 -B verification/orchestration/reproduce_fixture_checks.py`
(`evidence/diagnostics/fixtures/budget-overrun.json` and `checks.json`):
`max_total_duration_s=0.4`, suite `timeout_s=0.4`, two 0.25s steps both pass.
Observed `overall_status=pass`, CLI rc=0, `suite_timeout_s≈0.4`,
`suite_duration_ms=536.55`, `total_duration_ms=536.72`, both steps
`timeout_s≈0.4`. The self-test only exercises a single-step timeout.

Recommendation: establish one deadline at run start and pass the remaining time
to `_execute_suite` and each step; stop the suite when the deadline expires and
record the overrun as failure/blocked.

### D2 (high) `evaluation-tests` scratch copy is missing required inputs

`orchestration.json:178-198` copies/preserves only `evaluation`, but
`evaluation/tests/test_framework.py` and `evaluation/bloodos_eval/blood_smoke.py`
read `boot/out/boot-image.elf`, `boot/out/kernel-payload.elf`,
`boot/out/legacy-v1/`, `boot/kernel`, `boot/tests/negative`, `boot/test.sh`, and
`toolchain/boot_emit`. In the isolated run these paths do not exist, causing
tests such as `test_pins_layout_structure_and_classification_helpers` and
`test_blood_smoke_positive_exact_exit_and_pin_mismatch` to fail.

Evidence: `evidence/opt-in/evaluation-tests.json` (exit 1, 3 trial failures);
manual isolated repro in `evidence/diagnostics/evaluation-tests.full.log`
(`primary["exists"]` false). Adding `boot/out` + `boot/kernel` reduced failures
to 1 (`evaluation-tests-with-boot.full.log`); adding full `boot` + `toolchain`
still left one failure due current v2 `boot/kernel` vs pinned compiler
(`evaluation-tests-full-inputs.full.log`), which is separate concurrent-source
drift. Even ignoring source drift, the suite is configured against an incomplete
copy and its `preserve_paths` do not cover the referenced boot/toolchain inputs.

Recommendation: include `boot` and `toolchain` in `copies` and `preserve_paths`
for this suite (and keep source-drift handling separate).

### D3 (high) `verification-memory` fails immediately under the private HOME

`verification/memory/run.sh` runs
`mktemp -d "$HOME/.cache/tmp/opencode/verif-memory.XXXXXX"` before creating the
parent directory. The orchestrator deliberately provides a clean private HOME
(`orchestrate.py:622-635`), so the opt-in suite fails in 36ms without executing
any memory tests:

```
mktemp: failed to create directory via template '.../home/.cache/tmp/opencode/verif-memory.XXXXXX': No such file or directory
```

Evidence: `evidence/opt-in/verification-memory.json` / `.log`; source
`verification/memory/run.sh:16` (other verification scripts call `mkdir -p`
first). In a manual isolated copy with that parent precreated, the script gets
past `mktemp` but fails its baseline assertion: it greps for
`passed=9 failed=0`, while current `components/memory/test.sh` runs 13 tests.
Evidence: `evidence/diagnostics/verification-memory-precreated.full.log`.
Also note `verification/memory/run.sh` sets `BLOOD_CACHE_DIR=""` and
`BLOOD_PKG_CACHE=""` in its independent steps while `BLOODOS_TOOLCHAIN` points
at the shared toolchain; this is a latent shared-cache write risk once the
script reaches those steps (not observed in orchestrated runs because it failed
before running Blood).

Recommendation: fix the script to create its private scratch parent (and update
its stale baseline assertion), or have the suite contract create the approved
cache parent; explicitly ensure empty cache variables cannot fall back to the
shared toolchain.

### D4 (high, scope) `boot-milestone` is labeled historical but copies mutable current sources that no longer match legacy artifacts

`orchestration.json:21-30` pins the checked-in legacy v1 artifacts
(`boot/out/boot-image.elf` SHA-256 `7d0b…453c`, `kernel-payload.elf`
`56c9…18ea`, manifest `2560…74db`; `boot/out/legacy-v1/*` is byte-identical
today), and `boot-artifacts` still passes. The `boot-milestone` suite
(`orchestration.json:221-245`) copies the live `boot` and `toolchain` trees,
with no pinned source revision or historical source snapshot. During this
verification another lane changed `toolchain/boot_emit/main.blood` at 14:32
local (v2, requiring `BLOOD_DEV_STANDALONE=freestanding`) and
`boot/kernel/main.blood` at 14:35 local (15,444 bytes, using
`std.PhysRegion`); the pinned Blood v0.0.23 rejects it:

```
[load] rejected unbound_name: std.PhysRegion ... FAIL build Blood kernel payload
```

Evidence: `evidence/opt-in/boot-milestone.json` (source integrity
`9be434b29b7fb23d…`, unchanged during run), `evidence/isolation/repo-diff-summary.json`.
The recorded coordination evidence was generated at `09:02:04Z`, just before
the 14:32 local v2 emitter edit, and its static evidence test does not detect
source/artifact drift. Also `boot/test.sh` rewrites copied `boot/out` and its
`SHA256SUMS` without comparing to the orchestration pins (an independent boot
finding), so a green boot-milestone run alone would not prove artifact freshness.

Recommendation: either pin a historical source snapshot (or commit/digest) for
the historical suite, or rename/retarget it to current boot sources with
explicit expected artifacts; do not let a mutable current-source suite claim
historical pinned-artifact verification.

### D5 (medium) Boot verification ignores unlisted files/directories (extra artifact scope)

`verify_boot_artifacts` checks manifest entries against configured files and
the configured files against pins, but never scans `boot_artifacts.out_dir` for
extra files/directories. Fixture proof (`evidence/diagnostics/fixtures/checks.json`,
`boot-extra-after.json`): after adding an unlisted `boot/out/extra-unlisted.elf`
and replacing `boot/out/legacy-v1/{boot-image,kernel-payload}.elf` with different
bytes, `verify-boot` still returns `pass` / `verified`, CLI rc=0. The real
`boot/out/legacy-v1/` directory is therefore outside the fail-closed scope even
though `orchestration.json:29` says extra/stale artifacts fail closed. Also
`load_config` validates `manifest` only as a nonempty string
(`orchestrate.py:90-92`) and `verify_boot_artifacts` joins it to `out_dir`
without a `_safe_relative` check (`orchestrate.py:420-421`), allowing `..`/slash
manifest paths from config to escape `out_dir`.

Evidence: `evidence/diagnostics/fixtures/boot-extra-before.json`,
`boot-extra-after.json`, `checks.json`.

Recommendation: scan the output directory for unexpected entries (or explicitly
document/pin legacy directories), verify `manifest` stays inside `out_dir`, and
add the fixture case to `self-test`.

### D6 (medium) Output cap is detected only after the process exits and the log is unbounded

`_bounded_preexec(max_output_bytes)` ignores its argument, and stdout/stderr are
redirected directly to an unbounded log file (`orchestrate.py:311-320`,
`:361-394`); size is checked only after `proc.wait()`. A step writing 2,000,000
bytes under `max_output_bytes=200000` exits 0 and is marked failure
`step_output_limit_exceeded:write-big` only after writing the full 2 MB to
scratch (`evidence/diagnostics/fixtures/output-limit.json`,
`checks.json`: `step_exit_code=0`, `output_bytes=2000000`). A runaway writer can
exhaust scratch disk before the post-check. `max_output_bytes` is also
mismatched with the config name/README claim of bounded captured output.

Recommendation: enforce the limit while running (RLIMIT_FSIZE plus a bounded
reader/process-group kill) and record truncation without waiting for unbounded
disk use.

### D7 (medium) Bounded log tail can drop failure tracebacks/summaries

Only `max_log_tail_chars` (8000) of stdout/stderr merged log is persisted; the
full log is deleted with scratch. Because unittest emits stdout and stderr
interleaved/buffered, large stdout JSON dumps after test traces can push the
actual failure summary/traceback out of the tail. `evaluation-tests` output was
36,862 bytes, but its persisted 8000-char tail contains only trailing
`boot_pass` JSON and no unittest failure ("Ran 27 tests... FAILED") — see
`evidence/opt-in/evaluation-tests.json` vs
`evidence/diagnostics/evaluation-tests.full.log`. Compatibility output was
88,995 bytes and its persisted tail begins mid-traceback and only ends with
`FAILED (failures=2, errors=2)`; the test identities are lost. This weakens
failure reproducibility despite hashes/integrity being recorded.

Recommendation: preserve a bounded but diagnostic selection (e.g. first/last
lines plus all `FAIL:`/`ERROR:`/`Traceback`/assertion context), or split
stdout/stderr and compute excerpt over the failure summary before deleting
scratch.

### D8 (medium) Pre-existing scratch roots are deleted/chmodded despite "if_created" field

`run_orchestration`/`run_self_test` call `os.chmod(scratch_root, 0o700)`
unconditionally (`orchestrate.py:793-796`, `:927-930`) and
`_cleanup_run_dir` removes the scratch root whenever it is empty, even if it
existed before (`orchestrate.py:734-756`). Fixture checks
(`evidence/diagnostics/fixtures/scratch-existing-empty.json`,
`scratch-existing-nonempty.json`, `checks.json`):
- pre-existing empty root mode 0755: `scratch_root_existed_before=true`,
  `scratch_root_removed_if_created=true`, directory is gone afterward;
- pre-existing non-empty root mode 0755 with sentinel: sentinel intact, mode
  changed to 0700, `scratch_root_removed_if_created=false`.
The field name/semantic claim is misleading and mutates caller-owned host paths.

Recommendation: track created-vs-existing explicitly, only chmod/rmdir what the
engine created (or verify ownership and record mode change), and adjust the
reported field name/meaning.

### D9 (low/medium) Prerequisite declarations do not match suite commands

Potentially missing required prerequisites (commands exist on this host, so
this did not cause the observed failures, but a host without them would run and
fail instead of `blocked`):
- `verification-memory` declares bash/python3/blood/readelf/ldd, but
  `verification/memory/run.sh` calls `objdump` (stack probe), `file`, `sha256sum`,
  `grep`, etc. `objdump`/`file` are not declared (compare `memory-model`, which
  declares `tool:file`, `readelf`, `ldd`, `strings`, `sha256sum`).
- `elf-model` declares bash/python3/blood/file/readelf/ldd/strings, but
  `components/elf/test.sh` also relies on `timeout` (`tool:timeout` is declared
  by `boot-milestone` but not here).
- `boot-milestone` declares bash/blood/timeout/readelf/strings but also uses
  `sha256sum`, `cmp`, `cp`, `chmod` without declaring `tool:sha256sum` etc.
- `evaluation-tests` declares only python3 required with optional bwrap/qemu;
  its tests fail if QEMU is absent, while suite semantics skip on missing
  optional prerequisite (this may be intentional, but it means the suite is
  skipped rather than exercising non-QEMU parts on hosts without QEMU).

Also `resolve_prerequisite` is called before the suite `try` block
(`orchestrate.py:537-552`, try at `:638`); an unsupported/escaping prerequisite
raises `OrchestrationError` out of `run_orchestration`, aborting the whole run
without writing `--out` summary (only main stderr exit 2). `load_config` does
not validate prerequisite syntax (unlike `validate.py`).

### D10 (low) Isolated copies lack `.git`, so recorded provenance HEAD is blank

`verification/compatibility/run.sh`, `verification/memory/run.sh`,
`verification/sessions/run_recheck.sh` record
`# git HEAD $(git rev-parse HEAD)`. Copies contain only selected subdirectories,
so git prints `fatal: not a git repository` and logs a blank HEAD in scratch
evidence (observed in `evidence/diagnostics/verification-memory-precreated.full.log`;
not fatal, but evidence provenance inside scratch is incomplete). Either copy a
pinned revision identifier via env/config or avoid shelling to git in isolated
copies.

### D11 (low) Recorded evidence is static and can go stale; coverage scope is partial

`coordination/tests/test_orchestration.py` checks the static contents of
`coordination/evidence/orchestration/*.json` but does not compare source/config
hashes or rerun; `orchestration.json` has no source revision pin for the live
suites. The recorded stable evidence predates the 14:32 local v2 emitter edit,
and the current tree's `boot-milestone` fails. Also current tree has
`verification/elf/` and `verification/memory/recheck/` (added/changed by other
lanes during this window) not represented in `orchestration.json` suite list;
`verification/boot` and `verification/inventory` also have no explicit
orchestration suite (inventory is covered by `inventory-tests` only). Treat as
a coverage observation, not a claim that every lane must be orchestrated.

## Isolation, cleanup, and shared-cache observations

- Evidence repo snapshots: `evidence/isolation/repo-before.sha256` /
  `repo-after.sha256` and `repo-diff-summary.json` (full snapshot files at
  09:04:39Z and 09:12:21Z). Outside `verification/orchestration/`, the 21
  changed files are in concurrently active lanes (`boot/kernel`,
  `toolchain/boot_emit`, `components/memory`, `compatibility`, plus new
  `verification/elf`/inventory recheck evidence). Every orchestrated result
  reported its own preserved paths unchanged; no source lane was edited by this
  work.
- Scratch cleanup: all 8 opt-in runs and both default stable runs removed
  `run-*`/`self-test-*` roots; default `bloodos-coordination-orch` was absent
  before/after; our task scratch root was removed at the end; no
  `__pycache__`/`.pyc` exists under `verification/orchestration/`.
- Shared toolchain: key hashes (`env.sh`, `v0.0.23/blood`, `blood-dev`,
  `blood-patched`) are unchanged (`evidence/isolation/shared-toolchain-key.diff`
  empty). Shared metadata changed in the window
  (`shared-toolchain.meta.diff`, `shared-toolchain-dirs.diff`: e.g.
  `boot-v2-cache`, `compiler-cache`, `cache/v1/ws/...` memory test runs,
  `std-store-guest` temp sysroot) consistent with other active lanes; full
  before/after path-metadata snapshots were removed to keep evidence bounded
  (diff retained). To check our own process tree, `strace -f -e trace=%file`
  over `sessions-model` (6,103 lines) and `memory-model`+`recovery-model`+
  `elf-model` (26,429 lines) found **zero** write-intent opens under
  `~/.cache/tmp/opencode/bloodos-toolchain`
  (`evidence/isolation/strace-shared-writes.txt`,
  `strace-rest-shared-writes.txt`). Caveat: another lane may write the shared
  cache concurrently; snapshot diffs cannot attribute every shared change.
- Timeout/process-group check: fixture `child-timeout` spawns a child with a
  unique argv marker and times out the parent at 0.3s; result failure
  `step_timeout:spawn-child`, duration 307ms, no child process remains
  (`evidence/diagnostics/fixtures/child-timeout.json`, `checks.json`).
- Current vs legacy artifact snapshot (`evidence/isolation/repo-before*`):
  `boot/out/SHA256SUMS` and `boot/out/legacy-v1/SHA256SUMS` are identical
  (`2560…74db`); both `boot/out` and `legacy-v1` images/payloads are identical
  (`7d0b…453c`, `56c9…18ea`) while current `toolchain/boot_emit/main.blood`
  (v2) and `boot/kernel/main.blood` changed after that snapshot and the
  recorded coordination summary timestamp.

## Reproduce

```sh
# Stable default subset (default scratch root, removed afterward)
python3 -B coordination/scripts/orchestrate.py run \
  --out verification/orchestration/evidence/stable/stable-subset.json \
  --log verification/orchestration/evidence/stable/stable-subset.log

# Self-test and boot pin verification
python3 -B coordination/scripts/orchestrate.py self-test \
  --scratch-root "$HOME/.cache/tmp/opencode/orch-verify-20261226/self-test-scratch" \
  --out verification/orchestration/evidence/self-test/fault-injection.json \
  --log verification/orchestration/evidence/self-test/fault-injection.log
python3 -B coordination/scripts/orchestrate.py verify-boot --json

# Each opt-in suite in its own private scratch root
for id in evaluation-tests compatibility-tests verification-sessions-recheck \
  verification-recovery boot-milestone verification-memory inventory-tests \
  verification-compatibility; do
  python3 -B coordination/scripts/orchestrate.py run --suite "$id" \
    --scratch-root "$HOME/.cache/tmp/opencode/orch-verify-20261226/scratch-$id" \
    --out "verification/orchestration/evidence/opt-in/$id.json" \
    --log "verification/orchestration/evidence/opt-in/$id.log"
done

# Engine boundary fixtures (budget overrun, output cap, boot extra scope,
# pre-existing scratch, child timeout); removes its own scratch root.
python3 -B verification/orchestration/reproduce_fixture_checks.py
```

The strace isolation checks were run as `strace -f -qq -e trace=%file -o
<task-scratch>/trace python3 -B coordination/scripts/orchestrate.py run
[--suite ...]` followed by scanning trace lines containing the shared toolchain
path and `O_WRONLY|O_RDWR|O_CREAT|O_TRUNC|O_APPEND`; summary files are in
`evidence/isolation/strace-*-shared-writes.txt`. Full before/after shared
toolchain metadata snapshots can be regenerated with `find
"$HOME/.cache/tmp/opencode/bloodos-toolchain" -xdev -printf '%y %T@ %s %p\n' |
sort` and diffed against `evidence/isolation/shared-toolchain.meta.diff`.

## Evidence index

- `evidence/list.json`, `evidence/list.txt`, `evidence/static-config-checks.json`
- `evidence/verify-boot.json`, `evidence/verify-boot.txt`
- `evidence/stable/stable-subset.json`, `.log`, `.stdout.log`, `exit-code.txt`
- `evidence/self-test/fault-injection.json`, `.log`, `.stdout.log`, `exit-code.txt`
- `evidence/opt-in/runs.tsv` and per-suite `*.json`, `*.log`, `*.stdout.log`
- `evidence/diagnostics/`: full manual failure logs (`evaluation-tests.full.log`,
  `compatibility-tests.full.log`, `verification-memory-precreated.full.log`,
  `evaluation-tests-with-boot.full.log`, `evaluation-tests-full-inputs.full.log`)
- `evidence/diagnostics/fixtures/`: `checks.json`, `checks.stdout.log`,
  budget/output/boot/scratch/timeout JSON+logs
- `evidence/isolation/`: before/after snapshots + `repo-diff-summary.json`,
  shared toolchain diffs, strace summaries, opencode temp listing diff
- `evidence/coordination-validate.log`, `evidence/coordination-tests.log`:
  `python3 -B coordination/scripts/validate.py` -> `coordination validation OK`;
  `python3 -B -m unittest discover -s coordination/tests -v` -> 32 tests OK
- `reproduce_fixture_checks.py`: reproduces boundary fixture checks
