# Independent recheck of orchestration v1.1.0 against prior findings

Date: 2026-12-26. Scope: independent verification of the v1.1.0 fixes in
`coordination/scripts/orchestrate.py` (`ORCHESTRATOR_VERSION=1.1.0`) and
`coordination/orchestration.json` (`config_version=2`) against findings D1-D11
in the preserved prior report [`REPORT.md`](REPORT.md).

Method: before running anything, the complete repository tree was copied to an
immutable task-local snapshot at
`~/.cache/tmp/opencode/orch-recheck-20261226/snapshot` (1,214 files; 171 MB)
and its full SHA-256 manifest recorded. All recheck runs invoked the snapshot's
own `coordination/scripts/orchestrate.py` with `--root <snapshot>`; no live
concurrent lane input was used as test input. The snapshot manifest before and
after all runs is identical
(`recheck-evidence/snapshot-files.sha256` ==
`recheck-evidence/snapshot-files-after.sha256`, empty
`snapshot-immutability.diff`). Snapshot orchestrator SHA-256:
`8eaa0a8ef6c38690da8269d3e4413c44d5a8c2f985c8068a3c0b326553c084b2`;
snapshot config SHA-256:
`6391288e7dbb8bf305a0326cf4eb8c0aceff38899c37aa54bf46cd6334d37747`.

Prior evidence was preserved: all 94 pre-existing files under
`verification/orchestration/` (including `REPORT.md`, the original
`evidence/` tree, and `reproduce_fixture_checks.py`) are hash-identical before
and after this recheck (`recheck-evidence/prior-evidence-unchanged.txt`;
`prior-evidence-before.sha256`). All new outputs are under
`verification/orchestration/recheck-evidence/`; `RECHECK.md` and the new
reproducer `reproduce_recheck_fixtures.py` were added. No files in
`coordination/` were modified; no commits, system changes, or delegation.

## Verdict

The v1.1.0 engine and config **do fix the prior engine/config findings D1-D8
and D10**, and fix D2/D3/D4 in the configuration and harness scripts. Two
residuals remain:

- **D9 residual (low):** `verification-memory` still does not declare
  `tool:strings`, although its baseline `components/memory/test.sh` invokes
  `strings -a` (the prior missing `objdump`/`file`/`sha256sum`/`grep` and
  other previously named tools are now declared). Failing closed on this
  missing prerequisite would be better than discovering it at run time.
- **D11 residual (medium for evidence truth, not engine correctness):** the
  recorded `coordination/evidence/orchestration/opt-in-diagnostics.json`
  snapshot is already stale relative to the settled inputs. Its `elf-model`
  failure, and its `inventory-tests`/`verification-compatibility`
  `source_tree_modified` failures, do **not** reproduce on the immutable
  snapshot (see below). Freshness hashes now cover config/orchestrator only;
  they do not cover source inputs, so the recorded coordination evidence can
  remain "fresh" while its measured outcomes drift. Coordination was not
  changed by this recheck.

On the immutable snapshot: default stable subset **pass 4/4** (reduced scope
noted below); self-test **pass 21/21** checks; every fixture check passes; all
opt-in suites pass **except** `evaluation-tests` and
`boot-milestone-current`, which fail on the same current `boot/kernel`
`std.PhysRegion` vs pinned Blood v0.0.23 source/compiler mismatch (outside
orchestration ownership), while `boot-artifacts` historical pins pass.

## Reduced default scope (explicit note)

v1.1.0 intentionally reduced the default run from the prior five suites to
**four**: `sessions-model`, `recovery-model`, `memory-model`, `boot-artifacts`.
`elf-model` is now opt-in (`default_enabled=false`), as are all validation,
verification, and current-boot-rebuild suites. The snapshot default run
selected exactly those four (`recheck-evidence/stable/stable-subset.json`,
`summary: pass=4`), and `list.json` marks `elf-model` optional. The
`coordination/evidence/orchestration/README.md` and `coordination/README.md`
state this reduction and its rationale (separating current-source drift from
stable success). Current `elf-model` passes on the settled snapshot as an
opt-in suite, but it is deliberately not part of default success evidence.

## Elf-model failure reproduction and cause assignment

**Recorded failure:** `coordination/evidence/orchestration/opt-in-diagnostics.json`
(completed `2026-12-26T09:26:53Z`, total `173,103.51 ms`, approximate start
`09:23:59.9Z`) records `elf-model` as failure in `3,545.82 ms` with
`step_failed:component-test-sh:exit=1`; the excerpt shows VM tests passed
(`picked=10`) and `blood build --dev elf.demo.main` failed with
`native link failed ... could not start clang` under stripped PATH. Its
recorded input source hash is
`956dc3609ca1f2bddcbf420be872aa73bf7b106e7f1ad8992504ab6f3978bfd0`
(29,547,957 bytes).

**Reproduction attempt:** running the snapshot's
`orchestrate.py --root <snapshot> run --suite elf-model` against the settled
immutable snapshot **passes** (`recheck-evidence/elf-model/elf-model.json`):
source hash `5f4daa0e83d5c5d939df4cec040af2c3cc65c067f4f9831b0196e61a8587b819`
(29,550,176 bytes), VM/fixture tests `picked=10 ... passed=10`, standalone
direct-x64 stripped-PATH build succeeds, standalone binary checks pass, and
scratch is removed. The exact JSON diagnostic excerpt includes
`PASS standalone build` and `elf/test: all checks passed`. A manual isolated
run using a reconstructed old-style demo (current snapshot `components/elf`
with the placement demo block removed, preserving placement sources/tests)
also passes standalone (`recheck-evidence/elf-model/old-style-demo-repro.log`).

**Timeline evidence for cause:** the old recorded source differs from the
settled snapshot by 2,219 bytes. File mtimes in the snapshot/live tree show
the ELF lane was still editing after the recorded run began:
`components/elf/demo.blood` mtime `09:24:34Z` (about 30 s after the recorded
suite started), `placement_tests.blood` `09:25:16Z`, and
`components/elf/evidence/test-run.txt` `09:25:35Z`; the recorded suite's
source hash `956d…` is the earlier tree state, while the current hash is
`5f4d…`. The recorded multi-suite run ended at 09:26:53Z; `elf-model` was the first
suite, finishing before those source edits. The
recorded `source_integrity` only compares before/after within that suite, so
it cannot detect source edits made after the suite (and before the recorded
JSON was written).

**Cause assignment:** **neither an orchestration harness defect nor a copy
config omission.** The copy list (`components/elf`,
`compatibility/debs.lock.json`, `compatibility/primary/debs`) is complete for
the suite; both current and reconstructed old-style source pass in isolated
scratch with the same config, including stripped-PATH standalone build. The
recorded failure was a **moving-source / mid-edit snapshot artifact**: the
recorded opt-in run captured the ELF lane while it was being edited. It is not
reproducible on an immutable settled snapshot. The recorded coordination
evidence's characterization of an ongoing "elf-model residual" is stale for
the current settled source (see D11).

## Prior findings recheck

| Prior finding | v1.1.0 disposition | Independent recheck evidence |
|---|---|---|
| **D1** global/suite cumulative timeout allowed pass | **Closed** | `orchestrate.py:844-1129` uses one monotonic global deadline and per-suite/step remaining budget. Fixture `budget_overrun_fails_closed=true`: max_total `0.4s`, 0.25s+0.25s steps -> failure `step_timeout:step-b`, duration `406.9 ms`, rc 1, scratch removed (`recheck-evidence/fixtures/checks.json`, `budget-overrun.json`). Self-test check `cumulative-deadline-fails-closed` passes (`recheck-evidence/self-test/fault-injection.json`). |
| **D2** `evaluation-tests` copy missing boot/toolchain inputs | **Closed (config)**; residual is current source/compiler drift | Snapshot config copies/preserves `evaluation`, `boot`, `toolchain`; run fails only the one `blood_smoke_full_controls` test with `blood_check_kernel:rc=1` ("unbound_name std.PhysRegion" from current boot source), not missing paths; 26/27 tests pass. Evidence `recheck-evidence/opt-in/evaluation-tests.json` (`source_integrity` unchanged, scratch removed). |
| **D3** `verification-memory` failed on private HOME/mktemp and stale test count | **Closed** | Config adds `setup_dirs: ["{home}/.cache/tmp/opencode"]`; `verification/memory/run.sh` creates parent, uses private HOME/XDG/TMP, dynamic test counts, and `BLOODOS_TOOLCHAIN={suite_root}/no-toolchain`. Snapshot opt-in passes `7,672 ms`: baseline `picked=13...passed=13`, independent VM/native `27/27`, standalone stack probe, handoff checks; `git_head=a2c6...` printed; scratch removed. Strace of five suites including `verification-memory` found zero shared-toolchain write-intent opens (`recheck-evidence/isolation/strace-shared-writes.txt`, 56,362 trace lines). |
| **D4** historical boot scope vs current source drift | **Closed** | Config separates `boot-artifacts` (scope `historical_pinned_artifacts_only_not_current_source_rebuild`, archives `legacy-v1`) from opt-in `boot-milestone-current` (scope `current_source_rebuild_not_historical_artifact_proof`). Snapshot `verify-boot` passes with both top-level and legacy-v1 entries; `boot-artifacts` passes; `boot-milestone-current` fails honestly with unbound `std.PhysRegion`, not counted success. Evidence `recheck-evidence/verify-boot.json`, `opt-in/boot-milestone-current.json`. |
| **D5** boot verifier ignored unlisted files/dirs, archives, manifest path escape | **Closed** | `verify_boot_artifacts` walks `out_dir` recursively, checks expected entries/symlinks, validates archives, and `load_config` requires safe manifest basenames. Fixture `boot_scope_fail_closed=true`: extra file and extra dir -> `unexpected_boot_entry:*`, symlink -> `symlink_boot_entry:symlink.elf`, legacy-v1 tamper -> `legacy-v1:artifact_pin_mismatch:*`, manifest `../escape` -> config rc 2 (`recheck-evidence/fixtures/checks.json`, `boot-*.json`). |
| **D6** output cap checked only after exit; unbounded log | **Closed** | `_run_step` uses pipes/pump threads, `_OutputCapture` bounded buffers, kills process group on limit. Fixture slow writer with `max_output_bytes=20000` killed at `55.7 ms` (exit `-9`) after `20,480` total bytes, `captured_bytes=20,000`, `log_bytes=20,040`, failure `step_output_limit_exceeded:slow-big-writer`; self-test `live-output-limit-fails-closed` passes. Evidence `recheck-evidence/fixtures/checks.json`, self-test JSON. |
| **D7** bounded log tail dropped failure tracebacks | **Closed** | `_diagnostic_excerpt` retains head/tail and FAIL/ERROR/Traceback/Assertion lines. Fixture with 30 KB stdout and stderr traceback yields 1,964-char excerpt containing `FAIL: diagnostic-marker`, `Traceback`, `AssertionError: boom`; evaluated failing `evaluation-tests` excerpt retains the actual unittest failure/traceback (`recheck-evidence/fixtures/checks.json`, `opt-in/evaluation-tests.json`). |
| **D8** pre-existing scratch root deleted/chmodded | **Closed** | Ownership fields and behavior fix: pre-existing empty 0755 root remains empty 0755; pre-existing non-empty root/sentinel remains 0755; created root removed (`scratch_root_created_by_run=true`, `scratch_root_removed_by_run=true`); self-test `preexisting-scratch-preserved` passes. Evidence `recheck-evidence/fixtures/checks.json`, `scratch-*.json`, self-test JSON. |
| **D9** prerequisite declarations/metadata gaps | **Mostly closed; one residual (low)** | Config now declares previously missing tools: `objdump`/`file`/`sha256sum`/`grep` (verification-memory), `timeout`/`grep` (elf-model), `sha256sum`/`cmp`/`cp`/`chmod`/`grep` (boot-milestone-current), required QEMU (evaluation-tests); `load_config` validates prereqs and `_execute_suite` catches prerequisite errors as blocked; `setup_dirs` escape fails closed; fixture invalid-prereq config rc 2 and setup-dir escape fail. **Residual:** `verification-memory` still omits `tool:strings`, used by baseline `components/memory/test.sh` (`strings -a ...`); also only core utilities not individually declared in some suites (e.g., `wc/sort/tail/cp/rm/mkdir/chmod/mktemp` in verification-compatibility) — low-risk metadata completeness, no observed failure since tools exist. |
| **D10** isolated copies recorded blank git HEAD | **Closed** | `orchestrate.py` captures `git_head`, sets `GIT_DIR` for suites when root has `.git`, and config passes `GIT_DIR="{git_dir}"`; scripts handle isolated-copy fallback. Fixture `git_head_propagated=true` (step output and summary `input_freshness.git_head` equal `a2c6bd6c...`); snapshot `verification-memory` output prints `git_head=a2c6bd6c...` without git fatal. Evidence `recheck-evidence/fixtures/checks.json`, `opt-in/verification-memory.json`. |
| **D11** recorded evidence can go stale; partial coverage | **Partially closed; residual stale recorded opt-in evidence** | Summaries now record `input_freshness` config/orchestrator/git_head and per-suite source before/after hashes; snapshot coordination tests include freshness checks and pass 37/37; validator passes. **Residual:** `coordination/evidence/orchestration/opt-in-diagnostics.json` is stale versus settled inputs: recorded `elf-model` failure (`956d…` source) now passes (`5f4d…` source); recorded `inventory-tests` and `verification-compatibility` `source_tree_modified` failures now pass unchanged on the frozen snapshot (`recorded-vs-snapshot.json`). Freshness tests only check config/orchestrator hashes, not suite source-input hashes. Coverage remains partial: no suite for `verification/elf/` (and verification/boot, verification/inventory as separate suites), 13 configured suites total. |

## Snapshot run matrix (all against frozen snapshot)

- Stable default: pass **4/4**: `sessions-model`, `recovery-model`,
  `memory-model`, `boot-artifacts`; `scratch_root_created_by_run=true`,
  `run_dir_removed=true`, root removed; `source_tree_preserved=true`.
  Evidence `recheck-evidence/stable/stable-subset.json`/`.log`.
- Self-test: pass **21/21** assertions, overall pass; includes
  `cumulative-deadline-fails-closed`, `live-output-limit-fails-closed`,
  `bounded-diagnostics-preserve-failure-summary`,
  `preexisting-scratch-preserved`, `boot-unlisted-entry-fail-closed`,
  `boot-legacy-archive-tamper-fail-closed`,
  `boot-historical-scope-separated-from-current-rebuild`. Evidence
  `recheck-evidence/self-test/fault-injection.json`.
- `verify-boot`: pass, historical scope with `legacy-v1` archive verified;
  evidence `recheck-evidence/verify-boot.json`.
- Opt-in:
  - pass: `elf-model`, `compatibility-tests`, `verification-memory`,
    `verification-sessions-recheck`, `verification-recovery`,
    `inventory-tests`, `verification-compatibility` (all
    `source_integrity.unchanged=true`, scratch removed; evidence
    `recheck-evidence/opt-in/*.json` and `elf-model/elf-model.json`).
  - failure (current source/compiler residual, not orchestration failure):
    `evaluation-tests` (1 blood-smoke test: current `boot/kernel` check fails
    with unbound `std.PhysRegion`), `boot-milestone-current` (same unbound
    `std.PhysRegion` in `boot/kernel`); both source-integrity unchanged.
    Evidence respective JSONs/`.log`.
- Fixture checks: all 10 assertions pass (`recheck-evidence/fixtures/checks.json`).
- Snapshot coordination validation: `coordination validation OK`; snapshot
  coordination tests 37 tests OK (`recheck-evidence/snapshot-coordination-*.log`).
- Isolation: snapshot files hash-identical before/after; prior evidence 94
  files unchanged; trace of five suites (sessions, recovery, memory, elf,
  verification-memory) has **0** write-intent opens under the shared
  toolchain (`recheck-evidence/isolation/strace-shared-writes.txt`); all
  suite scratch roots absent after runs; task scratch cleaned at end; no
  `__pycache__`/`.pyc` under `verification/orchestration/`.

## Reproduction

```sh
# Frozen snapshot was created with cp -a of the repository tree; verify it
# before/after with full-file sha256 manifests (see recheck-evidence/).
SNAP=~/.cache/tmp/opencode/orch-recheck-20261226/snapshot
ORCH="$SNAP/coordination/scripts/orchestrate.py"

python3 -B "$ORCH" --root "$SNAP" list --json
python3 -B "$ORCH" --root "$SNAP" verify-boot --json
python3 -B "$ORCH" --root "$SNAP" run \
  --scratch-root ~/.cache/tmp/opencode/orch-recheck-20261226/scratch-stable \
  --out verification/orchestration/recheck-evidence/stable/stable-subset.json \
  --log verification/orchestration/recheck-evidence/stable/stable-subset.log
python3 -B "$ORCH" --root "$SNAP" self-test \
  --scratch-root ~/.cache/tmp/opencode/orch-recheck-20261226/scratch-self-test \
  --out verification/orchestration/recheck-evidence/self-test/fault-injection.json \
  --log verification/orchestration/recheck-evidence/self-test/fault-injection.log
python3 -B "$ORCH" --root "$SNAP" run --suite elf-model \
  --scratch-root ~/.cache/tmp/opencode/orch-recheck-20261226/scratch-elf-model \
  --out verification/orchestration/recheck-evidence/elf-model/elf-model.json \
  --log verification/orchestration/recheck-evidence/elf-model/elf-model.log

python3 -B verification/orchestration/reproduce_recheck_fixtures.py \
  --orchestrator "$ORCH" --git-source "$SNAP/.git" \
  --out-dir verification/orchestration/recheck-evidence/fixtures
```

## Evidence index (new files)

- `recheck-evidence/config-summary.json` — snapshot versions, defaults, scopes,
  copy/prerequisite facts
- `recheck-evidence/summary.json` — concise outcome summary
- `recheck-evidence/snapshot-files.sha256`,
  `snapshot-files-after.sha256`, `snapshot-immutability.diff`,
  `snapshot-meta.txt`, `snapshot-created-utc.txt` — immutable snapshot record
- `recheck-evidence/prior-evidence-before.sha256`,
  `prior-evidence-unchanged.txt`, `prior-top-level-sha256.txt` — prior evidence
  preservation proof
- `recheck-evidence/stable/`, `self-test/`, `verify-boot.json`, `list.json`
- `recheck-evidence/elf-model/` — settled pass + reconstructed old-style demo
  diagnostic
- `recheck-evidence/opt-in/` — all eight other opt-in runs (`runs.tsv`, JSON,
  logs, stdout logs)
- `recheck-evidence/fixtures/` — fixture JSON/logs and `checks.json`
- `recheck-evidence/isolation/strace-elf-memory.json/.log`,
  `strace-shared-writes.txt` — shared-cache no-write trace
- `recheck-evidence/recorded-vs-snapshot.json` — differences between recorded
  coordination opt-in snapshot and frozen outcomes
- `recheck-evidence/snapshot-coordination-validate.log`,
  `snapshot-coordination-tests.log` (frozen snapshot checks)
- `recheck-evidence/live-coordination-validate.log`,
  `live-coordination-tests.log` (live repo post-recheck checks: validator OK,
  37 tests OK)
- `reproduce_recheck_fixtures.py` — reproducible v1.1.0 boundary fixture runner
