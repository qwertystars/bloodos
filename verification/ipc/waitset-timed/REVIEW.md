# Integration review and failure classification

Scope: portable `verification/ipc/waitset-timed` publication candidate.
Reviewed inputs: completed review/ready lanes (read-only), published waitset
package at commit `905bbda` (`verification/ipc/waitset/`), and published
corrected scheduler/clock inputs at `verification/scheduler/deadline-queue`
(`383c135` runtime hardening; inputs fixed at `1478fe0`).

**Python retirement (2026-12-27):** the Python scripts and unit tests named
below (contract/identity/invariant/baseline/publication/negative-control/
timing-model/review/verify tooling) were removed from the active lane and
preserved in ignored local scratch; historical evidence under `evidence/` is
retained unchanged. Active shell replacements are `scripts/static_preflight.sh`,
`scripts/gate_contract.sh`, and the shell-only `scripts/run_gated.sh`; they
retain pins/stage/log-contract checks with reduced coverage. References to
removed `.py` tools below document historical provenance, not active commands.

## Reproduced baseline failures

Baseline is the review-corrected candidate pins/source integrated naively
against published `905bbda` waitset and the corrected scheduler. Evidence:
[`evidence/baseline_failures.json`](evidence/baseline_failures.json),
[`evidence/baseline_failures.txt`](evidence/baseline_failures.txt),
[`evidence/identities_baseline.json`](evidence/identities_baseline.json).

| Class | Observation | Cause | Correction |
|---|---|---|---|
| Stale pins/provenance | 34 baseline identity findings: review pins bind 10 internal work-lane paths, omit all published 905bbda paths and commit, and point stage/vendor sources at internal lanes | Provenance copied from pre-publication internal reproduction/runtime lanes instead of published `905bbda` and `deadline-queue` paths | Repin 13 actual published identities; record published waitset `905bbda` and scheduler `1478fe0` commits; stage dependency/vendor upstreams use published paths only |
| Typing failure 1: exhaustiveness | Published `905bbda` waitset `demo.main` exhaustive catch lists the old scheduler variants and omits `scheduler.SchedulerError.DeadlineOverflow` added by corrected scheduler `81b6c3ad` | Integrating published `905bbda` demo with corrected scheduler leaves catch non-exhaustive | Isolated timed demo lists all 43 failure variants (9 `WaitsetError` + 10 corrected `SchedulerError` + 24 `ipc.Failure`); contract checks exact coverage; negative control removes variant |
| Typing failure 2: API/clock mismatch | Timed adapter references `block_current_until`, `task_deadline`, `deadline`, `deadline_count`, `now_ns`, `schedule_deadline` and `clock.DeadlineId` absent from old `905bbda` stage scheduler `4b8a60e0` and its stage omits `clock.blood` | Naive integration against published `905bbda` stage uses pre-deadline scheduler instead of corrected scheduler/clock | Stage/pins bind corrected published `deadline-queue` `scheduler.blood` `81b6c3ad` + `clock.blood` `ea2a4678`; contract API audit passes |

Prior frozen/review typing classes (direct multi-failure `try`, unread/unused
fails, missing scoped lint config, standalone derived `TaskId`/`TaskState`
equality) remain covered by preserved review evidence and our negative controls.

## Verifications (lightweight only)

[`evidence/lightweight.txt`](evidence/lightweight.txt) and
[`evidence/ready.json`](evidence/ready.json): final lightweight verification
PASS (see `lightweight.txt` for exact check count), including publication
binding, mixed-run/drift controls, clean relocation, and privacy scan.

- Baseline identity expected-fail preserved; baseline failures reproduced and
  classified (`check_identities.py --target baseline`, `check_baseline.py`).
- Corrected pins/stage/identities/contract PASS; 13 published source pins, 8
  staged files, clean 10-entry stage, exact 8 unique native test identities and
  exact 13 published 905bbda test identities
  ([`evidence/test_identities.txt`](evidence/test_identities.txt)).
- Timer/token cancellation invariant audit 32/32 PASS
  ([`evidence/invariants.json`](evidence/invariants.json)); 9 cross-backend
  host-model traces (8 native-bound, 1 model-only)
  ([`evidence/traces_summary.json`](evidence/traces_summary.json)).
- 49 negative controls PASS (`evidence/negative_controls.txt`): the original
  15 missing/duplicate tests, stale dependency bytes, staged drift,
  multi-failure try, unused fails, missing lint config, missing catch variant,
  private state, generic deadline API injected, stage host/internal-lane
  leaks, stale identity pin, missing waitset commit, plus six accepted
  run2/manifest baselines and 28 gate/demo/native mutation/identity cases.
- 18 unit tests PASS; clean relocation to `verification/ipc/waitset-timed`
  PASS including published 13-test mixing fixture; full-package privacy scan
  PASS with nine exact historical exceptions; published
  905bbda/corrected scheduler inputs unchanged; no temp/pycache/binary clutter;
  13 mixed-run/drift publication negative controls rejected as expected.
- Publication-staging earliest failure (fixed-depth root lookup resolved nested
  candidate into checkout ignored scratch parent) preserved in
  `evidence/earliest_packaging_failure.txt`, classified as packaging cause,
  corrected with upward `PROJECT.md` root discovery and portable gated-runner
  containment, then lightweight checks rerun PASS.

## Post-publication binding reconciliation (2026-12-27)

- Reconciled the portable candidate with the strengthened gate verifier from
  independent binding review. `scripts/gate_contract.py` now pins demo binary
  identity (`e558d1e3…`, basename `waitset-deadlines-demo`), rejects
  `INTERP`/`DYNAMIC` headers and writable `LOAD` (wrapped/wide `readelf`),
  requires exact native test-list format with single query/summary, exact
  check/test-VM summaries, and exact 8-file `MANIFEST.sha256` check output
  including `blood-lint.json`.
- `scripts/run_gated.sh` invokes the strengthened contract for check, lint,
  test-list, test-vm, binary, and pkg-sha256, uses `readelf -lW` and
  `sha256sum -c MANIFEST.sha256`; future gated runs emit six `CONTRACT_PASS`
  lines. Historical imported run2 files (four-line `contract-check.log`,
  wrapped `readelf -l`, digest `pkg-sha256.txt`) are byte-identical; the
  sanitized `run.txt` files replace internal lane names with documented
  `<runtime-lane>`/`<ready-lane>` placeholders while preserving failure text,
  summaries, hashes, and manifest line. They are validated by
  `check_publication.py` with exact preserved-record checks, sanitized
  `run.txt` attribution, and strengthened
  check/lint/test-list/test-vm/binary validators.
- Stronger mutation tests added permanently (`scripts/negative_controls.py`
  and `tests/test_ready.py`): all seven original false-accept classes plus
  derived binary-header/LOAD/dynamic, test-list exactness, lint/check/VM drift,
  and package-manifest controls rejected/recorded. No Blood source, stage,
  pins, or historical failure bytes changed; no compiler/build/QEMU/scope ran.
- Corrected the frozen reproduction lane's 17/18 prose discrepancy from
  evidence: its `tests/test_ready.py` contains **18 test methods** and its
  `evidence/unit_tests.log` records `Ran 18 tests`; the superseded `17` prose
  is not repeated and the frozen lane was not modified. This package's own
  suite is also 18 tests, regenerated as `evidence/unit_tests.log`; lightweight
  mutation and clean-relocation runs PASS.

## Resume audit reconciliation (2026-12-27)

- Independently reproduced the audit's two semantic false accepts before
  patching: duplicate `scheduler.SchedulerError.DeadlineOverflow` catch arm in
  `demo.main` with mechanically consistent pins/stage was accepted
  (`ok=True`, no findings), and a binary SHA line with basename
  `evil-waitset-deadlines-demo` was accepted by `validate_binary`.
- Fixed `scripts/check_contract.py` to reject duplicate and unexpected demo
  catch variants; fixed `scripts/gate_contract.py` to require exact basename
  via `Path(name).name`; fixed `scripts/verify.py` relocation to copy the
  published 13-test `repro2/test-list.log` mixing fixture so the relocated
  negative control is not summary-only.
- Replaced the narrow candidate privacy check with full-package
  `timed_common.full_package_privacy_findings`: scratch/internal-lane tokens
  are forbidden everywhere except nine exact historical files (baseline
  fixture/README, owner-regenerated baseline failure outputs, preserved
  publication-staging failure record, preserved runtime-lane input
  verification). Host paths/usernames/keys/checkout paths remain forbidden even
  in exceptions; generated `negative_controls`/docs/scripting were sanitized.
- Corrected sanitized `run.txt` attribution and top-level README wording;
  documented dated superseded counts for preserved `input_verification.txt`
  (`23/23`) and `earliest_failures.txt` (`11/11`, `23/23`) versus current
  owner outputs (18 unit tests, 19 lightweight checks), and completed the
  evidence inventory in `evidence/README.md` without altering historical bytes.
- `CONTROL-MAPPING.md` maps all 73 original binding-review controls one-for-one
  to package controls/tests or documented repro-contract snapshots; permanent
  controls now 49/49 and unit tests 18/18; audit comparison and duplicate probe
  pass after patch, lightweight verification and relocation PASS.
