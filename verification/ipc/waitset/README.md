# verification/ipc/waitset — independent warm-only waitset verification package

Self-contained public verification package for the corrected isolated waitset
candidate over the published `components/scheduler/scheduler.blood` and
`components/ipc/ipc.blood` sources only. The independently reproduced version
(`repro2`) is published here; the earlier frozen-ready candidate is preserved
for provenance only and is superseded.

## Status and evidence boundary

- **Independent warm-only gated reproduction: PASS** (`evidence/gated/repro2/`).
  Evidence was produced through the mandatory serialized heavy-job slot by the
  independent `team-waitset-reproduction` lane; this publication pass performed
  no compiler build, scope, or QEMU run.
- The five evidence classes are distinct and must not be conflated:
  1. **Static/type check:** `blood check` -> `ok: check`.
  2. **Scoped lint:** `blood lint` -> `ok: 0 lint findings` with
     `blood-lint.json` allowing only `large_copy_struct` and `unwired_export`
     (the same allowances used by the published scheduler/IPC library lanes).
     `silent_catch`, `unused_fails`, and `unused_local` are not allowed and
     were fixed at source.
  3. **13 VM tests:** `blood test --list` lists exactly the 13 expected
     identities; `blood test --engine vm` reports
     `ok listed=0 picked=13 executed=13 passed=13 failed=0 skipped=0 refused=0`.
     VM tests are separate from the standalone demo.
  4. **Standalone direct-x64 demo:** `waitset.demo.main` was built with stripped
     `PATH` and `BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64
     BLOOD_DEV_STANDALONE=1`; the resulting statically linked ELF64 executable
     has no dynamic section and no writable `LOAD` segment, exits `0`, and has
     SHA-256 `b58162740c32efd4d8aba4c86b354129368467ceb0167551177c408a4e3ce030`.
  5. **Host-only model evidence:** lightweight models, source-linked traces,
     oracle, regressions, negative controls, clean-copy portability, and the
     preserved earliest-failure ledger run on the host only.

## Exact corrected identity

| Artifact | SHA-256 |
|---|---|
| `waitset.blood` | `539ee67eb5edbbf1a67b6d1d2bb8dad416a105cd821f193ddf6199556d6cb340` |
| `waitset_tests.blood` | `c70205f1548273ba31d727320cd83a7e4c7f4f4cce7dec63a97deb913856a65b` |
| `demo.blood` | `5dd532df1f1b5f3429efaf30e96a6ce2d6922b87b5f232b8225c8889405a32fa` |
| `package.blood` | `d68b04c56e109cb9af4ba676e10167b467fb00f11cd21cec8287ae0cac38ef49` |
| `blood-lint.json` | `03cca215e8ce26c60ee33d4105cbe6fb9f88e47dacc3d64033a74702eafc073f` |
| clean stage manifest (`MANIFEST.sha256`) | `6c9d8ceac7309f80bbc8e9ee773ce10ef8cc4041813348594c2e295dfc18c696` |

Read-only published inputs are pinned in `pins.json`:
`components/scheduler/scheduler.blood` `4b8a60e0…`,
`components/ipc/ipc.blood` `a36f1a1c…`, and
`boot/task-guest-v1/tools/blood_model.py` `5694aa08…`.
The superseded frozen-ready source identities (`waitset.blood` `bde68b0e…`,
`waitset_tests.blood` `d9d0d507…`, `demo.blood` `79af4b0d…`) are preserved
byte-for-byte under `evidence/pre_correction/` and are not attributed the
`repro2` result.

The clean stage contains exactly `waitset.blood`, `waitset_tests.blood`,
`demo.blood`, `package.blood`, `blood-lint.json`, byte-identical
`scheduler.blood`/`ipc.blood`, plus `MANIFEST.sha256` and `stage.json`. Guest
shims are not dependencies and are not staged.

## First-failure ledger (preserved, stop-at-first-failure)

| Run | First failing step | Classification | Correction |
|---|---|---|---|
| runtime run1 | `blood check` | 8 definitions `type_mismatch`: direct `try` on 2/3-failure calls at 14 call sites | Explicit `try { ...? } catch` with exact variants and `_ => ?`; static regression and negative control |
| runtime run2 | `blood lint` | 38 findings: shared `unwired_export`/`large_copy_struct`, 15 `silent_catch`, 1 `unused_fails`, 2 `unused_local` | Scoped `blood-lint.json` (only two shared allowances); drop unraised `SchedulerError` from `Waitset.resolve`; `_actor_b`; exhaustive explicit catches |
| runtime run3 | `blood check` | `demo.main` propagated multi-failure `run()?` without a `fails` row | Explicit handling |
| runtime run4 | `blood build --dev` | Standalone x64 rejects `main` with `fails` row; requires `main()` or `main() -> u8` | Exhaustive catch of all failure variants in `main` returning `1u8` |
| runtime run5 | `blood build --dev` | Standalone backend requires `blood$std.Eq_for_u64…` provider from derived `TaskId ==` | Field-wise `same_task` helper in demo |
| runtime run6 | — | PASS on corrected source | Preserved as runtime reference |
| repro1 | `test-list-criteria` | Lane-local `check_gated.py` compared sorted `blood test --list` output to declaration order; Blood output itself was exact 13/13 | Fixed checker to exact identity-set plus uniqueness comparison; added `tests/test_ready.py::test_checker_order_regression_sorted_output_and_identity_sets`; no product or safeguard change |
| repro2 | — | PASS (independent reproduction) | Published evidence |

## Files

- `waitset.blood`, `waitset_tests.blood`, `demo.blood`, `package.blood`,
  `blood-lint.json` — independently reproduced candidate sources/config.
- `scripts/` — shell-native `check_pins.sh`, `check_stage.sh`, and fail-closed
  gated runner `run_gated.sh`. The former host-static Python model/trace/oracle/
  regression/fixer tools, unit tests (`tests/`), and gated criteria Python
  checker were retired on 2026-12-27; their historical outputs remain under
  `evidence/` (reduced coverage documented below).
- `stage/`, `pins.json` — generated clean stage and pins.
- `evidence/` — sanitized bound evidence, preserved pre-correction snapshot,
  runtime run1–run6 failures, repro1/repro2 gated logs, and lightweight outputs;
  see `evidence/README.md`.
- `INVARIANTS.md`, `STATUS.md`, `HANDOFF.md` — derived invariants, status, and
  deferred handoff.

## Reproduce lightweight checks (shell-only, no compiler)

From the checkout root:

```sh
./verification/ipc/waitset/scripts/check_pins.sh
./verification/ipc/waitset/scripts/check_stage.sh
```

These shell checks verify lane/read-only pins (historical Python inputs absent
after external retirement are warned and counted), clean stage entries and
bytes against lane/published Blood sources, manifest/stage metadata, and the
exact 13 test identities. The retired Python `verify_ready.py` runner previously
also ran source-linked traces, oracle, regressions, negative controls, gated
evidence binding, privacy scan, unit tests, and clean-copy portability; those
steps are no longer active here and historical `evidence/` outputs are retained
unchanged (reduced coverage).

## Deferred gated rerun (only in an authorized serialized heavy slot)

No new heavy run was performed for this publication. The owning fail-closed
shell runner remains available for a future authorized rerun inside the
mandatory serialized heavy-job scope obtained through the coordination-owned
gate (never nested):

```sh
verification/ipc/waitset/scripts/run_gated.sh <run-id>
```

`run_gated.sh` invokes no Python; its stage audit and gated criteria checks are
shell-native reduced-coverage replacements for the retired Python checks.

## Non-claims

Warm-only host Blood VM/native tests and standalone direct-x64 demo evidence
only. Not QEMU/guest, booted OS, kernel enforcement, real concurrency/locking,
hardware, security, performance, compatibility, cold-build, or release
evidence. Scheduler `CounterOverflow` remains terminal and unreachable through
finite public APIs; the synthetic `next_order` restore in regressions is a
non-public fixture only, and gates never reset private scheduler state.
