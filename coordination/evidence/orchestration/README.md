# Coordination orchestration evidence and host-tooling cleanup

This directory stores durable, bounded, machine-readable snapshots from
`coordination/scripts/orchestrate.py` (`orchestrator_version=1.1.0`,
`config_version=2`). All build/test work runs on private scratch copies outside
the repository, never in place.

## Reproduce

```sh
# Stable component subset (default suites; private scratch/caches, bounded time/output)
python3 -B coordination/scripts/orchestrate.py run \
  --out coordination/evidence/orchestration/stable-subset.json \
  --log coordination/evidence/orchestration/stable-subset.log

# Fault-injected status/deadline/output/diagnostic/isolation/ownership/boot self-test
python3 -B coordination/scripts/orchestrate.py self-test \
  --out coordination/evidence/orchestration/fault-injection.json \
  --log coordination/evidence/orchestration/fault-injection.log

# Fail-closed pinned historical boot artifact check only (includes legacy-v1 archive)
python3 -B coordination/scripts/orchestrate.py verify-boot --json

# Opt-in suites (examples; each runs in its own private scratch copy)
python3 -B coordination/scripts/orchestrate.py run --suite elf-model --out /tmp/elf.json
python3 -B coordination/scripts/orchestrate.py run --suite compatibility-tests --out /tmp/compat.json
python3 -B coordination/scripts/orchestrate.py run --all --out /tmp/all.json
```

The default stable subset is `sessions-model`, `recovery-model`,
`memory-model`, `boot-artifacts`. `elf-model` and validation/verification/boot-
rebuild suites are opt-in so current-source drift is diagnosed separately and
never counted as stable success.

## Evidence files

- `stable-subset.json` / `.log` — versioned machine-readable summary
  (`schema=1`, `type=orchestration_summary`, `orchestrator_version=1.1.0`,
  `config_version=2`) with per-suite status (`pass|failure|blocked|skipped`),
  scope, prerequisites, step argv/exit/timeout/output-limit/duration/log hash and
  diagnostic excerpt, source/input before/after hashes, scratch ownership/cleanup
  fields, config/orchestrator SHA-256 and git HEAD freshness, and overall summary.
- `fault-injection.json` / `.log` — deterministic self-test evidence exercising
  pass/failure/blocked/skipped statuses, bounded timeout, cumulative deadline
  across steps, live output-limit kill + bounded log, bounded diagnostics that
  retain FAIL/Traceback/AssertionError, copy-only source isolation, preexisting
  scratch-root preservation, and boot artifact tamper/pin/manifest/extra/
  unlisted/legacy-archive/missing fail-closed checks plus historical-vs-current
  boot scope separation.
- `opt-in-diagnostics.json` / `.log` — captured opt-in snapshot separating
  passing validation suites from diagnosed residuals (see below). It is an
  intentionally failing snapshot where residuals remain; it is not a release or
  success claim.

The summaries record bounded tails/diagnostic excerpts and hashes rather than
copying large logs or live inventory counts. A run that detects any protected
source-tree mutation fails closed (`source_tree_preserved=false`).

## Historical boot artifacts vs current boot rebuild

- `boot-artifacts` verifies only the **independently verified historical pinned
  artifacts** in `boot/out` and its explicitly pinned `legacy-v1` archive. It
  checks exact manifest/file pins, manifest hash, and rejects extra/unlisted
  files/directories, symlinks, tampering, stale pins, or missing files. It does
  not claim the current `boot/`/`toolchain/` sources rebuild to these artifacts.
- `boot-milestone-current` is a separate opt-in current-source rebuild suite.
  It copies the current mutable `boot`/`toolchain` trees into scratch and runs
  `boot/test.sh`. On this snapshot it fails (`std.PhysRegion` is unbound in the
  pinned Blood v0.0.23 compiler), so it is never counted as historical artifact
  verification or release success. Current rebuild work is owned by the boot/
  toolchain lanes and must be evaluated separately from the historical pins.

## Opt-in diagnostics snapshot (2026-12-26T09:26:53Z, fail-closed)

`opt-in-diagnostics.json` records:

- **Pass (4)**: `compatibility-tests`, `verification-memory`,
  `verification-sessions-recheck`, `verification-recovery`.
- **Diagnosed failures/residuals (5)**:
  - `elf-model`: current `components/elf` standalone direct-x64 demo build
    invokes Clang/native link under stripped `PATH` (source/test drift owned by
    the ELF lane); VM/fixture tests pass but suite is not counted success.
  - `evaluation-tests`: full isolated copies now include `boot` and `toolchain`,
    but one blood-smoke test fails because current `boot/kernel` source is
    incompatible with the pinned Blood compiler (same current-source drift).
  - `boot-milestone-current`: fails with unbound `std.PhysRegion` on current
    boot/kernel versus pinned compiler; historical `boot-artifacts` still passes
    independently.
  - `verification-compatibility`: script step exits 0 but protected
    `compatibility`/`inventory` paths changed concurrently during the run, so
    source-integrity check fails closed and it is not counted success.
  - `inventory-tests`: test step exits 0 but protected `inventory` paths changed
    concurrently during the ~97s run, so source-integrity check fails closed and
    it is not counted success.

The verification-memory harness previously failed under a fresh HOME before
executing tests; its owning lane has since updated it and the orchestration
snapshot now passes it with a precreated private scratch parent. Compatibility
and memory harnesses remain owned by their separate lanes; orchestration only
runs them from isolated copies and reports failures honestly.

## Isolation, deadlines, output limits, and scratch ownership

- Each run creates a private `0700` run directory under
  `~/.cache/tmp/opencode/bloodos-coordination-orch` (override `--scratch-root`
  outside the repository). Existing scratch roots are never chmodded or deleted:
  the summary records `scratch_root_existed_before`,
  `scratch_root_created_by_run`, `scratch_root_chmod_applied`,
  `scratch_root_mode_before/after`, `scratch_root_preserved_existing`, and
  `scratch_root_removed_by_run`; only a root created by this run is removed.
- Every suite uses isolated `repo/`, `cache/`, `db/`, `pkgcache/`, `tmp/`, `home/`,
  and optional suite `setup_dirs` inside private scratch. Copies are complete for
  the suite's inputs (including `boot`/`toolchain` for evaluation tests and
  compatibility/debs + pinned debs for ELF fixtures) and must be covered by
  `preserve_paths`.
- One monotonic global deadline is set at run start; suites and each step
  receive the remaining time, cumulative multi-step overruns fail closed, and
  remaining suites are `blocked` when the global budget is exhausted.
- Output is captured live through pipes; crossing `max_output_bytes` kills the
  process group while running and records failure. Logs are bounded; failure
  excerpts preserve head/tail plus matching FAIL/ERROR/Traceback/Assertion lines
  rather than dropping them behind a large trailing dump.
- Source/evidence paths in `preserve_paths` are hashed before/after; any change
  marks the suite failure (`source_tree_modified`). Scratch suite directories
  and created roots are removed and verified absent in the summary.
- **Temporary host tooling:** orchestration uses only preinstalled Python
  stdlib, bash/coreutils, `file`/`readelf`/`ldd`/`strings`/`objdump`,
  `dpkg-deb`, `gpgv`, optional QEMU, and the preserved Blood compiler plus
  temporary Clang/LLD extraction as host-only build/test tools. Nothing is
  installed or redistributed; no package code is executed; no source lane is
  run in place. These dependencies remain tracked in
  [`../../temporary-dependencies.json`](../../temporary-dependencies.json)
  (TD-01, TD-02, TD-05, TD-06, TD-07, TD-11) for replacement/removal as Blood
  becomes self-hosted and native validation tooling replaces host helpers.
- Cleanup verification after evidence capture: confirm
  `~/.cache/tmp/opencode/bloodos-coordination-orch` is absent or has no
  orphaned `run-*`/`self-test-*` directories, no `__pycache__` exists under
  `coordination/`, and source paths remain unchanged.

## Scope and non-claims

Orchestrated suites validate existing pure Blood component prototypes and
static/validation suites on the host from isolated copies. They do not execute
Ubuntu packages, boot an OS image, establish kernel/loader/enforcement/durability
behavior, or make Ubuntu-equivalence, all-Blood release, agent-performance, or
security claims. Boot artifact validation only proves byte integrity/pin
freshness for checked-in historical artifacts; it does not turn the historical
QEMU milestone or failing current rebuild into a kernel or release result.
