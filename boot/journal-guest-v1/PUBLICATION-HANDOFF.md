# Publication/integration handoff — boot/journal-guest-v1

This overlay is published in the tracked lane `boot/journal-guest-v1/`. It
depends only on tracked published inputs and files inside this lane; private
sibling lanes are not read at runtime.

**Retirement update (2026-12-27):** all active Python files in this lane were
removed under the all-Blood/no-Python mandate and preserved under ignored
scratch `.bloodos/work/python-retired/boot-journal-map/boot/journal-guest-v1/`.
No active command in this lane invokes Python. Descriptions below of former
Python checks/generators are historical record only; those active tools no
longer exist. Frozen fixtures, pins, staging metadata, and evidence were not
hand-rewritten; regeneration is blocked pending Blood owner generators.

## Reproduction and checks (shell-only, from checkout root)

```sh
./boot/journal-guest-v1/tools/self_check.sh
```

The self-check runs `bash -n` on the runner scripts, verifies staged Blood
sources are byte-identical to tracked sources/components, verifies the guest
entries in `staging/MANIFEST.sha256`, and checks that no active Python files
remain under the lane. It performs no build, QEMU, heavy job, scope, network,
Git write, or external scratch operation, and invokes no Python. Scratch-free.

## What was enforced historically (Python tools now retired)

- **Published pins preserved.** `pins.json` pins tracked v3 artifacts and pin
  manifest, preserved historical v2 artifacts/pins, journal/recovery sources and
  golden vector, boot emitter, compiler patch/provision script, and published
  QEMU/W^X helper pins outside this lane. `boot/out/v3/SHA256SUMS`,
  `boot/expected-sha256sums.v3`, `boot/out/SHA256SUMS`, and
  `boot/expected-sha256sums` entry lists are also cross-checked historically.
  Historical pre-fix snapshot hashes and observed defects are frozen metadata,
  not live sibling-tree reads.
- **All 16 historical boundaries.** The retired Python analyzer reproduced the
  16 stale-retention boundaries (loop 1 `written 0..8`, loop 4 `written 0..6`)
  by simulating the legacy reduced-slice control against the independent oracle
  and comparing it with full 104-byte retained slots. The frozen fixture JSONs
  under `fixtures/` record all 16; the retired tests recomputed and mutated
  them, and fixed controls cover the full `0..=104` retained-byte predicates
  and failed-operation snapshots.
- **Retained bytes and sequence exhaustion.** `fixtures/fixed-controls.json`
  covers cleared/retained full-slot predicates for all loops, failed-operation
  snapshots, deliberate stale-byte mutations, and MAX-1 -> MAX / no-wrap /
  rollback-target ordering / torn-MAX controls in both slots. The guest source
  retains all fixed full-104 comparisons, hidden-boundary phase, and exhaustion
  phase.
- **Portable isolated runner and gate nesting (historical shell design).**
  Root discovery was required to match an explicit `BLOODOS_WORKSPACE_ROOT`; a
  missing `PROJECT.md` in the isolated closure could not climb to the live
  checkout. The parent checkout `.bloodos` read-only warm toolchain was
  accepted while work scratch stayed under isolated `ROOT/.bloodos/{tmp,work}`
  task scratch. The active shell runners preserve shell-only containment and
  override validation, then fail closed because their Python warm-cache/
  staging/bounds/evidence/QEMU-status checks were retired.
- **Verified warm freestanding cache and no cold parent provisioning
  (historical).** The retired Python warm-cache precheck ran read-only before
  staging/log creation against pinned provision inputs and an existing warm
  freestanding cache; provisioning failures captured and sanitized stderr.
  No active runner now performs these Python checks; gated execution is
  blocked pending Blood replacements.
- **Exact post-attempt source provenance and labels.** The tracked lane keeps
  the post-attempt `source/guest/main.blood` sha256
  `ff298415509483a9c8ae61543fa37ecf43387640b0150d817c09581ae19e7203`,
  staging byte-identical, pinned staged journal/recovery hashes, and frozen
  generated fixtures/bounds. The `evidence/failed-attempt.txt` record is
  sanitized from preserved runner-authored attempt logs only. The final scratch
  build attempt status is preserved as failed at guest build (missing
  `__blood_blame` provider); `guest_runtime_verified=false` and
  volatile-RAM-only/non-claim labels remain explicit.
- **Hash keys (historical).** The retired input-recorder and evidence-checker
  shared canonical keys (`components/...`, `boot/...`, `toolchain/...`, and
  `overlay/...`). Frozen `evidence/failed-attempt.txt` preserves the 21-key
  input hash record.
- **Bounded stack/storage checks (historical).** The retired Python bounds
  checker verified fixed layout ranges, two 104-byte slots in the 16384-byte
  non-stack scratch window, v3 stack/PT_STACK/TSS layout, source constants,
  acyclic guest call graph, absence of local stack arrays/heap/host/disk
  tokens, and pinned v3 image page-table/TSS layout. Frozen
  `evidence/bounds.json` records the static host checks; no runtime headroom or
  compiled-frame claim was made.
- **RAM vs disk and static vs guest runtime.** The lane and frozen evidence
  keep these labels explicit: slots are volatile RAM only (no disk, block,
  fsync, persistence, or durability claim); current evidence is static, while
  QEMU guest status and runtime payload checks remain blocked/deferred.

## Isolated gated command (blocked; not run in this pass)

The former Python-based gated command is retired and is intentionally not
provided as an active command. `tools/run_gated.sh` and `staging/run.sh` perform
shell-only containment/override validation and then fail closed with a blocker
before any Python-dependent check, build, or QEMU step. The external mandatory
heavy gate (`coordination/scripts/heavy_job.py`) is Python owned outside this
lane and is not invoked; a Blood/shell replacement is a coordination-owner
blocker.

Historical expected success (not currently runnable): guest status `90` -> QEMU
`exit:181` for `guest64a` and `guest64b` (`-m 64M`) and `guest128` (`-m 128M`);
`emitted_wx_static_ok`; `check_bounds: PASS`; `check_evidence: PASS` with no
decoded `syscall` instructions. These remain historical expectations only; no
runtime evidence or pass status is claimed.

## Downstream publisher updates (outside this lane)

- Index `boot/journal-guest-v1/` in `boot/README.md`/`boot/AGENTS.md` and any
  coordination repository/manifest register with pending guest-execution and
  volatile-RAM labels preserved.
- Regenerate `coordination/evidence/orchestration/input-profiles.json` using
  the coordination owner generator (currently Python outside this lane) because
  the tracked checkout tree changed; refresh any dependent orchestration
  snapshot hashes.
- If adding an orchestration profile/suite, keep it opt-in/disabled by default,
  copy the lane plus pinned inputs in isolation, and run only a future Blood
  gated path through the mandatory heavy gate.

## Deferred / open

- Guest runtime is pending and blocked before emit/W^X/QEMU by the pinned
  standalone freestanding x64 toolchain missing provider symbol `__blood_blame`
  for dev `Requires/Ensures` reached from `components/recovery`
  `frame_checksum`; the final scratch build attempt status is failed and the
  sanitized failed-attempt record is published at
  `evidence/failed-attempt.txt` (honest provenance; original logs not
  redistributed; absent later-step logs explicitly listed). Blood check/build,
  freestanding emit, emitted W^X check, actual QEMU exit `181`,
  decoded-syscall absence, and runtime evidence verification remain pending
  (`guest_runtime_verified=false`); this lane publishes no runtime evidence or
  pass status and makes no runtime, QEMU-success, or recovery claim.
- Compiled guest frame/stack headroom measurement; current static evidence
  proves bounded source/layout policy only.
- No QEMU-success claim, no booted-OS, durable-storage, persistence,
  data-recovery, hardware, security, performance, or release claim is made.
- After serial publication of a new tracked lane such as
  `toolchain/guest-decoder-v1/`, regenerate `input-profiles.json` from a clean
  public tree via the coordination owner generator; if a decoder overlay is
  later applied to tracked `toolchain/boot_emit/` sources, update this lane's
  pins/copied emitter source set and regenerate staging/bounds/self-check via
  Blood owner generators rather than hand-editing hashes.

## Blockers

- All 15 Python tools/generators/tests/review files were removed from the
  tracked lane and archived under ignored
  `.bloodos/work/python-retired/boot-journal-map/boot/journal-guest-v1/`; no
  Blood replacements exist. Generated fixtures/pins/staging metadata/evidence
  are frozen; `staging/MANIFEST.sha256` has a stale `run.sh` entry after the
  shell retirement update and was not hand-rewritten.
- Gated execution is blocked by the retired Python preflight/staging/bounds/
  checker/QEMU-status tools and the external Python mandatory heavy gate in
  `coordination/scripts/heavy_job.py` (not owned here).
- `pins.json` still pins external Python helpers
  `boot/tests/hardening/qemu_status.py` and
  `boot/tests/hardening/check_emitted_wx.py` outside this lane; they are not
  owned here and remain untouched.

## Publication inventory

Active tracked tree after Python retirement: `README.md`,
`PUBLICATION-HANDOFF.md`, `pins.json`, `source/guest/*`,
`generated/frames.json`, `fixtures/*.json`, `tools/run_gated.sh`,
`tools/self_check.sh`, `staging/guest/*`, `staging/run.sh`,
`staging/MANIFEST.sha256`, `evidence/bounds.json`,
`evidence/failed-attempt.txt`, and `evidence/self-check.txt`. Frozen
generated/historical files were not rewritten; removed Python files are
preserved only under ignored
`.bloodos/work/python-retired/boot-journal-map/boot/journal-guest-v1/`.
Scratch status remains outside the tracked lane.
