# Standalone journal/recovery guest experiment (v3, tracked)

This tracked lane at `boot/journal-guest-v1/` is a self-contained, public-safe,
reproducible experiment over the frozen v3 boot candidate and the real
`components/journal` and `components/recovery` sources. It consumes only
published tracked inputs (v3 boot artifacts and pins, preserved v2 pins,
`components/journal/journal.blood`, `components/recovery/recovery.blood`, the
tracked recovery golden vector, and pinned boot emitter/toolchain inputs) plus
its own Blood source, frozen fixtures, shell scripts, docs, and historical
evidence. It has no private sibling-lane or external-scratch dependency.

**Python retirement (2026-12-27):** all 15 active Python files in this lane
(oracle, tests, review, generators, stagers, checkers, and helpers) were
removed under the all-Blood/no-Python mandate and preserved under ignored
scratch `.bloodos/work/python-retired/boot-journal-map/boot/journal-guest-v1/`.
No active command in this lane invokes Python. Generated fixtures, pins,
staging metadata, and evidence remain frozen historical metadata; their Python
owner generators were retired, so regeneration is blocked pending Blood owner
generators (see Blockers below).

## Scope and non-claims

- **Guest runtime is pending and blocked before emit/W^X/QEMU by the pinned
  standalone freestanding x64 toolchain missing provider symbol
  `__blood_blame`** for dev `Requires/Ensures` reached from
  `components/recovery` `frame_checksum`. This lightweight integration pass
  runs shell-only static/source checks only (`guest_runtime_verified=false`): no
  Blood compile, image emit, W^X run, QEMU, heavy gate, scope, or Git write was
  performed in the lightweight pass. The gated runner now fails closed because
  its Python-based warm-cache/staging/bounds/evidence/QEMU-status checks were
  retired and have no Blood replacements yet. This lane is published as a
  blocked volatile-RAM-only experiment with no QEMU success, no recovery, no
  runtime, no booted-OS, no hardware, no security, no performance, and no
  release claim.
- **Exact post-attempt source provenance.** The tracked lane preserves the
  post-attempt source state: `source/guest/main.blood` sha256
  `ff298415509483a9c8ae61543fa37ecf43387640b0150d817c09581ae19e7203`
  (staging byte-identical), `source/guest/frames.blood`
  `bec5bd8d9947d7b5d66385d72b5d33eead3577300832858f2591d6c6edb6c5de`,
  `source/guest/package.blood`
  `54858b27a016c09174e8f03a82fa4f91e9da07998c8d7379672f1d25802a81d2`,
  and staged journal/recovery sources
  `7865062929e765de2005d31ceac49037d19765649ef0a4a2371222327b394096` /
  `82e8b1563df991658c912a1641da99f57bc7522b5f1c2affb051ba91d3338fce`
  matching pins. The final scratch build attempt status was **failed** at
  guest build (missing `__blood_blame` provider). A sanitized public-safe
  copy of the preserved attempt-4 runner logs, with honest provenance and
  explicit absent later-step logs, is in `evidence/failed-attempt.txt`; no
  runtime evidence or pass status is claimed or published here.
- **Volatile RAM only, not disk.** The two bounded 104-byte serialized slots
  live in the fixed non-stack v3 scratch window `[0x02008000, 0x0200c000)` as
  ordinary volatile guest RAM. There is no block device, filesystem,
  fsync/barrier ordering, atomic sector, reset persistence, hardware power-cut,
  durability, or data-recovery claim. The volatile-RAM clear phase is a
  RAM-loss control, not persistence.
- **Real staged policy sources.** Guest decisions call only allocation-free
  `recovery.decode/recover/check_replay` and
  `journal.claim/claim_rollback/transition_allowed` from byte-identical staged
  published sources. Generated frames are validated against the tracked golden
  vector and never reimplement policy. `pins.json` preserves published v3,
  preserved v2, recovery, journal, toolchain, and frozen historical pins.
- **Static checks vs guest runtime.** `evidence/bounds.json` is frozen
  historical static/boot-layout evidence; the gated runner and runtime evidence
  checker were retired with the lane's Python files. `tools/self_check.sh` is
  the active shell-only check (bash syntax, staged byte identity, guest staging
  manifest entries). A pass in this lightweight pass is not guest execution or
  a booted-OS result. No compiler, QEMU, scope, or network operation is run.

## Delivered

| Path | Role |
|---|---|
| `pins.json` | Frozen published v3, preserved v2, journal, recovery, toolchain, layout, and historical pre-fix pins (includes external Python helper pins outside this lane) |
| `source/guest/` | Guest package, fixed workload `main.blood`, and generated `frames.blood` |
| `generated/frames.json` | Frozen owning-generator frame fixtures (10 frames incl. four MAX boundaries); generator retired |
| `fixtures/` | Frozen generated findings reproduction (16 hidden boundaries), hidden-boundary list, fixed controls, sequence exhaustion; generator retired |
| `tools/run_gated.sh`, `tools/self_check.sh` | Shell scripts; `self_check.sh` is shell-only, `run_gated.sh` fails closed without Python |
| `staging/` | Generated clean staging (`guest/*`, `run.sh`, `MANIFEST.sha256`); `run.sh` updated to fail closed; manifest `run.sh` entry is stale pending a Blood owner generator |
| `evidence/bounds.json` | Frozen generated static bounded stack/storage/layout evidence |
| `evidence/failed-attempt.txt` | Frozen sanitized public-safe failed-attempt record with honest provenance, absent later-step logs, and canonical input hashes |
| `evidence/self-check.txt` | Frozen captured output of the former Python `tools/self_check.sh`; historical only |

Retired Python files (removed from the tracked tree, preserved under ignored
`.bloodos/work/python-retired/boot-journal-map/boot/journal-guest-v1/`):
`oracle.py`, `review/static_review.py`, `tests/{model,test_fix,test_isolation,test_static}.py`,
`tools/{analyze_guest,check_bounds,check_evidence,check_warm_cache,gen_frames,overlay_common,record_failed_attempt,record_inputs,stage}.py`.

## Reproduce (shell-only, from the checkout root)

```sh
./boot/journal-guest-v1/tools/self_check.sh
```

`tools/self_check.sh` checks shell syntax, staged guest byte identity, and the
guest entries in `staging/MANIFEST.sha256`; it never invokes Python. Generated
files are frozen because their Python owner generators were retired; do not
hand-edit generated fixtures, pins, staging metadata, or evidence.

## Isolated gated command (blocked; not run in this pass)

The former Python-based gated command is retired. `tools/run_gated.sh` and
`staging/run.sh` now perform shell-only containment/override validation and
fail closed with a blocker before any Python-dependent check, build, or QEMU
step. The mandatory heavy gate in `coordination/scripts/heavy_job.py` is
external Python outside this lane and is not invoked by active lane commands;
a Blood/shell replacement is a coordination-owner blocker.

Expected historical success (not currently runnable): pass status `90` -> QEMU
`exit:181` for all three runs, emitted W^X static check pass, no decoded
`syscall` instructions, and checker PASS. Frozen historical logs remain under
`evidence/` and `evidence/failed-attempt.txt`; no runtime evidence or pass
status is claimed.

## Downstream publisher updates (outside this lane; not performed here)

This lane owns only `boot/journal-guest-v1/`. The publisher still needs to:

- Index this lane in `boot/README.md`/`boot/AGENTS.md` (and any coordination
  repository/inventory index) with the pending guest-execution and volatile-RAM
  labels kept explicit.
- Regenerate `coordination/evidence/orchestration/input-profiles.json` using
  the coordination owner generator (currently Python outside this lane) from an
  isolated clean tree that includes the pinned hydrated compatibility debs (so
  the hydrated matrix stays real, with `hydrated_inputs_present=true` and the
  real hydrated deb hash; `public_checkout` stays deb-free), then refresh any
  coordination snapshot/profile hashes. Repeat regeneration after serial
  publication of `toolchain/guest-decoder-v1/` or other tracked-tree changes;
  if a decoder overlay is later applied to tracked `toolchain/boot_emit/`
  sources, update this lane's pins/copied emitter source set and regenerate
  staging/bounds/self-check via Blood owner generators, never hand-editing
  hashes.
- Decide whether to add an opt-in orchestration suite/profile for the
  lightweight `tools/self_check.sh` or a future Blood gated runner; if added,
  keep it disabled by default, copy inputs isolated, and route the gated path
  through the mandatory heavy gate only.

## Blockers

- Python owner generators (`tools/gen_frames.py`, `tools/stage.py`,
  `tools/analyze_guest.py`, `tools/check_bounds.py`, `tools/record_inputs.py`,
  `tools/check_evidence.py`, `tools/check_warm_cache.py`, and tests/review)
  were removed; no Blood replacements exist. Generated fixtures, `pins.json`,
  `evidence/bounds.json`, `evidence/self-check.txt`, and
  `staging/MANIFEST.sha256` remain frozen; `staging/MANIFEST.sha256` has a
  stale `run.sh` entry after the shell retirement update and was not
  hand-rewritten.
- Gated guest execution remains blocked by missing `__blood_blame` provider,
  retired Python preflight/checker/QEMU-status tools, and the external Python
  heavy gate in `coordination/scripts/heavy_job.py` (outside lane).
- `pins.json` still pins external Python helpers
  `boot/tests/hardening/qemu_status.py` and
  `boot/tests/hardening/check_emitted_wx.py` outside this lane; those files
  are not owned here and were not removed.
