# Standalone journal/recovery guest experiment (v3, tracked)

This tracked lane at `boot/journal-guest-v1/` is a self-contained, public-safe,
reproducible experiment over the frozen v3 boot candidate and the real
`components/journal` and `components/recovery` sources. It consumes only
published tracked inputs (v3 boot artifacts and pins, preserved v2 pins,
`components/journal/journal.blood`, `components/recovery/recovery.blood`, the
tracked recovery golden vector, and pinned boot emitter/toolchain inputs) plus
its own source, oracle, fixtures, tools, tests, and review. It has no private
sibling-lane or external-scratch dependency.

## Scope and non-claims

- **Guest runtime is pending and blocked before emit/W^X/QEMU by the pinned
  standalone freestanding x64 toolchain missing provider symbol
  `__blood_blame`** for dev `Requires/Ensures` reached from
  `components/recovery` `frame_checksum`. This lightweight integration pass
  runs static/layout/source checks and host-side oracle/staging/tamper tests
  only (`guest_runtime_verified=false`): no Blood compile, image emit, W^X
  run, QEMU, heavy gate, scope, or Git write was performed in the lightweight
  pass. The gated runner now requires verified pinned toolchain inputs and an
  existing verified warm freestanding cache under allowed `.bloodos` before
  staging; it never cold-builds or writes the parent toolchain. The gated
  runner and runtime evidence checker remain the deferred guest-execution
  path; this lane is published as a blocked volatile-RAM-only experiment with
  no QEMU success, no recovery, no runtime, no booted-OS, no hardware, no
  security, no performance, and no release claim.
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
- **Static checks vs guest runtime.** `evidence/bounds.json` and
  `review/static_review.py` are static/boot-layout checks; the gated runner and
  `tools/check_evidence.py` are the deferred guest-runtime path. A pass in this
  lightweight pass is not guest execution or a booted-OS result. Lightweight
  negative tests exercise path containment, missing `PROJECT.md` root-discovery
  refusal, stale runner/staging/manifest hash refusal, missing/invalid warm
  cache and missing-input refusal before staging with no parent writes,
  sanitized parent checkout/toolchain and provision-stderr failures, and
  non-zero failed build status propagation with a mocked failing builder; they
  run no compiler, QEMU, scope, or network operation.

## Delivered

| Path | Role |
|---|---|
| `pins.json` | Published v3, preserved v2, journal, recovery, toolchain, layout, and frozen historical pre-fix pins |
| `oracle.py` | Independent host byte oracle for recovery/journal rules (no component model import) |
| `source/guest/` | Guest package, fixed workload `main.blood`, and generated `frames.blood` |
| `generated/frames.json` | Owning-generator frame fixtures (10 frames incl. four MAX boundaries) |
| `fixtures/` | Generated findings reproduction (16 hidden boundaries), hidden-boundary list, fixed controls, sequence exhaustion |
| `tools/` | `gen_frames.py`, `stage.py`, `analyze_guest.py`, `check_bounds.py`, `record_inputs.py`, `check_evidence.py`, `check_warm_cache.py`, `record_failed_attempt.py`, `run_gated.sh`, `self_check.sh`, `overlay_common.py` |
| `tests/` | Independent oracle, all 16 boundaries, retained-byte mutations, clean tracked-input staging, tamper rejection, hash keys, public-safe scan, scenario model, post-attempt provenance/blocker/volatile-scope labels, and isolation negatives (workspace containment, missing `PROJECT.md`, stale template/staged/manifest hash, warm-cache/missing-input fail-closed with no parent writes, parent path/provision stderr sanitization, failed build status propagation) |
| `review/static_review.py` | Lane self static review, call-graph allocation check, bounded layout/source checks, runner isolation and warm-cache precheck checks |
| `staging/` | Generated clean staging (`guest/*`, `run.sh`, `MANIFEST.sha256`) |
| `evidence/bounds.json` | Generated static bounded stack/storage/layout evidence |
| `evidence/failed-attempt.txt` | Sanitized public-safe failed-attempt record with honest provenance, absent later-step logs, and canonical input hashes |
| `evidence/self-check.txt` | Captured output of `tools/self_check.sh` |

## Reproduce (lightweight, from the checkout root)

Generated files are produced only by their owning commands, never hand-edited:

```sh
python3 -B boot/journal-guest-v1/tools/gen_frames.py
python3 -B boot/journal-guest-v1/tools/stage.py
python3 -B boot/journal-guest-v1/tools/check_bounds.py
python3 -B boot/journal-guest-v1/tools/analyze_guest.py
./boot/journal-guest-v1/tools/self_check.sh \
  > boot/journal-guest-v1/evidence/self-check.txt 2>&1
```

`tools/stage.py` verifies all pins (published v3, preserved v2, journal,
recovery golden vector, emitter/toolchain/helpers), checks the generated fixture
manifest, and stages from the tracked inputs. `--root` accepts only this
checkout root or an isolated copy under its `.bloodos` scratch tree, and
`--stage-dir` stays inside this lane or checkout `.bloodos` task scratch (never
private/symlink/traversal/external). Tests stage from an isolated clean copy of
tracked inputs under `.bloodos/tmp` and reject tampered published files, staged
copies, manifests, runner, extra files, deletions, or out-of-tree staging
destinations. Test scratch is created under checkout `.bloodos/tmp` and removed.

## Isolated gated command (deferred; not run in this pass)

From the checkout root:

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- \
  ./boot/journal-guest-v1/staging/run.sh
```

The runner self-locates the checkout and lane, requires root discovery to stay
inside an explicit `BLOODOS_WORKSPACE_ROOT` (including `PROJECT.md` in the
isolated copy closure), resolves `BLOODOS_TOOLCHAIN` only inside the isolated
root or the parent checkout `.bloodos` (read-only warm toolchain, never
private/symlink/traversal/external), confines
`BLOODOS_JOURNAL_GUEST_WORK` to a task scratch subdir under the isolated
`ROOT/.bloodos/{tmp,work}`, requires the heavy-gate serial environment, and
keeps build scratch/caches/temp under checkout
`.bloodos/tmp/journal-guest-v1-<pid>` with cleanup on exit. Before staging it
runs `tools/check_warm_cache.py` read-only: pinned provision inputs must exist
with pinned hashes, and an existing warm freestanding cache must match the
pinned stamp, compiler SHA, and std-store SHA under allowed `.bloodos`; a
missing/invalid cache or missing input exits 2 before staging, logs, or any
parent-toolchain write. Provisioning sees only an isolated symlink view of the
verified cache under runner scratch. The opt-in orchestration suite refuses a
nested heavy gate before preflight/run. It re-verifies pins/staging/bounds,
records canonical input hashes, builds the freestanding guest and pinned
emitter, checks emitted W^X, runs bounded QEMU (`-m 64M` twice and `-m 128M`,
8 s wrapper, pinned QEMU 10.2.1), and calls `tools/check_evidence.py` with that
scratch directory. Expected on success: pass status `90` -> QEMU `exit:181` for
all three runs, emitted W^X static check pass, no decoded `syscall`
instructions, and checker PASS. Logs go to `evidence/logs/` with
checkout/lane/scratch/toolchain/parent-checkout paths sanitized
(`<overlay>`, `<checkout-scratch>`, `<checkout>`, `<toolchain>`,
`<parent-checkout>`) on failure and success; provision stderr is captured and
sanitized before printing. Stop at the first failure and report the exact
blocker; do not weaken checks or hand-edit generated evidence.

## Downstream publisher updates (outside this lane; not performed here)

This lane owns only `boot/journal-guest-v1/`. The publisher still needs to:

- Index this lane in `boot/README.md`/`boot/AGENTS.md` (and any coordination
  repository/inventory index) with the pending guest-execution and volatile-RAM
  labels kept explicit.
- Regenerate `coordination/evidence/orchestration/input-profiles.json` with
  `python3 -B coordination/scripts/generate_profiles.py` from an isolated
  clean tree that includes the pinned hydrated compatibility debs (so the
  hydrated matrix stays real, with `hydrated_inputs_present=true` and the real
  hydrated deb hash; `public_checkout` stays deb-free), then refresh any
  coordination snapshot/profile hashes. Repeat regeneration after serial
  publication of `toolchain/guest-decoder-v1/` or other tracked-tree changes;
  if a decoder overlay is later applied to tracked `toolchain/boot_emit/`
  sources, update this lane's pins/copied emitter source set and regenerate
  staging/bounds/self-check via owning commands, never hand-editing hashes.
- Decide whether to add an opt-in orchestration suite/profile for the
  lightweight `tools/self_check.sh` or deferred gated runner; if added, keep it
  disabled by default, copy inputs isolated, and route the gated path through
  `coordination/scripts/heavy_job.py` only.
