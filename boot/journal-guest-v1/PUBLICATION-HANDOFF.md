# Publication/integration handoff — boot/journal-guest-v1

This overlay is now published in the tracked lane `boot/journal-guest-v1/`. It
depends only on tracked published inputs and files inside this lane; private
sibling lanes are not read at runtime.

## Reproduction and checks (lightweight, from checkout root)

```sh
python3 -B boot/journal-guest-v1/tools/gen_frames.py
python3 -B boot/journal-guest-v1/tools/stage.py
python3 -B boot/journal-guest-v1/tools/check_bounds.py
python3 -B boot/journal-guest-v1/tools/analyze_guest.py
./boot/journal-guest-v1/tools/self_check.sh \
  > boot/journal-guest-v1/evidence/self-check.txt 2>&1
```

The self-check runs generator/staging/bounds/fixture `--check` commands, `bash -n`
on the runner template and staged runner, Python syntax compilation,
lightweight unittests, and `review/static_review.py`. It performs no build,
QEMU, heavy job, scope, network, Git write, or external scratch operation.
Scratch created by clean-input/tamper tests stays under checkout `.bloodos/tmp`
and is removed; the gated runner scratch also stays under checkout `.bloodos/tmp`
with cleanup on exit.

## What is enforced

- **Published pins preserved.** `pins.json` pins tracked v3 artifacts and pin
  manifest, preserved historical v2 artifacts/pins, journal/recovery sources and
  golden vector, boot emitter, compiler patch/provision script, and published
  QEMU/W^X helpers. `boot/out/v3/SHA256SUMS`, `boot/expected-sha256sums.v3`,
  `boot/out/SHA256SUMS`, and `boot/expected-sha256sums` entry lists are also
  cross-checked. Historical pre-fix snapshot hashes and observed defects are
  frozen metadata, not live sibling-tree reads.
- **All 16 historical boundaries.** `tools/analyze_guest.py` reproduces the 16
  stale-retention boundaries (loop 1 `written 0..8`, loop 4 `written 0..6`) by
  simulating the legacy reduced-slice control against the independent oracle and
  comparing it with full 104-byte retained slots. `fixtures/hidden-boundaries.json`
  and `fixtures/findings-repro.json` record all 16; tests recompute and mutate
  them, and fixed controls cover the full `0..=104` retained-byte predicates and
  failed-operation snapshots.
- **Retained bytes and sequence exhaustion.** `fixtures/fixed-controls.json`
  covers cleared/retained full-slot predicates for all loops, failed-operation
  snapshots, deliberate stale-byte mutations, and MAX-1 -> MAX / no-wrap /
  rollback-target ordering / torn-MAX controls in both slots. The guest source
  retains all fixed full-104 comparisons, hidden-boundary phase, and exhaustion
  phase.
- **Portable isolated runner and gate nesting.** Root discovery must match an
  explicit `BLOODOS_WORKSPACE_ROOT`; a missing `PROJECT.md` in the isolated
  closure cannot climb to the live checkout. The parent checkout `.bloodos`
  read-only warm toolchain is accepted while work scratch stays under isolated
  `ROOT/.bloodos/{tmp,work}` task scratch (never private/symlink/traversal/
  external or a broad `.bloodos/work` root). `tools/run_gated.sh` and regenerated
  `staging/run.sh` plus `staging/MANIFEST.sha256` must remain byte/hash-identical
  via the owning `tools/stage.py` command. The opt-in orchestration suite's
  first step refuses a nested heavy gate (exit 77) before preflight/run.
  Lane-local negative tests reproduce workspace containment refusals, missing
  `PROJECT.md` escape refusal, stale template/staged/manifest hash refusal, and
  failed build status propagation (non-zero before emit/W^X/QEMU, sanitized
  logs, no pass/evidence claim) with a mocked failing builder; no compiler,
  QEMU, or scope runs in those tests.
- **Verified warm freestanding cache and no cold parent provisioning.**
  `tools/check_warm_cache.py` runs read-only before staging/log creation: all
  pinned provision inputs must be present and hash-pinned, and an existing warm
  freestanding cache must match the pinned stamp, compiler SHA
  `5b1a8e55…98749`, and std-store SHA `d61d7221…16dc` under an allowed
  checkout/parent `.bloodos`. Missing/invalid cache or missing inputs fail
  closed with exit 2 before staging, build, or any parent-toolchain write;
  provisioning is invoked only against an isolated runner-scratch symlink view
  of the verified cache. Provision failures capture stderr, sanitize it to
  `<toolchain>`/`<parent-checkout>`/tokens, and print only sanitized text.
  Negative tests cover missing/corrupt cache and missing inputs with no writes,
  plus parent checkout/toolchain and provision-stderr redaction.
- **Exact post-attempt source provenance and labels.** The tracked lane keeps
  the post-attempt `source/guest/main.blood` sha256
  `ff298415509483a9c8ae61543fa37ecf43387640b0150d817c09581ae19e7203`,
  staging byte-identical, pinned staged journal/recovery hashes, and generated
  fixtures/bounds from owning commands. The `evidence/failed-attempt.txt`
  record is sanitized from preserved runner-authored attempt logs only. The
  final scratch build attempt status
  is preserved as failed at guest build (missing `__blood_blame` provider);
  `guest_runtime_verified=false` and volatile-RAM-only/non-claim labels remain
  explicit. `evidence/failed-attempt.txt` is a sanitized public-safe copy of
  the preserved attempt-4 runner logs with honest provenance, canonical
  21-key input hashes, and explicit absent later-step logs; no missing log
  or runtime evidence was invented. Tests assert those exact hashes, blocker
  labels, storage scope, and the sanitized record.
- **Clean tracked-input staging, path containment, and tamper rejection.**
  `tools/stage.py` reads only the lane's own source/generator files and tracked
  published inputs under the selected root. `--root` must be this checkout root
  or an isolated copy under checkout `.bloodos`, and `--stage-dir` must stay in
  this lane or a non-private task scratch subdir under checkout `.bloodos`.
  Symlink, traversal, and external destinations are rejected. A clean temp root
  with copied pinned tracked files is staged and checked under `.bloodos/tmp`;
  tampering with journal/recovery/v3 artifacts or the golden vector, staged
  copies, manifest, runner, extra files, or required files is rejected.
- **Hash keys.** `tools/record_inputs.py` and `tools/check_evidence.py` share
  `tools/overlay_common.py` canonical keys (`components/...`, `boot/...`,
  `toolchain/...`, and `overlay/...`). Runner and checker alignment is tested;
  tampered digests, renamed/extra/missing keys all fail closed. The checker also
  requires its work directory to stay under checkout `.bloodos` scratch.
- **Bounded stack/storage checks.** `tools/check_bounds.py` verifies the fixed
  layout ranges are disjoint, the two 104-byte slots use 208 bytes inside the
  16384-byte non-stack scratch window, v3 normal stack availability (16360 entry
  / 16368 RSP0 bytes), source constants match pins, guest/staged call graph is
  acyclic, no local stack array literals or heap/host/disk tokens exist, and the
  pinned published v3 boot image's `PT_STACK` entries/guards/TSS (`RSP0`,
  `IST1`, I/O map base) match the stack layout. This is static/source and
  boot-image layout evidence only; compiled frame sizes and runtime stack
  headroom are deferred to the gated run.
- **RAM vs disk and static vs guest runtime.** The lane and generated evidence
  keep these labels explicit: slots are volatile RAM only (no disk, block,
  fsync, persistence, or durability claim); current evidence is static, while
  QEMU guest status and runtime payload checks are the deferred gated path.

## Isolated gated command (deferred; not run in this pass)

From checkout root:

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- \
  ./boot/journal-guest-v1/staging/run.sh
```

Expected on success: guest status `90` -> QEMU `exit:181` for `guest64a` and
`guest64b` (`-m 64M`) and `guest128` (`-m 128M`); `emitted_wx_static_ok`;
`check_bounds: PASS`; `check_evidence: PASS` with no decoded `syscall`
instructions. Before staging, the runner requires the verified warm cache and
pinned inputs and fails closed (exit 2) without writes if absent/invalid. The
runner writes generated logs to `evidence/logs/` with `<overlay>`,
`<checkout-scratch>`, `<checkout>`, `<toolchain>`, and `<parent-checkout>`
substitutions and removes its scratch under checkout `.bloodos/tmp` on exit.
Stop at the first failure; diagnostic logs are runner-owned and must not be
hand-edited.

## Downstream publisher updates (outside this lane)

- Index `boot/journal-guest-v1/` in `boot/README.md`/`boot/AGENTS.md` and any
  coordination repository/manifest register with pending guest-execution and
  volatile-RAM labels preserved.
- Regenerate `coordination/evidence/orchestration/input-profiles.json` using
  `python3 -B coordination/scripts/generate_profiles.py` because the tracked
  checkout tree changed; refresh any dependent orchestration snapshot hashes.
- If adding an orchestration profile/suite, keep it opt-in/disabled by default,
  copy the lane plus pinned inputs in isolation, and run only the gated path
  through `coordination/scripts/heavy_job.py`.

## Deferred / open

- Guest runtime is pending and blocked before emit/W^X/QEMU by the pinned
  standalone freestanding x64 toolchain missing provider symbol `__blood_blame`
  for dev `Requires/Ensures` reached from `components/recovery`
  `frame_checksum`; the final scratch build attempt status is failed and the
  sanitized failed-attempt record is published at
  `evidence/failed-attempt.txt` (honest provenance; original logs not
  redistributed; absent later-step logs explicitly listed). Blood check/build,
  freestanding emit, emitted W^X check, actual QEMU exit `181`,
  decoded-syscall absence, and runtime `check_evidence.py` verification remain
  pending (`guest_runtime_verified=false`); this lane publishes no runtime
  evidence or pass status and makes no runtime, QEMU-success, or recovery
  claim.
- Compiled guest frame/stack headroom measurement; current static checks prove
  bounded source/layout policy only.
- No QEMU-success claim, no booted-OS, durable-storage, persistence,
  data-recovery, hardware, security, performance, or release claim is made.
- After serial publication of a new tracked lane such as
  `toolchain/guest-decoder-v1/`, regenerate `input-profiles.json` from a clean
  public tree with `coordination/scripts/generate_profiles.py`; if a decoder
  overlay is later applied to tracked `toolchain/boot_emit/` sources, update
  this lane's pins/copied emitter source set and regenerate
  staging/bounds/self-check via the owning commands rather than hand-editing
  hashes.

## Publication inventory

`README.md`, `PUBLICATION-HANDOFF.md`, `pins.json`, `oracle.py`,
`source/guest/*`, `generated/frames.json`, `fixtures/*.json`, `tools/*.py`,
`tools/run_gated.sh`, `tools/self_check.sh`, `tests/model.py`,
`tests/test_static.py`, `tests/test_fix.py`, `tests/test_isolation.py`,
`review/static_review.py`, `staging/guest/*`, `staging/run.sh`,
`staging/MANIFEST.sha256`, `evidence/bounds.json`,
`evidence/failed-attempt.txt`, and `evidence/self-check.txt` (generated by
their owning commands; failed-attempt record sanitized without inventing
missing logs). Scratch status remains outside the tracked lane.
