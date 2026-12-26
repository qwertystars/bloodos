# boot/task-guest-v1: portable opt-in scheduler/IPC guest overlay

This tracked, self-contained, public-safe overlay reconciles the
`team-task-release` package with the frozen passing `team-task-runtime` gated
run. It is **opt-in and additive**: no tracked v3/v2/legacy pin, artifact,
`boot/test.sh`, `boot/README.md`, coordination register, or other shared file is
modified or auto-applied. It reads only checked-out published inputs plus its
own pinned overlay, tools, tests, and frozen sanitized runtime evidence.

## Status and non-claims

- **Lightweight integration PASS; fresh runtime rerun not performed here.** The
  reproducible runner performs host-static staging, independent model, ELF/audit,
  static-stack, recorded-canary, frozen-evidence anchor/semantic, parity, and
  tamper checks only. No compiler/emitter build, Blood VM execution, QEMU,
  heavy scope, external scratch, Git writes, delegation, or waits occurred in
  this integration pass.
- **Frozen QEMU evidence is self-run, not independent review.** QEMU 10.2.1
  exit-status evidence comes from the frozen sanitized `team-task-runtime` gated
  passing run. It is not re-executed by this runner and does not become an
  independent review, cold-toolchain, hardware, booted-OS, kernel-enforcement,
  preemption, security, stack-safety, or release claim.
- **Guest runtime scope.** This is a cooperative policy-model integration
  experiment over the real published `components/scheduler` and `components/ipc`
  sources. The fixed guest scratch window is outside the v3 handoff reserved
  ranges; boot/kernel integration must reserve it before allocator sharing.
- **Open project blockers stay open:** dynamic `C3`/CFG return targets,
  unsupported ISA surface, fixed boot-bridge decoder, pinned compiler-patch raw
  loop, and conservative dynamic stack-pointer `UNKNOWN`. The frozen
  `overlay/guest/source/integration-README.md` records the earlier raw-scan
  workaround context; the reconciled strict emitter replaces that raw scan with
  instruction-aware validation and was freshly rebuilt in the frozen gated run.

## Reconciliation with the frozen gated runtime run

| Item | Result |
|---|---|
| Startup-tail decoder test | Exact `ud2; hlt; jmp $` scenario with `scan_tail.instructions == 3u64`; fixed test SHA-256 `7542b2cdd24cdd6a133b9bb34688ac00eb09a4c639cc29f88bfcf5ba424c3253`; pre-fix `4u64` hash `777ccdfc…` refused |
| Startup-tail patches | `patches/0001-fix-startup-tail-instruction-count.patch` (frozen path-local runtime patch `4992abe2…`) and canonical repo-relative `patches/0004-startup-tail-instruction-count.patch` (`6907e0f8…`) both exact `4u64 -> 3u64`; integrated `patches/00-04-integrated.patch` (`2070457f…`) matches runtime |
| Strict emitter sources | `main.blood` `2107671f…`, `x86.blood` `1e481f0a…`, `x86_decode_tests.blood` `7542b2cd…`, published `package.blood` `c1a1b4ac…`; all match frozen runtime staged/emitter provenance; raw `0f05` block, relaxed marker, and missing GOT-prefix guard refused |
| Fresh strict emitter | Frozen gated runtime built twice byte-identically: `boot-emit` SHA-256 `765879c19763679d6a2c102d1f964837df6e0abb950daebae08903c7491e0073`; decoder VM tests `13/13` (`ok listed=0 picked=13 executed=13 passed=13 failed=0 skipped=0 refused=0`); combined fixture regressions `50/50`, GOT-prefix `23/23` |
| Recorded overlay emitter | Frozen overlay logs/results cite older relaxed/recorded-only `boot-emit` SHA-256 `b8b3663bb99ffbd8c192651412bf95216a9374c3b244623a248572bbb2f079cb`; preserved byte-exact as recorded evidence and kept distinct from the strict runtime emitter (runtime rejected old relaxed hash) |
| Guest/guard source parity | All 12 runtime input-log entries match overlay/published bytes: 6 guest/guard scenario sources, 3 strict emitter sources, and published `components/ipc/ipc.blood`, `components/scheduler/scheduler.blood`, `toolchain/boot_emit/package.blood` |
| Guest/guard artifact parity | All four overlay ELF artifacts match frozen gated runtime artifact hashes/geometry/scans and the recorded overlay log: `guest-tasks-payload.elf` `c468ed9f…`, `guest-tasks-image.elf` `027fa9b6…`, `guest-guard-payload.elf` `ff231d09…`, `guest-guard-image.elf` `fea03e95…` |

## Explicit separation: model, QEMU observables, and static stack

- **50-event/78-assertion model is host-static, not a QEMU trace.** The
  deterministic Python reference model runs over actual published sources and
  overlay guest config, producing 50 events and 78 model-side assertions
  (`scheduler_anchors=9`, `ipc_anchors=10`, `guest_anchors=20`, trace SHA-256
  `b619c2aa…`). These numbers are model-generated checks (some assertion codes
  are model success-branch codes) and are not observable from QEMU and not a
  unique guest-code set.
- **Actual QEMU observable output is exit status only.** Frozen QEMU 10.2.1
  reports `guest64a exit:179`, `guest64b exit:179`, `guest128 exit:179`, and
  `guard64 exit:135`, with empty stderr for all four runs. `exit:179` maps to
  guest status `89` (bucket 25 = `12,800 B`, bounds `12,289..12,800 B`); guard
  `exit:135` is the absent-normal-stack-guard `#PF` exit. The runtime does not
  expose a scheduler/IPC event trace.
- **Static stack remains `UNKNOWN`.** Conservative stackcheck exits `2` with
  `status=UNKNOWN`,
  `reason=unresolved_reachable_stack_or_call_unknown`,
  `full_stack_safety_pass=false`, known allocation lower bound `12,399 B`,
  memory-reference bound `12,391 B`, `5` reachable dynamic stack-pointer
  unknowns, available `16,360 B`, and headroom `3,961 B`. Runtime canaries
  never resolve this static `UNKNOWN` and establish no stack safety. The
  independent oracle frame model (`16,368 B` available, `12,240 B` estimated
  upper bound, `4,128 B` static headroom) is recorded separately from the
  conservative checker's `16,360 B` base.

## Layout

| Path | Role |
|---|---|
| `pins.json` | Generated pins: 7 published inputs, 11 preserved v3/v2/legacy version files, 31 overlay files, 3 tools, 34 sanitized runtime evidence files, frozen expected anchors |
| `overlay/` | External 31-file opt-in overlay: strict emitter/validation files, four ELF artifacts, recorded-only canary logs/results, integration patch, guest/guard sources, frozen 0001/0004/integrated patches, conservative stack layout |
| `evidence/runtime/` | Frozen sanitized gated JSON/log transcripts (`provenance`, `emitter-provenance`, `oracle`, `stack`, 30 logs) plus generated `MANIFEST.json`; no binaries copied (artifacts are byte-identical in `overlay/`) |
| `tools/` | Vendored independent `blood_model.py`, `elf_audit.py`, `stackcheck.py` |
| `task_lib.py` | Pins, preserved-version, runtime-evidence anchor/semantic validation, parity, strict-source, recorded-canary, staging, and stack-UNKNOWN helpers |
| `make_pins.py` | Owning generator/checker for `pins.json` and `evidence/runtime/MANIFEST.json` |
| `stage.py` | Owning clean staging builder/verifier into lane-local `stage/` |
| `experiment.py` | Owning host-static experiment/parity/evidence generator (`evidence/experiment.json`) |
| `verify_lightweight.py`, `run.sh` | Owning reproducible lightweight runner (`evidence/lightweight.txt`) |
| `tests/test_task.py` | Clean-portability, parity, mutation, tamper, and provenance controls |
| `stage/` | Generated 41-entry clean stage (`stage.json`, `MANIFEST.sha256`, `workspace/`) |
| `evidence/experiment.json`, `evidence/lightweight.txt` | Generated experiment and runner transcripts |
| `STATUS.md` | Publication dependencies and explicit boundary handoff |

## Preserved version pins

`make_pins.py --check`, `stage.py`, `experiment.py`, and every test re-verify
these untouched pins/artifacts:

- v3 pin manifest `boot/expected-sha256sums.v3` / `boot/out/v3/SHA256SUMS`
  file SHA-256 `321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790`;
  `boot-image.elf` `bd5be4d7…`, `kernel-payload.elf` `67550f54…`
- preserved v2 manifest `101e3b3b…`; `boot-image.elf` `809ddf3f…`,
  `kernel-payload.elf` `fa6144fd…`
- preserved legacy-v1 manifest `256035da…`; `boot-image.elf` `7d0b9297…`,
  `kernel-payload.elf` `56c97a2e…`

## Reproduce (lightweight, from checkout root)

```sh
python3 -B boot/task-guest-v1/make_pins.py --check
python3 -B boot/task-guest-v1/stage.py
python3 -B boot/task-guest-v1/stage.py --verify-only
python3 -B boot/task-guest-v1/experiment.py
python3 -B -m unittest discover -s boot/task-guest-v1/tests -v
./boot/task-guest-v1/run.sh
```

`run.sh` pins/checks, rebuilds and verifies clean staging, runs the experiment,
runs the full unit/tamper suite, and writes `evidence/lightweight.txt` plus
`evidence/experiment.json`. All mutable scratch is confined to checkout
`.bloodos/work/team-task-integration/` and removed on exit; no build, QEMU,
heavy scope, external scratch, or Git write occurs.

## Tamper and refusal controls

- Stale startup-tail `4u64`, stale canonical `0004` patch, missing exact
  `4u64 -> 3u64` patch counts, relaxed validation marker, old raw `0f05` byte
  scan, missing legacy GOT-prefix guard/test, and weakened purity scanner are
  refused before pinning/staging.
- Preserved v3/v2/legacy manifest or artifact drift is refused (v3
  `expected-sha256sums.v3` must stay byte-identical to `boot/out/v3/SHA256SUMS`).
- Runtime evidence tamper fails closed at anchored file hashes, manifest hash,
  and semantic validators even after coherent pins+manifest regeneration:
  forged provenance QEMU status/strict hash, emitter relaxed-hash reuse,
  altered oracle event count, static stack forged `PASS`, `signal:`/`timeout`
  QEMU tokens, altered artifact/input logs, and extra/unlisted/private-path
  runtime evidence files.
- Recorded overlay canary forgery (changed bucket/results, stderr, swapped
  relaxed/strict emitter hash) and malformed/signal/timeout QEMU exits fail.
- Overlay artifact/source drift, staged/extra/unlisted files, symlinks, and
  private host paths fail closed.
