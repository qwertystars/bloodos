# STATUS — boot/task-guest-v1

Status: **Python verification tooling retired; historical integrated
lightweight package PASS; publication dependencies and Blood replacement
verification pending**. Owned scope: `boot/task-guest-v1/` plus scratch
`.bloodos/work/team-task-integration/` (removed after runs). No shared files,
boot-level docs/coordination registers, v3/v2/legacy pins, or other lanes were
edited. All lane Python tools, helpers, generators, tests, overlay Python
copies, and generated `stage/` copies were removed and preserved under
the task retirement archive; `run.sh` and
`overlay/boot/test.sh` are fail-closed retirement stubs that invoke no Python
or external helper. No compiler/emitter build, Blood VM execution, QEMU, heavy
scope, external scratch, Git writes, delegation, or waits were used in this
retirement pass.

## Completed

- [x] Read `PROJECT.md`, mandatory boot/coordination guides, and the frozen
      `team-task-release`, `team-task-runtime`, and runtime-review inputs;
      converted the lane into a portable opt-in package at `boot/task-guest-v1/`
      with no sibling-lane runtime dependency.
- [x] Reconciled the release package with the frozen gated passing run:
      exact corrected startup-tail decoder (`3u64`,
      `7542b2cdd24cdd6a133b9bb34688ac00eb09a4c639cc29f88bfcf5ba424c3253`),
      canonical repo-relative patch `0004` (`6907e0f8…`) plus frozen `0001`
      (`4992abe2…`) and integrated `00-04` (`2070457f…`), identical strict
      emitter sources, fresh strict `boot-emit` `765879c1…` (built twice,
      13/13 decoder tests, 50/50 + 23/23 fixture regressions), and byte-identical
      guest/guard artifacts and sources. Recorded overlay logs retain the older
      relaxed `boot-emit` `b8b3663b…` as recorded-only evidence, explicitly
      distinct from the strict runtime emitter.
- [x] Integrated sanitized frozen runtime evidence under `evidence/runtime/`
      (4 JSON + 30 logs + generated `MANIFEST.json`; no binaries copied) with
      anchored hashes, semantic cross-checks, and private-path rejection.
- [x] Preserved v3 pins/artifacts (and v2/legacy pins) verified on every
      command: v3 pin manifest `321f39c9…`, `boot-image.elf` `bd5be4d7…`,
      `kernel-payload.elf` `67550f54…`; v3 pin bytes equal
      `boot/out/v3/SHA256SUMS`.
- [x] Retired all 15 lane Python files (tools, helpers, generators, tests,
      overlay evaluation copies, generated `stage/` duplicates) after
      byte-exact preservation under the task retirement archive;
      removed the generated `stage/` tree with its generator and converted
      `run.sh` and `overlay/boot/test.sh` to fail-closed retirement stubs.
- [x] Historically added the reproducible lightweight runner (`run.sh`) and
      generated clean staging (`stage/`, 41 entries), `pins.json`,
      `evidence/experiment.json`, and `evidence/lightweight.txt`; the runner,
      stage builder, and generated stage were retired in this pass and frozen
      pins/evidence remain unchanged.
- [x] Added historical parity/model/tamper controls: independent 50-event/
      78-assertion host-static scheduler/IPC model, ELF geometry/scans/static-
      frame audit, recorded-only overlay canary checks, conservative static-stack
      `UNKNOWN` separation, runtime anchor/semantic forge rejection (even with
      coherent pins+manifest regeneration), signal/timeout exit refusal,
      extra/unlisted/symlink/private-path rejection, and preserved-pin drift
      refusal. These Python controls are now retired and preserved under
      the task retirement archive; Blood replacements are
      pending.
- [x] Explicitly separated the 50-event/78-assertion model from actual QEMU
      observable outputs: QEMU reports only version string and normal exit
      tokens (`exit:179` x3 -> guest status `89`, bucket `12800 B`, bounds
      `12289..12800 B`; guard `exit:135`), with no runtime event trace.
- [x] Preserved conservative static stack status as **UNKNOWN**
      (`unresolved_reachable_stack_or_call_unknown`, `full_stack_safety_pass=false`,
      known allocation lower bound `12399 B`, memory-reference bound `12391 B`,
      `5` reachable dynamic stack-pointer unknowns, available `16360 B`,
      headroom `3961 B`); runtime canaries never resolve it.

## Evidence pointers

- `evidence/lightweight.txt` — frozen pre-retirement runner transcript (pins
  check, clean stage, stage verify, experiment, 11-test mutation/parity/tamper
  suite).
- `evidence/experiment.json` — frozen pre-retirement experiment result
  (`type=task_guest_v1_experiment`, `status=PASS`, parity, runtime evidence,
  `qemu_observable_evidence`, `recorded_overlay_canary_evidence`,
  `static_stack.status=UNKNOWN`, separation, non-claims).
- `evidence/runtime/` + `MANIFEST.json` — frozen sanitized gated runtime
  provenance/emitter/oracle/stack JSON and 30 logs.
- `pins.json` — frozen pre-retirement pinned inputs; `overlay/` — Blood
  overlay sources/artifacts/patches with Python copies retired; `run.sh` and
  `overlay/boot/test.sh` — fail-closed retirement stubs. Removed Python
  validators, tests, generators, and stage copies are preserved under
  the task retirement archive.

## Publication dependencies (outside this lane; not performed here)

1. **Boot index/docs owner:** index `boot/task-guest-v1/` as an additive,
   opt-in, not-auto-applied overlay in `boot/README.md`/`boot/AGENTS.md` (and
   any boot-owned inventory index), keeping v3/v2/legacy pins/artifacts/docs
   byte-unchanged and the self-run frozen QEMU / static-UNKNOWN labels explicit.
2. **Coordination one-writer owner:** update repository/status/root-cause/gate
   registers and `coordination/manifest.json` if/when required by policy, and
   regenerate `coordination/evidence/orchestration/input-profiles.json` with its
   owning generator because the tracked tree changed; do not edit historical
   orchestration logs/JSON by hand.
3. **Independent review and fresh gated rerun:** current QEMU evidence is the
   frozen self-run `team-task-runtime` gated pass, verified structurally and by
   historical anchors only. Publication/release claims still need an authorized
   fresh gated rerun under the mandatory heavy-job gate with pinned QEMU 10.2.1
   (no nested scope), reproducing strict emitter `765879c1…`, identical
   artifacts/sources, 13/13 decoder tests, 50/50 + 23/23 fixtures, and QEMU
   `exit:179`/`exit:135`, plus independent review of this integrated package.
   The lane's Python runner and fixture tooling are retired; Blood replacements
   are required before rerunning. Do not claim that rerun occurred here.
4. **Artifact namespace decision:** this lane publishes no
   `boot/out/task-guest-v1/` directory and no
   `boot/expected-sha256sums.task-guest-v1`. If boot owners choose to publish
   an artifact namespace/pin, it must remain separate from preserved v3/v2/
   legacy pins and be generated by its owning command.
5. **Optional orchestration opt-in:** if an orchestration suite is added, keep
   it opt-in/disabled by default, copy pinned inputs into isolated scratch, and
   route only a Blood replacement lightweight runner or explicitly authorized
   gated path through the heavy-job policy; never auto-apply the overlay to
   `boot/test.sh`.
6. **Remaining product/owner gaps:** dynamic `C3`/CFG return targets, supported
   ISA surface, boot-bridge decoder scope, pinned compiler-patch raw loop, the
   conservative dynamic stack-pointer `UNKNOWN`, fixed guest scratch window
   reservation outside the handoff reserved ranges, and any future merge of the
   guest fixture into `boot/test.sh` remain open at their owning lanes. No
   broadcast/release claim is made from host-static or frozen self-run evidence.
