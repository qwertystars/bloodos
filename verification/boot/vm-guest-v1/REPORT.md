# Independent gated rerun — frozen `boot/vm-guest-v1` overlay

Scope: independent, warm-toolchain-only gated reproduction of the frozen
`boot/vm-guest-v1` mapping-plan overlay in an isolated copy, plus direct
verification of the fresh run's QEMU outcomes, ELF bias/rollback checks,
W^X/no-syscall checks, helper coverage, stack-fault fix, genuine Blood test
results, and provenance. This evidence is separate from the owner self-run in
`.bloodos/work/team-vm-evidence-fix/`; that scratch and all implementation files
under `boot/vm-guest-v1/`, preserved v2/v3 pins/artifacts, and Git state were
not modified.

## Method and slot discipline

- Fresh default preflight was run before each heavy gate invocation. Both
  passed (`rc=0`, `MemAvailable` 10.99 GiB and 10.68 GiB, admission required
  9.00 GiB, reserve after 4 GiB budget 5.00 GiB, user systemd scope available;
  host swap free 3.22 GiB). See `evidence/preflight-runs.log`.
- Inputs (`boot/`, `toolchain/`, `components/{vm,elf,memory}/`, and root docs)
  were copied into checkout-local scratch
  `.bloodos/work/team-vm-repro/isolated/`; the only toolchain copied was the
  warm pinned toolchain inputs/cache (no cold provisioning).
- Gated acceptance ran from the isolated copy through
  `python3 -B coordination/scripts/heavy_job.py run --` with no nested gate
  invocation. Fresh preflight followed by the gated command returned `rc=0` and
  `gated_acceptance=PASS`; the job produced no pressure stop (no exit 79).
- Independent direct-QEMU/exec-trace verification then ran as a second serial
  gated job after a fresh default preflight. It returned `rc=0` and
  `verify_rerun=PASS`. QEMU is pinned `10.2.1`.
- `sha256sum -c .bloodos/work/team-vm-repro/inputs-before.sha256` after both
  runs confirms the checkout's overlay provenance, preserved v3 artifacts/pin,
  VM/ELF/memory/emitter inputs, and guest sources are unchanged. The owner's
  `.bloodos/work/team-vm-evidence-fix/run/` was not written.
- Slot state: both gated jobs exited normally, no `bloodos-heavy-<uid>.scope`
  unit or `heavy_job.py`/QEMU process remains, and the heavy slot is released.
  Task-specific scratch was cleaned after evidence capture.

## Fresh isolated gated acceptance (`rc=0`)

The fresh isolated run passed the overlay's lightweight suite, byte-identical
11-file staging, `blood check`, host VM tests, freestanding guest build, v3
emitter build, emit/W^X check, three QEMU boots, and strict evidence binding:

- `gated-lightweight.txt`: provenance check PASS (20 overlay files), static
  review PASS, independent fixtures 6/0, reference model 7/0, independent
  oracle 6/0, mutation check PASS (7 guest + 2 model + 3 staging rejections),
  negative evidence regressions 9 passed / 8 regressions rejected,
  `verify_overlay=PASS`, `run_all_rc=0`.
- Artifacts (deterministic; byte-identical to the owner run's recorded hashes):
  - `guest-map-payload.elf`
    `a807c11b4aa69718b88daa2852846d83af73bae2992adcc3b29119a37fc12d41`
  - `guest-map-image.elf`
    `4ac06da4f86e0ca75ec3b4e20a7d2c8e80868fbe14773121357f52d3efa6d049`
  - `boot-emit`
    `503373601295115ca827572e5a42004d98fc4e563bbcfc5e6bcd78d3b302f892`
- Fresh QEMU status (`evidence/fresh-run/logs/qemu-status.txt`): QEMU 10.2.1;
  `guest64a exit:201`, `guest64b exit:201`, `guest128 exit:201`; stderr files
  empty.
- Genuine Blood host test output (`host-tests.log`, owner-produced by the
  pinned patched compiler's real `test --engine vm` run):
  `ok listed=0 picked=6 executed=6 passed=6 failed=0 skipped=0 refused=0`.
  Fresh `build-guest.log`/`build-emit.log`/`check-guest.log` report
  `ok: built guest.map.main`, `ok: built boot.emit.main`, and `ok: check`.
- W^X/no-syscall: `wx-check.log` reports `emitted_wx_static_ok`; image has 6
  PT_LOAD segments, payload has 2; image carries payload bytes verbatim.
- Provenance/evidence binding: isolated `PROVENANCE.json` is byte-identical to
  checkout (SHA-256
  `4d71bca36948bf46dd4173ddf2e6316b994ee5a57949d88b5c0ea77540945b5b`),
  pinning 20 overlay files, 7 upstream owner inputs, 11 stage entries
  (`stage-manifest.sha256` SHA-256
  `595583f92735695034d19e48dd3d023e8f259059003beab1181c6b711f218b06`),
  input hashes, and v3 pins. `results.json` binds
  `provenance_sha256`, recomputed `overlay_state_sha256`
  (`f84e82823e341bbaa36f74e85a220d3d9c1da7d3d59bd82ae616dd99fb46ff25`),
  input pins, stage manifest, artifacts, and sanitization; both overlay
  validators passed (`check_evidence: PASS`, `verify_heavy_evidence=PASS`).

## Independent verification (`rc=0`, `verify_rerun=PASS`)

`verify_rerun.py` read only the fresh isolated outputs and independently:

- **Real QEMU outcomes:** booted the freshly emitted `guest-map-image.elf`
  directly with QEMU 10.2.1 (`-m 64M` twice and `-m 128M`, plain
  `isa-debug-exit` at `0x501`); all returned normal `exit:201` with empty
  stderr. A 64M `-d exec` trace showed all scenario/check entry points and all
  nine negative-fixture helper entry points executed
  (`7705` unique guest IPs; see `evidence/rerun-verification.json`).
- **ELF bias:** comment-stripped guest source retains the corrected positive
  ET_DYN bias (`0x301000`, map end `0x302000`, entry `0x301010`) plus forged
  zero/unaligned bias, map start/end, entry, kind, and span-overflow refusal
  assertions. Lightweight independent fixtures (6/0), reference model (7/0),
  and independent oracle (6/0) were re-run directly in the isolated copy and
  passed; the real guest `negative_dyn_bias` helper executed before exit 201.
- **Rollback:** all cross-word packed-bitmap rollback poststate assertions are
  present in comment-stripped source (`state_w`/bitmap word/free/allocated
  counts, page paddr sentinels, frame states 31/32/33); the real guest
  `negative_rollback` helper executed; host/independent fixtures passed.
- **W^X/no-syscall:** independently ran
  `boot/tests/hardening/check_emitted_wx.py` on the fresh image (PASS, full
  effective-permission page-table/GDT/TSS/IDT/handoff checks); raw scan of
  executable payload segments found zero `0f 05`; `objdump -d` found zero
  decoded syscall instructions.
- **Helper coverage and stack-fault fix:** from the fresh payload's ELF64 GOT
  and disassembly, independently reconstructed the call graph:
  `main -> run -> 5 checks`; `scenario_negative_fixtures` directly calls all
  nine helpers in source order (`negative_rollback`, `negative_dyn_bias`,
  `negative_overflow`, `negative_zero_fill_sum`, `negative_guard_bounds`,
  `negative_low_guard`, `negative_unaligned_zero_fill`,
  `negative_crosspage_zero_fill`, `negative_permissions`). Source shows
  `check_prepare` calls `validate_tiny_exec` then `scenario_prepare`
  sequentially. Disassembly frames `scenario_negative_fixtures` at 88 B
  (helper frames 4792..7304 B); the checker's prior bounded subset frame-sum
  estimate from entry was 12048 B (recorded slack 4336 B), which omitted some
  owner-helper and probe-loop frames and is not an established maximum or a
  static stack-safety claim; see the stack-bound caveat below. Real QEMU exit
  is accordingly 201, not the prior stack-overflow exit 135; all nine helper
  entry points executed in the trace.
- **Provenance:** checked all 20 overlay file hashes, 7 upstream/visible owner
  inputs, v3 pins, 11 stage entries/owners, isolated-vs-checkout byte equality
  of overlay and inputs, fresh-run result binding, and sanitized logs (no
  user-home path prefix or checkout paths).

## Stack-bound caveat (2026-12-27)

The fresh-run `evidence/rerun-verification.json` and
`evidence/rerun-verification.log` are preserved unchanged and record the
original `max_static_stack_path_bytes=12048` and
`static_stack_slack_bytes=4336` estimates. A later non-public scratch stack
review (`.bloodos/work/team-vm-stack-review/STATUS.md`, not included in this
publication) reports a static reachable-call-path bound of 15392 B (968 B slack
against 16360 B stack capacity) and a trace-observed call-path bound of
15304 B (1056 B slack), versus the prior 12048 B estimate. The review
identifies omitted owner-helper frames (for example `0x404390` with frame body
`0xf50`) and probe-loop frame accounting as reasons the prior estimate
understates the bound. The 12048 B figure is therefore not an established
maximum and must not be presented as static stack safety; owner reconciliation
and tracked regression coverage remain pending. The QEMU exit 201 outcome
confirms this frozen binary run only and does not resolve the stack-bound
discrepancy.

## Evidence index

- `evidence/fresh-run/` — fresh isolated gated run outputs copied verbatim
  from isolated scratch (already sanitized by the owning command):
  `results.json`, `logs/` (QEMU status/stderr, host tests, build/check/stage,
  W^X, input hashes, stage manifest, validators), gated driver logs, and
  `gated-acceptance-driver.log` (`gated_acceptance=PASS`).
- `evidence/rerun-verification.log` /
  `evidence/rerun-verification.json` — second gated job output and sanitized
  structured summary (direct QEMU statuses, trace coverage, original
  disassembly stack estimate, fixture reruns, limits); preserved unchanged,
  with the stack-bound discrepancy flagged in the caveat above.
- `evidence/preflight-runs.log` — both fresh default preflight outputs with
  caller/session scope identifiers sanitized to `<caller-scope>`, `<uid>`, and
  `ptyxis-spawn-REDACTED.scope` placeholders before publication.
- `evidence/MANIFEST.sha256` — command-generated SHA-256 manifest for the
  evidence files above (verified with `sha256sum -c`).
- `verify_rerun.py` — independent checker (run only through `heavy_job.py`).

## Limits and non-claims

This remains a pure mapping-plan model and bounded scenario library. The rerun
does not install page tables, map memory, copy payload bytes, zero-fill
physical pages, create stacks, relocate or execute payloads, or provide
boot/loader/kernel/userspace enforcement, isolation, loader conformance,
Ubuntu compatibility, security, performance, or release evidence. Host Python
fixtures/static checks are host-side only, not Blood semantics or guest
execution; fixtures use inline synthetic ELF metadata rather than the Ubuntu
`dash` payload. The QEMU run is warm emulator evidence for the pinned frozen
overlay, not independent source review, cold-provisioning proof, hardware, or
booted-OS evidence. The original 12048 B frame-sum estimate, QEMU exit 201,
and other checks above are bounded warm mapping-plan evidence only; no static
stack-safety claim is made and the 12048/15392/15304 B discrepancy remains
pending owner reconciliation. Preserved v2/v3 pins/artifacts remain unchanged
and no `vm-guest-v1` artifact namespace/pin is published.
