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
- Gated acceptance ran from the isolated copy through the default
  coordination heavy-job gate with no nested gate invocation. Fresh preflight
  followed by the gated command returned `rc=0` and
  `gated_acceptance=PASS`; the job produced no pressure stop (no exit 79).
- Independent direct-QEMU/exec-trace verification then ran as a second serial
  gated job after a fresh default preflight. It returned `rc=0` and
  `verify_rerun=PASS`. QEMU is pinned `10.2.1`.
- `sha256sum -c .bloodos/work/team-vm-repro/inputs-before.sha256` after both
  runs confirms the checkout's overlay provenance, preserved v3 artifacts/pin,
  VM/ELF/memory/emitter inputs, and guest sources are unchanged. The owner's
  `.bloodos/work/team-vm-evidence-fix/run/` was not written.
- Slot state: both gated jobs exited normally, no `bloodos-heavy-<uid>.scope`
  unit or heavy-job-gate/QEMU process remains, and the heavy slot is released.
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

**Python retirement note (2026-12-27):** the historical independent Python
checker `verify_rerun.py` and `tests/test_stack_reconciliation.py` were removed
from the tracked tree (copies archived under
`.bloodos/work/python-retired/verification-misc/`). The recorded verification
outputs and evidence below remain preserved; active independent rerun coverage
is reduced/unavailable absent a Blood-native replacement.

The historical `verify_rerun.py` read only the fresh isolated outputs and independently:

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

## Dated correction — stack bound reconciled (2026-12-27, later same day)

**Status:** the pending reconciliation above is resolved by a read-only
reconciliation of the final payload ELF (hash-bound to the published
`results.json`), non-public frozen exec-trace/debug logs, and non-public frozen
failure records. Those binary/log artifacts are not included in this
publication; the numeric bounds below are therefore reconciliation findings
against the published source/hash identities, not re-derivable from the
published evidence alone. No compiler, build, QEMU, scope, or Git write was
performed for this correction. Nothing below edits the preserved historical
outputs (`evidence/rerun-verification.json` and its log), the retired `verify_rerun.py`, or
the original caveat; it supersedes the `12048` B / `4336` B figures for any
publication claim.

### Published 6a6a050 input identities and stack bases

- Published `boot/vm-guest-v1/source/guest/vm_guest.blood` SHA-256
  `667404a7e44740a5a9c279f0a4feee240ae7008729676dcab0d1cd896454fba6` matches
  the `PROVENANCE.json` overlay hash and the `results.json` input pin;
  `toolchain/boot_emit/main.blood` SHA-256
  `66a66480d8d4253321181264582ae48616cf7cac231b6abc492632cfef611abf` matches
  the `PROVENANCE.json` upstream pin; `PROVENANCE.json` SHA-256
  `4d71bca36948bf46dd4173ddf2e6316b994ee5a57949d88b5c0ea77540945b5b` matches
  `results.json`. Artifact hashes in `results.json` bind payload
  `a807c11b4aa69718b88daa2852846d83af73bae2992adcc3b29119a37fc12d41`, image
  `4ac06da4f86e0ca75ec3b4e20a7d2c8e80868fbe14773121357f52d3efa6d049`, and
  boot-emit `503373601295115ca827572e5a42004d98fc4e563bbcfc5e6bcd78d3b302f892`;
  the guest source hash is bound by both documents.
- `toolchain/boot_emit/main.blood` maps stack `[0x2001000,0x2005000)`
  (4 pages = 16384 raw bytes), leaves guard page `[0x2000000,0x2001000)`
  absent, sets TSS64 `RSP0 = STACK_TOP = 0x2004ff0`, and its trampoline moves
  `STACK_TOP` into `rsp` then `call`s `main` (`0x418040`) directly, pushing an
  8-byte return address. Main entry `RSP0 = 0x2004fe8`; usable capacity to the
  stack floor is `0x2004fe8 - 0x2001000 = 0x3fe8 = 16360` bytes, not 16384.
  The ELF entry stub at `0x404000` is not invoked on the emitter path.
- In the reconciled final payload, `scenario_negative_fixtures` frame body is
  80 B (88 B including pushed rbp); helper frame bodies are 6064..8880 B
  (6072..8888 B including push). The largest single frame is
  `scenario_permissions` `0x45d9f0`, body 10576 B (10584 B including push),
  with a stack-probe loop of `0x2000` + remainder `0x950`. The earlier helper
  range `4792..7304` B in the preserved rerun summary reflected the
  undercounting parser described below.

### Reconciled bounds

- **Static reachable-call-path bound (all branches/traps):** **15392 B**
  (`0x3c20`), leaving **968 B** slack below 16360 B usable capacity, along
  `main 0x418040 -> run 0x446430 -> check_permissions 0x416420 ->
  scenario_permissions 0x45d9f0 -> owner helper 0x404390 -> 0x4159c0 ->
  0x40c310 -> trap stub 0x47e260`, ending at the trap-call return address.
  Accounting: frames 15240 B + call return-address pushes 56 B + outgoing
  stack-argument adjustments 96 B = 15392 B.
- **Trace-observed call-path bound:** **15304 B** (`0x3bc8`), leaving **1056 B**
  slack, along `main -> run -> check_permissions -> scenario_permissions ->
  0x404390 -> 0x40cad0 -> 0x40c860`. It uses 539 of 756 callsites whose
  return-address transfer block appears in the non-public 60943-line /
  7705-unique-IP success trace; frames 15160 B + 48 B return addresses +
  96 B outgoing stack arguments = 15304 B. This is a static-frame bound over
  executed observed callsites, not a runtime RSP observation (the success run
  has no runtime RSP samples).
- **Why 15392 static exceeds 15304 observed:** the static bound includes an
  unobserved branch through `0x4159c0 -> 0x40c310` plus a non-returning
  trap-call return address, while the trace-observed bound follows only
  executed callsites through `0x40cad0 -> 0x40c860` in the success trace.
  Neither is a measured dynamic maximum; both are allocation models with
  capacity-relative slack, not proof of stack safety or loader/OS enforcement.
- **Why 12048 B is an undercount:** the retired `verify_rerun.py`'s `frame_of` counts only
  the first `0x1000` `sub` in a stack-probe loop, undercounting
  `scenario_permissions` (`0x45d9f0`, 6488 vs 10584), `negative_overflow`
  (`0x42f540`, 4792 vs 8888), and `scenario_allocate` (`0x446790`, 4184 vs
  8280) by 4096 B each; its chosen
  `check_negative_fixtures -> scenario_negative_fixtures -> negative_dyn_bias`
  path omits the deeper `check_permissions -> scenario_permissions` path; it
  omits call return-address pushes and outgoing stack arguments (the chosen
  legacy path recomputes to 12200 B once those and true frames are counted);
  and its `4336` B slack uses 16384 mapped bytes instead of 16360 usable bytes
  (12048 B would leave 4312 B against usable capacity). The `12048` B figure
  is not an established bound and must not be published as stack safety.

### Guard fault evidence, access-type reconciliation, and limits

- Non-public frozen debug log `qemu-debug.log` has one `#PF` (`vector 0xE`)
  at RIP `0x40c86b`, `CR2=0x2000fc8`, `RSP=0x2000fc0`, `RBP=0x2001050`, with
  error code `0x2` (`e=0002`): `P=0`, `W/R=1`, `U/S=0`, `RSVD=0`, `I/D=0`.
  The logged error bits therefore describe a **not-present write** fault on
  the absent stack guard, not a read access; the canonical `PF-GUARD-READ` /
  exit 135 name is an exit-code class, not a read/write classification.
  An earlier non-public stack-review note characterized this fault as a
  "present-write"; that wording contradicts `P=0` in the logged error code and
  is superseded by the actual bits. Residual uncertainty is artifact
  attribution, not access type: the debug trace shows an intermediate layout
  (`main=0x417fd0` vs final `0x418040`) and the debug payload binary is
  unretained and not hash-bound to either failed or final payloads.
- The faulting instruction `mov %rbx,-0x88(%rbp)` at `0x40c86b` in function
  `0x40c860` (frame body `0x90` = 144 B; 152 B including rbp) is matched from
  the final payload disassembly plus the debug trace's observed
  `0x404390 -> 0x40cad0 -> 0x40c860` path; the debug registers independently
  show `RBP-0x90=RSP` and `RBP-0x88=CR2`. Because the debug binary itself is
  unretained and its layout differs from the final payload, the exact decoded
  instruction/function identity for the debug fault is inferred, not proven
  against that binary.
- Depth from main entry `RSP0` to `CR2` is 16416 B (`0x4020`):
  56 B below the stack floor for `CR2` and 64 B below the floor for `RSP`.
  Non-public frozen failure records `gated-02-pf-guard-stack` and
  `gated-03-prepare-stack-nesting` each record `exit:135` for
  `guest64a`/`guest64b`/`guest128` and `expected exit:201, got exit:135`;
  their retained payload hashes (`b51f6f19...` and `26e0365a...`) differ from
  the final payload and their payload binaries are not retained. They cannot
  be disassembled, and the debug fault remains diagnostic evidence of the
  guard-overflow mechanism only, not an exact failed-artifact proof.
- Limits: neither bound is a runtime RSP measurement, dynamic maximum, or
  proof of loader/OS enforcement. Success QEMU `exit:201` remains own gated
  warm emulator evidence with independent review pending, no
  publication/namespace pin, and no page-table installation, payload
  copy/execution, booted-OS, Ubuntu compatibility, security, performance, or
  release claim. Historical `evidence/rerun-verification.json` and its log
  remain preserved outputs of the undercounting retired Python checker and are
  not hand-edited; regenerating them would require a Blood-native replacement
  and a separate gated rerun (not performed in this reconciliation). The
  historical Python regression tests checked these published identities,
  historical preservation, stack-base derivation, and corrected-claim
  constraints without builds, QEMU, or scratch dependencies; those tests are
  now retired with Python removal.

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
- Retired Python `verify_rerun.py` and `tests/test_stack_reconciliation.py` —
  historical independent checker and regressions, removed on 2026-12-27.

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
