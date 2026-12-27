# Independent static and gated runtime review — integrated boot v3

Scope: independent verification of the integrated v3 candidate against earlier
concerns. Inspected `boot/out/v3/boot-image.elf` and
`boot/out/v3/kernel-payload.elf` (pins in `boot/expected-sha256sums.v3`), source,
fixtures, handlers, and controls. No edits outside `verification/boot/v3/`; no
Git writes. Sanitized evidence is in this directory's `evidence/`.

**Python retirement note (2026-12-27):** the independent Python checkers
`verify_static.py` and `runtime_check.py` were removed from the tracked tree
(copies archived under `.bloodos/work/python-retired/verification-misc/`).
The historical static/runtime evidence below is preserved unchanged.
`run_gated_runtime.sh` now refuses outside an already-verified heavy scope,
does not invoke Python directly, and calls the shell-native reduced checker
[`runtime_check.sh`](runtime_check.sh) (pin/log/basic QEMU checks; GDB and full
independent synthetic status checks are reduced/not reproduced). The
`boot/test.sh` harness itself is outside this lane and still uses its own
runtime helpers/tooling; any rerun remains gated by the coordination owner.

## Static result

The historical `verify_static.py`: **95 PASS / 0 FAIL** (own ELF/page-table walker, setup-order
byte check, GDT/TSS/IDT, all 256 gates, handler disassembly/emulation, probe
generator). Verified:

- Artifact pins and payload byte copy; all paging entries supervisor (U/S=0),
  effective RW ANDed across levels, no effective W+X anywhere, only boot RX
  `0x100000` and exact payload RX pages executable, low 1 MiB R+NX, GDT/TSS
  RW+NX, IDT R+NX, tables/stack/handoff/bitmap RW+NX, absent guards
  `0x2000000`/`0x200f000`, absent payload holes.
- `ltr 0x18` before paging, EFER.NXE before CR0.PG; TSS64 limit 0x67 base
  `0x101100`, RSP0 `0x2004ff0`, IST1 `0x2013ff0`, I/O map base 0x68; trampoline
  stack/call/out 0x501.
- Present IDT gates vectors 6/8/11/13/14 (selector8 IST1 type 0x8e); other 251
  gates valid not-present interrupt gates (selector8 type0x0e), so `int 0x81`
  raises #NP and delivery failure on absent IDT[11] raises #DF.
- #UD handler forwards EDI; GP/NP/DF constants 0x48/0x46/0x49; #PF handler
  decoded/emulated over 13 error-code/CR2 vectors: P=0 before I/D, RSVD on
  P=0/P=1 first, 64-bit CR2 guard compares, P=1 I/D/W/other values.
- 30 fixed probe controls: FAULT-GP out-of-limit DS selector 0x28 (not null
  SS); stack-overflow CR2 `0x2000fe8`; NP/DF use `int 0x81`; reserved bit 40;
  start stubs/tails/no `0f 05`.
- `validate_fixtures.py` and offline early-map reference model 15/15 pass
  (offline model only, not a booted early-map guest harness).

Corrected items rechecked: `boot/tests/hardening/qemu_status.py` maps normal
exit vs signal vs timeout distinctly (`exit:7`, `signal:15`, timeout); real
non-fixture `check_emitted_wx.py` now accepts the actual v3 positive image;
spec 01 target layout/invariants match actual payload extents and intentional
GDT/TSS/page-table RW+NX.

## Gated runtime result (sole heavy slot, isolated copy, warm toolchain)

- Fresh preflight passed: `MemAvailable=11.02 GiB`, admission required
  `9.00 GiB`, reserve after budget `5.00 GiB`, systemd user scope available.
- `run_gated_runtime.sh` self-gated through the coordination heavy-job gate at
  the time of the recorded run, snapshotted current inputs into checkout
  `.bloodos/work/v3-independent-runtime-*`, used the warm toolchain (no cold
  provisioning), ran isolated `boot/test.sh`, and cleaned the snapshot. Source
  artifacts remained pinned and unchanged.
- `boot/test.sh`: **88 PASS / 0 FAIL**, including QEMU subprocess status
  regression and all 30 synthetic WX/fault controls using `expect_status`
  (`exit:`/`signal:`/`timeout` tokens).
- Historical independent `runtime_check.py`: **81/81 PASS**, including signal-aware QEMU statuses: positive `-m 64M/96M/128M` -> 85 normal exits,
  negative 83, overflow 3, skip-call 1, hang bounded timeout, raw ELF64
  rejection 1 + PVH diagnostic, all 30 fixed probes with expected exits.
- Independent GDB checks verified stack/trap behavior: positive out state
  normal stack RSP `0x2004ff0`, RAX 42, RDX 0x501; all exception traps had
  handler RSP on IST1 range (observed `0x2013fc0`), IF=0, TSS.IST1 `0x2013ff0`,
  CR0.WP/PE set; stack-overflow CR2 `0x2000fe8` ecode 2; exception guard CR2
  `0x200f000` ecode 0; reserved PTE CR2 `0x500000` ecode RSVD bit; GP ecode
  0x28; NP ecode 0x40a; DF ecode 0; detached QEMU exits matched 135/137/145/
  141/147/85.

Evidence: `evidence/static-checks.log`,
`evidence/gated-runtime.log`. Harness note: the first invoking attempt aborted
after isolated `boot/test.sh` (88/0) on a stale local expected-count grep
before independent checks; the harness was changed to parse pass/fail
generically and the run was repeated from a fresh preflight above.

## Remaining actionable correction

- `boot/hardening-specs/04-qemu-controls.md` opening still says “this
  static-only scratch work ran none of them”; update that historical sentence
  and add the independent v3 result reference (`verification/boot/v3/REPORT.md`)
  in the owning boot lane. No boot code/artifact defect found.
