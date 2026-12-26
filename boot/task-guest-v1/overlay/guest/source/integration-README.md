# guest-tasks integration experiment

Status: isolated QEMU guest integration experiment (self-run), not a kernel scheduler,
preemption mechanism, context switch, syscall ABI, enforcement boundary, security proof,
or booted-OS release claim.

## Files and scope

- `guest/` stages the published `components/scheduler/scheduler.blood` and
  `components/ipc/ipc.blood` byte-identically beside `main.blood` and two namespace-level
  guest shims: `ipc_guest.blood` and `scheduler_guest.blood`. The shims initialize
  caller-owned storage in place (`Realm.init_guest`, `Scheduler.init_guest`) so
  value-returning `Realm.new`/`Scheduler.new` aggregate temporaries do not overflow the
  four-page v3 guest stack.
- `main.blood` stores both bounded model values in the fixed 16 KiB guest scratch window
  `[0x02008000, 0x0200c000)` (v3 `PT_STACK` entries 8..11, RW+NX, outside the four-page
  stack) using the v3 handoff slice header over the dedicated bitmap pages. It runs the
  deterministic cooperative task/IPC scenario in three helper phases to keep nested stack
  frames bounded, then measures the stack canary high-water mark.
- `guard/guard.blood` writes to the absent v3 normal stack guard page `0x02000000` from the
  real mapped stack; the v3 `#PF` handler on IST1 must report QEMU exit 135.

## Expected guest results

- Positive guest exit `179` (`(89 << 1) | 1`): status 89 means all scenario assertions and
  audits passed, and the measured canary bucket is 25 x 512 = 12,800 B upper bound
  (bounds 12,289..12,800 B of the 16,368 B available stack region before the guard).
- Guard probe exit `135` (absent normal stack guard).
- Static frame-sum path from decoded entry: 12,144 B of stack-frame reservations
  (12,240 B including estimated call/frame overhead), leaving 4,128..4,224 B static
  headroom and 3,568 B headroom at the runtime canary upper bound.
- Repeated QEMU runs at `-m 64M` (x2) and `-m 128M` must return the same status; embedded
  v3 W^X static layout checks must pass.

## Integration caveats (owner follow-up)

- The published v3 boot emitter's raw executable-segment byte scan rejects a valid
  `jmp rel32` displacement containing bytes `0f 05` in compiled
  `scheduler.Scheduler.spawn`. The isolated experiment temporarily disabled that raw byte
  loop in its staged emitter copy (tracked v3 pins unchanged) and independently confirmed
  via disassembly that there are zero decoded `syscall` instructions. The boot/toolchain
  owner should replace the raw byte scan with an instruction-aware syscall check before
  merging this guest fixture into `boot/test.sh`.
- The `PT_STACK` entries 8..11 scratch window is outside the handoff reserved ranges; this
  experiment does not initialize or exercise the physical-frame allocator. A future
  boot/kernel integration must reserve/track this window before sharing it with the
  allocator.
- No tracked repository files were modified by this experiment.
