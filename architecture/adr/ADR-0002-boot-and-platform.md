# ADR-0002: Boot and platform path

- **Status:** Proposed provisionally for experiments; not a final boot format or ABI.
- **Related:** [ADR-0001](ADR-0001-architecture-shape.md),
  [ADR-0003](ADR-0003-compiler-runtime-bootstrap.md), [../INTERFACES.md](../INTERFACES.md) I1,
  [../GATES.md](../GATES.md) G1/G2/G4/G7.

## Context and evidence

The current v2 boot milestone (`boot/kernel/main.blood`, `boot/kernel/memory.blood`,
`toolchain/boot_emit/main.blood`, `boot/test.sh`, `boot/out/`) creates a pinned static ELF32
multiboot1 image (`809ddf3f…`) containing a Blood-emitted setup/GDT/IDT/trampoline, a 64-bit
multiboot `EAX`/`EBX` handoff and memory-map/allocator probe, and an embedded static ELF64 Blood
payload (`fa6144fd…`). Published static review
([verification/boot/V2-STATIC-REVIEW.md](../../verification/boot/V2-STATIC-REVIEW.md)) confirms
hashes/headers/provenance, zero literal `0f 05` syscall bytes in v2 artifacts, `ud2`/IDT vector-6
`#UD` trap handling, page-table W^X/NX claims for payload/page-table/stack/handoff/bitmap pages,
and the static reservation/handoff table. The independent warm heavy rerun
([verification/boot/V2-HEAVY-RERUN.md](../../verification/boot/V2-HEAVY-RERUN.md), clean wrapper
exit under `heavy_job.py`, warm validated toolchain only) verifies `boot/test.sh` 53 PASS/0 FAIL,
artifact byte equality, independent QEMU exits (64/96/128 MiB=85; negative=83; overflow=3;
skip-call=1; hang timeout=124; raw ELF64=1+PVH), GDB runtime handoff magic/count 7, bitmap
zero-before/expected-sampled-after words, and `#UD` trap state; the earlier
[V2-HEAVY-VERIFY.md](../../verification/boot/V2-HEAVY-VERIFY.md) remains preserved with its
review-harness false negatives documented. Cold provisioning from source/patch remains pending.
Remaining risks/follow-up ([boot/V2-RUNTIME-FOLLOWUP.md](../../boot/V2-RUNTIME-FOLLOWUP.md)): boot/
IDT page remains RWX under `PD[0]`; absent stack guard is an unhandled `#PF` (only `#UD` has a
gate); guest trusts multiboot pointers/RAM below 1 GiB; reserved-range/cstring/non-type-1 checks
are partial; emitter read-size/parser/provisioning details remain. Preserved historical v1
artifacts/evidence ([verification/boot/REPORT.md](../../verification/boot/REPORT.md),
`boot/out/legacy-v1/`) are separate; their compiler trap-helper Linux `write`/`exit_group` syscalls
were reachable on checked-overflow/trap paths but unexecuted on the successful traced path. The
host emitter/toolchain build still uses host LLVM/LLD/libc (plus a pinned Blood patch/freestanding
mode); the guest probe is not an OS, kernel, init, user-mode/scheduler, driver, serial, UEFI, or
hardware boot.
Memory storage/fixture rechecks ([verification/memory/RECHECK.md](../../verification/memory/RECHECK.md),
[RECHECK-UPDATE.md](../../verification/memory/RECHECK-UPDATE.md)) verify the updated dedicated
2-page bitmap contract, corrected overflow boundary, and legacy-v1/provisional-v2 source-derived
layouts in host tests; v2 static review confirms mirror equality/layout and the warm rerun observes
the guest probe/handoff/bitmap samples, while cold provisioning and boot-owner mapping/alias
validation, partial reservation coverage/loader trust, and unhandled guard faults remain.
Verified facts are in [../REFERENCES.md](../REFERENCES.md). Research shows normal native builds
still require LLVM/Clang/libc and no general bare-metal target exists
([research/blood/REPORT.md](../../research/blood/REPORT.md)). Historical evidence shows
firmware/boot/real hardware are part of qualification, not implied by QEMU (PP-7;
`research/systems/historical-os.md`; `research/systems/nixos-omarchy.md` testing lesson "no machine
here is real").

## Decision (provisional)

1. **Define the Boot contract (I1) independently of loader format.** A versioned boot manifest/
   selection/attempt/readiness/recovery handshake is the shared boundary; serialization/struct
   layout remains experimental. Boot is not allowed to freeze an ABI.
2. **Keep v2 multiboot1/QEMU probe (and preserved historical v1) only as development seeds.**
   Static review and the independent warm heavy rerun validate the pinned probe's
   structure/hashes/QEMU/GDB behavior and memory/provenance consistency, but cold provisioning from
   source/patch remains pending and remaining hardening issues (boot/IDT RWX, unhandled `#PF`,
   loader pointer trust/partial page checks, emitter/provisioning details), hand-encoded
   bridge/dispatch, and host LLVM/LLD/libc emitter/toolchain build cannot satisfy G2 or be presented
   as production boot architecture. Complete cold provisioning and fixes before extending the probe.
3. **Target a Blood UEFI boot path as the production bring-up path on x86_64**, tested first under
   OVMF/QEMU with fixed profile, then physical reference hardware. The boot manager/app, kernel
   loader/handoff, and boot-state logic are Blood components. Firmware/UEFI, microcode, and hardware
   are declared external boundaries, optionally measured/attested where platform support exists.
4. **Provide normal slots (A/B or equivalent) plus an independent recovery entry.** Integrity is
   checked against the manifest/generation before normal boot; attempts are durable and bounded;
   readiness verification gates commit/default advancement; failure selects previous committed
   slot or recovery. Recovery works without normal root/services/auth.
5. **Do not put a foreign bootloader/kernel in the base.** GRUB/systemd-boot/LinuxBoot/kexec or a
   Linux kernel may serve only as comparison/test artifacts outside the base claim. A future
   secondary architecture (e.g., arm64 UEFI/device-tree) is deferred until the x86_64 path passes
   gates and a real hardware target justifies it.
6. **Driver/platform bring-up interface** exposes mediated MMIO/DMA/IRQ/device discovery to
   isolated user-space drivers; kernel boot does not grant ambient hardware authority to services.
   Platform intrinsics required to enter/exit modes or perform privileged operations are a minimal
   audited Blood-emitted interface (see ADR-0003).
7. **Measurement hooks:** firmware/boot/kernel/init stages emit target-side observations usable by
   evaluation `boot_measurement`, without relying on host estimates.

## Alternatives considered

| Alternative | Why not provisional choice |
|---|---|
| Keep multiboot1/QEMU fixture as production boot | QEMU-specific, 32-bit entry/trampoline limitations, no real firmware/UEFI/secure-boot/TPM/physical qualification; cannot support real Ubuntu-equivalent boot surface |
| GRUB/systemd-boot/coreboot payload as base | Brings foreign boot code/TCB and Linux-ecosystem assumptions into base; useful only as temporary lab harness, not all-Blood target |
| LinuxBoot/kexec/Linux kernel as boot foundation | Reintroduces Linux and undermines independence/all-Blood; only optional non-Blood compatibility domain could use a guest kernel, never base boot |
| Direct BIOS/MBR path | Legacy hardware direction conflicts with modern firmware/security requirements; UEFI is the reference x86_64 path |
| Multiboot2 or custom bare-metal protocol as final | Might simplify early emulator bring-up, but does not solve real firmware/production updates; keep formats behind I1 and test via experiments |
| UEFI Blood app + OVMF then hardware | **Selected provisional path**; explicit external firmware boundary, enables measured/negative tests and physical bring-up; costs UEFI implementation/external firmware trust to be declared |
| Add arm64/U-Boot/device-tree now | Premature breadth; doubles boot/platform work before x86_64 gate; defer until justified |

## Falsifiable tests

- **Boot model:** injected power-loss/failure at every durable boot-state transition yields old,
  fully verified new, or recovery — never an unknown/unbootable half-write. Corrupt manifest/image
  or unverified generation refuses or enters recovery; attempt limit triggers bounded fallback.
  (E05, G2/G4)
- **Booted guest:** OVMF boots a Blood path to a Blood supervisor/init readiness marker with
  target-side timestamps; negative tests show user-mode cannot execute privileged ops/access kernel
  memory; the guest has no unapproved foreign runtime/libc/dynamic libraries. (E03/E05, G2)
- **Isolation/fallback:** failed readiness does not advance default; recovery boots with normal
  root/services disabled; a normal session cannot mutate boot state without authority. (E05/E09,
  G2/G4)
- **Physical/hardware:** reference hardware boot/install/recovery/firmware/suspend/power paths pass
  at G7, or failures are recorded and supported claims narrowed. VM-only pass does not satisfy this.
- **Non-hardening check:** v2 static review, independent warm rerun, and preserved v1 artifacts
  remain labelled seeds (cold provisioning pending; warm rerun is not cold provisioning or
  kernel/init/OS evidence).

## Consequences and reopen triggers

- **Costs:** UEFI app/boot manager and boot-state durability are significant Blood work; firmware
  trust/measurement and Secure Boot/TPM policy remain external-boundary choices; boot format must
  be versioned without freezing early.
- **Reopen if:** OVMF/Blood UEFI cannot reach init within reasonable engineering effort; firmware
  constraints make a Blood boot path incompatible with required hardware; boot/recovery fault tests
  show unacceptable mixed state; real hardware reveals firmware/device assumptions that require a
  different boot/platform split; memory handoff fixes require a different stack/bitmap/multiboot
  contract; or boot-verification findings are not addressed before extending the fixture.
