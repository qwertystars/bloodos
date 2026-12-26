# ADR-0002: Boot and platform path

- **Status:** Proposed provisionally for experiments; not a final boot format or ABI.
- **Related:** [ADR-0001](ADR-0001-architecture-shape.md),
  [ADR-0003](ADR-0003-compiler-runtime-bootstrap.md), [../INTERFACES.md](../INTERFACES.md) I1,
  [../GATES.md](../GATES.md) G1/G2/G4/G7.

## Context and evidence

The existing boot milestone (`boot/kernel/main.blood`, `toolchain/boot_emit/main.blood`,
`boot/test.sh`, `boot/out/`) creates a static ELF32 multiboot1 image containing a Blood-emitted
32-bit entry path, page tables, a 64-bit trampoline, and an embedded static ELF64 Blood payload.
Independent verification ([verification/boot/REPORT.md](../../verification/boot/REPORT.md)) confirms
two clean-cache rebuilds match checked-in hashes, QEMU enters the wrapper, switches to long mode,
calls compiled `main`, and returns via `isa-debug-exit`; GDB/in_asm execution-path and 24 adversarial
emitter negative controls pass. It also records: the setup/GDT/page tables/trampoline are
hand-encoded machine-code bytes in the Blood emitter (only payload `main`/helpers are compiler-
generated Blood logic); the payload contains compiler trap-helper Linux `write`/`exit_group` syscall
instructions that are reachable on checked-overflow/trap paths but unexecuted on the successful
traced path (no guest syscall interface: `EFER.SCE` off/no IDT; the trampoline bypasses the host
startup-stub `exit_group`); the guest is CPL0 with RWX memory, no
`CR0.WP`/NX/guard page, and page tables/stack/payload writable/executable; the 4080-byte stack sits
above the page-directory page; multiboot `EAX`/`EBX`/memory map are ignored; observation is QEMU
`isa-debug-exit` only; and the host emitter build uses host LLVM/LLD/libc (payload build trace
shows no Clang/LLD/libLLVM load, but `blood` loads host glibc). Emitter parser/test gaps remain
(dead check, partial stub-tail/flags validation, unbounded input, non-atomic write, stale output,
weak negative assertions, no pinned hash assertion in `boot/test.sh`). The image has no dynamic
section/libc strings, but it has no kernel/init/user mode/interrupts/syscalls/drivers/serial
console, no UEFI/physical-hardware path, and is a fixture/seed, not an OS or all-Blood build proof.
Memory handoff verification ([verification/memory/REPORT.md](../../verification/memory/REPORT.md))
also finds unresolved layout defects before kernel integration: the bitmap workspace for the
documented window needs two pages while the fixture reserves one; a local `[u64; 1024]` exceeds the
current stack and overwrites page tables; successful init zeroes the entire supplied slice; and
the boot path ignores real multiboot memory info and must refuse zero-usable-frame maps. Verified
facts are in [../REFERENCES.md](../REFERENCES.md). Research shows no native bare-metal target exists
yet and normal native builds require LLVM/Clang/libc
([research/blood/REPORT.md](../../research/blood/REPORT.md)). Historical evidence shows
firmware/boot/real hardware are part of qualification, not implied by QEMU (PP-7;
`research/systems/historical-os.md`; `research/systems/nixos-omarchy.md` testing lesson "no machine
here is real").

## Decision (provisional)

1. **Define the Boot contract (I1) independently of loader format.** A versioned boot manifest/
   selection/attempt/readiness/recovery handshake is the shared boundary; serialization/struct
   layout remains experimental. Boot is not allowed to freeze an ABI.
2. **Keep the current multiboot1/QEMU exit-code image only as a fast development smoke fixture.**
   Its independent verification may validate deterministic emitter/basic payload execution and
   negative controls, but its hand-encoded setup, RWX/no-IDT/no-guard assumptions, ignored
   multiboot info, trap-helper Linux syscall instructions reachable on overflow paths (unexecuted
   on successful trace), and host LLVM/LLD/libc emitter build cannot satisfy G2 or be presented as
   the production boot architecture. Fix the listed emitter/test/safety findings before extending
   it; memory handoff defects must be fixed before guest kernel work.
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
- **Non-hardening check:** the old exit-42 fixture remains labelled a smoke seed, never counted as
  init/kernel/boot-equivalence evidence.

## Consequences and reopen triggers

- **Costs:** UEFI app/boot manager and boot-state durability are significant Blood work; firmware
  trust/measurement and Secure Boot/TPM policy remain external-boundary choices; boot format must
  be versioned without freezing early.
- **Reopen if:** OVMF/Blood UEFI cannot reach init within reasonable engineering effort; firmware
  constraints make a Blood boot path incompatible with required hardware; boot/recovery fault tests
  show unacceptable mixed state; real hardware reveals firmware/device assumptions that require a
  different boot/platform split; memory handoff fixes require a different stack/bitmap/multiboot
  contract; or boot-verification findings are not addressed before extending the fixture.
