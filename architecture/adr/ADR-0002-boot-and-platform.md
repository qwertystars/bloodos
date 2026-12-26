# ADR-0002: Boot and platform path

- **Status:** Proposed provisionally for experiments; not a final boot format or ABI.
- **Related:** [ADR-0001](ADR-0001-architecture-shape.md),
  [ADR-0003](ADR-0003-compiler-runtime-bootstrap.md), [../INTERFACES.md](../INTERFACES.md) I1,
  [../GATES.md](../GATES.md) G1/G2/G4/G7.

## Context and evidence

Evidence now has **preserved v2 archival** and **current v3 candidate** scopes. Preserved v2
artifacts stay at `boot/out/` (`809ddf3f…`/`fa6144fd…`) with `boot/expected-sha256sums` and frozen
source snapshot [boot/evidence/v2-source/SHA256SUMS](../../boot/evidence/v2-source/SHA256SUMS)
(`bc5ec93e…`); v2 static review
([verification/boot/V2-STATIC-REVIEW.md](../../verification/boot/V2-STATIC-REVIEW.md)) and
independent warm rerun ([verification/boot/V2-HEAVY-RERUN.md](../../verification/boot/V2-HEAVY-RERUN.md),
53/0) remain valid for that archive, with cold provisioning pending. Preserved v1 artifacts remain
separate ([verification/boot/REPORT.md](../../verification/boot/REPORT.md), `boot/out/legacy-v1/`).
**Current tracked source/artifacts are v3 candidate** per
[boot/V3-INTEGRATION-HANDOFF.md](../../boot/V3-INTEGRATION-HANDOFF.md): `boot/out/v3/`
(`bd5be4d7…`/`67550f54…`) and
[boot/expected-sha256sums.v3](../../boot/expected-sha256sums.v3) (`321f39c9…`), additive while
`boot/test.sh` publishes only `boot/out/v3/` and never overwrites preserved v2. The W^X spec
([boot/hardening-specs/01-full-wx-page-permissions.md](../../boot/hardening-specs/01-full-wx-page-permissions.md))
requires supervisor-only pages, effective no-W+X, GDT/TSS/page tables RW+NX, IDT R+NX, guarded
absent stack/exception pages and payload holes; TSS/IST handlers cover `#UD/#GP/#NP/#PF/#DF` and
30 fixed W^X/fault probes exercise controls. Isolated self-run acceptance
([boot/evidence/v3-acceptance/SUMMARY.md](../../boot/evidence/v3-acceptance/SUMMARY.md)) records
**own checks only** (87/0 `boot/test.sh`, 53/0 separate checks; offline 15/15 early-map reference,
not guest rejection fixture harness), explicitly **not an independent review**, and its 87/0 log
predates static control edits. Independent
[verification/boot/v3/REPORT.md](../../verification/boot/v3/REPORT.md) records **static 95/0**
(effective no-W+X, handler/vector/TSS/IST checks, 30 fixed probes) and **gated warm runtime**
(`boot/test.sh` **88 PASS/0 FAIL**, independent `runtime_check.py` **81/81 PASS**, GDB
stack/IST/CR2/error-code checks; warm toolchain only, **no cold provisioning**). Offline early-map
15/15 remains synthetic reference only, not a booted-guest early-map rejection harness. Cold
provisioning, guest early-map rejection harness, kernel/init/user mode/scheduler/driver/serial/
UEFI/hardware boot remain absent. Memory storage/fixture rechecks
([verification/memory/RECHECK.md](../../verification/memory/RECHECK.md),
[RECHECK-UPDATE.md](../../verification/memory/RECHECK-UPDATE.md)) verify dedicated 2-page bitmap
contract/fixtures in host tests; independent v2/v3 probe observations cover handoff/bitmap/guard/
fault controls, while cold provisioning, boot-owner mapping/alias/loader-trust/partial-reservation
obligations, and lack of kernel memory management/security remain.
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
2. **Keep preserved v2 archive, current v3 candidate, and historical v1 probes only as development
   seeds.** V2 has static/warm-rerun evidence; v3 adds W^X page permissions, TSS/IST safe-fault
   handlers, handoff v2 and fixed W^X/fault probes, now independently verified in static 95/0 and
   gated warm runtime 88/0 `boot/test.sh` + 81/81 runtime checks/GDB observations on warm
   toolchain only. Yet cold provisioning remains pending, the 15/15 early-map tests are offline
   synthetic reference only (not booted guest rejection harness), and hand-encoded bridge/dispatch
   plus host LLVM/LLD/libc emitter/toolchain build cannot satisfy G2 or be presented as production
   boot architecture. Complete cold provisioning, booted-guest early-map rejection fixtures/
   integration, and fixes before extending the probe.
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
- **Non-hardening check:** preserved v1/v2 archive, current v3 candidate, independent static/warm
  review results, offline early-map model, and tamper pins remain labelled probe/model evidence
  with version separation (cold provisioning and booted guest early-map harness pending; not
  kernel/init/integrated OS evidence).

## Consequences and reopen triggers

- **Costs:** UEFI app/boot manager and boot-state durability are significant Blood work; firmware
  trust/measurement and Secure Boot/TPM policy remain external-boundary choices; boot format must
  be versioned without freezing early.
- **Reopen if:** OVMF/Blood UEFI cannot reach init within reasonable engineering effort; firmware
  constraints make a Blood boot path incompatible with required hardware; boot/recovery fault tests
  show unacceptable mixed state; real hardware reveals firmware/device assumptions that require a
  different boot/platform split; memory handoff fixes require a different stack/bitmap/multiboot
  contract; or boot-verification findings are not addressed before extending the fixture.
