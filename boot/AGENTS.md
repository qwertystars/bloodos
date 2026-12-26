# boot/ agent rules

- **Ownership:** only edit `boot/` (sources, tests, docs and generated `boot/out/`); use
  `toolchain/` for compiler/emitter support and the shared cache for scratch. No system installs
  and no commits without explicit instruction.
- **What is genuine here:** the guest must execute code compiled from Blood source
  (`boot/kernel/main.blood` by Blood's direct x64 standalone backend) and the boot image must be
  emitted by the Blood-written `toolchain/boot_emit` program. `boot/out/kernel-payload.elf`
  must not contain libc/foreign OS code; `boot/out/boot-image.elf` must be an ELF32 static
  multiboot image with no dynamic section.
- **Boot contract:** QEMU multiboot entry is at `0x100010`; 32-bit Blood-emitted setup switches to
  long mode with a 1 GiB identity map; the Blood-emitted 64-bit trampoline calls the compiled
  Blood `main` and sends `AL` to `isa-debug-exit` port `0x501`. The expected positive QEMU exit
  is `(42 << 1) | 1 = 85`.
- **Tests and negative controls:** `boot/test.sh` is the single verification entry point. Keep
  all negative controls: alternate Blood payload returning 41 -> exit 83, `--skip-call` -> exit
  1, non-ELF input -> emitter refuses with no output, raw ELF64 payload -> QEMU refuses. A change
  that hard-codes 85 or removes a negative control is invalid.
- **Cheapest-first checks:** run `blood check` on `boot/kernel` and `boot/tests/negative`, then
  `./boot/test.sh`, then `readelf -d boot/out/boot-image.elf`; stop at the first failure.
- **Timeout and cleanup:** QEMU tests use `timeout 8`, `-display none -serial none`, and
  `-no-reboot`; scratch lives under `$HOME/.cache/tmp/opencode/bloodos-toolchain/boot-test` and
  can be deleted.
- **Docs and licenses:** update `boot/README.md`, `toolchain/README.md`, and both `AGENTS.md`
  files when the boot chain or dependencies change. Upstream Blood is MIT (`toolchain/LICENSE.blood`);
  QEMU is an external GPLv2 test emulator only and is not distributed in the image.
