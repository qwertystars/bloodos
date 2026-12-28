# toolchain/ agent rules

- **Ownership:** own `toolchain/` and private cache under
  `<checkout>/.bloodos/toolchains/bloodos-toolchain/`; honor explicit
  `BLOODOS_WORKSPACE_ROOT` only for this checkout or an isolated checkout under
  `.bloodos/` (never private), and reject external/symlink/traversal/private
  `BLOODOS_TOOLCHAIN`, `BLOODOS_PATCHED_TOOLCHAIN`, or input overrides. Keep
  scratch under `.bloodos/tmp/`, caches under `.bloodos/cache/`; direct `blood`
  commands must source `.bloodos/toolchains/bloodos-toolchain/env.sh` or set
  `BLOODOS_TOOLCHAIN` and `TMPDIR` under `.bloodos/`; the compiler rejects an
  explicit `BLOOD_CACHE_DIR` inside the git checkout (use `XDG_CACHE_HOME` scratch
  or the checkout toolchain env). Do not edit other lanes, install packages,
  commit, or delegate without explicit instruction.
- **Guest purity:** no C, assembly source, linker script, foreign OS/library, or wrapper in
  the guest boot image. Guest slice/trap support is Blood code/intrinsic bindings supplied
  by the pinned compiler/std patch; boot bridge bytes are hand-encoded in Blood emitter
  source and documented as such, not claimed compiler-generated Blood logic.
- **Pinned patch/provisioning:** all compiler/std changes belong in
  `toolchain/patches/blood-freestanding.patch` against the pinned source tarball; keep
  `toolchain/scripts/provision_patched_toolchain.sh` deterministic, hash-checked, serial
  (`BLOOD_JOBS=1`) and private-scratch only. Verify fixed digests for patch, source tarball,
  seed archive/extracted compiler, temporary Clang/LLD binaries and debs, built compiler, and
  sealed `std-store/sysroot.k2`. On cache reuse, separately rehash the actual compiler and
  `std-store/sysroot.k2` bytes against fixed pins; the current legacy cache key covers only
  patch/tarball prefixes and its legacy stamp omits the sysroot field, so do not treat the
  key/stamp as the digest check. Preserve `ld.lld` identity checking against pinned `lld`
  and bring all input/output digests into the
  cache metadata. Do not rely on an untracked `blood-patched` or modified shared source
  checkout. Document exact invocation and current blocked status in `toolchain/PROVENANCE.md`;
  cold provisioning completion/timing is unproven and must not be claimed.
- **Emitter compatibility:** `boot_emit` pins the freestanding direct-x64 stub/tail and
  validates ELF64 shape, W^X input flags, paddr/memsz/alignment/window/overlap, executable
  syscall opcode exclusion, input != output, atomic output and a post-read 16 MiB input cap;
  pre-allocation read bounds and remaining parser details are tracked in
  `boot/V2-RUNTIME-FOLLOWUP.md` (historical) and `boot/V3-INTEGRATION-HANDOFF.md`. Update
  negative controls in `boot/test.sh` whenever the pin changes; never loosen parser checks
  silently.
- **Boot handoff compatibility:** emitter and `boot/kernel` constants/offsets must stay in
  sync with `boot/MEMORY-HANDOFF.md` (handoff version 2, reserved-range table, 3-page boot
  segment with RX code/RW+NX GDT-TSS/R+NX IDT, 7-page page tables RW+NX, normal guard
  `0x2000000` and exception guard `0x200f000` absent, IST1 stack `0x2010000..0x2014000`, full
  RW+NX `PD[16]` identity table except guard, bitmap header at `+0x180`, handoff page magic
  `0x444f4c42`). Keep multiboot `EAX/EBX` preserved before `EAX` clobbers.
- **Verification order (§0 rule 6):** the public Python heavy-job gate was retired on
  2026-12-27 and no reviewed Blood-native replacement exists; heavy execution/acceptance is
  blocked/deferred. Current `boot/test.sh` fails closed with exit 77 before scratch writes or
  external tool calls. Do not advertise or invoke the retired Python gate, wrap it, repeat
  retired commands, or claim a fresh heavy rerun. The preserved suite requires the memory
  mirror and is designed to publish only after staged hash verification to `boot/out/v3/`
  against `boot/expected-sha256sums.v3`; re-enable it only through a reviewed replacement
  gate. Inspect `boot/out/v3/SHA256SUMS` for v3 and keep preserved v2 `boot/out/`,
  `boot/expected-sha256sums`, `boot/evidence/v2-*`, and frozen `boot/evidence/v2-source/`
  unchanged. Do not claim success if hash/control checks fail.
- **Process disposal:** QEMU runs bounded with `-no-reboot`, RAM capped at 128M in the suite;
  provisioning and builds serial (`BLOOD_JOBS=1`, `BLOOD_THREADS=1`); clean scratch outputs.
- **Docs honesty:** state the v3 layout uses full no-W+X supervisor mappings with handled
  safe-fault IST1 exits; legacy-v1 artifacts intentionally contain v1 syscall tails; v2
  artifacts/evidence and source snapshot are preserved for evaluation. Label own checks,
  prior independent review (`verification/boot/v3/REPORT.md`, historical static/warm-runtime
  evidence whose Python checkers were retired), and reduced shell-only early-map
  fixture-contract coverage distinctly; the current rerun remains blocked. Preserve
  `boot/V3-INTEGRATION-HANDOFF.md` as historical handoff and do not claim completed cold
  provisioning or timing.
- **Licenses:** Blood compiler/std are MIT (`toolchain/LICENSE.blood`); QEMU is external
  test emulator only. Do not add third-party code without a license notice.
