# toolchain/ agent rules

- **Ownership:** own `toolchain/` and private cache under
  `<checkout>/.bloodos/toolchains/bloodos-toolchain/`; honor explicit
  `BLOODOS_WORKSPACE_ROOT` only for this checkout or an isolated checkout under
  `.bloodos/` (never private), and reject external/symlink/traversal/private
  `BLOODOS_TOOLCHAIN`, `BLOODOS_PATCHED_TOOLCHAIN`, or input overrides. Keep
  scratch under `.bloodos/tmp/`, caches under `.bloodos/cache/`; direct `blood`
  commands must source `.bloodos/toolchains/bloodos-toolchain/env.sh` or set
  `BLOODOS_TOOLCHAIN`, `BLOOD_CACHE_DIR`, and `TMPDIR` under `.bloodos/`. Do not
  edit other lanes, install packages, commit, or delegate without explicit
  instruction.
- **Guest purity:** no C, assembly source, linker script, foreign OS/library, or wrapper in
  the guest boot image. Guest slice/trap support is Blood code/intrinsic bindings supplied
  by the pinned compiler/std patch; boot bridge bytes are hand-encoded in Blood emitter
  source and documented as such, not claimed compiler-generated Blood logic.
- **Pinned patch/provisioning:** all compiler/std changes belong in
  `toolchain/patches/blood-freestanding.patch` against the pinned source tarball; keep
  `toolchain/scripts/provision_patched_toolchain.sh` deterministic, hash-checked, serial
  (`BLOOD_JOBS=1`) and private-scratch only. Verify fixed hashes for patch, source tarball,
  seed archive/extracted compiler, temporary Clang/LLD binaries and debs, built compiler, and
  sealed `std-store/sysroot.k2`; include the verified hashes in the cache stamp/key. Do not
  rely on an untracked `blood-patched` or modified shared source checkout in the supported
  `boot/test.sh` path. Document exact invocation in `toolchain/PROVENANCE.md`.
- **Emitter compatibility:** `boot_emit` pins the freestanding direct-x64 stub/tail and
  validates ELF64 shape, W^X input flags, paddr/memsz/alignment/window/overlap, executable
  syscall opcode exclusion, input != output, atomic output and a post-read 16 MiB input cap;
  pre-allocation read bounds and remaining parser details are tracked in
  `boot/V2-RUNTIME-FOLLOWUP.md`. Update negative controls in `boot/test.sh` whenever the pin
  changes; never loosen parser checks silently.
- **Boot handoff compatibility:** emitter and `boot/kernel` constants/offsets must stay in
  sync with `boot/MEMORY-HANDOFF.md` (handoff header, bitmap header at `+0x180`, guard page
  absent, full RW+NX `PD[16]` identity table except guard, reserved-range table, handoff
  page magic `0x444f4c42`). Keep multiboot `EAX/EBX` preserved before `EAX` clobbers.
- **Verification order (§0 rule 6):** direct `./boot/test.sh` self-gates through
  `coordination/scripts/heavy_job.py run --` and skips nesting when already inside the
  verified scope; wrapped `heavy_job.py run -- ./boot/test.sh` is also supported. It requires
  the memory mirror and publishes only after staged hash verification; inspect
  `boot/out/SHA256SUMS`, `boot/expected-sha256sums`, and `boot/evidence/v2-*`. Do not claim
  success if hash/control checks fail.
- **Process disposal:** QEMU runs bounded with `-no-reboot`, RAM capped at 128M in the suite;
  provisioning and builds serial (`BLOOD_JOBS=1`, `BLOOD_THREADS=1`); clean scratch outputs.
- **Docs honesty:** state the boot/IDT page remains RWX under 2 MiB `PD[0]`, the stack guard
  is an unhandled `#PF`, and legacy-v1 artifacts intentionally contain v1 syscall tails;
  current v2 purity claims apply only to current v2 artifacts.
- **Licenses:** Blood compiler/std are MIT (`toolchain/LICENSE.blood`); QEMU is external
  test emulator only. Do not add third-party code without a license notice.
