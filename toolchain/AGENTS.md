# toolchain/ agent rules

- **Ownership:** this milestone owns `toolchain/` and the shared cache at
  `~/.cache/tmp/opencode/bloodos-toolchain/`; do not edit other checkouts/directories,
  install system packages, or commit without explicit instruction.
- **Guest purity:** no C, assembly source, linker script, foreign OS/library, or wrapper may be
  added to the guest boot image. A new backend aid must itself be written in Blood or be an
  explicitly documented temporary host-only test/build dependency.
- **Current host dependency:** `toolchain/boot_emit` is Blood source, but building it on the
  host still uses Blood's normal LLVM/Clang/glibc path from the scratch cache. Keep that
  distinction explicit in README changes and document removal criteria when the host path
  becomes Blood-native.
- **Pinned compatibility:** `boot_emit` parses the exact standalone x64 start stub emitted by
  Blood v0.0.23's direct backend (`31 ed 48 83 e4 f0 e8 <rel32>`). If the Blood pin or backend
  changes, update the checks and negative controls in `boot/test.sh`; never silently loosen the
  parser without a test.
- **Verification order (§0 rule 6):** run `blood check` on the Blood package first, then
  `./boot/test.sh` (build, deterministic emit, positive QEMU exit 85, all negative controls),
  then inspect `boot/out/SHA256SUMS`; stop at the first failure.
- **Process disposal:** QEMU runs with `timeout 8 ... -no-reboot`; any future test harness must
  keep a bounded timeout and clean its scratch outputs.
- **Licenses:** Blood compiler/std are MIT (see `toolchain/LICENSE.blood`); QEMU is an external
  test emulator only. Do not add third-party code without a license notice.
