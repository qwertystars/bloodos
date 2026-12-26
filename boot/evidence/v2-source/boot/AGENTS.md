# boot/ agent rules

- **Ownership:** only edit `boot/` (sources, tests, docs, evidence and generated `boot/out/`);
  use `toolchain/` for emitter/compiler support and private cache under
  `<checkout>/.bloodos/toolchains/bloodos-toolchain/`. Resolve the checkout root
  dynamically; explicit `BLOODOS_WORKSPACE_ROOT` must be this checkout or an
  isolated checkout under `.bloodos/` (never `.bloodos/private`), and
  `BLOODOS_TOOLCHAIN`/`BLOODOS_BOOT_WORK` must resolve inside checkout
  `.bloodos/` without symlink, traversal, or external paths. Keep scratch under
  `.bloodos/tmp/` and per-job caches under `.bloodos/cache/`. No system installs,
  commits or delegation.
- **Supported entry point:** `./boot/test.sh` is the single verification gate. Direct
  invocation re-execs itself through `coordination/scripts/heavy_job.py run --`; when already
  inside the verified heavy-job scope it continues without nesting. It provisions the
  hash-pinned patched compiler/std-store via `toolchain/scripts/provision_patched_toolchain.sh`;
  never rely on an unverified compiler or substitute v1/legacy artifacts.
- **Guest purity:** current v2 guest code must be compiled from Blood source or emitted as
  boot bridge bytes by the Blood-written emitter; no C/assembly source, linker script,
  libc/dynamic linker, foreign OS code, or Linux syscall (`0f 05`) in current guest executable
  segments. Preserved `legacy-v1` artifacts intentionally contain historical v1 startup/trap
  `0f 05` tails and are not v2 purity claims. Capability to build slice primitives is
  `std.Unsafe` with `std.PhysRegion`, supplied by the patch.
- **Boot contract:** multiboot1 ELF32 entry `0x100010`; setup preserves `EAX=0x2badb002` and
  `EBX` info in handoff page `0x2005000` before clobbering `EAX`, requests memory info
  (`flags=2`), builds GDT/page tables/IDT, sets `CR0.WP`, enables NXE, has an explicit `#UD`
  gate with trap code in `EDI` (`integer_overflow`=1 -> QEMU exit 3), W^X payload, NX page
  tables/stack/handoff/bitmap, absent stack guard page at `0x2000000` (overflow is an
  unhandled `#PF`, not a `#UD` debug-exit trap), 4-page stack, and dedicated non-stack
  bitmap pages `0x2006000..0x2008000`. The boot/IDT page remains under 2 MiB RWX `PD[0]`;
  that is a documented next-iteration hardening issue. Positive guest `main` validates
  real QEMU map/memory allocation and returns 42 -> QEMU exit 85 at `-m 64M/96M/128M`.
- **Memory mirror:** `boot/kernel/memory.blood` must exist, match the pinned hash, and
  byte-match the required `components/memory/memory.blood` source; `boot/test.sh` fails if
  either side is missing or differs. Do not edit `components/memory/`; update the mirror
  deliberately if that lane changes.
- **Tests/controls:** `boot/test.sh` must keep all existing controls: 41 payload -> 83,
  overflow -> 3, `--skip-call` -> 1, `--hang` -> timeout 124, short and >64-byte non-ELF
  refusals, existing-output preservation, same-path rejection, crafted malformed ELF64
  refusals, raw ELF64 QEMU exit 1, determinism, artifact hash check
  against `boot/expected-sha256sums`, image purity/byte-copy, and three RAM sizes.
- **Cheapest-first:** heavy build/test suites run through `heavy_job.py`; direct
  `./boot/test.sh` re-execs through the gate and does not nest when already in the verified
  scope. Keep `BLOOD_JOBS=1`/bounded scratch and clean private scratch
  (`BLOODOS_BOOT_KEEP_WORK=0` default). Publication is staged, hash-verified and checked.
- **Timeout/cleanup:** QEMU tests use bounded `timeout 8` (`timeout 2` for `--hang`), `-m`
  capped at 128M in the suite, `-display none -serial none -no-reboot`; scratch under
  `.bloodos/tmp/boot-test-<pid>/run-<pid>` with per-job `TMPDIR`/cache is removed on exit.
- **Docs/licenses:** keep `boot/README.md`, `boot/MEMORY-HANDOFF.md`,
  `boot/V2-RUNTIME-FOLLOWUP.md`, `toolchain/README.md`, `toolchain/PROVENANCE.md`, and both
  `AGENTS.md` files current. Preserve `boot/out/legacy-v1/`, `boot/evidence/legacy-v1/` and
  v2 binaries/evidence for independent review; do not overwrite v2 artifacts in static-only
  edits. Upstream Blood MIT (`toolchain/LICENSE.blood`); QEMU external GPLv2 test emulator only.
