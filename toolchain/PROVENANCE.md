# Freestanding compiler/std provenance and provisioning

The guest milestone requires Blood's direct x64 backend to emit no Linux syscall paths in
freestanding mode and to expose audited slice construction for boot-reserved physical
memory. Those changes live in one patch:

- `toolchain/patches/blood-freestanding.patch` against the pinned Blood source snapshot
  (`blood-main-full.tar.gz`, SHA-256
  `18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178`; extracted source
  HEAD `b04a14cdc212cd0dbddd5e9a0d8d049616ec381d`).

Patch contents (summary; the complete unified diff is in
`toolchain/patches/blood-freestanding.patch`, SHA-256
`c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0`):

1. `BLOOD_DEV_STANDALONE=freestanding` mode (`compiler/drive_core/host.blood`,
   `compiler/dev_x64/elf.blood`, `compiler/dev_x64/image.blood`,
   `compiler/emit/dev/selection.blood`, `compiler/emit/dev/x64.blood`,
   `compiler/drive/build/product/verify.blood`) keeps `=1` Linux standalone behavior and
   emits freestanding startup/trap stubs (`ud2`/`hlt/jmp $`; trap code in `EDI`, with
   `integer_overflow` = 1) with no `0f 05` syscall opcodes.
2. `compiler/emit/dev/x64.blood` and `compiler/dev_x64/elf.blood` provide the read-only,
   64-byte-aligned `__blood_buf_empty` empty-slice sentinel internally in standalone ELFs
   (W^X, no runtime prelude import).
3. `std/guest.blood` adds `std.PhysRegion` and the intrinsic bindings
   `std.phys_bytes_from_parts` / `std.phys_words_mut_at<T>` (gated by `std.Unsafe`). The
   direct x64 standalone backend lowers these bindings at the call site without needing a
   precompiled `std` wrapper body.
4. `compiler/dev_x64/elf_tests.blood` adds the freestanding no-syscall/trap-code check.

`toolchain/scripts/provision_patched_toolchain.sh` reproduces the matching toolchain in
private scratch/cache from the pinned source tarball + patch + pinned v0.0.23 seed:

```sh
# default paths; override with BLOOD_SOURCE_TARBALL, BLOOD_SEED_COMPILER,
# BLOODOS_PATCHED_TOOLCHAIN, or BLOODOS_TOOLCHAIN
toolchain/scripts/provision_patched_toolchain.sh
eval "$(toolchain/scripts/provision_patched_toolchain.sh)"
```

The script verifies fixed hashes before trusting or building anything: the source tarball
(`18d244b5…e77178`), patch (`c2db3cd7…c3e8e0`), seed archive (`22bc7b48…86ec9a`), extracted
seed compiler (`94a976ef…d654`), temporary extracted Clang/LLD binaries and `.deb`
archives, then the built compiler (`5b1a8e55…98749`) and sealed std-store sysroot
(`d61d7221…216dc`). On cache reuse it re-verifies the stamp, the actual compiler hash and
the actual `std-store/sysroot.k2` hash against those fixed pins; the cache key includes
patch/source/seed hashes, and the legacy key is reused only after the same full validation.
The stamp records the compiler and sysroot hashes. It extracts into a private temporary
directory, applies the patch with `patch -p1`, builds `blood.drive.main` with the pinned
seed compiler and temporary extracted Clang/LLD, seals the matching `std-store` with the
newly built compiler, and stores `blood`, `std-store`, and the stamp under
`<checkout>/.bloodos/toolchains/bloodos-toolchain/freestanding-toolchain/<key>/`
(or validated repo-local `BLOODOS_TOOLCHAIN`/`BLOODOS_PATCHED_TOOLCHAIN`; external,
private, symlink, and traversal paths are rejected before writes). It sets
`BLOOD_JOBS=1`/`BLOOD_THREADS=1` for serial, memory-bounded builds and refuses
stale/corrupted/tampered cache entries.

The supported acceptance entry point is:

```sh
cd <checkout>
./boot/test.sh
```

Direct invocation re-execs through `coordination/scripts/heavy_job.py run --`; if already
inside the verified heavy-job scope (serial env plus verified scope cgroup limits), it
continues without nesting. `heavy_job.py run -- ./boot/test.sh` also works directly.
It invokes the provisioner itself; it uses the verified provisioned compiler/std-store for
every `blood check` and build, creates its Blood cache under private scratch mode `0700`,
requires the pinned byte-identical memory mirror, stages publication under `boot/out`,
verifies the staged artifacts against `boot/expected-sha256sums`, and moves them into place
only when every copy/chmod/hash/move step succeeds. It does not rely on the legacy v0.0.23
compiler or on any prebuilt untracked `blood-patched` file. The pinned source tarball is
read from `$TOOL/source/blood-main-full.tar.gz` if present, otherwise from
`$BLOOD_SOURCE_TARBALL` or `<checkout>/.bloodos/work/bloodos-research/blood-main-full.tar.gz`.
The temporary host Clang/LLD extraction under `$TOOL/temp-deps/` is still needed to link
the host `boot-emit` program and build the source compiler; the guest payload and image
contain no Clang, LLVM, libc, or foreign bootloader code.

Integration status: v3 candidate source is now tracked in `boot/` and `toolchain/`; the
provision script and compiler/std patch pins above are unchanged. v3 `boot/test.sh` keeps
the checkout-local migration guards, unsets explicit `BLOOD_CACHE_DIR` inside the git
checkout (the pinned compiler rejects it) and uses `XDG_CACHE_HOME="$S/cache"` in the
allowed scratch, checks `boot/expected-sha256sums.v3`, and publishes only to
`boot/out/v3/`. Preserved v2 artifacts/pins stay unchanged at `boot/out/`,
`boot/expected-sha256sums`, and `boot/evidence/v2-*`; frozen v2 source/docs are at
`boot/evidence/v2-source/`. Historical v2 provenance records pre-hardening hashes and is
unchanged; `boot/evidence/v2-static-hardening.txt` remains the v2 static-hardening record.
The v3 isolated heavy acceptance recorded in `boot/evidence/v3-acceptance/` was self-run
(own checks) under the verified gate with the warm toolchain, not independent review and
not a cold provisioning run; offline early-map tests there are synthetic reference harness
results, not booted guest fixtures. No heavy work ran during repository integration
(static checks only). See `boot/V3-INTEGRATION-HANDOFF.md` for exact v2/v3 pin/path
migration and `boot/V2-RUNTIME-FOLLOWUP.md` for historical v2 follow-up items.
