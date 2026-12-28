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

`toolchain/scripts/provision_patched_toolchain.sh` is the owner provisioning path for the
matching toolchain from the pinned source tarball + patch + pinned v0.0.23 seed. Exact
invocation (owner tool only when heavy work is authorized; public-tree heavy execution is
currently blocked because the retired Python gate has no reviewed Blood-native replacement):

```sh
# default paths; override with BLOOD_SOURCE_TARBALL, BLOOD_SEED_COMPILER,
# BLOODOS_PATCHED_TOOLCHAIN, or BLOODOS_TOOLCHAIN
toolchain/scripts/provision_patched_toolchain.sh
```

Cold provisioning completion and duration are not established: preserved
[`verification/boot/compiler-memory/README.md`](../verification/boot/compiler-memory/README.md)
and [`CHRONOLOGY.md`](../verification/boot/compiler-memory/CHRONOLOGY.md) record a timeout
and stopped diagnostics with no cold compiler/std-store digest. Do not claim a cold timing
or reproducible cold build. The cold extraction/patch/build/seal path is dormant and exits
77 unconditionally after input verification; built compiler and sysroot digest pins remain
historical. On 2026-12-28,
`bash toolchain/scripts/check_provision_refusals.sh` passed warm lookup, cold refusal,
symlink refusal and linker identity locally. This host-only static check did not build.

The script verifies fixed digests before trusting cache or inputs: the source tarball
(`18d244b5…e77178`), patch (`c2db3cd7…c3e8e0`), seed archive (`22bc7b48…86ec9a`), extracted
seed compiler (`94a976ef…d654`), temporary extracted Clang/LLD binaries and `.deb`
archives. On cache reuse it verifies the stamp fields and separately rehashes the actual
compiler and actual `std-store/sysroot.k2` bytes against the historical pins
(`5b1a8e55…98749`, `d61d7221…216dc`).

Cache key/stamp caveat: the current cached directory uses the legacy key
(`c2db3cd77746466d-18d244b5a0ae0c4c`, patch/tarball prefixes only) and its legacy stamp has
no `std_store_sysroot_sha256` field. The script's initial key includes the seed-compiler
prefix, and a newly written stamp adds the sysroot field, but Clang/LLD/deb digests are
verified inputs only and are not stored in the key/stamp. `ld.lld` must resolve to the
same file as the hash-checked regular `lld`. Cache entries reject symlinked components.
These checks assume no concurrent modification of the private tree. The effective cache trust gate is the fixed-input digest
check plus the actual compiler/sysroot digest checks, not the legacy key/stamp alone. New
cache metadata should record the full verified digest set.

The public runner now refuses a cold cache miss with status 77. The dormant cold path
extracts into a private temporary directory, applies the patch with `patch -p1`, builds
`blood.drive.main` with the pinned seed compiler and temporary extracted Clang/LLD, seals
the matching `std-store` with the newly built compiler, and stores `blood`, `std-store`, and
the stamp under `<checkout>/.bloodos/toolchains/bloodos-toolchain/freestanding-toolchain/<key>/`
(or validated repo-local `BLOODOS_TOOLCHAIN`/`BLOODOS_PATCHED_TOOLCHAIN`; external,
private, symlink, and traversal paths are rejected before writes). It sets
`BLOOD_JOBS=1`/`BLOOD_THREADS=1` for serial, memory-bounded builds and refuses
stale/corrupted/tampered cache entries.

## Acceptance entry point status (blocked)

The public Python heavy-job gate was retired on 2026-12-27 and no reviewed Blood-native
replacement exists; heavy execution and acceptance remain blocked/deferred. Current
`boot/test.sh` fails closed with exit 77 before scratch writes or external tool calls. Do not
advertise it as runnable acceptance, invoke or wrap it through the retired Python gate, or
claim a fresh heavy rerun. When a reviewed replacement gate lands, the preserved suite is
intended to invoke the provisioner itself, use the verified provisioned compiler/std-store
for every `blood check` and build, create its Blood cache under private scratch mode `0700`,
require the pinned byte-identical memory mirror, stage publication under `boot/out/v3`,
verify staged artifacts against `boot/expected-sha256sums.v3`, and move them into place only
when every copy/chmod/hash/move step succeeds. It does not rely on the legacy v0.0.23
compiler or on any prebuilt untracked `blood-patched` file.

The pinned source tarball is taken from explicit `BLOOD_SOURCE_TARBALL` when set; otherwise
it defaults to `$TOOL/source/blood-main-full.tar.gz` if readable, then
`<checkout>/.bloodos/work/bloodos-research/blood-main-full.tar.gz`. The temporary host
Clang/LLD extraction under `$TOOL/temp-deps/` is still needed to link the host `boot-emit`
program and build the source compiler; the guest payload and image contain no Clang, LLVM,
libc, or foreign bootloader code.

Integration status: v3 candidate source is tracked in `boot/` and `toolchain/`; the
compiler/std patch pin is unchanged. The provisioner changed after the v3 run;
historical script hashes do not attest to this version. The preserved v3 shell
suite keeps the checkout-local migration guards, unsets explicit `BLOOD_CACHE_DIR` inside
the git checkout (the pinned compiler rejects it), uses `XDG_CACHE_HOME="$S/cache"` in
allowed scratch, checks `boot/expected-sha256sums.v3`, and is designed to publish only to
`boot/out/v3/`; its current entry point is fail-closed exit 77 as noted above. Preserved v2
artifacts/pins stay unchanged at `boot/out/`, `boot/expected-sha256sums`, and
`boot/evidence/v2-*`; frozen v2 source/docs are at `boot/evidence/v2-source/`. Historical v2
provenance records pre-hardening hashes and is unchanged; `boot/evidence/v2-static-hardening.txt`
remains the v2 static-hardening record.

Historical evidence labels: the v3 isolated acceptance recorded in
`boot/evidence/v3-acceptance/` was self-run (own checks) under the retired gate with the
warm toolchain (historical warm-cache run, not independent review and not cold
provisioning); offline early-map tests there are synthetic reference harness results, not
booted guest fixtures. The prior independent v3 static/warm-runtime review is preserved at
[`verification/boot/v3/REPORT.md`](../verification/boot/v3/REPORT.md); its recorded 95/0
static and 88/0 warm-runtime/81/81 checks predate the Python retirement note, whose Python
checkers are removed and whose current shell-only checker is reduced. That prior review is
not a rerun of the current shell-only suite and does not satisfy the missing current gate. No
heavy work ran during repository integration (static checks only).
`boot/V3-INTEGRATION-HANDOFF.md` is preserved historical handoff; its earlier "independent
v3 review pending" prose predates `verification/boot/v3/REPORT.md`. See
`boot/V2-RUNTIME-FOLLOWUP.md` for historical v2 follow-up items.
