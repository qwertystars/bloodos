# Frozen v2 source snapshot (evaluation handoff)

This directory preserves the tracked v2 source that produced the pinned v2 artifacts
still kept unchanged at the original repository paths. It is a read-only historical
snapshot; current v3 candidate source lives at the normal `boot/` and `toolchain/` paths.

## Exact v2 pins / paths (unchanged, available to evaluation)

- `boot/out/boot-image.elf` SHA-256 `809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340`
- `boot/out/kernel-payload.elf` SHA-256 `fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a`
- `boot/out/SHA256SUMS` and `boot/expected-sha256sums`
  SHA-256 `101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6`
- `boot/out/legacy-v1/` and `boot/evidence/legacy-v1/`: preserved v1 artifacts/evidence.
- `boot/evidence/v2-*.txt`, `boot/evidence/image-and-payload.txt`,
  `boot/evidence/manual-qemu.txt`, `boot/evidence/test-run.txt`: preserved v2/legacy
  records unchanged.

## Snapshot restore map (relative to a checkout copy)

Every file below is stored at the same relative path under `boot/evidence/v2-source/`:

- `boot/kernel/main.blood`, `boot/kernel/memory.blood`, `boot/kernel/package.blood`
- `boot/tests/negative/{main,package}.blood`, `boot/tests/overflow/{main,package}.blood`
- `boot/test.sh`, `boot/expected-sha256sums`
- `toolchain/boot_emit/main.blood`, `toolchain/boot_emit/package.blood`
- `toolchain/scripts/provision_patched_toolchain.sh`,
  `toolchain/patches/blood-freestanding.patch`
- v2 documentation: `boot/README.md`, `boot/MEMORY-HANDOFF.md`, `boot/AGENTS.md`,
  `boot/V2-RUNTIME-FOLLOWUP.md`, `toolchain/README.md`, `toolchain/PROVENANCE.md`,
  `toolchain/AGENTS.md`

Current unchanged supporting files: `components/memory/memory.blood` and
`boot/kernel/memory.blood` SHA-256
`8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125`; patch SHA-256
`c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0`; provision script
SHA-256 `899e469592d2f2765794480f9f37fe8f06829635b87a8375a21447ec0c61b3d1`.
Snapshot file hashes are in `SHA256SUMS`.

To reproduce v2 artifacts, restore the snapshot files over an isolated checkout copy
(not the current v3 tree) and run its self-gated `./boot/test.sh` with the pinned warm
toolchain; the v2 artifact pins and historical evidence stay at the paths above. Do not
overwrite `boot/out/` v2 files or `boot/out/v3/` v3 files. Current checkout-local path
guards in `boot/test.sh`/`toolchain/scripts/provision_patched_toolchain.sh` remain the
migration baseline for v3; v2 evaluation normally consumes the pinned artifacts
directly without rebuilding.
