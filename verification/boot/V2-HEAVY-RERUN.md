# Heavy verification rerun of hardened boot v2 (clean wrapper exit)

Scope: one serial, bounded rerun under the default coordination heavy-job gate
(owned outside this lane) from a fresh isolated scratch snapshot of current `boot/`, `toolchain/`, and
`components/memory/memory.blood`, using the validated warm patched toolchain (no cold
rebuild). No changes to `boot/` or `toolchain/`; no Git writes; writes limited to this
report and new files under `verification/boot/v2-heavy-rerun-evidence/`. Earlier
[`V2-HEAVY-VERIFY.md`](V2-HEAVY-VERIFY.md) and `v2-heavy-evidence/`, plus all prior
static/legacy evidence, are preserved unchanged.

## Gate and clean result

- The coordination heavy-job gate preflight exited 0 (`MemAvailable=12.04 GiB`,
  admission required `9.00 GiB`, reserve after budget `5.00 GiB`; systemd user
  scope available).
- Single job command: heavy-job gate `run -- timeout 600 bash <scratch>/job.sh`; no
  nested scopes. Job ran inside `bloodos-heavy-<uid>.scope` with
  `memory.max=4294967296`, `memory.high=3221225472`, `memory.swap.max=0`,
  `pids.max=256`, serial build env (`MAKEFLAGS=-j1`, `MFLAGS=-j1`,
  `CMAKE_BUILD_PARALLEL_LEVEL=1`, `CARGO_BUILD_JOBS=1`, `GOMAXPROCS=1`,
  `BLOODOS_BUILD_JOBS=1`, `BLOODOS_HEAVY_SERIAL=1`). `boot/test.sh` detected the
  verified scope and ran without nesting. Evidence:
  [`job.log`](v2-heavy-rerun-evidence/job.log).
- **Heavy-job wrapper exited `0`; job summary `fail=0`.** All 53 acceptance checks and
  all independent checks passed. Earlier heavy-run harness false negatives were fixed:
  handoff magic at `+0x10` is now explicitly read and asserted; warm-toolchain
  before/after logs use the same canonical schema and diff to empty.

## Full acceptance and artifacts

- Full `boot/test.sh` exited 0 in 33 s: **53 PASS / 0 FAIL**
  (`boot/test: 53 passed, 0 failed`). Evidence
  [`boot-test.log`](v2-heavy-rerun-evidence/boot-test.log).
- Snapshot inputs (39 files, excluding `boot/out/`) matched current repo file-for-file;
  before/after source manifests are identical (`input-drift.diff` empty). Snapshot
  build artifacts match pinned expectations and current repo artifacts byte-for-byte:
  - `boot-image.elf` `809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340`
  - `kernel-payload.elf` `fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a`
  - `SHA256SUMS == expected-sha256sums` `101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6`
  Evidence: [`inputs-before.sha256`](v2-heavy-rerun-evidence/inputs-before.sha256),
  [`inputs-after.sha256`](v2-heavy-rerun-evidence/inputs-after.sha256),
  [`input-drift.diff`](v2-heavy-rerun-evidence/input-drift.diff),
  [`artifact-compare.log`](v2-heavy-rerun-evidence/artifact-compare.log),
  [`input-compare.log`](v2-heavy-rerun-evidence/input-compare.log),
  [`out-before.sha256`](v2-heavy-rerun-evidence/out-before.sha256).
- Input manifest is identical to the prior heavy run (`inputs-before.sha256` and
  `out-before.sha256` compare equal). Recorded hash drift versus preserved
  `boot/evidence/v2-provenance.txt` remains as previously reported: current
  `boot/test.sh` `e030b139…9264`, current provision script `a586aeeb…d8`, patch/source
  tar/seed/compiler/artifacts unchanged, documented in
  `boot/evidence/v2-static-hardening.txt`.
- Warm patched toolchain hashes/mtimes are identical before/after (`warm-drift.diff`
  empty, same canonical stat/hash/entries output); legacy cache key
  `c2db3cd77746466d-18d244b5a0ae0c4c` accepted by current full-pin validation; no
  `.build-*` directory or cold rebuild. Evidence:
  [`warm-toolchain-check.log`](v2-heavy-rerun-evidence/warm-toolchain-check.log),
  [`warm-before.log`](v2-heavy-rerun-evidence/warm-before.log),
  [`warm-after.log`](v2-heavy-rerun-evidence/warm-after.log),
  [`warm-drift.diff`](v2-heavy-rerun-evidence/warm-drift.diff).

## Independent QEMU checks

QEMU 10.2.1, images from the kept snapshot work directory:

| Check | Expected | Observed |
|---|---|---|
| Positive `-m 64M` | 85 | 85 |
| Positive `-m 96M` | 85 | 85 |
| Positive `-m 128M` | 85 | 85 |
| Negative 41 payload | 83 | 83 |
| Overflow trap payload | 3 | 3 |
| `--skip-call` | 1 | 1 |
| `--hang` bounded timeout | 124 | 124 |
| Raw ELF64 payload | 1 + QEMU PVH diagnostic | 1 + `Error loading uncompressed kernel without PVH ELF Note` |

Evidence: [`job.log`](v2-heavy-rerun-evidence/job.log) independent QEMU section and
`qemu-*.out`/`qemu-*.err`.

## Independent guest handoff, bitmap, and trap checks

GDBstub runs used two hardware breakpoints in the positive image: main entry
`0x40b4b0` (before the memory probe/allocator work) and trampoline `out` `0x100320`
(after the probe returned, including allocator init, reservations, allocate/free and
aligned allocation checks).

- **Runtime handoff magic:** at both main entry and `out`, handoff page `+0x10`
  read `0x444f4c42` ("BLOD"), `+0x14` reserved count `7`, `+0x00` multiboot magic
  `0x2badb002`, `+0x04` version `1`, `+0x08` EBX `0x9500` (at `out`). Raw dumps
  confirmed `0x2005010: 0x444f4c42 0x00000007`. The missing-`+0x10` harness bug from
  the prior run is fixed and asserted.
- **Runtime bitmap before/after probe:** before the probe all three sampled words
  were zero. After the probe returned:
  - word 8 at `0x2006040` (frames 256..287, `0x100000..0x11ffff`):
    `0x5555555555555550` — frames 256/257 (`0x100000..0x101fff`, boot segment)
    unavailable; frame 258 (`0x102000`, expected first free frame) and following
    free.
  - word 16 at `0x2006080` (frames 512..543, `0x200000..0x21ffff`):
    `0x5555555555555555` — free, including `0x200000` used by the aligned probe.
  - word 128 at `0x2006400` (frames 4096..4127, `0x1000000..0x101ffff`):
    `0x5555555555555400` — frames 4096..4100 (`0x1000000..0x1004fff`, five page-table
    pages) unavailable, frame 4101 (`0x1005000`) and following free.
  Evidence: [`gdb-positive.log`](v2-heavy-rerun-evidence/gdb-positive.log),
  [`gdb-positive.cmd`](v2-heavy-rerun-evidence/gdb-positive.cmd).
- **Positive registers at `out` `0x100320`:** `RAX=0x2a` (42), `RDX=0x501`,
  `RSP=0x2004ff0`, CPL0, `CS=0x0008` 64-bit, `CR0=0x80010011` (`PG WP ET PE`),
  `CR3=0x1000000`, `CR4=0x220` (`OSFXSR PAE`), `EFER=0xd00` (LME+LMA+NXE),
  GDT base `0x100200` limit `0x17`, IDT base `0x101000` limit `0xfff`. Multiboot
  info at `0x9500`: flags `0x24f` (mmap flag present), `mem_lower=0x27f`,
  `mem_upper=0xfb80`, `mmap_length=0xa8`, `mmap_addr=0x9000`; first map entry size
  `0x14`, base 0, length `0x9fc00`, type 1. Runtime page tables retain expected
  permissions with CPU accessed bits: PML4 `0x1001023`, PD[0] `0xa3`, page-table
  entry at `0x1003000` for the absent guard VA `0x2000000` still zero, stack entry
  `0x8000000002001003`, payload R `0x8000000000400001`, payload RX
  `0x8000000000401021`.
- **Overflow trap at `#UD` handler `out` `0x100386`:** `RAX=1`, `RDI=1`,
  `RDX=0x501`, `RSP=0x2004f48`, `CR0=0x80010011`, `CR3=0x1000000`, `CR4=0x220`,
  `EFER=0xd00`, IDT base `0x101000` limit `0xfff`, handoff magic `0x444f4c42`,
  multiboot magic `0x2badb002`, version `1`, reserved count `7`. Evidence:
  [`gdb-overflow.log`](v2-heavy-rerun-evidence/gdb-overflow.log),
  [`gdb-overflow.cmd`](v2-heavy-rerun-evidence/gdb-overflow.cmd).

## Scope and limitations

- No cold provisioning rebuild was performed (warm validated toolchain only); cold
  reproducibility from tarball+patch remains deferred.
- Bitmap samples bracket the full memory-probe call (main entry before probe vs `out`
  after probe return), not internal allocator function boundaries; they still show
  zero before and expected frame-state words after allocation/reservation work.
- The preserved v2 runtime evidence files (`boot/evidence/v2-test-run.txt`, etc.) were
  not regenerated; this rerun independently verified current `boot/test.sh` and
  artifacts.
- Scratch snapshot and kept work directory were removed after copying logs.
- No Git writes or `boot/`/`toolchain/` edits occurred; legacy v1 and prior
  verification artifacts remain preserved.

## Evidence index

[`job.log`](v2-heavy-rerun-evidence/job.log),
[`boot-test.log`](v2-heavy-rerun-evidence/boot-test.log),
[`heavy-job-outer.log`](v2-heavy-rerun-evidence/heavy-job-outer.log),
[`inputs-before.sha256`](v2-heavy-rerun-evidence/inputs-before.sha256),
[`inputs-after.sha256`](v2-heavy-rerun-evidence/inputs-after.sha256),
[`input-compare.log`](v2-heavy-rerun-evidence/input-compare.log),
[`input-drift.diff`](v2-heavy-rerun-evidence/input-drift.diff),
[`artifact-compare.log`](v2-heavy-rerun-evidence/artifact-compare.log),
[`out-before.sha256`](v2-heavy-rerun-evidence/out-before.sha256),
[`warm-toolchain-check.log`](v2-heavy-rerun-evidence/warm-toolchain-check.log),
[`warm-before.log`](v2-heavy-rerun-evidence/warm-before.log),
[`warm-after.log`](v2-heavy-rerun-evidence/warm-after.log),
[`warm-drift.diff`](v2-heavy-rerun-evidence/warm-drift.diff),
[`gdb-positive.log`](v2-heavy-rerun-evidence/gdb-positive.log),
[`gdb-positive.cmd`](v2-heavy-rerun-evidence/gdb-positive.cmd),
[`gdb-overflow.log`](v2-heavy-rerun-evidence/gdb-overflow.log),
[`gdb-overflow.cmd`](v2-heavy-rerun-evidence/gdb-overflow.cmd),
[`kept-work-list.txt`](v2-heavy-rerun-evidence/kept-work-list.txt),
[`job.sh`](v2-heavy-rerun-evidence/job.sh), and `qemu-*.{out,err}` in
`verification/boot/v2-heavy-rerun-evidence/`.
