# Independent heavy verification of hardened boot v2

Scope: one serial, bounded heavy job under the default
`coordination/scripts/heavy_job.py` gate, run from an isolated scratch snapshot of
current `boot/`, `toolchain/`, and the required `components/memory/memory.blood`
mirror. Warm patched toolchain only (no cold rebuild). No changes to `boot/` or
`toolchain/`; no Git writes; writes are limited to this report and new files under
`verification/boot/v2-heavy-evidence/`. All prior evidence and `legacy-v1` files are
preserved.

## Gate and job context

- `python3 -B coordination/scripts/heavy_job.py preflight` exited `0`:
  `MemAvailable=12.03 GiB`, admission required `9.00 GiB`, reserve after budget
  `5.00 GiB`, `systemd-run=/usr/bin/systemd-run` with finite/unbounded ancestor
  checks reported.
- Single job command: `heavy_job.py run -- timeout 600 bash <scratch>/job.sh`.
  No nested scope was started. The job context log confirms the child ran inside
  `bloodos-heavy-<uid>.scope` with `memory.max=4294967296`,
  `memory.high=3221225472`, `memory.swap.max=0`, `pids.max=256`, and serial env
  (`MAKEFLAGS=-j1`, `MFLAGS=-j1`, `CMAKE_BUILD_PARALLEL_LEVEL=1`,
  `CARGO_BUILD_JOBS=1`, `GOMAXPROCS=1`, `BLOODOS_BUILD_JOBS=1`,
  `BLOODOS_HEAVY_SERIAL=1`). `boot/test.sh` detected the verified scope and ran
  directly without re-executing/nesting the gate.
- Heavy-job wrapper exit code was `1` because two checks in our own review harness
  produced false negatives, detailed under **Harness issues** below. All product
  checks passed (`boot/test.sh` exited 0 with 53/53 PASS; every independent QEMU/gdb
  check passed). Evidence: [`job.log`](v2-heavy-evidence/job.log),
  [`heavy-job-outer.log`](v2-heavy-evidence/heavy-job-outer.log).

## Exact inputs and hash drift

- Snapshot source manifest (39 files: `boot/`, `toolchain/`, and
  `components/memory/memory.blood`, excluding `boot/out/`) matched the current
  repository file-for-file; zero mismatches; snapshot source manifest before/after
  build is byte-identical (`input-drift.diff` is empty; the build changed only the
  snapshot's `boot/out/`). Evidence:
  [`inputs-before.sha256`](v2-heavy-evidence/inputs-before.sha256),
  [`inputs-after.sha256`](v2-heavy-evidence/inputs-after.sha256),
  [`input-compare.log`](v2-heavy-evidence/input-compare.log),
  [`current-input-hashes.log`](v2-heavy-evidence/current-input-hashes.log).
- Current key input hashes:
  - patch `toolchain/patches/blood-freestanding.patch`:
    `c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0` (unchanged)
  - provision script: `a586aeeb3b28970156639e7b68751e7d13ccf4eeba0aa0aa17a37ddc7fadf1a8`
  - `boot/test.sh`: `e030b13972bdc3a989ba9eda973750328836f67136cad56db10258030a409264`
  - `boot/out/boot-image.elf`:
    `809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340`
  - `boot/out/kernel-payload.elf`:
    `fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a`
  - `boot/out/SHA256SUMS` == `boot/expected-sha256sums`:
    `101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6`
- **Recorded hash drift vs preserved v2 evidence:** preserved
  `boot/evidence/v2-provenance.txt` (16:05) records old provision-script hash
  `3f7fb5fb…79556e`; current script is `a586aeeb…d1a8` after the 16:23–16:28
  static-hardening pass, documented by existing `boot/evidence/v2-static-hardening.txt`.
  `boot/test.sh` also changed from the earlier v2 run to `e030b139…9264`; the v2
  artifacts, patch, source tarball, and seed/compiler pins are unchanged. The
  snapshot's `boot/out` rebuild matched the repo/pinned artifacts byte-for-byte.
  Evidence: [`hash-drift.log`](v2-heavy-evidence/hash-drift.log),
  [`artifact-compare.log`](v2-heavy-evidence/artifact-compare.log),
  [`out-before.sha256`](v2-heavy-evidence/out-before.sha256).
- Warm patched toolchain was validated before the run and unchanged after: patch,
  source tarball `18d244b5…e77178`, seed archive `22bc7b48…ec9a`, seed compiler
  `94a976ef…d654`, patched compiler `5b1a8e55…8749`, std-store sysroot `d61d7221…16dc`,
  temp Clang/LLD binaries and `.deb`s all matched the current provision-script pins.
  The existing legacy cache key `c2db3cd77746466d-18d244b5a0ae0c4c` was accepted by
  the current script's full hash validation; no `.build-*` directory or cold rebuild
  occurred; compiler/std-store/stamp hashes and mtimes were identical before/after
  (the only diff in `warm-drift.diff` is an extra `ls` section appended to the
  after-log, not a content change). Evidence:
  [`warm-toolchain-check.log`](v2-heavy-evidence/warm-toolchain-check.log),
  [`warm-before.log`](v2-heavy-evidence/warm-before.log),
  [`warm-after.log`](v2-heavy-evidence/warm-after.log),
  [`warm-drift.diff`](v2-heavy-evidence/warm-drift.diff).

## Full acceptance suite

- Full `boot/test.sh` from the isolated snapshot exited `0` in 32 s:
  **53 PASS / 0 FAIL** (`boot/test: 53 passed, 0 failed`), run serial under the
  verified heavy scope with isolated `BLOOD_CACHE_DIR` scratch.
- It provisioned via the validated warm patched compiler/std-store, checked all Blood
  packages, built freestanding kernel/negative/overflow payloads and host emitter,
  verified payload purity/trap stub, deterministic emission, all emitter negative/
  malformed/same-path/preservation controls, image structure/hash pins, and published
  matching artifacts. Full output:
  [`boot-test.log`](v2-heavy-evidence/boot-test.log); kept-work listing:
  [`kept-work-list.txt`](v2-heavy-evidence/kept-work-list.txt).

## Independent QEMU exit and diagnostic checks

Run directly against the scratch images, not relying on `boot/test.sh` assertions
(QEMU 10.2.1 from `/usr/bin/qemu-system-x86_64`):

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

Evidence: [`job.log`](v2-heavy-evidence/job.log) `independent QEMU exit checks`
section and `qemu-*.out`/`qemu-*.err` files in `v2-heavy-evidence/`.

## Independent guest memory and trap state checks (gdbstub)

- **Positive kernel at trampoline `out` (`RIP=0x100320`)**: `RAX=0x2a` (42),
  `RDX=0x501`, `RSP=0x2004ff0`, CPL0, `CS=0x0008` 64-bit, `CR0=0x80010011`
  (`PG WP ET PE`), `CR3=0x1000000`, `CR4=0x220` (`OSFXSR PAE`),
  `EFER=0xd00` (LME+LMA+NXE), GDT base `0x100200` limit `0x17`, IDT base `0x101000`
  limit `0xfff`. Runtime handoff page shows magic `0x2badb002`, version `1`,
  EBX `0x9500`, bitmap base `0x2006000`, bytes `0x2000`, words `0x400`, window
  base `0`, window count `0x8000`, slice header `0x2006000/0x400`; multiboot info
  at `0x9500` has flags `0x24f` (includes mmap flag `0x40`), `mem_lower=0x27f`,
  `mem_upper=0xfb80`, `mmap_length=0xa8`, `mmap_addr=0x9000`; first mmap entry is
  size `0x14`, base 0, length `0x9fc00`, type 1. Runtime page tables preserve the
  expected permissions (CPU accessed bits added: PML4 `0x1001023`, PD[0] `0xa3`,
  guard `0x1003000` still zero, stack entry `0x8000000002001003`, payload R page
  `0x8000000000400001`, accessed payload RX page `0x8000000000401021`). Evidence:
  [`gdb-positive.log`](v2-heavy-evidence/gdb-positive.log),
  [`gdb-positive.cmd`](v2-heavy-evidence/gdb-positive.cmd).
- **Overflow trap at `#UD` handler `out` (`RIP=0x100386`)**: `RAX=1`, `RDI=1`,
  `RDX=0x501`, `RSP=0x2004f48`, `CR0=0x80010011`, `CR3=0x1000000`,
  `CR4=0x220`, `EFER=0xd00`, IDT base `0x101000` limit `0xfff`, handoff magic
  `0x2badb002`/version 1. Confirms compiler trap stub code `1` reached the IDT
  handler and forwarded `1` to `isa-debug-exit`. Evidence:
  [`gdb-overflow.log`](v2-heavy-evidence/gdb-overflow.log),
  [`gdb-overflow.cmd`](v2-heavy-evidence/gdb-overflow.cmd).
- The positive payload returning `42` (`RAX=0x2a`) at all three RAM sizes confirms
  the guest memory probe returned success (`main.blood` returns `100+code` on probe
  failure), with the runtime multiboot info/mmap fields above live at the handoff
  addresses.

## Harness issues (why the outer wrapper exited 1)

These are mistakes in the new review harness, not product failures; both were
verified post-hoc from the logs and no second heavy job was run.

1. `gdb-positive.cmd` omitted a memory dump of handoff offset `+0x10`, so the
   harness grep for `0x444f4c42` could not match. GDB did hit the intended
   breakpoint and captured adjacent runtime fields (`0x2badb002`, version `1`, EBX,
   bitmap/slice/window, MBI/mmap). The handoff magic at `0x2005010` is statically
   verified in `V2-STATIC-REVIEW.md` and was not overwritten by setup.
2. `warm-before.log` omitted the final `ls` listing present in `warm-after.log`, so
   `diff` flagged the 5 appended lines. All stat mtimes, sizes, and SHA-256 hashes
   of compiler, sysroot, and stamp are identical in both logs.

## Limitations and deferred checks

- No cold rebuild/provisioning from source was performed (per instruction): the
  warm legacy-key patched cache was validated and reused; cold reproducibility and
  creation of the new cache-key/stamp format remain deferred.
- Runtime bitmap observation was partial: the GDB dump sampled only the first 8
  bitmap words (`0x2006000..0x200603f`), which are all zero because frames below
  1 MiB are reserved; nonzero bitmap words at higher indices were not sampled.
  Guest probe success is instead evidenced by `RAX=42` and QEMU exit 85 at 64/96/
  128 MiB plus the static probe implementation/checks.
- The retained v2 runtime evidence (`boot/evidence/v2-test-run.txt` etc.) predates
  the static-hardening script/doc edits; this heavy run re-verified current
  `boot/test.sh` and committed artifacts but did not regenerate the preserved
  v2-evidence files or cold-provisioning provenance.
- Snapshot scratch and kept work (`boot-test/run-238388`) were cleaned after
  copying logs to `verification/boot/v2-heavy-evidence/`; the exact input manifest
  and hashes are preserved there.

## Evidence files

[`job.log`](v2-heavy-evidence/job.log),
[`boot-test.log`](v2-heavy-evidence/boot-test.log),
[`heavy-job-outer.log`](v2-heavy-evidence/heavy-job-outer.log),
[`inputs-before.sha256`](v2-heavy-evidence/inputs-before.sha256),
[`inputs-after.sha256`](v2-heavy-evidence/inputs-after.sha256),
[`input-compare.log`](v2-heavy-evidence/input-compare.log),
[`input-drift.diff`](v2-heavy-evidence/input-drift.diff),
[`current-input-hashes.log`](v2-heavy-evidence/current-input-hashes.log),
[`hash-drift.log`](v2-heavy-evidence/hash-drift.log),
[`artifact-compare.log`](v2-heavy-evidence/artifact-compare.log),
[`out-before.sha256`](v2-heavy-evidence/out-before.sha256),
[`warm-toolchain-check.log`](v2-heavy-evidence/warm-toolchain-check.log),
[`warm-before.log`](v2-heavy-evidence/warm-before.log),
[`warm-after.log`](v2-heavy-evidence/warm-after.log),
[`warm-drift.diff`](v2-heavy-evidence/warm-drift.diff),
[`gdb-positive.log`](v2-heavy-evidence/gdb-positive.log),
[`gdb-positive.cmd`](v2-heavy-evidence/gdb-positive.cmd),
[`gdb-overflow.log`](v2-heavy-evidence/gdb-overflow.log),
[`gdb-overflow.cmd`](v2-heavy-evidence/gdb-overflow.cmd),
[`kept-work-list.txt`](v2-heavy-evidence/kept-work-list.txt),
[`job.sh`](v2-heavy-evidence/job.sh), and `qemu-*.{out,err}` in
`verification/boot/v2-heavy-evidence/`.
