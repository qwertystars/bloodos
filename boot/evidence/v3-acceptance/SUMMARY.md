# Blood boot v3 isolated heavy acceptance (sanitized, self-run evidence)

**Evidence label:** these are **own checks** executed by the boot-hardening task under the
default checkout `coordination/scripts/heavy_job.py` preflight/gate; they are **not an
independent review**. The only independent static review currently recorded is
`verification/boot/V2-STATIC-REVIEW.md` (v2 scope, not v3); independent v3 review remains
pending. No heavy work was run during repository integration; integration used static
checks only. This evidence was copied from the verified isolated scratch run with paths
sanitized.

## Scope and gate

- Single serial, bounded job in `bloodos-heavy-<uid>.scope`: `memory.max=4 GiB`,
  `memory.high=3 GiB`, `memory.swap.max=0`, `pids.max=256`, serial build env; warm pinned
  toolchain hashes/stamp/entries unchanged before/after (no cold provisioning).
- Isolated v3 snapshot under checkout-local `.bloodos` scratch; source inputs unchanged
  during the job; public v2 `boot/out` and `boot/expected-sha256sums` hashes unchanged
  before/after.

## Results

- `boot/test.sh`: **87 PASS / 0 FAIL**, exit 0; staged publication verified.
- Independent self-run QEMU/GDB/process/early-map checks: **53 PASS / 0 FAIL**.
- Published v3 artifacts (now tracked at `boot/out/v3/`):
  - `boot-image.elf` `bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988`
  - `kernel-payload.elf` `67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6`
  - `SHA256SUMS` `321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790`
- Preserved v2 artifacts/pins remain unchanged (see `boot/V3-INTEGRATION-HANDOFF.md`).

## Check categories (synthetic vs real guest distinguished)

- **Real compiled Blood guest (own checks):** positive `boot-image.elf` QEMU exit 85 at
  `-m 64M/96M/128M`; negative compiled payload 83; overflow `#UD` 3; `--skip-call` 1; raw
  ELF64 1 + PVH diagnostic; hang bounded timeout (not an exit code). GDB state checks:
  handoff v2/reserved count 8, bitmap words 8/16/128 after probe, CR0.WP/PG/PE, CR3,
  CR4.PAE, EFER.NXE=0xd00, TR=0018/TSS busy descriptor 0x8b, TSS IST1 0x2013ff0,
  GDTR/IDTR, IDT #PF gate, absent guards, live boot PTE RX supervisor/hole absent.
- **Host process controls (own checks):** Linux standalone negative payload returns positive
  exit 41; signal calibration subprocess returns negative status `-15`, distinct from
  QEMU/isa-debug-exit 0..255.
- **Synthetic fixed guest probes booted in actual QEMU (own checks):** 30/30 `WX-*`/
  `FAULT-*` controls produced expected exits (97/129/131/133/135/137/141/145/147/255),
  including all W^X page-permission probes and distinct `#NP`(0x46)/`#GP`(0x48)/`#DF`(0x49)
  handlers. GDB confirmed handler RSP on IST1 exception stack, IF=0, TSS IST1, CR0.WP,
  expected CR2 (`0x2000fe8` stack guard, `0x200f000` exception guard, `0x500000` hole/
  reserved) and error codes (reserved PTE RSVD=1/P=0, GP selector 0x28, NP vector 0x81
  error 0x40a, DF 0).
- **Offline synthetic early-map tests (own checks, not booted guest):** 15/15 fixed
  `early_map_cases.json` cases passed `early_map_fixture_tests.py`, an offline reference
  model. Real guest positive boot exercises live early-map acceptance at 64/96/128M;
  rejection cases are not yet booted in a guest QEMU fixture harness.

## Defects found/fixed before integration

- Blood keyword collision `region` renamed in kernel `read_pt_u64`.
- Migrated path scripts synchronized; pinned compiler rejects explicit `BLOOD_CACHE_DIR`
  inside the git checkout, so isolated test cache uses `XDG_CACHE_HOME="$S/cache"` with the
  warm toolchain unchanged.
- Absent IDT gates initialized as valid not-present interrupt gates (selector 8/type 0x0e/
  P=0) so `INT 0x81` raises #NP and missing IDT[11] delivery raises #DF (not #GP from zero
  gates).
- Reserved-bit fixture moved to PTE bit 40 (QEMU reports RSVD=1 with P=0); `#PF` handler
  checks P=0 before I/D yet classifies RSVD on both P=0 and P=1.
- GDB showed stack-overflow CR2 is `0x2000fe8` (trampoline `call` return address makes
  main-entry RSP `0x2004fe8`); docs/fixtures updated from `0x2000ff0`.

## Evidence files

`boot-test.log`, `job.log`, `independent-checks.log`, `independent-summary.json`,
`synthetic-probes.tsv`, `gdb-*.log`, `gdb-*.cmd`, `artifact-compare.log`, `warm-before.log`,
`warm-after.log`, `warm-drift.diff`, `inputs-before.sha256`, `inputs-after.sha256`,
`input-drift.diff`, `public-v2-before.log`, `public-v2-after.log`, `public-v2-drift.diff`.
