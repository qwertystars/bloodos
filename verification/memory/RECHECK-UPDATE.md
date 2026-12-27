# Memory verification scoped update and verdict

Scope: this update is confined to `verification/memory/`. Historical evidence
(`verification/memory/evidence/` and `verification/memory/recheck/evidence/`) and
previous reports were preserved unchanged (verified by
[`recheck/evidence-v2/original-preserved.log`](recheck/evidence-v2/original-preserved.log)
and by the isolated-copy exercise). No `components/memory/`, `boot/`, or
`toolchain/` files were edited, no system packages changed, no commits made, and
no delegation used. All builds/tests ran in private scratch with isolated caches;
scratch was removed on exit. Host-level tests/fixture checks only; nothing here
proves a booted guest or a built v2 image.

## Scoped verdict

The updated `components/memory/` storage contract passes independent host
verification for the corrected rounding-boundary error contract and for both the
legacy v1 observed fixture and the provisional v2 source-derived fixture. The
verification/memory harnesses now satisfy the orchestration finding D3 issues
(private scratch parent under fresh HOME, fully isolated caches, no stale exact
test-count assertion, explicit absent-git metadata, exercised from an isolated
copy). Current boot artifact/documentation discrepancies remain for the boot lane;
the v2 layout is **provisional/source-only and not built or booted**, so no guest
use is assumed or claimed.

## 1. Corrected StorageOverflow vs BadStorage boundary

`components/memory/memory.blood` now raises `StorageOverflow` when derived
page-rounded backing bytes would exceed `u64`:

- Max representable page-multiple backing: `for_words(0, 0x1ffffffffffffe00u64)` →
  `Ok`, bytes `0xfffffffffffff000u64`.
- Next word `0x1ffffffffffffe01u64` → `StorageOverflow`.
- `for_words(0, U64_MAX/8)` (`0x1fffffffffffffff`) → `StorageOverflow` (previously
  observed/recorded as `BadStorage` in preserved historical evidence).
- Words above `U64_MAX/8` and wrapping aligned bases → `StorageOverflow`; zero
  words → `BadStorage`.

The observation test was updated to require these results:
[`recheck/tests/storage_observation_tests.blood`](recheck/tests/storage_observation_tests.blood).
The storage oracle helper table also requires the max-ok and rounding-overflow
cases. Both VM and native passes include these requirements
([`recheck/evidence-v2/recheck-vm.log`](recheck/evidence-v2/recheck-vm.log),
[`recheck/evidence-v2/recheck-native.log`](recheck/evidence-v2/recheck-native.log)).

## 2. Independent legacy v1 and provisional v2 fixture verification

Generated historically by the retired Python `recheck/tools/fixture_layout_oracle.py`
into [`recheck/tests/layout_fixture_oracle_tests.blood`](recheck/tests/layout_fixture_oracle_tests.blood),
using the independent map/storage model and then exercising the actual
`memory` API:

| Fixture | Layout ranges (merged for reservation where adjacent) | Storage backing | Expected after init + reservations | First free frame | After 65 allocations |
|---|---|---|---|---:|---:|
| legacy v1 (preserved QEMU v1 transcript/artifact pages + metadata + low 1 MiB policy) | `0x0..0x101000`, `0x400000..0x402000`, `0x1000000..0x1005000` | `0x1800000..0x1802000` (2 pages) | `free_count=32470` | `0x101000` | `32405` |
| provisional v2 (current emitter source constants + observed payload example pages + low 1 MiB policy) | `0x0..0x102000`, `0x400000..0x402000`, `0x1000000..0x1005000`, `0x2000000..0x2008000` | `0x2006000..0x2008000` (2 pages: 1024 words / 8192 bytes) | `free_count=32463` | `0x102000` | `32398` |

Both tests assert every page in each reserved range and bitmap backing is
`Unavailable`, allocate 65 frames, verify allocations avoid all reserved ranges
and backing, and check deterministic counters/addresses. The detailed derivation
is recorded in [`recheck/evidence-v2/fixture-layout-summary.log`](recheck/evidence-v2/fixture-layout-summary.log).
Component baseline also passes `13/13` (`picked=13 executed=13 passed=13
skipped=0 refused=0`) plus standalone demo/property checks
([`recheck/evidence-v2/baseline-test-run.log`](recheck/evidence-v2/baseline-test-run.log)).

## 3. Harness fixes for orchestration REPORT finding D3

Both [`run.sh`](run.sh) and [`recheck/run.sh`](recheck/run.sh) were updated:

- **Fresh-HOME scratch parent:** `SCRATCH_PARENT` defaults to
  `$HOME/.cache/tmp/opencode` (or `BLOODOS_MEMORY_SCRATCH_PARENT`); if absent it
  is created with `umask 077`/`mkdir -p` before `mktemp -d`, then chmod `0700`,
  with cleanup trap removing the scratch directory.
- **All caches isolated:** every Blood invocation runs with private
  `HOME`, `XDG_CACHE_HOME`, `TMPDIR`, `BLOOD_CACHE_DIR`, `BLOOD_PKG_CACHE`, and
  `--db` directories under that suite's scratch (component baseline `test.sh`
  and stack probe included). No `BLOOD_CACHE_DIR=""`/`BLOOD_PKG_CACHE=""`
  fallback remains. Shared toolchain is used only read-only for the compiler
  binary/optional LLVM binary path.
- **No stale exact test count:** `check_blood_test_log` requires a positive
  `picked` count, `executed == picked`, `passed == executed`, `failed == 0`,
  `skipped == 0`, and `refused == 0`. It no longer greps historical `passed=9`
  or fixed counts, and rejects skipped/refused tests.
- **Absent git metadata explicit:** logs record `# git HEAD unavailable (no .git
  metadata)` when `git rev-parse` cannot find repository metadata, without a
  `fatal: not a git repository` error.
- **Historical evidence preserved:** old `verification/memory/evidence/` and
  `verification/memory/recheck/evidence/` logs were not modified.

Exercised from a private orchestration-style copy (only `verification/memory`,
`components/memory`, `boot/out`, `boot/kernel`, `toolchain/boot_emit`; no `.git`,
no `boot/README.md`, no shared toolchain copy) with a fresh empty `HOME` for each
harness. Both harnesses exited `0`, created `$HOME/.cache/tmp/opencode`, left no
`verif-memory*` scratch behind, printed no git fatal, logged the explicit absent
git HEAD, and left repository historical evidence/report hashes unchanged.
Evidence: [`recheck/evidence-v2/isolated-exercise.log`](recheck/evidence-v2/isolated-exercise.log).

## 4. Current layout discrepancies (snapshot, no guest assumption)

- **Legacy v1 artifact/evidence remains current built artifact:** `boot/out/boot-image.elf`
  SHA-256 `7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c`
  has old v1 segments (`0x100000..0x101000`, `0x1000000..0x1004000`, payload
  `0x400000..0x401310`/`0x401000..0x401339`) and stack immediate `0x1003ff0`.
  The preserved QEMU transcript matches this v1 artifact. The legacy v1 fixture
  covers these observed pages/metadata.
- **Provisional v2 source layout differs:** current `toolchain/boot_emit/main.blood`
  defines boot `0x100000..0x102000`, page tables `0x1000000..0x1005000`, guard
  page `0x2000000`, stack `0x2001000..0x2005000` (`STACK_TOP=0x2004ff0`), handoff
  page `0x2005000..0x2006000`, dedicated bitmap backing
  `0x2006000..0x2008000` (2 pages / 1024 words / 8192 bytes). The provisional v2
  fixture constants match these source constants.
- **Source vs artifact/doc mismatch:** `boot/out/boot-image.elf`,
  `boot/out/SHA256SUMS`, `boot/README.md`, and boot evidence are still v1-stale;
  `boot/MEMORY-HANDOFF.md` referenced by the emitter is absent.
  `boot/kernel/main.blood` and newly present `boot/kernel/memory.blood` now
  contain a `guest_memory_probe` that reads handoff `HANDOFF_VADDR=0x2005000`
  and calls `memory.init_from_mmap_with_storage` with multiboot map data, but no
  v2 image is built/verified/booted and the v1 artifact cannot supply that
  handoff page. Therefore this remains source-only pending boot-lane rebuild,
  evidence re-capture, and docs update; guest use is not established.
- **Stack-size note:** both fixtures still require dedicated backing; v2 stack
  from `STACK_TOP=0x2004ff0` to stack low `0x2001000` is `16368` bytes, while
  the original standalone `[u64; 1024]` probe prologue needs `0x4070` = 16496
  bytes and would reach non-present guard page `0x2000000`. The legacy v1 stack
  is even smaller. `components/memory/README.md` correctly documents both as
  too small for a bitmap workspace.
- **Minor non-layout observation:** isolated baseline standalone build hash
  `6ca50ff0...f07f` differs from the checked-in component evidence hash
  `0b5da0e0...a1ba`; both complete all 13 tests/properties. Recorded
  informationally in [`recheck/evidence-v2/summary.txt`](recheck/evidence-v2/summary.txt)
  and not used as a fixture pass criterion.

## 5. Rerun results

- Original harness in isolated copy: baseline `13/13`, preserved original
  adversarial/oracle `27/27` VM and native, stack probe checks pass; Python
  generator/handoff checks are deferred after Python retirement (reduced coverage).
- Recheck harness in repo:
  - baseline `13/13` pass;
  - original preserved independent suite `27/27` VM + native;
  - recheck suite `30/30` VM + native (8 contract + 19 storage oracle + 2 layout
    fixture + 1 corrected observation);
  - original evidence preservation and input stability checks remain; the Python
    handoff/layout and generated-oracle currency checks are now deferred reduced
    coverage after tool retirement.
- Isolated-copy exercise for both harnesses passes.
- Coordination validator and unit tests were rerun separately if applicable;
  this lane only added/changed files under `verification/memory/`.

Evidence index: [`recheck/evidence-v2/summary.txt`](recheck/evidence-v2/summary.txt),
[`baseline-test-run.log`](recheck/evidence-v2/baseline-test-run.log),
[`original-independent-vm.log`](recheck/evidence-v2/original-independent-vm.log),
[`original-independent-native.log`](recheck/evidence-v2/original-independent-native.log),
[`recheck-vm.log`](recheck/evidence-v2/recheck-vm.log),
[`recheck-native.log`](recheck/evidence-v2/recheck-native.log),
[`handoff-recheck.log`](recheck/evidence-v2/handoff-recheck.log),
[`fixture-layout-summary.log`](recheck/evidence-v2/fixture-layout-summary.log),
[`isolated-exercise.log`](recheck/evidence-v2/isolated-exercise.log),
[`original-preserved.log`](recheck/evidence-v2/original-preserved.log),
[`inputs-sha256.log`](recheck/evidence-v2/inputs-sha256.log),
[`inputs-unchanged.log`](recheck/evidence-v2/inputs-unchanged.log).

Reproduce:

```sh
cd /home/srijan/development/bloodos
./verification/memory/recheck/run.sh
./verification/memory/recheck/exercise_isolated.sh
```
