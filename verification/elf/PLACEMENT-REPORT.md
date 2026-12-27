# Independent verification of `components/elf/placement.blood`

> **Python retirement note (2026-12-27):** the former Python placement oracle/generator
> (`tools/placement_oracle.py`), self-check tool (`tools/check_placement.py`), and prior
> ELF oracle (`tools/elf_oracle.py`) were removed from the public tree under the
> Python-retirement requirement. Frozen Blood conformance sources and evidence logs
> remain; [`run_placement.sh`](run_placement.sh) now checks their pinned hashes and runs
> the Blood placement suites with documented reduced coverage.

Scope: independent, read-only verification of the pure placement policy added in
[`components/elf/placement.blood`](../../components/elf/placement.blood), as a separate
consumer of validated `elf.LoadPlan` values. All repository writes are under
`verification/elf/`; all previous verification files and evidence were preserved
(hash-checked unchanged in
[`evidence/placement-inputs-unchanged.log`](evidence/placement-inputs-unchanged.log)).
The cached Blood v0.0.23 compiler was used read-only; builds/tests ran in a private
scratch directory under `~/.cache/tmp/opencode/`, removed on exit. No system packages,
host changes, commits, delegation, or Ubuntu package/binary/script execution were
performed.

**Evidence boundary:** this verifies **static placement-policy decisions over
`LoadPlan` metadata only**. It does not map memory, allocate page tables, zero BSS,
apply relocations, resolve symbols, execute an interpreter or guest, or establish
loader/OS/isolation/compatibility/security/performance claims. Host Blood VM tests and
the host-run standalone demo are not booted-guest evidence.

## Outcome

The placement policy's decisions for **valid, consistently structured plans** matched
an independently written bounded exhaustive oracle in every tested case. The baseline
component checks reproduce (`10/10` Blood VM tests plus extractor/standalone checks),
and all **1,501** independent green placement cases plus **5** hand-written adversarial
tests and **2** field observations passed in the Blood VM (`75/75` test blocks).

The verification did find concrete **forged/inconsistent `LoadPlan` handling defects**
in placement's plan-sanity rechecks. Nine expected-red strict-invariant counterexamples
reproduce them (`9/9` fail as expected; see details below). These are reachable only
when a caller supplies a forged/inconsistent `LoadPlan` rather than a plan produced by
`elf.LoadPlan.validate`, but the placement module explicitly claims to recheck plan
integrity and reject inconsistent plans; overlapping segments/entries can affect
placement safety and budget calculations if trusted.

## Reproduction

```sh
./verification/elf/run_placement.sh
```

Historically the script recorded tool/input hashes in
[`evidence/placement-inputs-sha256.log`](evidence/placement-inputs-sha256.log), checked
oracle/generated files, ran Python self-checks, ran `components/elf/test.sh` in a
private scratch copy, ran the green independent placement suite with component tests
removed, ran the expected-red counterexample suite separately, confirmed generated
files remained current, proved inputs/prior evidence unchanged, and removed scratch.
After Python retirement, `run_placement.sh` pins the committed placement Blood source
hashes, runs the Blood suites in scratch, and records reduced coverage (Python oracle/
generator/self-checks retired). Frozen historical summary:
[`evidence/placement-summary.txt`](evidence/placement-summary.txt).

| Check | Observed result | Evidence |
|---|---|---|
| Independent placement oracle + generated files | 1,501 green cases; 9 strict gaps; 2 field observations; generated files current | [`placement-oracle-check.log`](evidence/placement-oracle-check.log), [`placement-oracle-summary.json`](evidence/placement-oracle-summary.json) |
| Python oracle/tooling self-checks | Pass; bounded exhaustive oracle semantics, real-plan coverage, AST no-execution and generated-source checks | [`placement-python-check.log`](evidence/placement-python-check.log) |
| Baseline `components/elf/test.sh` in scratch | 4/4 extractor tests, `blood check`, lint 0 findings, **10/10 VM tests**, standalone build/strip/inspect, host demo exit 0 | [`placement-baseline-test-run.log`](evidence/placement-baseline-test-run.log) |
| Green independent placement suite | `blood check` ok; **75/75 VM tests**: 1,501 bounded oracle cases + 5 adversarial/atomicity + 2 observations | [`placement-independent-check.log`](evidence/placement-independent-check.log), [`placement-independent-vm.log`](evidence/placement-independent-vm.log) |
| Forged-plan counterexamples | **9/9 expected-red tests fail** (`picked=9 executed=9 passed=0 failed=9`) | [`placement-counterexample-check.log`](evidence/placement-counterexample-check.log), [`placement-counterexample-vm.log`](evidence/placement-counterexample-vm.log) |
| Inputs / prior evidence unchanged | `components/elf/`, compatibility pins, prior verification report/evidence/tooling, new placement inputs, and compiler hash `OK` | [`placement-inputs-unchanged.log`](evidence/placement-inputs-unchanged.log) |

## Independent bounded exhaustive oracle and coverage

The former `tools/placement_oracle.py` (removed under Python retirement) independently
implemented the documented placement policy and a **brute-force bounded bias search**
(enumerates every aligned candidate bias in the bounded window rather than using a jump
heuristic). Real plans came from static in-memory extraction/validation of the
hash-pinned Ubuntu headers via the prior independent `tools/elf_oracle.py` (also
retired); no package code was executed. It read only pinned `.deb` bytes in memory
after verifying SHA-256/size against `compatibility/debs.lock.json`.

Green cases (`1,501`) include:

- **Bounded exhaustive windows:** all page-aligned windows with `0 <= start < end <= 8`
  pages for 11 valid plan shapes (1-page, offset-span, gap+entry, alignment 0/1/page/
  2-page/4-page, BSS-only executable, mixed executable, ET_EXEC one/two segment):
  385 cases covering `OK`, `OutOfWindow`, `WindowTooSmall`, `UnplaceableAlignment`.
- **Reservations:** all 21 single page intervals over a 6-page universe for the
  minimal plan, all `21 × 21 = 441` ordered pairs for the minimal plan and for the
  gap+entry plan (**934 total pair cases**), including reversed order, overlapping,
  containment, duplicates, inside/outside-window and adjacent half-open boundaries;
  39 single-reservation cases include alignment-2 sampling. Added alignment/4-page and
  offset-span sampled ordered pairs.
- **Alignment/range/boundaries:** 2 MiB alignment candidate selection and blocked-slot
  jumps, 4-page alignment, `2^63` alignment refused as `UnplaceableAlignment`, exact
  `USER_ADDR_LIMIT` window placement, and high-virtual-address ET_DYN refusal.
- **Budgets/file length:** inclusive `max_file_bytes`/`max_memory_bytes` boundaries for
  file length, content bytes, and page-rounded mapped bytes; `FileLengthMismatch`
  before budgets; deterministic refusal-order combinations.
- **Policy:** `RequireFileBacked` rejects BSS-only executable segments and mixed
  file-backed+BSS-only executable plans; `AllowBssOnlyExec` explicitly accepts them.
- **Real static headers:** 19 real hash-pinned Ubuntu `LoadPlan`s (component fixtures
  `dash`, `bash`, `zlib1g`, `libstdcxx6`, plus 14 additional pinned payloads and full
  pinned `libc.so.6`) with exact budgets, unordered overlapping reservations, and
  tight-memory refusals: 38 cases.
- **Forged local controls:** 19 invalid plans matching documented local plan checks
  (`segment_count` 0/17, zero memsz, filesz>memsz, bad flags, W+X, no exec, non-power-
  two align/page mismatch, file/virtual overflow, user-limit violation, inconsistent
  span/min/max/total, unsorted vaddr, ET_EXEC without entry) reproduce the documented
  `InvalidPlan`/`ArithmeticOverflow` refusals.
- **Adversarial/atomicity:** unordered overlapping reservation union chains, exact
  half-open boundaries, alignment candidate skipping, ET_EXEC conflict/outside-window
  without relocation, inclusive budgets, strict/opt-in BSS executable policy, repeated
  failed calls not poisoning later valid calls, plan equality/input unchanged, and
  pinned real-header placement.
- **Observations:** two forged fields (`osabi`, absent-interpreter metadata) are not
  rechecked by placement because placement does not consume them; characterization tests
  document acceptance.

## Defects — forged/inconsistent `LoadPlan` rechecks

All are exercised by
[`tests/placement_counterexamples.blood`](tests/placement_counterexamples.blood)
(expected-red, generated from the strict oracle) plus
[`tests/placement_observations.blood`](tests/placement_observations.blood).

### 1. Page-rounded overlapping segments are accepted (two cases)

Counterexamples `f_overlap_same_page_wx` and `f_overlap_same_page_rx_r`.

- Input: two sorted, individually page-congruent PT_LOAD-like segments on the same
  page (`0x1000..0x1100` RW and `0x1100..0x1200` RX) with self-consistent aggregate
  `min/max/span/total` fields. The validator's page-rounded non-overlap invariant
  rejects this shape; placement accepts it and returns a placement whose `mapped_bytes`
  is `0x2000` for a one-page span `0x1000`.
- Root cause pointers: `analyze_plan` ([`placement.blood`](../../components/elf/placement.blood)
  lines 161–235) checks per-segment flags/W^X, ascending `vaddr`, alignment/congruence,
  virtual limit, and sums `seg_pages` (`pe - ps`) without checking pairwise page-rounded
  interval overlap; lines 239–247 only compare aggregate span/min/max/total. The static
  validator's page-overlap guard in [`elf.blood`](../../components/elf/elf.blood) is not
  mirrored here.
- Impact: a forged plan can double-count mapped pages/memory budget and request two
  permission sets on the same page (including RW+RX), contrary to the placement
  policy's page-safe intent. A future loader must not trust this output for a forged
  plan; fix is a pairwise page-interval non-overlap check in plan sanity.
- Expected strict behavior: `InvalidPlan`; observed current behavior: `Ok`.

### 2. Entry and container/entry consistency are not revalidated (six cases)

Counterexamples `f_entry_in_nonexec`, `f_entry_in_bss`, `f_exec_entry_zero_has`,
`f_dyn_interp_no_entry`, `f_stale_entry_false`, `f_entry_outside_span`.

- Observed current behavior:
  - ET_EXEC entry inside a non-executable RW segment is accepted (`Ok`).
  - ET_EXEC entry inside BSS beyond `p_filesz` is accepted (`Ok`).
  - ET_EXEC `has_entry=true` with `entry=0` and span start 0 is accepted (`Ok`).
  - ET_DYN `interpreter.present=true` with `has_entry=false` is accepted (`Ok`).
  - ET_DYN `has_entry=false` with nonzero `entry` is accepted and silently reports
    output entry `0`.
  - ET_DYN `has_entry=true` with entry outside the mapped span fails with
    `ArithmeticOverflow`, not `InvalidPlan`.
- Root cause pointers: `analyze_plan` only rejects `kind is Exec && !has_entry`
  (lines 147–149) and never checks `has_entry == (entry != 0)`, interpreter/entry
  consistency, or that `entry` lies inside an executable file-backed PT_LOAD segment
  (`vaddr <= entry < vaddr + file_size`). `Placement.place` only checks the entry is
  inside the page-rounded mapped span (Exec lines 326–329; ET_DYN lines 420–427) and
  uses `ArithmeticOverflow` for an out-of-span entry.
- Impact: placement can return an executable `entry` pointing at non-executable or
  BSS memory for an inconsistent plan, and can normalize/erase a stale entry. Valid
  plans produced by `elf.LoadPlan.validate` cannot have these shapes, so this is a
  forged-plan hardening gap.
- Expected strict behavior: `InvalidPlan`; observed current behavior as listed.

### 3. Unused fixed-array segment slots are not checked (minor; one case)

Counterexample `f_placeholder_nonzero`: a plan with `segment_count=1` and a nonzero
segment in slot 1 is accepted. `analyze_plan` loops only `0..segment_count` and does
not check the documented zeroed placeholder invariant of `LoadPlan.segments`. Impact is
limited because placement ignores unused slots and output carries no segment array, but
it contradicts strict plan-consistency claims. Expected: `InvalidPlan`.

### 4. Unconsumed forged fields accepted (observations, not strict counterexamples)

`f_osabi_invalid` (OSABI 255) and `f_interp_meta_inconsistent` (interpreter absent but
nonzero offset/length) are accepted by placement because it does not inspect `osabi` or
interpreter metadata beyond `interpreter.present` in the missing-entry case. These are
documented in
[`tests/placement_observations.blood`](tests/placement_observations.blood) as scope
limitations; a loader must rely on the validator or independently validate these fields.

## What this verification does and does not establish

- **Established:** baseline component behavior reproduces; placement decisions for
  consistently structured/valid plans match an independent brute-force bounded oracle
  across bounded windows, ordered/unordered overlapping reservations, alignments,
  ranges, budgets, explicit executable policies, atomic failures, and 19 real pinned
  static plans; forged local controls are refused as documented; the specific forged
  plan sanity gaps above are reproducible.
- **Not established:** any mapping, page-table, relocation, zero-BSS, interpreter
  loading/execution, syscall, isolation, resource-enforcement, loader integration,
  booted-guest, security, performance, or Ubuntu compatibility result. Placement is a
  static deterministic policy decision, not an allocator/mapper/loader; budgets are
  image-level plan caps, not domain quota enforcement. The bounded exhaustive oracle
  covers small bounded windows/reservation universes and selected plan shapes; real
  headers test placement over existing pinned metadata plans, not payload execution.

## Files added for this placement verification

- [`run_placement.sh`](run_placement.sh) — Blood-native placement verification runner
  with pinned conformance-source hashes and reduced coverage (no Python invocation).
- Former `tools/placement_oracle.py`, `tools/check_placement.py`, and
  `tools/elf_oracle.py` — retired and removed from the public tree; historical
  oracle/tool results remain in frozen evidence logs.
- [`tests/placement_generated_tests.blood`](tests/placement_generated_tests.blood) —
  frozen generated 1,501-case green conformance suite (pinned by SHA-256 in runner).
- [`tests/placement_adversarial_tests.blood`](tests/placement_adversarial_tests.blood) —
  5 hand-written adversarial/atomicity/boundary checks.
- [`tests/placement_observations.blood`](tests/placement_observations.blood) —
  2 forged-field characterization tests.
- [`tests/placement_counterexamples.blood`](tests/placement_counterexamples.blood) —
  9 expected-red strict-invariant counterexamples.
- [`evidence/placement-*.log`](evidence/) / `placement-*.json` — frozen observed evidence.
  Package/lane Markdown docs were updated with retirement notes; frozen logs and
  historical report findings remain intact.
