# components/elf/ — bounded pure Blood ELF64 amd64 load-plan validator and placement policy

Status: runnable pure Blood **static validation and placement-policy components** for a
future confined Linux compatibility loader (architecture I4). The validator turns
ELF64 little-endian x86-64 executable/shared-object metadata into a fixed-size load plan;
the separate placement policy consumes that validated plan to choose a fixed ET_EXEC
placement or an aligned ET_DYN bias inside an explicit user-address window under
file/memory budgets, reservations, and an explicit file-backed executable policy. It
does **not** map or execute code, load shared libraries, resolve symbols, or provide
booted-guest/loader/isolation/Ubuntu-equivalence evidence. Ubuntu payloads are never
executed; tests use hash-pinned extracted metadata prefixes and synthetic malformed and
policy controls.

## Ownership and files

This lane owns only `components/elf/`. It never edits `architecture/`, `compatibility/`,
`inventory/`, `coordination/`, or other lanes; no packages are installed and no commits
are created.

| Path | Role |
|---|---|
| [`elf.blood`](elf.blood) | Pure Blood core: bounded ELF64/amd64 header, program-header, PT_LOAD and PT_INTERP validation returning a fixed `LoadPlan` |
| [`elf_tests.blood`](elf_tests.blood) | Blood VM-engine tests: real hash-pinned Ubuntu headers plus malformed controls |
| [`placement.blood`](placement.blood) | Separate pure Blood placement policy consuming validated `LoadPlan`: window/alignment/reservation/budget/executable-policy decisions |
| [`placement_tests.blood`](placement_tests.blood) | Blood VM-engine tests for real-header placement, fixed ET_EXEC, aligned ET_DYN bias, reservations, budgets, policies, checked boundary arithmetic and failure atomicity |
| [`placement_invariants_tests.blood`](placement_invariants_tests.blood) | Regressions for forged/inconsistent plan rejection: page overlap incl RW+RX, entry/interpreter consistency, unused slots, OSABI/interpreter metadata, and valid controls |
| [`demo.blood`](demo.blood) | No-`std`, no-heap standalone direct-x64 self-test (`elf.demo.main`) exercising both validator and placement |
| [`package.blood`](package.blood) | Standalone package `elf`, entry `elf.demo.main`, `caps: []` |
| [`fixtures/examples.json`](fixtures/examples.json) | Pinned deb/ELF SHA-256, length, metadata length and expected facts for four real examples |
| [`fixtures/ubuntu_fixtures.blood`](fixtures/ubuntu_fixtures.blood) | Deterministic generated Blood constants holding the bounded metadata prefixes |
| [`scripts/extract_fixtures.py`](scripts/extract_fixtures.py) | Safe static stdlib extractor/verifier (`--write` / `--check`), no package code execution |
| [`tests/test_extract_fixtures.py`](tests/test_extract_fixtures.py) | Fixture extractor tests: real pin verification, tamper refusal, malformed ar, no exec primitives |
| [`test.sh`](test.sh) | Reproducible lane check: fixture verify, Python tests, `blood check`/`lint`/VM tests, standalone demo inspection |
| [`REFERENCES.md`](REFERENCES.md) | Pinned gABI/psABI references and normative field rules |
| [`AGENTS.md`](AGENTS.md) | Lane ownership, purity, verification, scratch and dependency rules |
| [`evidence/test-run.txt`](evidence/test-run.txt) | Captured output of `./test.sh` |
| [`evidence/fixture-verification.txt`](evidence/fixture-verification.txt) | Captured hash-pin verification summary for the real Ubuntu fixtures |
| [`evidence/placement-followup.md`](evidence/placement-followup.md) | Verification/placement-report observations and forged-plan hardening mapped to placement behavior and test symbols |
| [`evidence/placement-regressions.txt`](evidence/placement-regressions.txt) | Captured scratch-suite results: original counterexamples, valid placement oracle cases, old observation controls, and independent validator oracle |
| [`evidence/isolated-elf-model-diagnosis.md`](evidence/isolated-elf-model-diagnosis.md) | Isolated `elf-model` harness drift diagnosis, lane-local fix, and passing rerun evidence |

Temporary work uses private scratch under `<checkout>/.bloodos/tmp/` and per-job cache
under `<checkout>/.bloodos/cache/` (root resolved dynamically or via
`BLOODOS_WORKSPACE_ROOT` limited to this checkout or an isolated checkout under
`.bloodos/`; toolchain via `BLOODOS_TOOLCHAIN`, and per-job work/cache overrides must
stay inside checkout `.bloodos/`, never private/symlink/traversal/external); `test.sh`
sets `TMPDIR`/`TMP`/`TEMP` before work and removes scratch on exit. Direct `blood`
commands must source `$REPO/.bloodos/toolchains/bloodos-toolchain/env.sh` or set
`BLOODOS_TOOLCHAIN`, `BLOOD_CACHE_DIR`, and `TMPDIR` under `$REPO/.bloodos/`.

## What the validator checks

`elf.LoadPlan.validate(bytes, file_len) -> LoadPlan fails { ElfError }` treats `bytes` as
a prefix starting at file offset 0 and `file_len` as the authenticated total image size.
`bytes` may be the whole file or a bounded metadata prefix; it must contain the ELF
header, the complete program-header table, and the PT_INTERP path bytes if present
(`bytes.len() <= file_len`). Segment payload bytes are intentionally never read.

Validation is bounded and allocation-free:

- **Header/ident:** ELF magic, ELF64 little-endian, version 1, OSABI SYSV (0) or GNU (3),
  ABI version 0, zero padding, `ET_EXEC` or `ET_DYN` only, `EM_X86_64` only, `e_version`
  1, zero x86-64 `e_flags`, exact header/program-header sizes, at most
  `MAX_PROGRAM_HEADERS = 64`, at most `MAX_LOAD_SEGMENTS = 16`, at most
  `MAX_INTERPRETER_BYTES = 256` including NUL. Extraction of sections, dynamic tables,
  relocations, symbols, notes, GNU properties, RPATH/RUNPATH, SONAME/DT_NEEDED and all
  other program-header types is deliberately out of scope.
- **Header/table bounds:** `e_phoff >= 64`; program-header multiplication/addition is
  bounded against `file_len` and the metadata prefix; `PN_XNUM` (`0xffff`) and zero
  phdrs are refused; every metadata read is bounds-checked and typed as
  `MetadataTruncated` when the prefix is short.
- **PT_LOAD:** flags only `R|W|X`, never `W+X`; nonzero `p_memsz`; `p_filesz <= p_memsz`;
  file range `p_offset + p_filesz <= file_len` checked without overflow; virtual end
  `p_vaddr + p_memsz` checked without overflow and bounded to the 47-bit lower canonical
  user limit (`USER_ADDR_LIMIT`); `p_align` is 0/1 or a power of two; `p_offset` and
  `p_vaddr` are congruent modulo `p_align` and modulo `PAGE_SIZE` (4096); segments are
  strictly ascending in `p_vaddr`; exact and page-rounded load intervals must not
  overlap; at least one executable segment is required.
- **Interpreter:** at most one `PT_INTERP`; readable flag set; `p_filesz` equals
  `p_memsz`, is 2..=256 bytes, lies within both `file_len` and the metadata prefix, and
  ends with NUL; the path must be absolute, printable ASCII without backslash/NUL,
  without empty, `.` or `..` components and without trailing slash. The plan exposes
  `interpreter.present/file_offset/length` (length excludes NUL); policy must pin the
  allowed path (for the pinned Ubuntu slice it is `/lib64/ld-linux-x86-64.so.2`).
- **Entry and container type:** ET_EXEC is `ElfKind.Exec` (fixed addresses, load bias 0)
  and always requires a nonzero entry inside an executable file-backed PT_LOAD (within
  `p_filesz`, not merely BSS). ET_DYN is `ElfKind.Dyn` (position-independent; loader
  chooses base) and exposes `has_entry`: ET_DYN with an interpreter is treated as PIE and
  requires a valid executable file-backed entry; an ET_DYN without interpreter may be a
  shared object with `e_entry == 0` (`has_entry = false`), while any nonzero entry must
  still lie in an executable file-backed segment. This distinction is required because
  the selected Ubuntu executable slice is ET_DYN PIE, not ET_EXEC; see
  `compatibility/dist/elf.jsonl.gz` and `compatibility/dist/summary.json#/counts/elf`.
- **Plan output:** `LoadPlan` contains `kind`, `osabi`, `entry`, `has_entry`,
  `interpreter`, `segment_count`, fixed `segments[16]` (`file_offset`, `vaddr`,
  `file_size`, `mem_size`, `align`, `flags`), `min_vaddr`, `max_vaddr`, page-rounded
  `span_start`/`span_end`, and `total_mem_bytes`. Failures return a typed `ElfError`
  and no partial plan.

## Placement policy (separate pure Blood module)

`elf.placement.Placement.place(plan, file_len, window, policy, reservations) -> Placement fails { PlacementError }`
consumes a validated `elf.LoadPlan` without changing the validator or mutating any
input. It is pure integer/array logic (`caps: []`, no heap/`std`/libc/FFI/writable static
data) and performs **policy decisions only**—no memory mapping, page-table work,
relocation, symbol resolution, interpreter execution, or syscall.

- **Explicit inputs:** `AddressWindow { start, end }` must be page-aligned, nonempty and
  `end <= elf.USER_ADDR_LIMIT`; `Reservation { start, end }` intervals must be
  page-aligned, nonempty, `end <= USER_ADDR_LIMIT`, and at most `MAX_RESERVATIONS = 64`
  may be supplied. Reservations outside the candidate window are still checked against
  placed spans. `PlacementPolicy` carries inclusive `max_file_bytes`,
  `max_memory_bytes`, and an explicit `ExecutablePolicy`.
- **Plan sanity and shared invariants:** placement rechecks plan consistency using
  helper invariants shared with the validator (`elf.valid_osabi`,
  `elf.segment_flags_supported`, `elf.segment_flags_write_exec`, `elf.page_down`,
  `elf.page_up`, `elf.is_power_of_two`, `elf.ranges_overlap`,
  `elf.entry_in_exec_file_segment`, `elf.LoadSegment.is_zero`,
  `elf.Interpreter.metadata_consistent`): bounded segment count, accepted OSABI
  (SYSV/GNU), interpreter metadata (absent fields zero; present path length 2..=255
  bytes fitting `file_len`), flags/W^X, ascending virtual ranges, file/virtual range
  arithmetic, alignment congruence, pairwise **page-rounded** segment overlap
  (including RW+RX or BSS spill sharing a page), `has_entry == (entry != 0)`, ET_EXEC
  entry presence, ET_DYN interpreter/entry consistency, entry inside an executable
  file-backed segment, zeroed unused fixed-array slots, span/min/max/total consistency,
  and maximum file-backed end. It rejects inconsistent plans with `InvalidPlan` or
  overflow with `ArithmeticOverflow`; all additions, subtractions, page rounding,
  alignment rounding and bias walk steps are checked before use. This closes all nine
  forged-plan counterexamples and both forged-metadata observations in
  [`verification/elf/PLACEMENT-REPORT.md`](../../verification/elf/PLACEMENT-REPORT.md);
  validator decisions are preserved (the independent validator oracle suite still
  passes 32/32 in [`evidence/placement-regressions.txt`](evidence/placement-regressions.txt)).
- **File and memory budgets:** `file_len` must cover every segment's
  `file_offset + file_size` (`FileLengthMismatch`) and be `<= max_file_bytes`
  (`FileBudgetExceeded`). `content_bytes` is the sum of segment `mem_size` (payload plus
  BSS) and `mapped_bytes` is the page-rounded sum of each segment's mapped pages; both
  must be `<= max_memory_bytes` (`MemoryBudgetExceeded`). Budgets are inclusive.
- **Explicit executable policy:** `ExecutablePolicy.RequireFileBacked` rejects any
  `PF_X` segment whose `file_size == 0` (`ExecutableNotFileBacked`), even if another
  executable segment is file-backed; `AllowBssOnlyExec` is only an explicit opt-in for
  callers that deliberately accept BSS-only executable metadata. This directly closes
  observation 2 in [`verification/elf/REPORT.md`](../../verification/elf/REPORT.md)
  without changing the static validator's documented behavior.
- **ET_EXEC fixed placement:** `bias = 0`; `map_start/map_end` are the plan's fixed
  page-rounded `span_start/span_end`, and `entry` is the plan entry. If the fixed span
  is outside the window, placement refuses with `OutOfWindow`; if it overlaps a caller
  reservation, it refuses with `FixedPlacementConflict` instead of relocating the image.
- **ET_DYN aligned bias:** the required alignment is the maximum segment `p_align`
  normalized against `PAGE_SIZE` (0/1 become page alignment). The chosen load bias must
  be positive, lie in `[window.start, window.end)`, be a multiple of that alignment,
  and have the entire mapped span `[bias + span_start, bias + span_end)` inside the
  window and disjoint from every reservation. Search ascends from the first aligned bias
  and jumps over blocking reservations (bounded by `MAX_RESERVATIONS`), so it does not
  scan every page or loop unboundedly. Unplaceable alignments (for example a validated
  `p_align = 2^63` image in the 47-bit user window, or a window with no aligned
  candidate) fail with `UnplaceableAlignment`; aligned candidates all blocked by
  reservations fail with `NoFeasibleBias`; a window too small for the image fails with
  `WindowTooSmall`. This addresses observation 1 in
  [`verification/elf/REPORT.md`](../../verification/elf/REPORT.md).
- **Result and atomicity:** `Placement` returns `kind`, required `alignment`, chosen
  `bias`, mapped `entry`/`has_entry`, `map_start`/`map_end`, `file_bytes`,
  `content_bytes`, `mapped_bytes`, and `segment_count`. Mapped segment addresses are
  `bias + plan.segments[i].vaddr`. Failure is atomic: inputs are borrowed/unchanged, no
  partial output exists, and a failed call does not poison a later valid call.
- **Deterministic refusal order:** plan consistency/arithmetic → file length
  sufficiency → window syntax → reservation syntax/count → executable policy → file and
  memory budgets → fixed/ET_DYN placement.

The pinned Ubuntu fixtures are placed successfully with exact budgets and aligned
ET_DYN bias; synthetic edge cases cover fixed ET_EXEC, reservation jumps/blocking,
2 MiB alignment, 2^63 unplaceable alignment, exact `USER_ADDR_LIMIT` boundary,
window/reservation syntax, file/memory budgets, BSS-only executable policy, and repeat
atomic failures in [`placement_tests.blood`](placement_tests.blood). Forged-plan
regressions in [`placement_invariants_tests.blood`](placement_invariants_tests.blood)
cover page-rounded overlap (RW+RX and BSS spill), non-exec/BSS/outside/zero/stale
entries, interpreter-without-entry, nonzero unused slots, invalid OSABI, and absent or
out-of-range interpreter metadata, plus valid entry/metadata boundary controls.

## Actual hash-pinned examples and safe fixture preparation

`compatibility/primary/debs/` is the hash-pinned Ubuntu archive input owned by the
compatibility lane. `scripts/extract_fixtures.py --check`:

1. reads `compatibility/debs.lock.json` and verifies each manifest `inventory_id`,
   `deb_path`, selected-origin SHA-256 and byte size;
2. verifies the actual `.deb` bytes against the pin, parses the ar archive and
   `data.tar*` in memory with Python 3.14 stdlib only, and verifies the extracted ELF
   bytes against the pinned SHA-256/size;
3. recomputes the ELF metadata prefix length (header + program headers + interpreter
   bytes, capped at 4096 bytes), checks all manifest-derived facts, and compares the
   generated Blood fixture source byte-for-byte with
   `fixtures/ubuntu_fixtures.blood`.

No maintainer script is extracted or run, no payload is written to disk by the
extractor, and no subprocess/exec/extractall is used (enforced by
`tests/test_extract_fixtures.py`). The checked-in fixture contains only the small
header/phdr/interpreter prefixes plus the full ELF/deb SHA-256 and file-length pins.
Examples (full hashes in `fixtures/examples.json`):

| Fixture | Role | Pinned example | Facts exercised |
|---|---|---|---|
| `dash` | `executable_pie` | `/usr/bin/dash` from `dash 0.5.12-12ubuntu3` | ET_DYN PIE, interpreter `/lib64/ld-linux-x86-64.so.2`, entry `0x4fb0`, four PT_LOAD, segment 3 vaddr `0x1edd0` vs file offset `0x1ddd0` congruence, BSS `memsz > filesz` |
| `bash` | `executable_pie` | `/usr/bin/bash` from `bash 5.3-2ubuntu1` | larger ET_DYN PIE with interpreter, four PT_LOAD and BSS |
| `zlib1g` | `shared_object` | `/usr/lib/x86_64-linux-gnu/libz.so.1.3.1` from `zlib1g 1.3.dfsg+really1.3.1-1ubuntu3.2` | ET_DYN shared object, `e_entry == 0`, no interpreter, four PT_LOAD |
| `libstdcxx6` | `shared_object` | `/usr/lib/x86_64-linux-gnu/libstdc++.so.6.0.35` from `libstdc++6 16-20260322-1ubuntu1.1` | OSABI GNU (3), ET_DYN shared object, `e_entry == 0`, no interpreter |

Note: the Ubuntu 26.04 robust-glibc `libc.so.6` example has a `PT_INTERP` near the end
of a 2.1 MiB file; embedding a contiguous prefix would include almost the whole binary,
so it is not in the bounded fixture set. Its special ET_DYN-with-interpreter shape is
covered by the synthetic PIE controls and documented here as a future full-image fixture
if needed. The selected Ubuntu ELF slice has no `ET_EXEC` executable examples (all are
ET_DYN PIE); ET_EXEC is tested with a valid synthetic static image to preserve the
distinction.

## Build, tests, and observed evidence

```sh
REPO="${BLOODOS_WORKSPACE_ROOT:-$(git rev-parse --show-toplevel)}"
. "$REPO/.bloodos/toolchains/bloodos-toolchain/env.sh"   # host compiler tool only
cd "$REPO"
./components/elf/test.sh
```

`test.sh` runs cheapest first and stops at the first failure:

1. `python3 -B scripts/extract_fixtures.py --check` (all `.deb`/ELF hash pins + fixture
   source equality);
2. `python3 -B -m unittest discover -s tests -v` (extractor tamper/malformed/no-exec
   controls);
3. `blood check .` and `blood lint .` with private cache/db
   (`blood-lint.json` allows only `unwired_export`, because this is a library API not
   yet wired into a loader);
4. `blood test --engine vm .` (validator and placement VM tests, no Clang; observed
   output in [`evidence/test-run.txt`](evidence/test-run.txt));
5. standalone direct-x64 build with `PATH=/usr/bin:/bin` (no Clang),
   `BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1`, inspect static/no-dynamic/no-writable-
   LOAD/no-libc-strings, run host demo (exit 0). This is host-run core evidence, not
   QEMU/guest evidence.

Malformed controls cover truncated header/file/prefix, bad magic/class/endian/ident/
OSABI/version/flags/sizes, zero/too-many/out-of-range program headers, no LOAD,
`PN_XNUM`, invalid/W+X permissions, empty/oversized filesz/overflows/address-limit
segments, non-power-of-two and mismatched alignment/page congruence, unsorted and exact/
page-rounded overlapping segments, too many PT_LOADs, missing/outside/BSS/non-executable
entry, no executable segment, unsupported types/machine, duplicate/oversized/misranged
interpreter, and non-absolute/NUL/dot/dotdot/double-slash/trailing-slash/non-printable
interpreter paths. Placement tests add real-header placement with exact file/memory
budgets, fixed ET_EXEC window/conflict refusal, ET_DYN aligned-bias selection and
reservation skipping, 2 MiB vs unplaceable 2^63 alignment, exact upper user-limit
placement, window/reservation syntax and count limits, file-length/budget boundaries,
BSS-only executable policy (strict and explicit opt-in), atomic repeat-failure
behavior, and forged/inconsistent plan refusals (page overlap incl RW+RX, entry/
interpreter consistency, unused slots, and OSABI/interpreter metadata).

## Limits and non-claims

- Static **metadata validation and placement policy only**: no loading, mapping,
  relocation, dynamic linking/symbol resolution, library search, interpreter execution,
  syscalls, isolation, resource enforcement, or runtime conformance. `PT_PHDR`,
  `PT_DYNAMIC`, `PT_NOTE`, GNU property/RELRO/stack flags, section headers, relocations,
  symbols, SONAME, DT_NEEDED, RPATH/RUNPATH and ABI versions are not inspected; a future
  loader must not treat this plan/placement as trust in those bytes.
- No authenticated provenance check inside the validator: the caller must pass
  already-verified bytes/hash provenance (fixtures pin hashes only for tests).
- `bytes` may be a metadata prefix; the validator does not read or verify segment
  payload bytes beyond `file_len` range checks. Full-file callers pass
  `bytes.len() == file_len`. It enforces no total-image memory cap; the caller/domain
  budget must consume `plan.total_mem_bytes` and `span_end - span_start`.
- ET_DYN base selection is intentionally kept out of the validator; the separate
  placement policy chooses a positive bias aligned to the maximum segment `p_align`
  within the explicit window, but the loader still must map it, enforce W^X/overlap and
  reservations again at mapping time, and pin the interpreter path policy (the validator
  accepts any canonical absolute path). Placement never claims the image is loadable or
  runnable.
- 47-bit lower-half user canonical limit assumes 4-level paging; 5-level paging needs an
  explicit separate limit. No maximum file size, total memory budget, symbol/relocation
  cap, or stack/auxv/ABI contract is modeled here.
- Placement is a deterministic policy decision, not an allocator/mapper: it does not
  mutate the address space, reserve or map pages, allocate page tables, zero BSS,
  perform relocations, or guarantee that a future loader will implement every policy
  rule identically. Its file/memory budgets are image-level caps, not a complete domain
  quota/accounting mechanism.
- Fixtures are headers/program headers/interpreter prefixes from real pinned Ubuntu
  packages, not full binary execution artifacts; `libc.so.6` is represented only by
  synthetic shape tests because its interpreter is near the end of a large file.
- **No OS/booted-guest/loader/compatibility/independence/security/performance claim.**
  Host VM tests and the host-run standalone Blood demo are not booted-guest evidence;
  no guest execution, Ubuntu binary execution, or foreign wrapper/loader is used.
- Future integration belongs to a loader/confinement lane: read the image through a
  capability-mediated portal, authenticate provenance, call
  `LoadPlan.validate(prefix_or_file_bytes, file_len)`, map fixed ET_EXEC vaddrs or
  choose a base for ET_DYN, zero BSS beyond `filesz` up to `memsz`, enforce W^X/overlap
  and budgets, resolve/pin the interpreter, and report `UNSUPPORTED_FEATURE` /
  `EXEC_FORMAT_UNSUPPORTED` structurally.

## Dependencies, licenses, and removal

- **Core (`elf.blood`, `placement.blood`, `demo.blood`):** pure Blood only (`caps: []`);
  no `std`, heap, `Vec`/`Box`, libc, FFI, C/assembly, host syscalls, writable static
  data, or foreign tool wrappers. The standalone demo exercises both validator and
  placement and has no dynamic section, no writable LOAD segment, and no
  libc/ld-linux/glibc strings (observed by `test.sh`).
- **Host Blood compiler:** pinned Blood v0.0.23 under the preserved scratch cache
  (`<checkout>/.bloodos/toolchains/bloodos-toolchain/`) is a host build/test tool only (MIT, see
  `toolchain/LICENSE.blood`); `blood test --engine vm` and standalone build need no
  Clang. The standalone `demo.blood` must stay free of runtime helper dependencies such
  as empty slice literals (`[]` required `__blood_buf_empty` and fell back to a native
  Clang link in the isolated `elf-model` harness); it passes a nonempty out-of-window
  reservation slice instead. Removal: once the Blood toolchain is self-hosted/native in
  the guest, replace the host compiler path; keep the core source unchanged. The
  temporary extracted Clang/LLD directory is only prepended for normal host build paths
  and is not used by the VM tests or stripped-PATH standalone build.
- **Fixture tooling:** Python 3.14 stdlib (host Python license, preinstalled; no
  redistribution) plus read-only pinned compatibility debs are used only to regenerate/
  verify `fixtures/ubuntu_fixtures.blood`. Removal path: after compatibility publishes a
  canonical static extracted-header corpus (or Blood itself can statically read the
  pinned `.deb` archives), replace/delete `scripts/extract_fixtures.py` and the Python
  test; the committed fixture source and pure Blood tests remain standalone. No Python
  or third-party code enters the guest/core.
- **Inspection tools:** preinstalled `file`, `readelf`, `ldd`, `strings` (binutils
  GPL-3+, external, not linked/redistributed) are used only to inspect the standalone
  Blood demo binary in `test.sh`, never in validation logic or tests. Replace with
  Blood-native inspection when available.
- **Pinned specs:** PDFs are not stored; `REFERENCES.md` records URLs and SHA-256 of
  gABI 4.1 and AMD64 psABI 1.0. Ubuntu extracted fixture bytes retain upstream package
  licenses/attribution; only bounded metadata prefixes with hashes are stored. No new
  third-party source was added; project license decision is outside this lane.
- **No system changes/commits/delegation:** none performed; scratch under
  `<checkout>/.bloodos/tmp/` and `.bloodos/cache/` were used and removed after evidence capture.
