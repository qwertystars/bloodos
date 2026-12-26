# components/elf/ agent rules

- **Ownership:** only edit `components/elf/` (source, tests, docs, fixture-pin records,
  harness, evidence). Do not edit `architecture/`, `compatibility/`, `inventory/`,
  `coordination/`, other `components/` lanes, or the shared toolchain cache; no system
  packages, commits, or delegation without explicit instruction.
- **Guest purity / no heap:** `elf.blood` is the guest-compatible core. Keep it pure Blood
  with no `std` services, heap/`Vec`/`Box`, libc/FFI, C/assembly source, linker scripts,
  host syscalls, or writable static data. Stay in the pinned direct-x64 standalone subset
  and keep bounded fixed arrays (`MAX_PROGRAM_HEADERS`, `MAX_LOAD_SEGMENTS`,
  `MAX_INTERPRETER_BYTES`) with caller-supplied/pure byte slices. `demo.blood` is the
  standalone no-`std` self-test; tests are host-process VM tests and not guest results.
- **Separate placement policy:** `placement.blood` consumes validated `elf.LoadPlan`
  values without mutating them or changing validator behavior. Keep `ET_EXEC` fixed at
  link addresses (`bias == 0`), and choose positive `ET_DYN` bias multiples of the
  maximum segment `p_align` (at least `PAGE_SIZE`) inside the explicit page-aligned
  user window with the whole mapped span reservation-free. Keep reservations bounded
  and page-aligned, budgets inclusive for both file length and content/page-rounded
  memory, unplaceable alignments explicitly refused, and `ExecutablePolicy.RequireFileBacked`
  rejecting every `PF_X` segment with `file_size == 0`. Reject forged/inconsistent plans
  using the shared validator invariants (`elf.valid_osabi`,
  `segment_flags_supported`, `segment_flags_write_exec`, `ranges_overlap`,
  `page_down/up`, `is_power_of_two`, `entry_in_exec_file_segment`,
  `LoadSegment.is_zero`, `Interpreter.metadata_consistent`): page-rounded segment
  overlap including RW+RX, `has_entry == (entry != 0)`, ET_EXEC entry presence, ET_DYN
  interpreter/entry consistency, entry inside an executable file-backed segment, zeroed
  unused slots, OSABI and interpreter metadata consistency. Preserve checked arithmetic,
  deterministic refusal order, and atomic failure. Placement is policy only—never claim
  mapping, execution, isolation, or loader integration.
- **No execution / no wrappers:** never execute Ubuntu binaries, package maintainer
  scripts, or extracted ELF payloads; do not wrap `readelf`/`objdump`/`ldd`/foreign
  loaders in core or validation logic. `test.sh` uses preinstalled binutils only to
  inspect the standalone Blood demo binary; the fixture script is static Python stdlib
  reading of hash-pinned `.deb` bytes in memory.
- **Validation invariants:** reject non-ELF64/LE/x86-64 files, unsupported types/OSABI,
  malformed/bounded program-header tables, overlapping/reversed/page-clashing segments,
  bad arithmetic/overflow/address limits, invalid or W+X permissions, bad alignment or
  page congruence, nonexistent executable entry rules, and malformed/duplicate
  interpreters. Keep ET_EXEC fixed-address vs ET_DYN position-independent plans distinct;
  ET_DYN shared objects may have no entry, while PIE with an interpreter requires a valid
  executable file-backed entry. Preserve structured `ElfError` refusals and atomic
  no-partial-plan returns. Never weaken a guard to make a fixture pass; investigate the
  actual header and update the documented rule or fixture pin.
- **Fixture pins:** `fixtures/examples.json` and `fixtures/ubuntu_fixtures.blood` are
  generated/verified from exact hash-pinned deb and ELF SHA-256 values; regenerate only
  with `python3 -B scripts/extract_fixtures.py --write` and keep `--check` passing.
  Never silently replace real examples with synthetic bytes or loosen `MAX_METADATA_BYTES`.
- **Verification order (§0 rule 6):** cheapest first, stop at first failure:
  1. `python3 -B scripts/extract_fixtures.py --check`;
  2. `python3 -B -m unittest discover -s tests -v`;
  3. `blood check .` and `blood lint .` after sourcing
     `<checkout>/.bloodos/toolchains/bloodos-toolchain/env.sh` (or exporting
     `BLOODOS_TOOLCHAIN`, `BLOOD_CACHE_DIR`, and `TMPDIR` under `.bloodos/`) with a
     private `--db`;
  4. `blood test --engine vm .`;
  5. `./test.sh` (includes standalone direct-x64 build/run exercising validator and
     placement plus binary inspection) and inspect evidence logs. Keep placement edge
     cases covered for real pinned headers, independent boundary/malformed controls, and
     forged-plan regressions; keep the standalone demo free of runtime helper symbols
     (e.g. no empty slice literal) so it builds Clang-free under stripped `PATH`. When
     touching `test.sh`/`demo.blood`/harness behavior, rerun the isolated opt-in
     orchestration `elf-model` suite in private scratch.
- **Evidence and scopes:** keep evidence under `components/elf/evidence/`; label VM
  tests, host-run standalone core, and static extracted headers separately from
  booted-guest/loader/runtime evidence. Do not claim Ubuntu compatibility, execution,
  isolation, equivalence, or security results from static validation. Update
  `README.md`, `REFERENCES.md`, `evidence/`, and this file when APIs/tests/dependencies
  change.
- **Scratch and cleanup:** use a private work/cache under
  `<checkout>/.bloodos/tmp/bloodos-elf-lane-<pid>/` and cache under
  `<checkout>/.bloodos/cache/bloodos-elf-lane-<pid>/` (validate
  `BLOODOS_WORKSPACE_ROOT` as this checkout or isolated checkout under `.bloodos/`, and
  reject private/symlink/traversal/external `BLOODOS_TOOLCHAIN`, `BLOODOS_ELF_WORK`,
  `BLOODOS_ELF_CACHE`); clean temporary scratch and leave no `__pycache__`, generated
  binaries, or build outputs in the lane.
- **Dependencies/licenses:** no new third-party source code. Pinned Blood v0.0.23
  compiler/std are host build/test tools (MIT, see `toolchain/LICENSE.blood`); Python
  3.14 stdlib is host fixture tooling; preinstalled binutils are inspection-only. Ubuntu
  extracted fixture bytes retain upstream package licenses and are not redistributed in
  full—only bounded metadata prefixes with hashes are stored. Project license decision
  remains open outside this lane.
