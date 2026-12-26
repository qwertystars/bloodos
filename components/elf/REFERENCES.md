# Pinned format references

The validator derives its ELF64/x86-64 header layout and field constants from these
canonical specifications, read on 2026-12-26. PDFs are **not** stored in this lane or
redistributed; their exact URLs and SHA-256 digests are pinned here for provenance.

| Spec | Pin | SHA-256 |
|---|---|---|
| System V Application Binary Interface, Edition 4.1 (generic gABI, 1997), ELF header and program-loading chapters | <https://refspecs.linuxfoundation.org/elf/gabi41.pdf> | `1118c6b7466fe2c781d569d2c3f6d409c44cba5a46cfee4d20673a671ac9727f` |
| System V Application Binary Interface, AMD64 Architecture Processor Supplement, Version 1.0 (October 7, 2020), ELF/x86-64 machine and OS interface chapters | <https://gitlab.com/x86-psABIs/x86-64-ABI/-/wikis/uploads/fc4752d690a71a9a478cbcfd6b6ec0b9/x86-64-psABI-2020-10-07.pdf> | `6eae67cdda673f317670e76aed74aaa599709028167e9f2c685b262dcbc1e21c` |

Normative facts applied in `elf.blood`:

- ELF64 little-endian `EI_CLASS=2`, `EI_DATA=1`, `EI_VERSION=1`, `EM_X86_64=62`,
  `EV_CURRENT=1`, 64-byte `Elf64_Ehdr`, 56-byte `Elf64_Phdr`.
- `ET_EXEC=2` has fixed link-time addresses; `ET_DYN=3` is position independent (PIE
  executable or shared object) and requires a loader-chosen base. Interpreter presence
  and nonzero entry distinguish an executable ET_DYN from a plain shared object, not
  `e_type` alone.
- `PT_LOAD=1` fields: flags, file offset, virtual address, file size, memory size,
  alignment. `p_memsz >= p_filesz`, file range must fit the file, virtual end must not
  overflow, and `p_offset`/`p_vaddr` must be congruent modulo page size and (when
  `p_align > 1`) modulo the power-of-two `p_align`.
- `PT_INTERP=3` carries a NUL-terminated path in the file range; the validator bounds it
  to 256 bytes including NUL and requires one canonical absolute path.
- Program-header tables must lie within the file and metadata prefix; tables marked
  `PN_XNUM` (`e_phnum=0xffff`) are refused rather than walking section headers.
- The x86-64 psABI user address space lower half is bounded below 2^47; the validator
  rejects load segments ending at or above `0x0000800000000000`. This is the 4-level
  paging profile; a 5-level loader profile requires a separate explicit parameter.

Compatibility inputs inspected (read-only) for actual examples:
`compatibility/README.md`, `compatibility/PROVENANCE.md`,
`compatibility/dist/elf.jsonl.gz`, `compatibility/debs.lock.json`, and the pinned `.deb`
files under `compatibility/primary/debs/` (never executed). `architecture/INTERFACES.md`
§I4 and `architecture/adr/ADR-0006-compatibility-and-hardware.md` supply the confined
compatibility-domain boundary and non-claim posture.

Placement-policy profile (`components/elf/placement.blood`): the policy consumes a
validated `LoadPlan` but still rechecks the bounded plan invariants and performs all
address arithmetic with checked operations. Its explicit window must stay below the
47-bit lower canonical user limit; load bias must be a positive multiple of the maximum
segment `p_align` normalized against `PAGE_SIZE`, with the mapped span inside the
window and disjoint from caller reservations. `MAX_RESERVATIONS = 64`, inclusive
file/memory budgets, and `ExecutablePolicy.RequireFileBacked` (no `PF_X` segment with
`file_size == 0`) are lane policy choices, not new claims about gABI/psABI mapping
semantics. No mapping, relocation, execution, or loader integration is performed here.

Shared plan invariants (`valid_osabi`, `segment_flags_supported`,
`segment_flags_write_exec`, `ranges_overlap`, `page_down/up`,
`is_power_of_two`, `entry_in_exec_file_segment`, `LoadSegment.is_zero`,
`Interpreter.metadata_consistent`) live in the validator namespace and are reused by
the placement policy so forged/inconsistent plans cannot bypass page-overlap,
entry/interpreter, unused-slot, or metadata invariants.
