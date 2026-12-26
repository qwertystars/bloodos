# Placement-policy follow-up to independent ELF verification

Sources:
- [`verification/elf/REPORT.md`](../../../verification/elf/REPORT.md) — original
  validator verification and loader-handoff observations.
- [`verification/elf/PLACEMENT-REPORT.md`](../../../verification/elf/PLACEMENT-REPORT.md)
  — placement oracle verification and forged/inconsistent `LoadPlan` defects.

The separate pure Blood `placement.blood` policy was added without changing the
validator's decisions. Shared helpers (`valid_osabi`, `segment_flags_supported`,
`segment_flags_write_exec`, `ranges_overlap`, `page_down/up`, `is_power_of_two`,
`entry_in_exec_file_segment`, `LoadSegment.is_zero`,
`Interpreter.metadata_consistent`) now live in `elf.blood` and are used by placement
plan-sanity checks; the independent validator oracle suite still passes 32/32
([`placement-regressions.txt`](placement-regressions.txt)).

| Report finding | Placement-policy response | Regression test symbols |
|---|---|---|
| Loader feasibility/budgets and unplaceable alignments (REPORT observation 1) | Explicit window, positive aligned ET_DYN bias, reservations, inclusive file/memory budgets, fixed ET_EXEC placement, checked arithmetic; validated `p_align = 2^63` is rejected as `UnplaceableAlignment`. | `ET_DYN chooses aligned bias, skips reservations, and refuses unplaceable alignments`; `ET_EXEC uses fixed placement and rejects conflicts without relocation`; `real pinned Ubuntu headers place as aligned ET_DYN with exact budgets`; `explicit file-backed executable policy and budgets reject unsafe or oversized plans` |
| BSS-only executable segment (REPORT observation 2) | `ExecutablePolicy.RequireFileBacked` rejects every `PF_X` segment with `file_size == 0` (including mixed plans); `AllowBssOnlyExec` is explicit opt-in. | `explicit file-backed executable policy and budgets reject unsafe or oversized plans` |
| Page-rounded overlap incl RW+RX (PLACEMENT-REPORT defect 1) | Pairwise page-rounded interval overlap check reused from validator; `f_overlap_same_page_wx` and `f_overlap_same_page_rx_r` now return `InvalidPlan`. | `forged page-rounded overlaps including RW+RX are refused` |
| Entry/interpreter consistency (PLACEMENT-REPORT defect 2) | Reject `has_entry != (entry != 0)`, ET_EXEC without entry, ET_DYN interpreter without entry, and any entry outside an executable file-backed segment as `InvalidPlan`; mapping entry check also uses `InvalidPlan`. | `forged entry and interpreter consistency is refused as InvalidPlan` |
| Unused fixed-array slots (PLACEMENT-REPORT defect 3) | Slots `segment_count..MAX_LOAD_SEGMENTS` must be all zero via shared `LoadSegment.is_zero`; `f_placeholder_nonzero` now returns `InvalidPlan`. | `forged unused segment slots and metadata are refused` |
| Forged metadata observations (PLACEMENT-REPORT section 4) | OSABI must be SYSV/GNU; absent interpreter offset/length must be zero; present interpreter length must be 2..=255 and path bytes must fit `file_len`; `f_osabi_invalid` and `f_interp_meta_inconsistent` now return `InvalidPlan`. | `forged unused segment slots and metadata are refused`; `valid entry, interpreter metadata, and shared helpers still place` |
| Static plan is not a loadable/runnable image (REPORT observation 3) | Unchanged non-claim; placement only chooses policy addresses and checks budgets/failures. No mapping, relocation, interpreter loading, syscall, execution, provenance, or runtime claim is added. | All tests are VM policy tests; no payload/guest execution |

Scratch reproduction of the original suites: all 9 forged counterexamples now pass
(strict rejection), all 73 valid placement oracle cases pass (1,501 bounded exhaustive
plus adversarial controls), the 32-case independent validator suite still passes, and
the two old forged-metadata observation tests now fail as expected because the forged
inputs are refused. Observed output is captured in
[`placement-regressions.txt`](placement-regressions.txt). The full lane run is in
[`test-run.txt`](test-run.txt) (`14` Blood VM tests: original `10` plus `4` forged-plan
invariant regressions).
