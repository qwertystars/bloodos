# Placement-policy follow-up to independent ELF verification

Source report: [`verification/elf/REPORT.md`](../../../verification/elf/REPORT.md)
(observations under “Observations and handoff limits”). This lane added only the
separate pure Blood `placement.blood` policy and its tests; **the static validator
`elf.blood` and `elf_tests.blood` were not modified** and still match the hashes in
`verification/elf/evidence/inputs-sha256.log`:

- `elf.blood`: `e8754f266e4f6d859ef3e84a09e4f01f7c52fb1d3a5840c95cd3c2aa02126d40`
- `elf_tests.blood`: `b582dcd7d96d1175f6292640a4092a651e3b039ec4625af125411cbc0d8285b2`

| Report observation | Placement-policy response | Test symbols in `placement_tests.blood` |
|---|---|---|
| 1. Loader feasibility/budgets and unplaceable alignments stay with loader | `Placement.place` enforces explicit window, positive aligned ET_DYN bias, caller reservations, inclusive file/memory budgets, fixed ET_EXEC placement and checked arithmetic; a validated `p_align = 2^63` plan is rejected as `UnplaceableAlignment`, and a 2 MiB-aligned plan must choose a 2 MiB-aligned bias. | `ET_DYN chooses aligned bias, skips reservations, and refuses unplaceable alignments`; `ET_EXEC uses fixed placement and rejects conflicts without relocation`; `real pinned Ubuntu headers place as aligned ET_DYN with exact budgets`; `explicit file-backed executable policy and budgets reject unsafe or oversized plans` |
| 2. Entryless shared object may have BSS-only executable segment | `ExecutablePolicy.RequireFileBacked` rejects any `PF_X` segment with `file_size == 0` (including mixed file-backed plus BSS-only executable segments); `AllowBssOnlyExec` is only an explicit opt-in for callers that accept it. | `explicit file-backed executable policy and budgets reject unsafe or oversized plans` |
| 3. Static plan is not a loadable/runnable image | Unchanged and preserved; placement only chooses policy addresses and checks budgets/failures. No mapping, relocation, interpreter loading, syscall, execution, provenance, or runtime claim is added. | All placement tests are VM-engine policy tests; no payload/guest execution |

Additional placement controls record window/reservation syntax refusal, max reservation
bound, and repeated-failure atomicity/determinism. Observed lane output is captured in
[`test-run.txt`](test-run.txt) (`10` Blood VM tests passed including the original `5`
validator tests and `5` placement tests; extractor checks unchanged).
