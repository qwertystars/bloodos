# Unreachable native cases and public-API test boundary

Native tests in `fdtable_tests.blood` use only public `fdtable`, `vfs`, and
public probe-only constructors (`FdId.from_parts`, `vfs.HandleId.from_parts`);
they never access private `FdTable`/`FdSlot`/`OfdSlot` fields or mutate internal
generation state. Historically the retired Python static guard (archived in
Git history) rejected private-state tokens in the native tests and its
negative controls proved a private backdoor is rejected; Python retirement
completed on 2026-12-27 with no `.py` remaining in the lane, and active
`test.sh` pins the exact core/test hashes. No test backdoor is permitted.

## Explicitly unreachable through finite public API

1. **`U64_MAX` descriptor/OFD generation exhaustion in native tests.** Every
   successful allocation/replacement advances a slot generation from 1. Native
   tests exercise feasible reuse cycles (e.g. generation 3 after slot reuse and
   old-token staleness), while `2^64` reuse cycles are infeasible natively.
   `next_generation` source anchors plus host model fault injection
   (`fixtures/ownership_regressions.json::generation-exhaustion-dup-dup-fd-and-free-target-atomic`
   and oracle `generation_exhaustion_open_and_dup2_atomic`) verify pre-mutation
   `GenerationExhausted` for open/dup/dup_fd/dup2 and no VFS handle leak.
2. **Private structural corruption audit findings.** Public operations preserve
   slot shape, counts, OFD refcounts, unique backing handles, and backing
   liveness. Only private-state corruption can construct owner 0, free-slot
   `FdShape`/`OfdShape`, `RefcountMismatch`, `DuplicateBackingHandle`, or
   `VfsAuditFailed`. Historically `FdTable.audit` branches were exercised by
   retired host-model Python unit tests that injected model state (archived in
   Git history; the former frozen baseline model
   `evidence/pre_correction/fd_model_baseline.py` was removed 2026-12-27 and
   preserved under `.bloodos/work/python-retired/frozen/`); no native test
   backdoor mutates private Blood fields.
3. **Forged `OfdId` values.** `OfdId` is an internal/snapshot token and is not
   accepted as input by public table operations; `FdId.from_parts` is used only
   for documented stale/out-of-range/forged-token negative probes. It never
   creates authority.
4. **Fork/clone/SCM_RIGHTS, multi-process shared OFDs, `close_range`, signals,
   concurrency/thread/SMP races, file data/permissions/devices, and real
   filesystem/VFS persistence.** These are explicit non-claims rather than
   unreachable test cases; the model is single-owner serialized.
5. **External VFS revocation is reachable, not unreachable.** `Vfs.close_handle`
   is public, so native tests 11/14/15 revoke backing handles and verify audit
   detection, fail-closed `dup2` (including shared-ref target), and `exec`
   preflight atomicity without private-state mutation.

## Feasible boundaries covered natively

- Config bounds `1..=16`, lowest-free descriptor selection, descriptor/OFD
  generation progression and stale-token rejection, and capacity/generation
  preflight before VFS handle allocation.
- `dup`/`dup2`/`dup3`/`F_DUPFD`/`F_DUPFD_CLOEXEC` shared OFD offset/refcounts,
  per-descriptor `FD_CLOEXEC`, same-OFD distinct-target `dup2`/`dup3`
  replacement (refs preserved, target flag cleared/set, old target token
  stale), and Linux `F_SETFD` masking.
- Last-reference VFS handle release on `close`/`dup2`/`exec`, preflight of all
  live backing handles before any exec teardown mutation, and failed
  open/attach preserving table and caller VFS handle ownership.
- Clean structural audit in healthy cases; expected single
  `BackingHandleInvalid` audit finding in externally revoked tests where the
  public API intentionally fails closed and cannot clear revoked authority.

## Non-claims

Host-model/static/public-API-source review plus carried original and
independently reproduced warm-only host results: pinned Blood check/lint and
16/16 VM tests passed, and the corrected standalone direct-x64 build/rebuild/run
and demo hash passed (ELF SHA-256 `1b1e895f…`); the prior F19 failed-tested
candidate identity is preserved under `provenance/failed-tested/` and was not
retried. This public candidate lane performed no compiler/heavy rerun;
independent review pending.
Not kernel, booted-OS, kernel enforcement, syscall ABI,
signal/blocking/concurrency, security, performance, hardware, compatibility, or
release evidence.
