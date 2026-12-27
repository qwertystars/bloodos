# Preserved earliest failures and classification (F1–F11)

Historical tooling note (Python retirement complete 2026-12-27): Python tools
named below and the 11 frozen historical `.py` copies were retired from the
lane tree and are archived/available in Git history (copies under ignored
`.bloodos/work/python-retired/fdtable/` and `.bloodos/work/python-retired/frozen/`);
historical manifests retain pre-retirement hashes, frozen evidence and
provenance bytes remain unchanged, and no `.py` remains in the lane. Active
verification is the Blood-only shell flow in `test.sh`.

All failures below are command-produced in
[`evidence/earliest_failures.txt`](evidence/earliest_failures.txt) by running
the 23 direct regressions against the preserved pre-correction baseline model
(formerly `evidence/pre_correction/fd_model_baseline.py`, removed 2026-12-27
and preserved under `.bloodos/work/python-retired/frozen/`): **3 PASS / 20 FAIL**. The
corrected model passes **23 PASS / 0 FAIL**
(`evidence/fixtures.txt`). This is host-Python fixture evidence only; Blood
compilation is deferred/UNKNOWN. The pre-correction Blood draft is preserved at
`evidence/pre_correction/fdtable_baseline.blood`; the command-generated
baseline→corrected source diff is `evidence/source-correction.diff`.

| Class | Failed fixture(s) / earliest observed failure | Root cause & affected behavior | Original naive assumption / validity | Correction + direct regression |
|---|---|---|---|---|
| F1 | `open-close-lowest-and-vfs-handle-release` step 9: VFS handles expected 2, got 3; `close-last-releases-vfs-handle-and-reuse-advances-generations` step 7: expected 1, got 2 | `close` freed the bounded OFD record but never called published `vfs.Vfs.close_handle`; last descriptor release leaked backing handles (all close/exec/replacement users). | Assumed dropping model OFD was enough; invalid because published VFS handle remains live authority until closed. | `FdTable.close` calls `store.close_handle` on last ref after backing preflight; `exec`/`replace_target` release orphaned/target handles too. Tests `"dup chooses..."`, `"generation reuse..."`; fixture `close-last...`; oracle `close_last...`/`exec...`. |
| F2 | `dup-shares-ofd-offset-but-not-fd-flags` step 2 refs expected 2, got 1; `failure-precedence...` step 1 dup unexpectedly `OpenFileLimit`; exec fixtures released OFDs independently (2/2/1 instead of 1/1/0) | `dup`/`dup_fd` copied handle/offset into a separate OFD record with refcount 1 instead of sharing the source OFD/refcount; shared offset/refcount and release-once broke, and dup consumed a second OFD slot. | Assumed descriptor duplication copies an OFD record and close-on-exec flag; primary `dup(2)`/`open(2)` says descriptors refer to the same OFD, flags are not shared. | `FdTable.dup`/`dup_fd` share source `OfdId`, increment OFD `refs`, and clear/set per-fd flag correctly; `dup2`/`dup3` share source OFD. Test `"dup shares..."`; fixtures `dup-shares...`, `exec-*`, `failure-precedence...`; oracle `dup_shared...`/`exec...`. |
| F3 | `dup-selects-lowest-free-descriptor` step 3: expected fd `(0,2)`, got `(0,1)`; `dup2-overwrites-target...` step 5 expected `(1,2)`, got `(1,1)`; `dup2-releases-overwritten-target...` step 4 same | New/replaced fd/OFD slots reused fixed generation 1 instead of advancing; stale old tokens could alias recycled descriptors/OFDs. | Assumed numeric slot reuse needed no generation token change; invalid for generation-safe bounded model and cross-check with VFS stale semantics. | `next_generation` checks `U64_MAX`→`GenerationExhausted` and increments on allocation/reuse; target replacement advances target generation; `require_fd` feeds `StaleFd` vs `BadFd`. Tests `"dup chooses..."`, `"dup2 overwrites..."`, `"generation reuse..."`; fixtures `dup-selects...`, `dup2-*`, `close-last...`; oracle `close_last...`/`dup2_atomic...`. |
| F4 | `dup2-invalid-source-preserves-target` step 4 `fd_info` target unexpectedly `BadFd` | Naive `dup2` closed/replaced the target before validating the source; invalid/stale source destroyed the open target, violating `dup2(2)`'s "oldfd invalid fails, newfd not closed" and atomicity. | Assumed target cleanup before source validation was harmless; invalid because errors must be pre-mutation and target preserved. | `FdTable.dup2` validates same-number source or target range → source token/backing → target release backing/generation before mutating; `replace_target` swaps only after preflight. Test `"dup2 overwrites..."`; fixtures `dup2-invalid-source...`, `dup2-overwrites...`; oracle `dup2_atomic...`/`validation_order...`. |
| F5 | `dup3-invalid-flags-preserves-target` step 3 expected `InvalidFlags`, got success `(1,1)`; `dup3-validates-flags-same-fd...` step 2 expected `InvalidArgument`, got success `(0,1)` | Naive `dup3` ignored flags validation and equal-source/target rejection; it silently accepted invalid flags and `oldfd == newfd`, violating `dup3(2)`/`ksys_dup3` validation. | Assumed `dup3` could alias `dup2`; invalid because `dup3` has explicit `EINVAL` flags and equal-fd rules. | `FdTable.dup3` validates flags (only 0/`O_CLOEXEC`), equal number, target range, source, then applies optional `O_CLOEXEC`; unchanged on failure. Test `"dup3 validates..."`; fixtures `dup3-*`; oracle `dup3_flags...`/`validation_order...`. |
| F6 | `fdupfd-minimum-range-search-and-cloexec` step 1 expected fd `(2,1)`, got `(1,1)` | Naive `F_DUPFD`/`F_DUPFD_CLOEXEC` ignored `min_number` and always used lowest-global free slot; also lacked `InvalidArgument` min-range check. | Assumed every duplicate starts search at 0; invalid because `F_DUPFD` searches lowest available `>= arg` and rejects out-of-range arg (`fs/file.c f_dupfd`/`alloc_fd`). | `FdTable.dup_fd` validates source first, rejects `min >= max_fds`, searches `find_free_fd(t,min_number)`, returns `DescriptorLimit` if none, preserves `FD_CLOEXEC` request. Test `"F_DUPFD searches..."`; fixtures `fdupfd-*`; oracle `fdupfd_min...`. |
| F7 | `fcntl-fd-flags-mask-unknown-bits-and-per-fd` step 5 `set_fd_flags(255)` unexpectedly `InvalidFlags` | Pre-correction `set_fd_flags` rejected unknown bits instead of masking with `FD_CLOEXEC`; primary Linux `fs/fcntl.c` calls `set_close_on_exec(fd, argi & FD_CLOEXEC)` and ignores others. | Assumed strict flag rejection; invalid against primary F_SETFD behavior. | `FdTable.set_fd_flags` masks `flags & FD_CLOEXEC` and updates only that descriptor; tests cover raw 255/254/2/3. Test `"FD_CLOEXEC masks..."`; fixture `fcntl-fd-flags...`; oracle `fd_flags_fcntl...`. |
| F8 | `exec-closes-only-cloexec...` step 8 released expected 1, got 2; `exec-shared-ofd-all-cloexec...` step 4 expected 1, got 2; `exec-noncloexec-survives...` step 3 expected 0, got 1; plus F1/F2 VFS/OFD errors | Naive `exec` both operated on split per-fd OFDs from wrong `dup` and did not close released backing VFS handles; release-once and survival counts wrong. | Assumed OFDs were per-fd copies and releasing record sufficient; invalid from shared-OFD and `close(2)`/`execve(2)` last-reference semantics. | `FdTable.exec` preflights live backing handles, determines surviving non-CLOEXEC fd by shared `OfdId`, calls `store.close_handle` once per released OFD, closes only `FD_CLOEXEC` fd slots, recomputes refs/counts. Tests `"exec closes..."`, `"exec releases shared..."`; fixtures `exec-*`; oracle `exec_cloexec...`. |
| F9 | `attach-rejects-duplicate-vfs-handle...` step 2 expected `HandleAlreadyOpen`, got success `(1,1)` | Naive `attach` did not reject binding the same live published VFS handle to a second OFD record; two OFDs could independently close/invalidate one backing handle. | Assumed each attach could own duplicate handle records; invalid since one VFS handle can be closed once and sharing must use `dup`. | `FdTable.attach` validates handle live, scans live OFDs via `handle_bound` for duplicate handle, then capacity/generation preflight. Test `"attach rejects duplicate..."`; fixture `attach-rejects...`; oracle `attach_duplicate...`. |
| F10 | `backing-handle-revocation-audit-and-fail-closed` step 4 audit expected count 1/`BackingHandleInvalid`/clean false, got 0/None/true | Naive audit checked only counts/config; it missed a live OFD whose published VFS handle was externally revoked, and naive operations lacked backing preflight. | Assumed table-local records sufficient; invalid because published VFS authority can be revoked/stale and fail-closed requires backing validation. | `FdTable.audit` checks `store.handle_info` for each live OFD handle and reports `BackingHandleInvalid`; `require_fd_live` validates backing on offset/dup/close; failures propagate `vfs.VfsError.RevokedHandle` pre-mutation. Test `"backing VFS revocation..."`; fixture `backing-handle...`; oracle `backing_revocation...`. |
| F11 | `generation-exhaustion-open-fd-atomic` step 3, `...open-ofd-atomic` step 3, `...dup2-overwrite-atomic` step 4: expected `GenerationExhausted`, got success | Naive `open`/`dup2` lacked `U64_MAX` generation checks and opened VFS handle before table preflight; exhausted generation wrapped/reused and could leak handles. | Assumed generation tokens unbounded; invalid for bounded generation-safe model and published VFS `GenerationExhausted` precedent. | All allocation/replacement paths call `next_generation` before mutation; `open` preflights fd/OFD slots/generations before `vfs.open_path`; `dup2` target generation preflight before handle close. Fixtures `generation-exhaustion-*`; source/test/static anchors; oracle `generation_exhaustion...` fault injection. |

## Root-cause summary across classes

- **Affected:** any process descriptor operation, backing VFS handle authority,
  shared offset/close-on-exec, descriptor/OFD generation reuse, or structural
  audit consumer.
- **Conditions:** serialized single-process table over published VFS handles
  with bounded slots; multiple descriptors may share an OFD; failures occur on
  invalid tokens/flags/ranges, capacity/generation exhaustion, or externally
  revoked backing handles.
- **Why:** naive draft treated descriptors as independent handle/offset copies,
  omitted primary validation/ordering, leaked or double-handled VFS authority,
  and lacked generation/backing checks.
- **Assumptions:** naive assumptions (per-fd OFD copy/shared CLOEXEC, cleanup
  before validation, unbounded generation) are contradicted by primary
  `dup(2)`/`open(2)`/`close(2)`/`fcntl(2)`/`execve(2)`/`fs/file.c` evidence;
  they are invalid for this model. The corrected source is the lowest
  appropriate lane-owned layer; no published VFS/changes are required.
- **Closure evidence:** the 23 direct regressions pass on corrected model
  (`evidence/fixtures.txt`), baseline failures preserved unchanged
  (`evidence/earliest_failures.txt`), source correction diff retained
  (`evidence/source-correction.diff`), and oracle/scenarios/sweep pass
  (`evidence/oracle.json`). Blood compile/VM/native remains deferred.


## resume-fd-ready preserved follow-on failures and corrections (F12–F16)

The original F1–F11 record above, `evidence/earliest_failures.txt`,
`evidence/pre_correction/`, `evidence/source-correction.diff`, and original
23 fixtures remain preserved unchanged; the complete reviewed team lane is under
`provenance/reviewed-lane/`. This lane independently found and corrected:

| Class | Failure / root cause | Correction + permanent regression |
|---|---|---|
| F12 | Native test `"dup chooses lowest free..."` expected newly opened descriptor generation `2`, but slot 0 had already been reused at generation `2` by `dup_low`, closed, then reused again; correct is generation `3`. Expectation `2` would permit stale token `(0,2)` to alias recycled authority. | Repaired assertion to `reused.generation() == 3u64`; historically every native assertion was executed against the model by the retired Python assertion-trace tool (archived in Git history; the trace exposed the mismatch), and negative controls proved the old wrong expectation fails. |
| F13 | Pinned Blood `try` without catch wraps exactly one failure into `Result<T,E>`; reviewed tests applied `(try t.<method>(...)) is .Err(...)` to methods declaring two failure types (`FdError`, `vfs.VfsError`), used redundant `(try ...)?`, and demo main used `match (try run())` over two failures. | Converted 37 assertion sites to explicit `try { let _ = expr?; false } catch { Variant => true, e => fail e }` blocks (re-raising unexpected errors); demo adds `run_checked() -> () fails { fdtable.FdError }` that catches both types and re-raises one typed failure for `match (try run_checked())`; direct `?` replaces two redundant `(try ...)?`. The retired Python convention guard (archived in Git history) + negative controls guarded multi-failure `try`, redundant try-propagate, silent catch default, `let mut`, call-site `mut` missing/extra, unannotated `Option.None`, and dead bindings. |
| F14 | `replace_target` preflighted overwritten target backing only when `old_rec.refs == 1`; when target OFD had shared refs > 1 and its backing VFS handle was externally revoked, `dup2` decremented refs and installed the source instead of failing closed. | `replace_target` now calls `store.handle_info(t.owner, old_rec.handle)?` for every distinct open target before `next_generation`, VFS close, or table mutation. Model mirrors it. New fixture/native/oracle `dup2 revoked target ... shared refs` and legacy-model failure check prove old behavior is rejected. |
| F15 | Teardown ordering/preflight lacked direct regressions: exec must not close any orphaned handle/fd if any other live backing handle is revoked; duplicate target replacement must close VFS handle before freeing OFD (no partial table mutation on close failure). | New fixture/native/oracle `exec-revoked-backing-preflight-atomic`; model unit test injects close failure after preflight and verifies table snapshot unchanged; source/model ordering matches close-before-free. |
| F16 | Same-OFD distinct-target `dup2`/`dup3` close-on-exec semantics, failed open/attach live VFS ownership, and generation exhaustion for `dup`/`dup_fd`/free-target `dup2` were not directly covered. | Added native tests 13–16, 7 extended fixtures, 3 oracle scenarios, and model checks: refs preserved, target generation advances, source flag preserved, target flag cleared (dup2) or set per `O_CLOEXEC` (dup3), no handle release; failed open/attach leave table and caller handle unchanged; generation exhaustion atomic before VFS open/allocation. |

Host-static/model/trace evidence only remains the bound; Blood compile/lint/VM/
native/standalone execution is still deferred/UNKNOWN.


## resume-fd-propagation preserved heavy failure and correction (F17)

The prior runtime review lane is preserved
read-only under `provenance/runtime/` (exact hashes in
`provenance/manifests/RUNTIME.sha256` (historical) and `provenance/public-manifests/RUNTIME.sha256` (sanitized public); `evidence/runtime_reconciliation.json`). Its single
authorized heavy run stopped at `blood check .` with
`error: 3 definition(s) refused`; no retry was attempted. The exact failure log
is `provenance/runtime/heavy-run.log`, the report is
`provenance/runtime/REPORT.md`, and the isolated patch is
`provenance/runtime/correction-source.patch` (SHA-256
`e354b2659675a65c505a75c37ce286a6f3e0dc409b098dc37d343f2e12000e22`).

| Class | Failure / root cause | Correction + permanent regression |
|---|---|---|
| F17 | Pinned Blood requires explicit `?` (or `try`/`??`) on every call to a function with a non-empty `fails` row. A failing call in tail-expression position is not implicitly propagated even when the enclosing function declares the same errors. Three sites lacked `?`: `FdTable.dup2` and `FdTable.dup3` bare tail calls to `replace_target(...)` (`fdtable.blood:587`, `:612`) and `base_vfs` bare tail call to `vfs.Vfs.new(...)` (`fdtable_tests.blood:8`). The retired Python convention guard (archived in Git history) checked mut/try/Option/unused rules but not this propagation rule. | Applied the runtime correction patch byte-for-byte (pre-propagation sources -> `provenance/runtime/isolated-correction/` equals the preserved patch; see `evidence/runtime_reconciliation.json`: only two `replace_target(...)?` and one `Vfs.new(...)?` changes). Pre-retry static lint scan made two documented non-semantic fixes beyond the runtime patch: narrowed `FdTable.exec` fails row to `{ vfs.VfsError }` (it only propagates VFS `handle_info`/`close_handle`; avoids `unused_fails` advice) and bound `demo.run_checked`'s `try` result to a used `outcome: ()` (avoids `silent_try_discard` advice); exact diff recorded in `runtime_reconciliation.json`. Added a retired Python failing-call propagation scanner (archived in Git history) using lane + pinned VFS `fails` rows; current sources pass with 397 failing call sites (393 `?`/`??`, 4 direct `try` operands, 0 missing). Preserved pre-propagation sources reproduce exactly the same 3 errors. Added negative controls re-introducing each missing `?` plus pinned grammar reference [`references/propagation_grammar.json`](references/propagation_grammar.json) and retired Python runtime-reconciliation tooling (archived in Git history). |

The heavy-slot retry also enforces exact output contracts before/after compile:
`test.sh` captures `check`, `lint`, `test --list`, VM tests, and demo output;
its shell-only checks reject wrong/extra/duplicate/reordered test identities,
any changed list/VM summary, any VM failure line, missing/duplicate/truncated
demo binary SHA-256, or hash mismatch against the built binary. The standalone
demo binary hash is recorded in the heavy log and checked for deterministic
rebuild equality; the historical Python output checker (retired; archived in
Git history) had a 22-control selftest and negative controls.

## resume-fd-standalone preserved F19 failure and corrected heavy slot result

The prior failed tested candidate identity/evidence is preserved
(public-sanitized where noted) under `provenance/failed-tested/` (manifest
`provenance/manifests/FAILED-TESTED.sha256` (historical) and `provenance/public-manifests/FAILED-TESTED.sha256` (sanitized public); failure log SHA-256
`77309628fe534d6cb07502af19ede05f51d8afbcd84d5fe62bafe6b2223f7c48`, rc 1).
It was not edited or retried in place. Independent assessment against pinned
direct-x64 source and known successful published VFS patterns was recorded by
the retired Python standalone-reference tool (archived in Git history) in
`references/standalone_glue.json` (11 verified anchors: pinned compiler
type-glue/str/coercion lines + VFS fixed-byte-array demo/evidence and pipe
typed-local pattern).

| Class | Failure / root cause | Correction + permanent regression + verified outcome |
|---|---|---|
| F19 | Standalone direct-x64 build fails with `requires LLVM-generated type glue (dev)`. Pinned compiler refuses any non-empty `units.pool.defs` in standalone (`compiler/emit/dev/x64.blood:155`); `dev_type_glue` interns owning-buffer retain/drop glue for reachable register/slot types (`compiler/llvm/llvm_unit/decls.blood:673-692`); `str` counts as owning a buffer (`compiler/codegen/ownership.blood:589`); a UTF-8 `b"..."` literal directly under a `[u8]` slot coerces to a temporary `str` (`compiler/check/expr/coerce.blood:604-609`). The failed `demo.blood:21,31` passed direct `b"f"` literals to `create_file` and `Path.from_bytes`; `fdtable.blood` and staged `vfs.blood` had zero byte literals or owning/heap tokens. | Corrected in this new lane: `demo.blood` uses a fixed integer byte array `let demo_name: [u8; 1] = [102u8]` passed to both calls (same `f` byte, same 10 `need(...)` assertions, no behavior change), matching successful VFS `demo.blood` fixed-array calls and avoiding temporary `str` coercion. Added the retired Python reachable-path glue scanner (archived in Git history) over `demo.blood`, `fdtable.blood`, and `stage/vfs.blood`: zero byte literals, zero string literals, zero owning/heap/ambient tokens, fixed-array demo pattern; retired Python demo/static guards rejected direct demo byte literals and required fixed tokens; retired native assertion-trace parser extended for the typed fixed-array let; negative controls reverted F19 and injected a `str` token and rejected both; `references/standalone_glue.json` + retired Python standalone-reference tooling (archived in Git history) recorded independent compiler/VFS anchors. `stage/`, `pins.json`, evidence were historically regenerated; single authorized corrected heavy slot: preflight PASS, gated `test.sh` rc 0 with `ok: check`, `ok: 0 lint findings`, exact 16 sorted qualified test identities, `16/16` VM tests, standalone build PASS, deterministic rebuild hash match `1b1e895f7d6ed70987b102a5426dff971deb967dd745d7c8a3ce7cc5cc02b89f`, static ELF/no-RW/no-libc, host run exit 0, canonical demo binary hash PASS. Carried evidence: `evidence/warm-only/` (`heavy_preflight.*`, `heavy_run.txt`/`.rc`, `heavy_result.json`, pre/post manifests equal, cleanup/scope release recorded). The run log sanitization chain is raw `667f56…` -> source-lane `<checkout>` `3ae0ec7f…` -> public `<pid>` `6fe7a4d3…` (sanitized preflight `ebda0f77…`); public checks bound source/stage/16 identities/ELF hash `1b1e895f…`. This public lane performed no compiler or heavy rerun. A separate independent
reproduction lane preserved the original 200-file snapshot (`65093f8e…`),
reproduced exact 140-file non-evidence candidate sources (`fd8c52f5…`) with exact
`test.sh` (`5a40ad6b…`) in one warm gated slot, and recorded PASS with matching
16 identities and standalone ELF hash; sanitized evidence is under
`evidence/independent-repro/` and was bound by the retired Python
reproduction-binding tool (archived in Git history); independent
review pending. |
