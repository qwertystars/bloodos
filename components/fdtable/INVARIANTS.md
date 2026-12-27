# Invariants and requirement coverage

Public candidate carrying one recorded authorized pinned-compiler corrected
warm-only host run from the completed source lane plus an independently
reproduced warm-only host run from the separate reproduction lane (original
reviewed lane
preserved under `provenance/reviewed-lane/`, runtime F17 failure under
`provenance/runtime/`, and failed F19 tested identity under
`provenance/failed-tested/`); no kernel/booted-OS claim. Heavy check/lint,
16/16 VM tests, standalone direct-x64 build/rebuild/run, and demo hash passed;
prior F19 failure was preserved and not retried. This public lane performed no
compiler/heavy rerun; independent review pending. Each requirement maps to
source, 16 public-API-only native tests (`fdtable_tests.blood`, VM PASS), 223
model-traced test/demo assertions (`scripts/native_assertions.py`), preserved
original 23 fixtures (`fixtures/regressions.json`), 7 extended ownership
fixtures (`fixtures/ownership_regressions.json`), and 15-scenario/585-sweep
oracle evidence (`evidence/oracle.json`).

| # | Invariant | Source anchor | Direct tests / fixtures / oracle |
|---|---|---|---|
| I1 | Bounded fixed fd and OFD tables; config 1..=16; no heap/std/FFI/writable static state | `FdTable.new`, `MAX_FDS`, `MAX_OFDS`, `Config`, arrays `[FdSlot; 16]`/`[OfdSlot; 16]` | tests `"config bounds open close..."`; fixtures `config-invalid-*`; oracle `config_owner_capacity_and_open_atomic` |
| I2 | One published VFS handle per live OFD; operations validate backing through public `vfs.Vfs.handle_info`/`open_path`/`close_handle` | `FdTable.open`, `attach`, `require_fd_live`, `close`, `exec`, `audit` | tests `"attach rejects duplicate..."`, `"backing VFS revocation..."`; fixtures attach/backing; oracle attach/backing/exec |
| I3 | `dup` picks lowest unused descriptor, shares OFD/offset/refs, sets duplicate `FD_CLOEXEC` off while source flag unchanged | `FdTable.dup` | test `"dup shares offset..."`, `"dup chooses lowest free..."`; fixtures `dup-*`, `dup-selects-lowest*`; oracle `dup_shared...` |
| I4 | Independent opens create independent OFDs/offsets; shared offset changes propagate across duplicates and close of one duplicate keeps the other | `FdTable.open`, `offset`, `set_offset`, `advance_offset`, OFD `refs`/`offset` | tests `"dup shares..."`, `"dup chooses..."`; fixtures `dup-shares...`, `open-close...`; oracle `dup_shared...` |
| I5 | `dup2` target range/no-op/invalid-source ownership: invalid source preserves target and VFS handles; same number no-op preserves flags; distinct open target backing is preflighted even when target refs > 1 (fail closed on revoked authority before generation/VFS/table mutation); target replacement advances generation, preserves refs when target shares source OFD, clears target cloexec, and silently releases last old OFD handle | `FdTable.dup2`, `replace_target` | tests `"dup2 overwrites..."`, `"dup2 and dup3 over the same OFD..."`, `"dup2 revoked target..."`; fixtures `dup2-overwrites...`, `dup2-invalid-source...`, `dup2-releases...`, `dup2-revoked-target-*`, `dup2-same-ofd...`; oracle `dup2_atomic...`, `dup2_same_ofd...` |
| I6 | `dup3` flags only 0/`O_CLOEXEC`; equal number `InvalidArgument`; target range before source; target replacement applies requested flag; invalid flags/equal/target/source failures leave state unchanged | `FdTable.dup3` | test `"dup3 validates..."`; fixtures `dup3-*`; oracle `dup3_flags...` |
| I7 | `F_DUPFD`/`F_DUPFD_CLOEXEC` validates source before range, rejects min out of range, searches lowest free `>= min`, returns `DescriptorLimit` if none, shares OFD and applies flag | `FdTable.dup_fd` | test `"F_DUPFD searches..."`; fixtures `fdupfd-*`; oracle `fdupfd_min...` |
| I8 | `FD_CLOEXEC` is per descriptor; `F_GETFD` returns 0/1; `F_SETFD` masks with `FD_CLOEXEC` ignoring unknown bits (Linux `fs/fcntl.c`), never changes duplicates | `FdTable.get_fd_flags`, `set_fd_flags` | test `"FD_CLOEXEC masks..."`; fixture `fcntl-fd-flags...`; oracle `fd_flags_fcntl...` |
| I9 | `close` last ref releases published VFS handle; non-last close retains handle; closed same-gen `BadFd`; recycled generation `StaleFd`; forged/out-of-range `StaleFd` | `FdTable.close`, `require_fd`, `next_generation` | tests `"dup chooses..."`, `"generation reuse..."`; fixtures `close-last...`, `open-close...`; oracle `close_last...` |
| I10 | `exec` closes only `FD_CLOEXEC`, preserves non-CLOEXEC and shared offsets, releases each orphaned OFD/VFS handle once, and preflights all live backing handles before closing any handle/fd (teardown atomicity on revocation) | `FdTable.exec`, `survives_exec` | tests `"exec closes..."`, `"exec releases shared..."`, `"exec preflights revoked backing..."`; fixtures `exec-*`, `exec-revoked-backing-preflight-atomic`; oracle `exec_cloexec...`, `exec_revoked_backing_teardown_preflight` |
| I11 | `attach` rejects duplicate binding of same published handle; separate handles get separate OFDs/offsets; failed open/attach preserve table and caller VFS handle ownership; VFS generation/stale errors propagate | `FdTable.attach`, `handle_bound` | tests `"attach rejects duplicate..."`, `"failed open and attach..."`; fixtures `attach-rejects...`, `failed-open-attach-preserve-live-vfs-ownership`; oracle `attach_duplicate...`, `live_ownership_failure_and_generation_bounds` |
| I12 | Generation limits: fd/OFD slot generations advance on reuse/overwrite; `U64_MAX` reuse fails `GenerationExhausted` pre-mutation with no VFS handle leak; stale tokens cannot alias; `open`/`dup2` atomic | `next_generation`, `open`, `replace_target` | fixtures `generation-exhaustion-*`; oracle `generation_exhaustion...`; source anchors/static check + fixture fault injection (no public Blood generation setter) |
| I13 | Audit detects config/owner/slot/count/shape/OFD-ref/refcount/duplicate-handle/backing-revocation/VFS audit violations; healthy table count 0, VFS audit clean | `FdTable.audit`, `note_audit`, `Violation` | tests `"backing VFS revocation..."`, `"generation reuse..."`; fixture `backing-handle...`; oracle audit checks in every scenario/sweep |
| I14 | Failure classification/atomicity/precedence preserve earliest failures; no failed mutating call leaves table/VFS changed | all mutating methods; `replace_target`; `exec` preflight | baseline `evidence/earliest_failures.txt` 3 PASS/20 FAIL; final `evidence/fixtures.txt` 23 PASS; oracle `validation_order...` + 585-seq sweep atomic error snapshot check |
| I15 | Source corrected from pre-correction draft and reviewed team source; diffs/evidence retained; no compiler or external claims | `evidence/pre_correction/fdtable_baseline.blood`, `provenance/reviewed-lane/fdtable.blood`, `fdtable.blood`, `evidence/source-correction.diff`, `evidence/resume-correction.diff` | `tests/test_fdtable.py::test_source_package_tests_demo_and_diff_contract`, `verify.py` diff/hash checks |
| I16 | Shift-left grammar/mut/try conventions and all-assertion model trace: no `let mut`; call-site `mut` matches signatures; no multi-failure `try` without catch; no redundant `(try ...)?` or silent catch default; every native/demo assertion traced/passing; no unused locals/private helpers; public-API tests only; original failures/snapshots preserved | `scripts/compile_conventions.py`, `unused_bindings_check.py`, `demo_contract.py`, `native_assertions.py`, `static_check.py`, `negative_controls.py`, `preserve_inputs.py` | `verify.py`, negative controls, 16 native + 10 demo assertions (223), preserved manifests/fixtures |
| I17 | Failing-call propagation: every call to lane/VFS function with non-empty `fails` row carries explicit `?`/`??` or is a direct `try` operand; failing tail calls require `?`; preserved runtime failure and correction patch reconciled vs pinned grammar; no silent lint/obsolete failure regressions | `fdtable.blood` (`replace_target(...)?`), `fdtable_tests.blood` (`Vfs.new(...)?`), `compile_conventions.py` scanner, `references/propagation_grammar.json`, `reconcile_runtime.py`, `provenance/runtime/`, `provenance/pre-propagation/` | `scripts/verify.py`, `tests/test_fdtable.py::test_failing_call_propagation_and_runtime_reconciliation`, `negative_controls.py`, `evidence/runtime_reconciliation.json` |
| I18 | Heavy output contracts: exact check/lint lines, exact 16 sorted qualified test identities and list summary, exact VM summary/no failure lines, demo ELF/static markers and canonical binary SHA-256 matching built binary plus deterministic rebuild hash; check_heavy selftest/negative controls | `test.sh`, `scripts/check_heavy.py` | `scripts/check_heavy.py selftest` (22 controls), `tests/test_fdtable.py::test_check_heavy_exact_contracts_and_demo_hash`, `negative_controls.py` |
| I19 | Prior F19 failed tested identity/evidence preserved byte-identically without retry under `provenance/failed-tested/`; current single authorized corrected heavy slot PASS (check/lint/16 VM/standalone build/rebuild/run/demo hash); pre/post tested-source manifest equal; scratch cleaned and scope inactive/dead; outcome evidence tamper rejected | `scripts/heavy_result.py`, `scripts/evidence_check.py`, `scripts/privacy_check.py`, `scripts/check_paths.py`, `provenance/failed-tested/`, `provenance/manifests/FAILED-TESTED.sha256` / `provenance/public-manifests/FAILED-TESTED.sha256`, `evidence/warm-only/heavy_preflight.*`, `evidence/warm-only/heavy_run.*`, `evidence/warm-only/heavy_pre_manifest.sha256`, `evidence/warm-only/heavy_post_manifest.sha256`, `evidence/warm-only/heavy_cleanup.txt`, `evidence/warm-only/heavy_result.json` | `scripts/verify.py`, `tests/test_fdtable.py::test_heavy_run_completed_and_preserved_failed_identity`, `negative_controls.py` (healthy accept + rc tamper reject + failed-tested tamper reject) |
| I20 | F19 reachable-path glue hygiene: corrected demo uses fixed `let demo_name: [u8; 1] = [102u8]` for both `create_file` and `Path.from_bytes`; reachable `demo.blood`, `fdtable.blood`, and pinned `stage/vfs.blood` contain zero byte/string literals and zero owning/heap/ambient tokens; pinned direct-x64 type-glue/VFS fixed-array reference validated; reverted literals/`str` token rejected | `demo.blood`, `stage/demo.blood`, `scripts/standalone_glue.py`, `scripts/make_standalone_reference.py`, `references/standalone_glue.json`, `scripts/demo_contract.py`, `scripts/static_check.py` | `scripts/verify.py`, `test.sh` lightweight checks, `tests/test_fdtable.py::test_standalone_reachable_glue_scan_and_reference`, `negative_controls.py` (reverted F19/str token/ref valid), `evidence/standalone_glue_scan.json` |
| I21 | Public safety and exact carried-evidence binding: sanitized host path/uid/PID/scope tokens, no account/private/binary/clutter, active files free of internal scratch tokens, public snapshot manifests verified, carried original plus independent reproduction logs/preflights/source/stage/16 identities/ELF/preservation records bound, normalized F1/contradictory-wording rejection, read-only verify vs explicit `--write-evidence`, derived `public_checks` forced-failure refusal, tamper/preservation/mixed-run/status/hash/summary controls | `scripts/privacy_check.py`, `scripts/check_paths.py`, `scripts/evidence_check.py`, `scripts/repro_check.py`, `scripts/verify.py`, `evidence/warm-only/`, `evidence/independent-repro/`, `provenance/manifests/`, `provenance/public-manifests/` | `scripts/verify.py`, `scripts/negative_controls.py`, `tests/test_fdtable.py::test_public_evidence_privacy_and_tamper_contracts`, `tests/test_fdtable.py::test_heavy_run_completed_and_preserved_failed_identity` |

## Trusted assumptions / limits

- Caller/kernel serializes `FdTable` and `vfs.Vfs`; no concurrency/thread/SMP.
- Published VFS storage and geometries are trusted read-only inputs; the table
  never forges `vfs.HandleId` (except zero internal sentinel) and uses only
  public VFS methods; `FdId.from_parts`/`OfdId.from_parts` are probe/internal
  constructors documented as model-only.
- No fork/clone multi-process, file content/I/O, close_range, signals, locks,
  DAC/security, devices, filesystem, durability, performance, or booted-OS.
- One authorized corrected heavy slot in the completed source lane: pinned Blood
  check/lint, 16/16 VM tests, standalone direct-x64 build/rebuild/run, and demo
  binary hash passed; prior F19 failed tested identity remains preserved and
  un-retried. Public candidate carries sanitized original and independently
  reproduced warm-only host evidence and performed no compiler/heavy rerun;
  independent review pending. This remains host-process/VM model and standalone
  demo evidence only, not booted OS.


## Preserved reconciliation decisions (resume-fd-ready, carried into propagation)

- **Pinned dependency/dependency order:** stage and pins bind only
  `components/vfs/vfs.blood` SHA-256 `5705fffd…`; preserved reviewed VFS input
  snapshots are local under `provenance/reviewed-inputs/`; no other component is
  imported or staged.
- **Model VFS subset:** host `VfsModel` mirrors owner files, handle lifecycle,
  generation/staleness/revocation, counts and audit subset used by this lane;
  it intentionally does not mirror full VFS traversal/symlinks/mounts because
  the fdtable tests use only root-relative file handles (documented non-claim).
- **Target preflight decision (F14):** treat externally revoked backing
  authority as fail-closed for a distinct overwritten target even while other
  descriptors still reference that OFD; this is stricter than Linux `dup2`
  semantics for the model's revocation extension and matches the lane's
  existing fail-closed `close`/`dup`/`offset` policy. The check happens before
  target generation, VFS close, or table mutation; model/source both close the
  last VFS target handle before freeing the OFD record.
- **Rejected/non-adopted:** `fork`/`clone` multi-process shared OFDs,
  `close_range`, signals/locks, file data/filesystem/permissions/devices,
  concurrent races, and `O_*` flags beyond scalar cloexec remain explicit
  non-adoptions from `PRIMARY-SOURCE.md`; no hidden default or wrapper is added.
- **Mock resources / cheapest first:** all behavioral evidence is host Python
  model/static/trace/negative controls under validated checkout `.bloodos`
  scratch; lightweight verification invokes no compiler/preflight/scope. The
  one authorized corrected heavy run was last and passed
  (`HANDOFF.md`/`test.sh`/`evidence/warm-only/heavy_result.json`); the prior F19 failed
  identity was preserved under `provenance/failed-tested/` and never retried.
