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
source, 16 public-API-only native tests (`fdtable_tests.blood`, VM PASS),
historically 223 model-traced test/demo assertions (retired Python tooling
archived in Git history; Python retirement complete 2026-12-27), preserved
original 23 fixtures (`fixtures/regressions.json`), 7 extended ownership
fixtures (`fixtures/ownership_regressions.json`), and 15-scenario/585-sweep
oracle evidence (`evidence/oracle.json`). All active Python files and the 11
frozen historical `.py` copies under `evidence/` and `provenance/` were removed
from the lane and archived/available in Git history; copies are preserved under
`.bloodos/work/python-retired/fdtable/` and `.bloodos/work/python-retired/frozen/`,
historical manifests retain pre-retirement hashes, and no `.py` remains in the
lane.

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
| I15 | Source corrected from pre-correction draft and reviewed team source; diffs/evidence retained; no compiler or external claims | `evidence/pre_correction/fdtable_baseline.blood`, `provenance/reviewed-lane/fdtable.blood`, `fdtable.blood`, `evidence/source-correction.diff`, `evidence/resume-correction.diff` | Historical retired Python unit/diff checks (archived in Git history), `test.sh` core/stage hash pins |
| I16 | Shift-left grammar/mut/try conventions and all-assertion model trace: no `let mut`; call-site `mut` matches signatures; no multi-failure `try` without catch; no redundant `(try ...)?` or silent catch default; every native/demo assertion traced/passing; no unused locals/private helpers; public-API tests only; original failures/snapshots preserved | Historical Python guards `compile_conventions.py`, `unused_bindings_check.py`, `demo_contract.py`, `native_assertions.py`, `static_check.py`, `negative_controls.py`, `preserve_inputs.py` (retired; archived in Git history) | Historical `verify.py`/negative controls (archived in Git history), 16 native + 10 demo assertions (223), preserved manifests/fixtures; active `test.sh` exact test-list/VM checks |
| I17 | Failing-call propagation: every call to lane/VFS function with non-empty `fails` row carries explicit `?`/`??` or is a direct `try` operand; failing tail calls require `?`; preserved runtime failure and correction patch reconciled vs pinned grammar; no silent lint/obsolete failure regressions | `fdtable.blood` (`replace_target(...)?`), `fdtable_tests.blood` (`Vfs.new(...)?`), historical Python `compile_conventions.py`/`reconcile_runtime.py` (retired; archived in Git history), `references/propagation_grammar.json`, `provenance/runtime/`, `provenance/pre-propagation/` | Historical `verify.py`/unit/negative-control checks (archived in Git history), `evidence/runtime_reconciliation.json`, active `test.sh` Blood lint check |
| I18 | Heavy output contracts: exact check/lint lines, exact 16 sorted qualified test identities and list summary, exact VM summary/no failure lines, demo ELF/static markers and canonical binary SHA-256 matching built binary plus deterministic rebuild hash; exact shell output checks | `test.sh` (shell-only checks; historical `check_heavy.py` retired and archived in Git history) | Active `test.sh` shell checks, historical 22-control selftest and unit/negative controls (archived in Git history) |
| I19 | Prior F19 failed tested identity/evidence preserved byte-identically without retry under `provenance/failed-tested/`; current single authorized corrected heavy slot PASS (check/lint/16 VM/standalone build/rebuild/run/demo hash); pre/post tested-source manifest equal; scratch cleaned and scope inactive/dead; outcome evidence tamper rejected | Historical Python `heavy_result.py`/`evidence_check.py`/`privacy_check.py`/`check_paths.py` (retired; archived in Git history), `provenance/failed-tested/`, `provenance/manifests/FAILED-TESTED.sha256` / `provenance/public-manifests/FAILED-TESTED.sha256`, `evidence/warm-only/heavy_preflight.*`, `evidence/warm-only/heavy_run.*`, `evidence/warm-only/heavy_pre_manifest.sha256`, `evidence/warm-only/heavy_post_manifest.sha256`, `evidence/warm-only/heavy_cleanup.txt`, `evidence/warm-only/heavy_result.json` | Historical `verify.py`/unit/negative controls (archived in Git history); frozen evidence untouched; active `test.sh` shell pins/no-active-Python check |
| I20 | F19 reachable-path glue hygiene: corrected demo uses fixed `let demo_name: [u8; 1] = [102u8]` for both `create_file` and `Path.from_bytes`; reachable `demo.blood`, `fdtable.blood`, and pinned `stage/vfs.blood` contain zero byte/string literals and zero owning/heap/ambient tokens; pinned direct-x64 type-glue/VFS fixed-array reference preserved; reverted literals/`str` token historically rejected | `demo.blood`, `stage/demo.blood`, `references/standalone_glue.json`, historical Python `standalone_glue.py`/`make_standalone_reference.py`/`demo_contract.py`/`static_check.py` (retired; archived in Git history) | Historical `verify.py`/unit/negative controls (archived in Git history), active `test.sh` demo/core/reference hash pins, `evidence/standalone_glue_scan.json` |
| I21 | Public safety and exact carried-evidence binding: sanitized host path/uid/PID/scope tokens, no account/private/binary/clutter, active files free of internal scratch tokens, public snapshot manifests verified, carried original plus independent reproduction logs/preflights/source/stage/16 identities/ELF/preservation records historically bound, normalized F1/contradictory-wording rejection, read-only verify vs explicit `--write-evidence`, derived `public_checks` forced-failure refusal, tamper/preservation/mixed-run/status/hash/summary controls | Historical Python `privacy_check.py`/`check_paths.py`/`evidence_check.py`/`repro_check.py`/`verify.py` (retired; archived in Git history), `evidence/warm-only/`, `evidence/independent-repro/`, `provenance/manifests/`, `provenance/public-manifests/` | Historical `verify.py`/`negative_controls.py`/unit checks (archived in Git history); active `test.sh` no-active-Python and pinned-hash checks; frozen evidence untouched |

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
- **Mock resources / cheapest first:** all historical behavioral evidence is
  preserved host Python model/static/trace/negative controls under
  `evidence/` and `provenance/`; those active Python tools and the 11 frozen
  historical `.py` copies were retired on 2026-12-27 and are archived in Git
  history / `.bloodos/work/python-retired/frozen/`. Historical manifests retain
  pre-retirement hashes, no `.py` remains in the lane, and frozen historical
  evidence bytes remain untouched. Active lightweight verification is the
  shell-only `test.sh` static/pin path under validated checkout `.bloodos`
  scratch and invokes no compiler/preflight/scope. The one authorized corrected
  heavy run was last and passed
  (`HANDOFF.md`/`test.sh`/`evidence/warm-only/heavy_result.json`); the prior F19 failed
  identity was preserved under `provenance/failed-tested/` and never retried.
