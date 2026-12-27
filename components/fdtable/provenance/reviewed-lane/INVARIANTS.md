# Invariants and requirement coverage

Host model/source prototype only; no compiler/kernel/booted-OS claim. Each
requirement maps to source, uncompiled native tests, deterministic fixtures
(`fixtures/regressions.json`), and oracle evidence (`evidence/oracle.json`).

| # | Invariant | Source anchor | Direct tests / fixtures / oracle |
|---|---|---|---|
| I1 | Bounded fixed fd and OFD tables; config 1..=16; no heap/std/FFI/writable static state | `FdTable.new`, `MAX_FDS`, `MAX_OFDS`, `Config`, arrays `[FdSlot; 16]`/`[OfdSlot; 16]` | tests `"config bounds open close..."`; fixtures `config-invalid-*`; oracle `config_owner_capacity_and_open_atomic` |
| I2 | One published VFS handle per live OFD; operations validate backing through public `vfs.Vfs.handle_info`/`open_path`/`close_handle` | `FdTable.open`, `attach`, `require_fd_live`, `close`, `exec`, `audit` | tests `"attach rejects duplicate..."`, `"backing VFS revocation..."`; fixtures attach/backing; oracle attach/backing/exec |
| I3 | `dup` picks lowest unused descriptor, shares OFD/offset/refs, sets duplicate `FD_CLOEXEC` off while source flag unchanged | `FdTable.dup` | test `"dup shares offset..."`, `"dup chooses lowest free..."`; fixtures `dup-*`, `dup-selects-lowest*`; oracle `dup_shared...` |
| I4 | Independent opens create independent OFDs/offsets; shared offset changes propagate across duplicates and close of one duplicate keeps the other | `FdTable.open`, `offset`, `set_offset`, `advance_offset`, OFD `refs`/`offset` | tests `"dup shares..."`, `"dup chooses..."`; fixtures `dup-shares...`, `open-close...`; oracle `dup_shared...` |
| I5 | `dup2` target range/no-op/invalid-source ownership: invalid source preserves target and VFS handles; same number no-op preserves flags; open target replacement advances target generation, silently releases last old OFD handle | `FdTable.dup2`, `replace_target` | test `"dup2 overwrites..."`; fixtures `dup2-overwrites...`, `dup2-invalid-source...`, `dup2-releases...`; oracle `dup2_atomic...` |
| I6 | `dup3` flags only 0/`O_CLOEXEC`; equal number `InvalidArgument`; target range before source; target replacement applies requested flag; invalid flags/equal/target/source failures leave state unchanged | `FdTable.dup3` | test `"dup3 validates..."`; fixtures `dup3-*`; oracle `dup3_flags...` |
| I7 | `F_DUPFD`/`F_DUPFD_CLOEXEC` validates source before range, rejects min out of range, searches lowest free `>= min`, returns `DescriptorLimit` if none, shares OFD and applies flag | `FdTable.dup_fd` | test `"F_DUPFD searches..."`; fixtures `fdupfd-*`; oracle `fdupfd_min...` |
| I8 | `FD_CLOEXEC` is per descriptor; `F_GETFD` returns 0/1; `F_SETFD` masks with `FD_CLOEXEC` ignoring unknown bits (Linux `fs/fcntl.c`), never changes duplicates | `FdTable.get_fd_flags`, `set_fd_flags` | test `"FD_CLOEXEC masks..."`; fixture `fcntl-fd-flags...`; oracle `fd_flags_fcntl...` |
| I9 | `close` last ref releases published VFS handle; non-last close retains handle; closed same-gen `BadFd`; recycled generation `StaleFd`; forged/out-of-range `StaleFd` | `FdTable.close`, `require_fd`, `next_generation` | tests `"dup chooses..."`, `"generation reuse..."`; fixtures `close-last...`, `open-close...`; oracle `close_last...` |
| I10 | `exec` closes only `FD_CLOEXEC`, preserves non-CLOEXEC and shared offsets, releases each orphaned OFD/VFS handle once, preflights all backing handles first | `FdTable.exec`, `survives_exec` | tests `"exec closes..."`, `"exec releases shared..."`; fixtures `exec-*`; oracle `exec_cloexec...` |
| I11 | `attach` rejects duplicate binding of same published handle; separate handles get separate OFDs/offsets; VFS generation/stale errors propagate | `FdTable.attach`, `handle_bound` | test `"attach rejects duplicate..."`; fixture `attach-rejects...`; oracle `attach_duplicate...` |
| I12 | Generation limits: fd/OFD slot generations advance on reuse/overwrite; `U64_MAX` reuse fails `GenerationExhausted` pre-mutation with no VFS handle leak; stale tokens cannot alias; `open`/`dup2` atomic | `next_generation`, `open`, `replace_target` | fixtures `generation-exhaustion-*`; oracle `generation_exhaustion...`; source anchors/static check + fixture fault injection (no public Blood generation setter) |
| I13 | Audit detects config/owner/slot/count/shape/OFD-ref/refcount/duplicate-handle/backing-revocation/VFS audit violations; healthy table count 0, VFS audit clean | `FdTable.audit`, `note_audit`, `Violation` | tests `"backing VFS revocation..."`, `"generation reuse..."`; fixture `backing-handle...`; oracle audit checks in every scenario/sweep |
| I14 | Failure classification/atomicity/precedence preserve earliest failures; no failed mutating call leaves table/VFS changed | all mutating methods; `replace_target`; `exec` preflight | baseline `evidence/earliest_failures.txt` 3 PASS/20 FAIL; final `evidence/fixtures.txt` 23 PASS; oracle `validation_order...` + 585-seq sweep atomic error snapshot check |
| I15 | Source corrected from pre-correction draft; diff/evidence retained; no compiler or external claims | `evidence/pre_correction/fdtable_baseline.blood`, `fdtable.blood`, `evidence/source-correction.diff` | `tests/test_oracle.py::test_source_package_and_test_contract`, `verify_lightweight.py` diff/hash checks |

## Trusted assumptions / limits

- Caller/kernel serializes `FdTable` and `vfs.Vfs`; no concurrency/thread/SMP.
- Published VFS storage and geometries are trusted read-only inputs; the table
  never forges `vfs.HandleId` (except zero internal sentinel) and uses only
  public VFS methods; `FdId.from_parts`/`OfdId.from_parts` are probe/internal
  constructors documented as model-only.
- No fork/clone multi-process, file content/I/O, close_range, signals, locks,
  DAC/security, devices, filesystem, durability, performance, or booted-OS.
- Blood tests/demo are uncompiled; compile/lint/VM/native remain deferred.
