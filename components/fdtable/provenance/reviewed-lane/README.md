# team-fd-table — bounded process descriptor table over published VFS handles

Status: **host-model/source prototype; lightweight verification PASS; Blood
compiler/VM/native checks deferred and UNKNOWN.** Owned lane:
`.bloodos/work/team-fd-table/` only. Published `components/vfs/` and all tracked
inputs were read-only; no compiler/heavy/QEMU/scope, external scratch, Git
writes, worktrees, or delegation were used.

## Files

| Path | Role |
|---|---|
| [`fdtable.blood`](fdtable.blood) | Final bounded no-heap Blood descriptor/OFD table over public `vfs.Vfs` handles |
| [`fdtable_tests.blood`](fdtable_tests.blood) | 12 uncompiled native Blood direct regressions |
| [`demo.blood`](demo.blood) | Standalone no-`std` smoke entry (`fdtable.demo.main`) |
| [`package.blood`](package.blood) | Pure package `fdtable`, `caps: []`, no FFI |
| [`blood-lint.json`](blood-lint.json) | Scoped lint allowances (`large_copy_struct`, `unwired_export`) |
| [`PRIMARY-SOURCE.md`](PRIMARY-SOURCE.md) | Linux man-pages 6.17 and pinned kernel primary-source comparison/non-adoptions |
| [`INVARIANTS.md`](INVARIANTS.md) | Requirements/invariants mapped to source, tests, fixtures, and oracle |
| [`FAILURES.md`](FAILURES.md) | Earliest pre-correction failures classified F1–F11, root cause/fix/regression evidence |
| [`fixtures/regressions.json`](fixtures/regressions.json) | 23 direct deterministic regressions run against model/API |
| [`scripts/fd_model.py`](scripts/fd_model.py) | Corrected host Python model mirroring `fdtable.blood` over published VFS subset model |
| [`scripts/run_fixtures.py`](scripts/run_fixtures.py) | Deterministic fixture runner; used for baseline and corrected models |
| [`scripts/oracle.py`](scripts/oracle.py) | 12 named scenarios + 585-sequence/1672-step bounded sweep oracle |
| [`scripts/static_check.py`](scripts/static_check.py) | Read-only lane/source/anchor/purity static audit (not a compiler) |
| [`scripts/make_pins.py`](scripts/make_pins.py) | Pins read-only VFS inputs, lane sources, preserved baseline |
| [`scripts/stage.py`](scripts/stage.py) | Clean isolated static stage for deferred compilation |
| [`scripts/verify_lightweight.py`](scripts/verify_lightweight.py) | Runs all lightweight checks, writes `evidence/lightweight.txt` |
| [`tests/test_oracle.py`](tests/test_oracle.py) | Contract/evidence/pin/fixture regression tests |
| `evidence/pre_correction/` | Preserved pre-correction baseline model and Blood source snapshot |
| [`evidence/earliest_failures.txt`](evidence/earliest_failures.txt) | Command output: baseline model 3 PASS / 20 FAIL (preserved) |
| [`evidence/fixtures.txt`](evidence/fixtures.txt) | Command output: corrected model 23 PASS / 0 FAIL |
| [`evidence/source-correction.diff`](evidence/source-correction.diff) | Command-generated baseline→corrected source diff |
| [`evidence/oracle.json`](evidence/oracle.json) | Command-generated oracle scenarios/sweep evidence |
| [`evidence/lightweight.txt`](evidence/lightweight.txt) | Generated lightweight verification transcript |
| [`pins.json`](pins.json), `stage/` | Generated pin manifest and clean stage |

## Model contract

`FdTable` (one per nonzero process principal) stores fixed `[FdSlot; 16]` and
`[OfdSlot; 16]` tables. Descriptor numbers are bounded slots `0..max_fds-1`
(RLIMIT_NOFILE analog); `Config` caps fd/OFD usage to `1..=16`. Each OFD owns
one generation-qualified published `vfs.HandleId`, a shared `offset`, and a
`refs` count. Each descriptor selects an OFD and owns only `cloexec`.
`FdId`/`OfdId` carry slot generations so stale tokens cannot alias recycled
slots; `U64_MAX` reuse fails `GenerationExhausted`, and every backing VFS call
propagates `vfs.VfsError`.

| Operation | Semantics modeled |
|---|---|
| `new(owner, Config)` | Validate nonzero owner and bounded config; empty counts |
| `open(...)` | Preflight fd/OFD capacity+generations before `vfs.open_path`; create new OFD offset 0/refs 1, lowest free fd, per-fd `cloexec` |
| `attach(store, handle, cloexec)` | Bind one live published VFS handle to a new OFD/fd; reject `HandleAlreadyOpen`; independent handles/OFDs |
| `dup(store, old)` | Lowest unused fd; shares OFD/offset/refs; duplicate `cloexec=false` |
| `dup2(store, old, new_number)` | Equal number validated no-op preserving flags; invalid source preserves target; target range checked before source; atomically replace target, silently release last old OFD/VFS handle, advance target generation, `cloexec=false` |
| `dup3(store, old, new_number, flags)` | Flags only 0/`O_CLOEXEC` (`InvalidFlags`), equal numbers `InvalidArgument`, target range before source; target replacement sets requested `cloexec` |
| `dup_fd(store, old, min, cloexec)` | `F_DUPFD`/`F_DUPFD_CLOEXEC`: source first, min out of range `InvalidArgument`, lowest free `>= min`, no slot `DescriptorLimit`, shares OFD |
| `close(store, fd)` | Validate token+backing handle; decrement refs; last ref closes VFS handle and frees OFD; closed same-gen `BadFd`, recycled `StaleFd` |
| `get_fd_flags` / `set_fd_flags` | Per-fd `FD_CLOEXEC`; `set` masks argument with `FD_CLOEXEC` like Linux `fcntl.c` (unknown bits ignored) |
| `offset` / `set_offset` / `advance_offset` | Shared OFD offset read/set/checked advance (`OffsetOverflow` before mutation) |
| `fd_info` | Validate token/VFS backing and return descriptor/OFD/handle/refs snapshot |
| `exec(store)` | Preflight backing handles; close only `FD_CLOEXEC` fds; release VFS handles/OFDs with no surviving fd once; preserve other fds/shared offsets; return counts |
| `audit(store)` | Check config/owner/capacity/counts/shapes/OFD refs/refcounts/duplicate handle binding/backing VFS liveness/VFS audit; healthy count 0 |

Failure order is deterministic and pre-mutation: `open` table capacity/
generation checks precede `vfs.open_path`; `dup_fd` source precedes range;
`dup3` flags → same number → target range → source; `dup2` same-number source
check or target range → source → target release/generation; `close`/`dup2`/
`exec` prevalidate backing handles before any VFS/table mutation. Published VFS
failures propagate as `vfs.VfsError`; model refusals are typed `FdError`.

## Reproduce lightweight checks (no compiler)

```sh
mkdir -p .bloodos/work/team-fd-table/tmp
TMPDIR="$PWD/.bloodos/work/team-fd-table/tmp" \
  PYTHONDONTWRITEBYTECODE=1 python3 -B \
  .bloodos/work/team-fd-table/scripts/verify_lightweight.py
```

Convenience individual commands from checkout root:

```sh
python3 -B .bloodos/work/team-fd-table/scripts/static_check.py
python3 -B .bloodos/work/team-fd-table/scripts/make_pins.py --check
python3 -B .bloodos/work/team-fd-table/scripts/stage.py --verify-only
python3 -B .bloodos/work/team-fd-table/scripts/run_fixtures.py
python3 -B .bloodos/work/team-fd-table/scripts/oracle.py
```

Clean `tmp/` after running; no compiler/Blood execution is performed here.
Deferred serialized heavy-gate commands are in [`HANDOFF.md`](HANDOFF.md).

## Non-claims

This lane provides pure Blood source, uncompiled native tests, host Python
model/fixture/oracle/static evidence only. It is not Blood compiler/lint/VM/
native verification, kernel or syscall/ABI, POSIX/libc conformance, a file
store/persistent filesystem/devices/permissions/DAC, fork/clone multi-process
sharing, close_range, concurrency/thread/SMP safety, signals/locks, performance,
security proof, Ubuntu compatibility, or booted-OS/release evidence.
