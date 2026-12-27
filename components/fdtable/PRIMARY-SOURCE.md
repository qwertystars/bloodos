# Primary source comparison: process descriptor table, open file descriptions, and VFS handles

Research input only; this is not a Linux kernel/syscall/ABI, filesystem, fork,
concurrency, or booted-OS compatibility claim. Sources inspected 2026-12-27:

- **Local Linux man-pages 6.17** (`man 2 dup`, `man 2 close`, `man 2 fcntl`,
  `man 2 F_DUPFD`, `man 2 F_GETFD`, `man 2 open`, `man 2 fork`,
  `man 2 execve`, `man 2 getrlimit`): `dup(2)`, `dup2(2)` (in `dup(2)`),
  `dup3(2)` (in `dup(2)`), `close(2)`, `fcntl(2)`, `F_DUPFD(2const)`,
  `F_GETFD(2const)`/`F_SETFD(2const)`, `open(2)`, `fork(2)`, `execve(2)`,
  `getrlimit(2)`. Page footer dates 2026-01-05 / 2026-02-08 / 2026-02-08
  depending on page; version 6.17. URLs:
  <https://man7.org/linux/man-pages/man2/dup.2.html>,
  <https://man7.org/linux/man-pages/man2/close.2.html>,
  <https://man7.org/linux/man-pages/man2/fcntl.2.html>,
  <https://man7.org/linux/man-pages/man2/F_DUPFD.2const.html>,
  <https://man7.org/linux/man-pages/man2/F_GETFD.2const.html>,
  <https://man7.org/linux/man-pages/man2/open.2.html>,
  <https://man7.org/linux/man-pages/man2/fork.2.html>,
  <https://man7.org/linux/man-pages/man2/execve.2.html>,
  <https://man7.org/linux/man-pages/man2/getrlimit.2.html>.
- **Pinned Linux kernel source**, `torvalds/linux` commit
  `a79543c10b2022bbe6bc557a4c2f945f3b959e9e`, read-only excerpts inspected via
  raw.githubusercontent.com: `fs/file.c`, `fs/fcntl.c`, `fs/open.c`,
  `fs/exec.c` (same pin used by `team-process-wait`).

## Observed primary mechanisms and model mapping

| Primary mechanism/anchor | What the primary source says | `fdtable.blood` mapping / deliberate difference |
|---|---|---|
| `dup(2)` | `dup` allocates the lowest-numbered unused descriptor referring to the **same open file description**; descriptors share file offset and status flags; the duplicate's close-on-exec flag is off because FD flags are not shared. | `FdTable.dup` selects lowest free slot `0..max_fds-1`, increments the shared OFD refcount, returns a new `FdId`, sets `cloexec=false`, and leaves the source descriptor's flag unchanged. Offset lives on the OFD record. |
| `dup2(2)` | Uses exact `newfd`, silently closes/replaces any open target **atomically**; invalid `oldfd` fails and `newfd` is not closed; valid `oldfd == newfd` is a no-op returning `newfd`. Source: `fs/file.c` `SYSCALL_DEFINE2(dup2)` special-cases equal numbers with `fget` validity; `do_dup2` swaps target and `filp_close`s the old target. | `FdTable.dup2` validates equal-number source then no-ops preserving flags; for different target validates target range before source lookup, validates source backing and distinct open target backing (always, including shared-ref target -> fail-closed on revoked authority), precomputes target generation, then atomically releases last old-target OFD/VFS handle (close before OFD free) and installs source OFD with `cloexec=false`. When target already shares source OFD, refs stay unchanged, target generation advances, old target token goes stale, and target cloexec clears. Failed validation mutates neither VFS nor table. Model extension: replacing an open target advances the target `FdId` generation so old tokens are stale; Linux keeps the same numeric fd slot. |
| `dup3(2)` | Same as `dup2` except flags may set `O_CLOEXEC`; `oldfd == newfd` fails `EINVAL`; invalid flags fail `EINVAL`; `newfd >= RLIMIT_NOFILE` fails `EBADF`. Source `fs/file.c` `ksys_dup3` checks `(flags & ~O_CLOEXEC) != 0`, then `oldfd == newfd`, then target limit, then `oldfd` lookup, then `do_dup2`. | `FdTable.dup3` checks flags (`flags != 0 && flags != O_CLOEXEC`), equal numbers `InvalidArgument`, target range `BadFd`, source token/backing handle, then target replacement with `cloexec = (flags == O_CLOEXEC)`. Validation order follows `ksys_dup3`; all failures are pre-mutation. |
| `F_DUPFD` / `F_DUPFD_CLOEXEC` (`fcntl(2)`, `F_DUPFD(2const)`, `fs/fcntl.c`, `fs/file.c`) | `F_DUPFD` duplicates to lowest available descriptor `>= arg`; arg negative or greater than maximum allowable fails `EINVAL`; no slot under per-process limit fails `EMFILE`; `F_DUPFD_CLOEXEC` also sets close-on-exec. `fcntl.c` dispatches `F_DUPFD` to `f_dupfd(argi, filp, 0)` and `F_DUPFD_CLOEXEC` to `f_dupfd(argi, filp, O_CLOEXEC)`; `f_dupfd` rejects `from >= nofile` with `EINVAL`; `alloc_fd` finds first free `>= start`, returns `EMFILE` if `>= end`. | `FdTable.dup_fd` validates source token/backing first (fcntl fd lookup), then rejects `min_number >= max_fds/MAX_FDS` as `InvalidArgument`, searches lowest free `>= min_number`, fails `DescriptorLimit` if none, shares OFD, and applies caller `cloexec` (tests cover both `F_DUPFD` and `F_DUPFD_CLOEXEC`). `u64` model has no negative min input; `max_fds` is the bounded per-process limit and is not runtime-settable. |
| `F_GETFD` / `F_SETFD` (`fcntl(2)`, `F_GETFD(2const)`, `fs/fcntl.c`) | Only `FD_CLOEXEC` is defined; `F_GETFD` returns `FD_CLOEXEC` or 0; `F_SETFD` sets file-descriptor flags; kernel `fs/fcntl.c` executes `set_close_on_exec(fd, argi & FD_CLOEXEC)` and returns 0, so unknown argument bits are ignored/masked. | `get_fd_flags` returns Linux `FD_CLOEXEC` (1) or 0 per descriptor. `set_fd_flags` masks with `FD_CLOEXEC` (`flags & FD_CLOEXEC`) and updates only that descriptor, never duplicates. It returns the applied mask instead of Linux's `0` return so the model postcondition is directly inspectable. No `F_GETFL`/`F_SETFL`, OFD locks, signals, leases, or other fcntl operations. |
| `open(2)` / open file descriptions (`open(2)` DESCRIPTION and NOTES, `fs/open.c`) | `open` creates a **new open file description** recording offset/status flags; a descriptor references that OFD; each open creates a new OFD even for the same inode; default new fd is not close-on-exec, `O_CLOEXEC` sets it (`O_CLOEXEC` stripped from open flags by `build_open_flags`); lowest available descriptor number. | `FdTable.open` preflights bounded fd/OFD slots and generations before calling published `vfs.Vfs.open_path`, so table capacity failure cannot leak a VFS handle. It creates a new bounded OFD with offset 0 and refcount 1 over the returned published `vfs.HandleId`, sets per-fd `cloexec`, and selects lowest free descriptor. No file data, mode bits, device nodes, filesystem, or open flags beyond this scalar close-on-exec parameter are modeled. `attach` binds an existing live VFS handle only once per OFD. |
| `close(2)` | Closes a descriptor so it may be reused; invalid fd fails `EBADF`; if it was the **last** descriptor referring to an OFD, OFD resources are freed. Linux releases the descriptor early even when a later close error is reported (not retried safely). | `FdTable.close` validates current token and backing VFS handle, decrements shared OFD refs, and on last ref calls published `vfs.Vfs.close_handle`, frees the OFD record, closes the descriptor slot without changing its slot generation (next allocation advances it). Same-generation closed token -> `BadFd`; stale/recycled/forged token -> `StaleFd`. No `EINTR`/`EIO`/deferred writeback/retry-unsafe close-error semantics are modeled. |
| `getrlimit(2)` `RLIMIT_NOFILE` and bounded Node/Handle model | `RLIMIT_NOFILE` is one greater than maximum descriptor number and attempts to exceed yield `EMFILE`. Published VFS itself has bounded node/handle tables and `GenerationExhausted`. | `MAX_FDS = MAX_OFDS = 16`, `Config` requires `1..=MAX_FDS`/`1..=MAX_OFDS`; slots are descriptor numbers `0..max_fds-1`; exceeding fd capacity is `DescriptorLimit` (EMFILE analog), new OFD capacity is model `OpenFileLimit`. Both descriptor and OFD slot generations increment on reuse and refuse `U64_MAX` with `GenerationExhausted`; backing published VFS handles keep their own generation/stale/revoked semantics. |
| `fork(2)` | Child inherits copies of parent's descriptors referring to the **same** open file descriptions, sharing offset/status flags; FD_CLOEXEC is per descriptor copy. | Not modeled multi-process: one `FdTable` per owner/principal. Dup provides shared OFD/offset semantics; no fork/clone/process-copy/SCM_RIGHTS API is claimed. |
| `execve(2)` | Descriptor table is unshared; by default descriptors remain open across exec; descriptors marked `FD_CLOEXEC` are closed on successful exec; if close occurs, locks/underlying refs release; 0/1/2 reopening privilege special case not assumed. | `FdTable.exec` validates all live backing handles first, closes VFS handles for OFDs with no surviving non-CLOEXEC descriptor, closes only `cloexec` descriptors, keeps non-CLOEXEC descriptors and shared offsets, recomputes refcounts, and reports `closed_fds`/`released_ofds`. No executable image/argv/env/cwd/privilege/0-2 special handling, no fork/unshare concurrency, no close_range, and no failure-after-commit image. |
| `close_range(2)` | Can close inclusive range or set `CLOSE_RANGE_CLOEXEC`. | Not implemented; listed as non-adoption. Exec itself performs bounded scan of fd slots; no range syscall surface. |

## Model-specific extensions and exclusions

- **Generation-safe tokens:** published VFS handles use `(id, generation)`. The
  descriptor table mirrors that with `FdId`/`OfdId` tokens and explicit
  `GenerationExhausted` checks. Linux fd numbers can alias after reuse; this
  model intentionally makes stale tokens fail instead of aliasing. This is a
  model safety boundary, not POSIX behavior.
- **Bounded OFD table and explicit VFS handle release:** Linux OFDs live in the
  kernel open-file table; here a bounded `OfdSlot` owns one published
  `vfs.HandleId` and closes it through public `vfs.Vfs.close_handle` when the
  last descriptor closes/exits. Prevalidating `vfs.Vfs.handle_info` catches an
  externally revoked/stale backing handle before mutation (`AuditReport`
  `BackingHandleInvalid`).
- **Atomicity/serialization assumptions:** every operation is serialized with
  the owning VFS; all argument, capacity, generation, distinct-target backing
  handle (even when target refs > 1), target-release backing handle, and OFD
  checks complete before the first table/VFS mutation; `dup2`/`replace_target`
  closes a replaced last-reference VFS target before freeing its OFD record and
  `exec` preflights every live backing handle before closing any handle/fd.
  There is
  no multi-thread race, `EINTR`/`EBUSY`/retry injection, or kernel lock/RCU
  model. (`EINTR`, `EBUSY`, `ENOMEM`, `ENFILE`, `ENOSPC`, writeback close errors
  are not exposed.)
- **No real I/O/filesystem/ABI/security:** offsets are scalar shared metadata;
  no read/write/seek syscalls, data storage, file status flags, mount/device
  files, permissions/DAC, procfs, `O_PATH`, pidfd, SCM_RIGHTS, `dup2` race
  between threads, close_range, signal/lease/lock/record-lock semantics,
  performance, or booted-kernel enforcement are claimed.


## Prior ready-lane correction note (F14/F15)

The reviewed draft preflighted an overwritten `dup2` target backing handle only
when its OFD refcount was 1. For this model's explicit revocation extension,
that allowed a `dup2` over a shared-ref target with revoked authority to mutate
the table instead of failing closed. `replace_target` now validates every
distinct open target handle via `vfs.Vfs.handle_info` before target generation,
VFS close, or table mutation, matching `close`/`dup`/`offset` fail-closed policy.
All source/model/test/doc pin changes for this correction are recorded in
`INVARIANTS.md`, `FAILURES.md`, and `evidence/resume-correction.diff`; the
original reviewed source/evidence remain under `provenance/reviewed-lane/`.
