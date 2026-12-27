# components/vfs — bounded directory traversal and object-handle core

Status: pure Blood **mechanism prototype** for bounded directory traversal and
object handles intended for a future guest VFS. Source, lightweight static
audit, and an authorized single-slot gated compiler/test run exist: pinned
Blood check/lint (0 lint findings), 10/10 host VM tests, and Clang-free
standalone direct-x64 build/run passed; command output is preserved sanitized
in [`evidence/test-run.txt`](evidence/test-run.txt) and
[`evidence/static-check.txt`](evidence/static-check.txt) (see
[`HANDOFF.md`](HANDOFF.md)). This is not a Linux VFS, syscall/wire ABI, page
cache, permission checker, persistent filesystem, kernel enforcement,
booted-OS result, or Ubuntu compatibility claim.

Owned lane: `components/vfs/` only. No coordination register, architecture,
research, other component, root file, or shared toolchain cache is modified.

## Primary sources and project requirements

This model was shaped by Linux path-resolution and handle-authority primary
sources (man-pages 6.20, accessed 2026-12-26) and the repository's logical
contracts:

- **Linux `path_resolution(7)`** — how a pathname resolves to a file:
  absolute paths start at the process root, relative paths start at the cwd or
  `dirfd`, `..` conventions, `"/.."` clamping at root, mount-point walking,
  trailing-slash directory forcing, final-symlink follow/no-follow differences,
  empty pathname `ENOENT`, length limits, and the 40-symbolic-link limit
  (`MAXSYMLINKS`). Source:
  <https://man7.org/linux/man-pages/man7/path_resolution.7.html>.
  Adopted: relative/absolute start rules, dot/dotdot handling, repeated-slash
  skipping, trailing-slash forcing, final-link distinction, empty-path
  rejection, bounded component/path storage, and the 40-link default budget.
  Not adopted: uid/fsuid/DAC/ACL permission checks, `chroot` process state,
  mount namespaces, or `NAME_MAX`/`PATH_MAX` kernel enforcement.
- **Linux `openat2(2)` and `open_how(2type)`** — `dirfd`-relative resolution,
  absolute-path `/` rules, `RESOLVE_BENEATH` (reject absolute paths/absolute
  symlinks and any `..` escape), `RESOLVE_IN_ROOT` (treat `dirfd` as `/` for
  absolute paths, absolute symlink targets, and `..` clamping), magic-link
  behavior and explicit `RESOLVE_NO_MAGICLINKS`, `RESOLVE_NO_SYMLINKS`,
  `RESOLVE_NO_XDEV`, and the extensible `open_how` structure with `size`,
  zero-filled extensions, `EINVAL`/`E2BIG`/`EAGAIN`/`ELOOP`/`EXDEV` outcomes.
  Sources:
  <https://man7.org/linux/man-pages/man2/openat2.2.html> and
  <https://man7.org/linux/man-pages/man2/open_how.2type.html>.
  Adopted: explicit policy modes/flags, BENEATH vs IN_ROOT behavioral split,
  mount-crossing denial under `no_xdev`, no-symlink denial, magic-link
  confinement, and typed failures. Not adopted: the binary `open_how` layout
  or size negotiation, `RESOLVE_CACHED`, Android/io_uring semantics, permission
  checks, or glibc wrappers. `ResolvePolicy` is an experimental logical model,
  not a frozen ABI; any real interface needs version negotiation per
  [`architecture/INTERFACES.md`](../../architecture/INTERFACES.md) §0.
- **Linux `symlink(7)`** — symlinks as names, dangling links, relative
  symlink base = containing directory, absolute restart at `/`, magic links as
  direct kernel object references that bypass ordinary mount restrictions,
  final-symlink system-call differences, and `O_PATH | O_NOFOLLOW`-style
  references to the link itself. Source:
  <https://man7.org/linux/man-pages/man7/symlink.7.html>. Adopted: relative
  vs absolute symlink replacement, dangling-link resolution failure, bounded
  loop/follow budget, magic-link denial under confinement/flags, and final
  no-follow link-object returns. Not adopted: procfs magic-link objects,
  `readlink`/lstat syscall details, sticky-bit/protected-symlink rules, or
  tree-walk `-H/-L/-P` command policy.
- **Linux `open_by_handle_at(2)` / `name_to_handle_at(2)`** — opaque file
  handles, `mount_fd` interpretation, `AT_EMPTY_PATH`, `CAP_DAC_READ_SEARCH`
  on open-by-handle, opaque handle identity, and `ESTALE` for deleted/invalid
  handles (including delete/recreate with inode reuse). Source:
  <https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html>.
  Adopted: opaque generation-qualified object locators and handles,
  stale-handle failure, and explicit holder/right checks rather than numeric
  IDs as authority. Not adopted: Linux file-handle bytes, filesystem
  export/decode support, `CAP_DAC_READ_SEARCH`, mount-ID persistence, or
  unlink/delete-recreate semantics (a modeled node is not deleted in this
  first core).
- **Linux kernel pathname lookup documentation** — component walk, symlink
  stack, 40-link `MAXSYMLINKS` latency/DoS bound, `LOOKUP_BENEATH`/`LOOKUP_IN_ROOT`
  behavior, magic-link blocking, mount-crossing checks, and rename/mount-race
  `EAGAIN` caveats. Source:
  <https://docs.kernel.org/filesystems/path-lookup.html>.
  Adopted: iterative pending-path replacement (no recursion or heap), bounded
  symlink/magic-link follows, explicit mount edge crossing, and root clamping
  semantics. Not adopted: dcache/RCU/REF-walk, seqlocks, mount locks,
  rename-race retry (`EAGAIN`), automounts, or `fs/namei.c` implementation
  details.
- **Object-capability and BloodOS authority contracts** — Capsicum
  file-descriptor capabilities (P11) and Miller's object-capability thesis
  (P12) in
  [`research/systems/primary-literature.md`](../../research/systems/primary-literature.md),
  plus [`architecture/INTERFACES.md`](../../architecture/INTERFACES.md) §0
  (no hidden authority defaults; authority cannot be reconstructed from a
  name, path, or numeric ID; opaque handles; generation/staleness checks;
  structured outcomes). Adopted: directory/object handles as explicit held
  authority with `search`/`read`/`write`/`manage` rights, attenuation-only
  opening/granting, holder checks, and locators (`NodeRef`) that convey no
  authority. Not adopted: full Capsicum, capability lineage/revocation
  cascades, unforgeable kernel storage, or a complete authorization service.

## What is modeled

| Mechanism | Semantics |
|---|---|
| Bounded storage | Fixed arrays `[NodeRecord; 64]`, `[HandleRecord; 64]`, `[MountRecord; 8]`; `VfsConfig` caps usage below compile-time maxima; invalid/zero/oversized config fails `InvalidConfig`. Paths are at most 128 bytes, component names at most 16 bytes, and policy budgets at most 40 follows. No heap, `std`, `Vec`, `String`, FFI, libc, syscalls, writable static state, or host service. |
| Object handles | `Vfs.new(owner, config)` creates the global root node/mount and returns the creator's all-rights root `HandleId`. Handles are generation-qualified `(slot, generation)` records with holder principal, node locator, and rights. `handle_info` requires the holder. Forged/out-of-range/wrong-generation handles fail `StaleHandle`; closed current-generation handles fail `RevokedHandle`; slot reuse increments generation so old handles become stale. `HandleId.from_parts` is probe-only. |
| Rights and delegation | `Rights { search, read, write, manage }`; empty rights fail `InvalidRights`. `grant` requires the actor to hold the parent handle with `manage`, rejects rights escalation, and returns an attenuated handle for the same live node to a nonzero holder. `open_path` requires `search` on the starting directory handle, and requested rights must be a non-empty subset of the starting handle's rights. Creation/mounting require `manage`; child handles inherit the parent handle's rights. No ambient root/path authority or numeric-ID shortcut exists. |
| Traversal | Iterative walk over a bounded pending-path buffer: skip repeated `/`, handle `.`/`..`, lookup child by exact bounded name under the current directory node, preserve directories/files, and replace the pending path on symlink/magic-link resolution. `.`/`..` do not require physical entries (Linux convention). An empty path fails `EmptyPath`; a missing child fails `NotFound`; a non-final or trailing-slash non-directory fails `NotDirectory`; components over 16 bytes fail `NameTooLong`. |
| Confinement modes | `ResolveMode.Normal` starts absolute paths at the global root, lets relative `..` leave the starting directory, and clamps `/..` at the global root. `ResolveMode.Beneath` (`RESOLVE_BENEATH` analog) rejects absolute paths/absolute symlink targets and any `..` that would leave the starting directory handle (`RootEscape`); paths staying at or below the start succeed. `ResolveMode.InRoot` (`RESOLVE_IN_ROOT` analog) treats the starting directory handle as `/` for absolute paths, absolute symlink targets, and `..` clamping. |
| Explicit mount/root boundaries | A node whose `mount` differs from its parent is a mount root; `mount_dir` creates a fresh mount root directory under a held directory handle. Descending into a mount root or walking `..` out of a mount root counts `mount_crossings`. `no_xdev` (`RESOLVE_NO_XDEV` analog) rejects either direction with `MountBoundary`; otherwise mounts are crossed like Linux normal resolution. `InRoot` clamps `..` at the start before any mount exit; `Beneath` rejects `..` at the start. A magic link whose target mount differs also counts crossing and is rejected by `no_xdev`. |
| Symlinks and magic links | Ordinary symlinks are dangling-capable name targets: relative targets resolve from the containing directory, absolute targets restart at the selected root (`Normal` global root, `InRoot` start handle; `Beneath` rejects with `RootEscape`). Following charges the bounded `symlink_budget` (1..=40, default 40 = Linux `MAXSYMLINKS`); the next follow fails `SymlinkLoop`. `no_symlinks` rejects followed links with `SymlinksDenied`, except a final non-followed component returns the symlink object (`O_PATH | O_NOFOLLOW` analog). Magic links are direct object-pointer nodes, not procfs; they are denied with `MagicLinkDenied` under `no_magic_links` or `Beneath`/`InRoot`, obey `no_xdev`, and conservatively share the follow budget. A final magic link with no-follow returns the magic-link object. |
| Final-entry and trailing-slash behavior | `follow_final_symlink=false` returns a final symlink/magic-link object without following (unless `require_directory` or a trailing slash forces resolution). A trailing slash forces the preceding component to resolve as a directory; e.g. `link_to_dir/` follows the final symlink to a directory, while `link_to_file/` fails `NotDirectory`. `require_directory=true` imposes the same directory requirement on any final entry. |
| Atomic mutation and audit | `create_*`, `mount_dir`, `grant`, and `open_path` validate authority/rights/bounds/slots/generations before the first table assignment; failed creation/opening leaves counts and tables unchanged. `open_path` resolution is read-only until handle allocation. `audit()` checks config bounds, live counts, node parent/mount/name/magic-target consistency, duplicate sibling names, mount root/mountpoint linkage, and live handle/node/generation consistency. |

### Behavioral differences covered by tests

`vfs_tests.blood` asserts the distinctions that are easy to flatten into one
permissive resolver:

- `Normal` vs `Beneath`: absolute paths and `..` escaping are rejected only in
  `Beneath`; `Beneath` still permits `.` and a `..` that returns to the start.
- `InRoot` vs `Normal`: the same absolute path `/f` and absolute symlink `/f`
  resolve under the starting directory handle in `InRoot` but under the global
  root in `Normal`; `../../f` clamps under `InRoot` and climbs to the global
  root under `Normal`.
- Trailing slash vs no trailing slash: `ld/` follows a final symlink to a
  directory even with `follow_final_symlink=false`, `lf/` fails `NotDirectory`,
  while `ld`/`lf` without forcing return the objects or follow per policy.
- Final no-follow vs follow: links are returned as `Symlink`/`MagicLink`
  objects or resolved to the target kind and counted in `symlinks_followed`.
- Symlink budget boundary: a chain of exactly the budget succeeds; the next
  link fails `SymlinkLoop`; loops fail; budget 0 or >40 fails `InvalidPolicy`.
- `no_symlinks`/`no_magic_links`/confined magic-link denial: followed links
  fail with `SymlinksDenied`/`MagicLinkDenied`, while final no-follow still
  returns the link object, matching the openat2 `O_PATH | O_NOFOLLOW` exception
  shape.
- Explicit mount edge: descending into a mount root and `..` exiting it count
  crossings; `no_xdev` rejects both; `InRoot` clamps `..` at a mounted start
  root without crossing; magic-link jumps across mounts are counted/blocked.
- Handle authority and staleness: wrong holder/non-holder use fails
  `WrongHolder`; missing rights fail `RightMissing`; escalation fails
  `RightsEscalation`; close reports `RevokedHandle` and slot reuse makes the old
  handle `StaleHandle`; forged IDs fail stale/principal checks.
- Limits and typed preflight: handle/node/mount limits fail with unchanged
  counts; invalid names, empty symlink targets, duplicate entries, long
  components/paths, and NUL paths are typed failures.

### Failure mapping (model vs Linux analog)

| Model `VfsError` | Linux behavior approximated (not an ABI claim) |
|---|---|
| `EmptyPath`, `NotFound` | `ENOENT` for empty/missing paths |
| `NotDirectory` | `ENOTDIR` for non-directory components/trailing slash |
| `NameTooLong`, `PathTooLong` | `ENAMETOOLONG` bounded by this model's fixed limits |
| `PathTooLong` / `InvalidPath` on construction | Explicit bounded-buffer refusal; Linux NUL terminates a pathname string |
| `RootEscape`, `MountBoundary` | `EXDEV` under `RESOLVE_BENEATH`/`RESOLVE_IN_ROOT` escape or `RESOLVE_NO_XDEV` |
| `SymlinkLoop` | `ELOOP` at `MAXSYMLINKS` (model counts magic links conservatively too) |
| `SymlinksDenied`, `MagicLinkDenied` | `ELOOP` under `RESOLVE_NO_SYMLINKS`/`RESOLVE_NO_MAGICLINKS` or confined magic-link block |
| `StaleHandle`, `RevokedHandle`, `StaleObject` | `ESTALE`/closed-handle analog; not Linux file-handle bytes or fd numbers |
| `WrongHolder`, `RightMissing`, `RightsEscalation` | Model capability checks analogous to permission/search authority; not POSIX DAC |
| `InvalidPolicy` | `EINVAL` for invalid policy bits/values; no `open_how` binary layout |
| `AlreadyExists`, `InvalidName`, `InvalidSymlink` | Model creation preconditions; not full VFS create semantics |
| `HandleLimit`, `NodeLimit`, `MountLimit`, `GenerationExhausted` | Bounded-table exhaustion; fail closed before mutation |

## Trusted assumptions, authority handoff, and gaps

- **Trusted:** Blood value semantics/fixed arrays behave as written; callers do
  not use `from_parts` probe constructors; the host kernel maps/protects table
  storage; operations are serialized. Handler/principal numbers are model
  identities, not authenticated credentials.
- **Authority handoff:** `CreatedVfs.root` must be delivered only to the
  intended holder by the boot/authority service. The future VFS/kernel must
  store node/handle/mount tables in kernel-protected memory, mediate every
  operation, enforce locking/serialization, and never expose `from_parts` or
  probe construction to untrusted clients. Path strings and `NodeRef` locators
  are not authority.
- **Concurrency/race gaps:** No locks, preemption, or SMP safety. Linux
  `openat2` uses rename/mount sequence locks to return `EAGAIN` on a `..`
  race; this single-owner model does not model concurrent rename/mount races.
- **Filesystem gaps:** No persistent filesystem, backing store, block/page
  cache, fsync/power-cut behavior, unlink/rmdir/rename/link/hard links, ACLs/
  modes/ownership/fsgid, xattrs, quotas beyond table bounds, device nodes,
  procfs/sysfs, automounts, shared bind mounts, or real inode numbers. There is
  no `unlink` operation, so `StaleObject` is reachable only through forged/
  stale locators; stale handles are covered by close/reuse and forged IDs.
- **Non-claims:** No kernel/user isolation, syscall ABI, libc/POSIX conformance,
  Ubuntu compatibility, formal verification, security proof, performance
  measurement, QEMU/guest evidence, or all-Blood OS result. Host-process/model
  tests and host-run standalone demo would not change those limits.

## Files and verification

| Path | Role |
|---|---|
| [`vfs.blood`](vfs.blood) | No-heap bounded nodes/mounts/handles, traversal, confinement, links, mounts, and audit |
| [`vfs_tests.blood`](vfs_tests.blood) | Host-process behavioral-difference, authority, staleness, limit, and error tests |
| [`demo.blood`](demo.blood) | Standalone no-`std` smoke path (`vfs.demo.main`) |
| [`package.blood`](package.blood) | Pure package `vfs`, `caps: []` |
| [`scripts/package.blood`](scripts/package.blood), [`scripts/static_check.blood`](scripts/static_check.blood) | Blood-native source-hygiene audit package (not a Blood compiler/type checker) |
| [`test.sh`](test.sh) | Blood-native static checks then compiler check/lint, VM tests, standalone direct-x64 build/run |
| [`AGENTS.md`](AGENTS.md) | Lane ownership, invariants, and check rules |
| [`HANDOFF.md`](HANDOFF.md) | Independent-review handoff, source matrix, verification results, review falsifiers |
| [`evidence/README.md`](evidence/README.md) | Evidence ownership, sanitization, and rerun policy |
| [`evidence/static-check.txt`](evidence/static-check.txt) | Command-generated lightweight static audit output |
| [`evidence/test-run.txt`](evidence/test-run.txt) | Sanitized command output of the authorized gated `test.sh` run |

Static source hygiene is a Blood-native source/tool package under `scripts/`
(`package.blood`, `static_check.blood`). `test.sh` stages and builds
`vfs_static_check.main` with the pinned compiler and runs it before the lane
checks; `BLOODOS_VFS_STATIC_ONLY=1 ./components/vfs/test.sh` runs only that
static checker build/run phase. The retired Python checker is preserved under
`.bloodos/work/python-retired/component-static/`, and the recorded
[`evidence/static-check.txt`](evidence/static-check.txt) remains historical
evidence from that retired checker.

The single-slot command (mandatory gate; do not run in parallel with other
heavy work, and only in an explicitly authorized slot) is:

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- ./components/vfs/test.sh
```

`test.sh` follows the lane containment/staging pattern, runs static checks,
`blood check .`, `blood lint .`, `blood test --engine vm .`, and a strict
Clang-free standalone direct-x64 build/run with binary property checks. The
latest authorized run passed all stages; see [`HANDOFF.md`](HANDOFF.md) for
results, sanitized evidence, and review falsifiers.
