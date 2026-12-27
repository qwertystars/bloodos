# components/vfs/ agent rules

Read this, [`README.md`](README.md), and [`HANDOFF.md`](HANDOFF.md) before
editing this lane. Also read root [`AGENTS.md`](../../AGENTS.md) and
[`architecture/INTERFACES.md`](../../architecture/INTERFACES.md) §0 before
changing authority/interface semantics.

## Scope and ownership

- **Own only `components/vfs/`** (source, tests, docs, scripts, evidence).
  Do not edit `architecture/`, `coordination/`, `research/`, other
  `components/`, boot/toolchain, root README/AGENTS, or the shared toolchain
  cache.
- No commits, Git metadata changes, system/package changes, delegation, or
  compiler/heavy/QEMU/guest jobs without an explicit serial slot. Lightweight
  source work is allowed; the Blood-native static audit package is built/run by
  `test.sh` with the pinned compiler (including static-only mode), so that and
  full `test.sh` require an authorized serial slot. Full `test.sh` ran once in
  an authorized sole slot (sanitized evidence in `evidence/test-run.txt`);
  rerun only with a new explicit slot.
- This is a **pure bounded mechanism prototype**, not a Linux VFS, syscall/wire
  ABI, permission/DAC checker, persistent filesystem, kernel enforcement,
  booted OS, Ubuntu compatibility, or security proof. Keep source versus
  compiled/tested labels explicit (host model tests/standalone demo only).
- Primary designs and project constraints are cited in `README.md`; preserve
  the distinction between adopted mechanisms and omitted features.

## Invariants to preserve

- **No heap/ambient dependencies in core/demo:** `vfs.blood` and `demo.blood`
  stay free of `std`, `Vec`/`Box`/`String`/`Map`/`Set`, heap allocations,
  FFI/libc/assembly/syscalls, writable static state, empty slice literals in
  demo, and test syntax. Keep `package.blood` pure `caps: []`.
- **Fixed bounds:** Node/handle/mount tables are fixed arrays sized by
  `MAX_NODES`/`MAX_HANDLES`/`MAX_MOUNTS`; paths/names are fixed bounded
  bytes; `VfsConfig` validates caps at or below maxima. Never silently grow
  tables or truncate paths/names.
- **Generation-safe handles and stale failure:** handle slots increment
  generation on reuse; closing marks revoked and decrements live count; old
  generation fails `StaleHandle`, current closed generation fails
  `RevokedHandle`; forged/out-of-range IDs fail closed. `from_parts` is
  probe-only and must stay documented as non-production. `NodeRef` locators
  convey no authority.
- **Explicit authority:** every operation needs a live held handle and checks
  actor/holder/rights. `grant`/`open_path` are attenuation-only, reject empty
  rights and escalation; creation/mounting require `manage`; child handles
  inherit parent rights. Never add ambient root/path/numeric-ID authority or a
  hidden bypass.
- **Traversal and confinement semantics:** keep iterative bounded traversal
  (no recursion/heap), dot/dotdot/repeated-slash/trailing-slash behavior,
  empty-path rejection, final-symlink follow/no-follow distinctions, and
  `Normal`/`Beneath`/`InRoot` differences exactly as documented. `Beneath`
  rejects absolute paths/targets and parent escapes (`RootEscape`); `InRoot`
  anchors absolute paths/targets and clamps `..` at the starting handle;
  `Normal` clamps `/..` at global root. Never collapse these modes into one
  permissive precheck.
- **Explicit mount boundaries:** nodes carry mount identity; crossing a mount
  edge on descent or `..` from a mount root counts `mount_crossings` and is
  rejected by `no_xdev` (`MountBoundary`). Magic-link target mount jumps obey
  the same check; `InRoot` clamps before exiting a mounted start root;
  `Beneath` rejects `..` at start.
- **Symlink/magic-link budget and flags:** policy `symlink_budget` is bounded to
  1..=40 with default 40 (Linux `MAXSYMLINKS`); the next follow fails
  `SymlinkLoop`; magic links are modeled as direct object pointers, denied
  under `no_magic_links` or `Beneath`/`InRoot` (`MagicLinkDenied`), and
  conservatively share the follow budget; `no_symlinks` fails
  `SymlinksDenied` for followed links, with final no-follow object returns.
  Do not weaken budget/flags or claim exact Linux procfs magic-link semantics.
- **Atomicity and typed failures:** validate all authority, names, bounds,
  slots, generations, and paths before first table mutation for `create_*`,
  `mount_dir`, `grant`, and `open_path`; failed operations leave counts/tables
  unchanged. Preserve typed `VfsError` variants and deterministic ordering.
- **Audit:** preserve `Vfs.audit()` coverage and keep every test ending with a
  clean audit (`count == 0`). Add negative/behavioral tests for any semantic
  change; never weaken tests to make a change pass. Preserve the Linux-derived
  behavioral-difference tests and typed-error checks.

## Checks, evidence, and scratch

- Static source-hygiene check is the Blood-native scripts package
  (`scripts/package.blood`, `scripts/static_check.blood`). `test.sh` stages and
  builds `vfs_static_check.main` with the pinned compiler and runs it before the
  lane checks; `BLOODOS_VFS_STATIC_ONLY=1 ./components/vfs/test.sh` runs only
  that phase. The former Python checker is preserved under
  `.bloodos/work/python-retired/component-static/`; keep the historical
  [`evidence/static-check.txt`](evidence/static-check.txt) unchanged and do not
  hand-edit evidence.
- Full compiler checks must run only through the serial heavy gate from
  checkout root in an explicitly authorized slot:
  `python3 -B coordination/scripts/heavy_job.py run -- ./components/vfs/test.sh`.
  `test.sh` pins read-only pinned toolchain, private `.bloodos/{tmp,cache}`
  scratch containment, stages sources with a scratch-only `.git` boundary
  marker, never touches `.bloodos/private`, real Git metadata, or external
  paths, and cleans scratch on exit. It runs static checks, `blood check .`,
  `blood lint .`, `blood test --engine vm .`, and strict standalone direct-x64
  build/run/binary checks; stop at first failure.
- Scratch/build outputs stay under checkout `.bloodos/` and are cleaned; leave
  no `__pycache__`, binaries, or generated files in the lane except recorded
  evidence. Never fabricate a test-run log; record only command-produced
  output and update `HANDOFF.md` with exact commands/results.
- Lint allowances in `blood-lint.json` are scoped to `unwired_export` (library
  API exercised by tests/demo) and `large_copy_struct` (immutable config/
  report values passed by value). Do not widen allowances without a documented
  lane reason.
- Dependencies/licenses: no new third-party source/packages or fixture bytes.
  The pinned Blood compiler is a host build/test tool only; no third-party code
  or license changes are introduced here.
