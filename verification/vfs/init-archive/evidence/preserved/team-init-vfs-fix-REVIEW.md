# team-init-vfs-fix independent review

Scope: frozen `.bloodos/work/team-init-vfs/` only (read-only), including its
embedded `REVIEW.md`; `.bloodos/work/team-init-vfs-review/` was absent and is
recorded `ABSENT` in `evidence/inputs-before.sha256`. Pinned read-only inputs
were the corrected parser (`sha256 1ce749c8...`) and published
`components/vfs/vfs.blood` (`sha256 5705fffd...`); both are unchanged and
byte-identical in `stage/package/`.

## Derived invariants from parser and VFS APIs

- **Canonical record validation:** pinned `init_archive.parse` enforces valid
  policy, archive size (`<= MAX_ARCHIVE_BYTES`), headers/alignment, trailer
  presence and zero trailing bytes (`trailer_offset`/`end_offset` in
  `ArchiveIndex`), canonical relative paths/components, symlink-target
  confinement, directory zero-data, file size, supported kinds, unique paths,
  and prior-parent-directory ordering. `ArchiveEntry` copies path bytes
  privately but data/path offsets point into the borrowed archive slice; VFS
  `Path.from_bytes` enforces only length/NUL and `name_is_valid` rejects NUL/
  slash/`.`/`..` but not canonical archive traversal policy. Therefore any
  public `stage_records(archive, index, ...)` boundary must revalidate current
  slice bounds, archive extent/trailing bytes, canonical path and symlink
  target confinement, and directory/file size rules before VFS ownership.
- **Stable input ownership:** published `vfs.Vfs` copies accepted `Name` and
  `Path` target bytes into fixed tables and requires live owned handles for all
  operations; `StagedVfs` retains no archive slice. The parser borrows input
  read-only and owns only path copies. The adapter/model must consume the exact
  validated slice bytes (copied local target snapshot before VFS creation) and
  never stage a stale parse-time copy or re-read an unvalidated slice.
- **Failure ordering:** `stage_archive` must parse first so exact earliest
  `ArchiveError` (including duplicate, parent order, unsupported, hard link,
  symlink policy, `PathTraversal`) wins over VFS owner/config/capacity.
  `stage_records` must return `InvalidRecord` for any inconsistent/aliased
  slice before `Vfs.new` (`InvalidPrincipal` then `InvalidConfig`), before
  node then handle capacity (`NodeLimit` before `HandleLimit`, matching
  `create_entry`), before ordered creation, transient handle close, and
  post-stage count/`audit().count == 0` verification. Any refusal returns no
  `StagedVfs`; destination is never passed in and stays unchanged; retry is
  fresh.

## Findings and causes

1. **Reported aliased symlink-target bypass (already corrected in frozen
   current, independently reproduced).** Inert `alias_symlink_traversal.newc`
   and `valid_symlink.newc` have identical length/layout; only the symlink
   target differs (`tool` vs `../x`). Parser returns earliest `PathTraversal`.
   The pre-review predicate checked only target length/offset/bounds and path
   match, so it accepted the alias (`legacy_predicate_accepts=true`), and
   `vfs.Path` accepts `../x` (`vfs_path_accepts=true`) because it rejects only
   length/NUL. Cause: borrowed-slice revalidation omitted canonical target
   confinement. Frozen current `confined_path_bytes` fix rejects `InvalidRecord`;
   fixed package retains it. See `evidence/reproduction.json`.
2. **Residual aliased archive-extent/trailer defect (fixed here).** Frozen
   current `records_match_archive` (both Blood and model) omitted
   `archive.len <= MAX_ARCHIVE_BYTES`, indexed `end_offset`/trailer extent, and
   trailing-zero-byte revalidation. In-memory mutations using the same valid
   `valid_small` index demonstrated frozen acceptance of oversized
   (`> MAX_ARCHIVE_BYTES`), truncated-before-indexed-trailer, and nonzero-
   trailing aliases. Cause: same incomplete canonical-slice revalidation at the
   archive wrapping layer. Fixed `records_match_archive` rejects all three as
   `InvalidRecord` before VFS work while still accepting parser-valid zero
   trailing padding within bounds.
3. **Model/input-ownership divergence (fixed here).** Frozen Python model
   staged `entry["data"]` captured at parse time, whereas Blood stages a
   symlink target read from the supplied archive slice. A mutated confined
   target (`tool` -> `evil`) showed frozen model accepted the alias but staged
   stale `tool`; Blood double-read the borrowed slice after validation. Cause:
   model ownership mismatch and validation/use gap. Fixed model stages target
   bytes from the current validated slice; fixed Blood copies and revalidates
   that exact local target snapshot before `create_symlink`. Original-slice
   retry keeps `tool`; mutation after staging cannot affect staged copies.

## Preserved gates and verification

No parser/VFS pin changed; no probe constructors, destination parameter,
heap/std/FFI/syscall, extraction, device access, compiler/build/QEMU/scope,
worktree, Git write, external scratch, or delegation was added or used.
Original frozen checks, the fixed lane's static/model/stage/unit checks, the
independent checker, and the inert reproduction all PASS; evidence is retained
under `evidence/`. Compiler/lint/VM/native demo checks remain deferred to the
authorized serial `heavy_job.py` gate (`HANDOFF.md`).
