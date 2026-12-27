# team-init-vfs independent review (2026-12-27)

Scope: frozen lane `.bloodos/work/team-init-vfs/` only. Read-only inputs were
the corrected parser `init_archive.blood` (`sha256 1ce749c8...`) and published
`components/vfs/vfs.blood` (`sha256 5705fffd...`); both are unchanged and
byte-identical in `stage/package/`. Pre-review lane hashes are in
`evidence/frozen-baseline.sha256`; the original lightweight log is preserved
at `evidence/lightweight.frozen-baseline.txt`.

## Derived invariants

- **Destination isolation:** `stage_archive`/`stage_records` accept no
  destination VFS. They construct a fresh local `Vfs` via published
  `Vfs.new(owner, config)`; any refusal returns no `StagedVfs`, so local state
  is discarded and the caller's destination bytes/counts/audit are untouched
  until an explicit external publication. Retry starts from a fresh `Vfs.new`.
- **Handle ownership:** every create call and every `close_handle` uses the
  single `owner` principal; the fresh root handle from `Vfs.new` is held by
  that owner and is never closed. Transient entry handles are all closed after
  strict archive-order staging, leaving `handles == 1`, `nodes == 1 + entries`,
  `mounts == 1`, and `audit().count == 0`. Closed handles are revoked;
  wrong-holder, wrong-generation, out-of-range, and stale probes fail in the
  published VFS (`WrongHolder`, `RevokedHandle`, `StaleHandle`,
  `InvalidPrincipal`).
- **Ordered construction / capacity:** parser-validated records create
  directories/files/symlinks in archive order; each child resolves its earlier
  parent directory entry's handle (or root) and checks that the parent kind is
  Directory. Required budget is exactly `1 + entries` nodes and `1 + entries`
  handles (root plus one transient handle per entry); `NodeLimit` preflight
  precedes `HandleLimit`, matching published `create_entry`. No implicit
  parents, growth, truncation, mounts, contents, or handle reuse are added.
- **Earliest failure and classification:** `stage_archive` parses first, so
  every parser refusal (`StageError.Archive(exact ArchiveError)`, including
  `DuplicatePath`, `MissingParentDirectory`, `ParentNotDirectory`,
  `UnsupportedType`, `HardLinkUnsupported`, `SymlinksDisabled`, and
  `PathTraversal`) precedes VFS owner/config/capacity. `stage_records` checks
  record/archive consistency (`StageError.InvalidRecord`) before
  `Vfs.new`; owner/config failures (`InvalidPrincipal`/`InvalidConfig`) and
  capacity failures (`NodeLimit` before `HandleLimit`) follow; post-stage
  structure/audit mismatches map to `AuditFailed`.

## Findings and isolated corrections

1. **Aliased symlink target bypassed parser confinement (fixed).** Frozen
   `records_match_archive` verified only symlink target length/offset and that
   index paths matched supplied archive bytes. A direct `stage_records` caller
   could pass the same validated `ArchiveIndex` with an aliased/mutated archive
   slice whose symlink target bytes were `../x` (accepted by `vfs.Path` but
   rejected by the parser) or contained NUL/control bytes. `stage_archive`
   remained safe because it re-parses, but the public `stage_records` boundary
   weakened the parser's canonical-confinement invariant. Added
   `confined_path_bytes`/`confined_component` in `source/init_vfs.blood` and
   re-validation of paths, symlink targets, directory zero-data, and file-size
   bounds in `records_match_archive`; mismatches fail
   `StageError.InvalidRecord` before VFS owner/config/capacity work. Parser
   earliest failure is preserved for `stage_archive`. Mirrored in
   `scripts/reference.py`. Added generated `alias_symlink_traversal` fixture
   (parser `PathTraversal`; alias `stage_records` -> `InvalidRecord`) and
   native/Python regressions.
2. **Model lacked stale-handle and partial-failure coverage (added).** Extended
   `scripts/reference.py` with published handle lookup/close semantics
   (`InvalidPrincipal`, `StaleHandle`, `RevokedHandle`, `WrongHolder`), root
   liveness/ownership checks, and optional synthetic mid-construction fault
   injection. Added Python regressions for partial construction failure
   (fault at entry 2; reordered synthetic index; parent-kind mismatch after
   local creations), exact 32-entry/max-node/max-handle capacity boundaries and
   minimal empty-import config, stale/revoked handles, and aliasing. Added
   native Blood regression for staged root ownership and released transient
   handle probes.
3. **Coverage otherwise verified unchanged.** Existing duplicate,
   parent-order, unsupported, symlink-policy, capacity, unchanged-destination,
   retry, and audit assertions were re-run. No fixture/parser/VFS safeguard was
   weakened; no destination parameter, probe constructor, heap/std/FFI, host
   extraction, device access, compiler/build/QEMU/scope, worktree, Git write,
   external scratch, or delegation was added or used.

## Lightweight checks rerun

From checkout root, all within the lane (after `stage.py --replace` to refresh
the isolated stage with corrected own sources):

```sh
python3 -B .bloodos/work/team-init-vfs/scripts/gen_fixtures.py --check
python3 -B .bloodos/work/team-init-vfs/scripts/stage.py --check
python3 -B .bloodos/work/team-init-vfs/scripts/static_check.py
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover \
  -s .bloodos/work/team-init-vfs/tests -v
bash .bloodos/work/team-init-vfs/scripts/check.sh \
  > .bloodos/work/team-init-vfs/evidence/lightweight.txt
```

Current command output is in `evidence/lightweight.txt`. These are
host-process/model/static results only, not Blood compiler execution,
extraction, booted-OS, kernel loader, DAC, persistence, or compatibility
evidence. Gated compiler/lint/VM/native demo checks remain deferred to an
authorized serial `heavy_job.py` slot.
