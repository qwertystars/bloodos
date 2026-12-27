# components/fdtable references and pinned metadata

This candidate derives fdtable semantics from primary POSIX/Linux documentation
and pinned kernel source, and uses the pinned Blood compiler/grammar and
published VFS/pipe standalone patterns as read-only references. No network
fetch or compiler run was used by this public publication lane.

## POSIX / Linux process descriptor semantics

- Local Linux man-pages 6.17 (`dup(2)`, `dup2(2)`, `dup3(2)`, `close(2)`,
  `fcntl(2)`, `F_DUPFD`, `F_DUPFD_CLOEXEC`, `F_GETFD`, `F_SETFD`, `open(2)`,
  `fork(2)`, `execve(2)`, `getrlimit(2)` `RLIMIT_NOFILE`) and pinned
  `torvalds/linux` commit `a79543c10b2022bbe6bc557a4c2f945f3b959e9e`
  (`fs/file.c`, `fs/fcntl.c`, `fs/open.c`, `fs/exec.c`) are mapped in
  [`PRIMARY-SOURCE.md`](PRIMARY-SOURCE.md), including adopted behavior and
  explicit non-adoptions/model extensions (`FdId`/`OfdId` generations,
  fail-closed revoked backing preflight, bounded tables).

## Published dependency/pattern anchors

- Published [`components/vfs/vfs.blood`](../vfs/vfs.blood) (pinned dependency
  SHA-256 `5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184`)
  supplies owner files, handle open/info/close/audit/generation and stale/
  revoked semantics. Published VFS demo fixed-array pattern (hash
  `63ff6e3b...`) and evidence standalone pass anchor the F19 fix.
- Published `components/pipe/demo.blood` typed fixed-array local pattern
  (`710a0652...`) is a second standalone-safe pattern anchor.

## Pinned public reference metadata (validate-only)

- `references/propagation_grammar.json` records three pinned Blood
  grammar/compiler excerpts and source hashes for explicit failing-call
  propagation. Internal research/toolchain snapshot path prefixes were removed
  in this public copy; original reference file SHA-256
  `101807b74db7489c1954409405d33d4f8a5b68c7c101014cc7321ade8bd99083`
  -> public SHA-256
  `953d2593c69669fbfeaa06e7e93cd842cdfbbdb73dcaab5f9b52556895a96b03`.
  The retired Python reference validator (archived in Git history) validated
  schema/excerpt/path metadata and live hashes where public files exist;
  `--write` failed closed. Python retirement completed on 2026-12-27 (no `.py`
  remains in the lane; removed frozen copies preserved under
  `.bloodos/work/python-retired/frozen/`); active `test.sh` shell checks pin the
  reference JSON hashes.
- `references/standalone_glue.json` records 11 pinned compiler/VFS/pipe
  anchors for direct-x64 type-glue rejection and fixed-array patterns. Internal
  snapshot prefixes were removed; original SHA-256
  `e1296a7a338d2ca2fd715db6c33cc01c1f254805cc33e04b3ff20b57c04beb8d` -> public
  SHA-256
  `8336a8256ffe8aacb837146af218bb7cf396909605a071903b9c4bfb6d7f72c7`.
  The retired Python standalone-reference validator (archived in Git history)
  validated metadata and live public anchor files where present; `--write`
  failed closed. Active `test.sh` shell checks pin the reference JSON hash.

## Historical and failed evidence

- `provenance/manifests/` — exact historical reviewed/runtime/F19/reproduced
  original snapshot manifests; `provenance/public-manifests/` — sanitized
  public snapshot manifests.
- `provenance/reviewed-lane/`, `provenance/reviewed-inputs/` — preserved
  reviewed lane and VFS input snapshots (historical repository-relative labels).
- `provenance/runtime/`, `provenance/pre-propagation/` — preserved F17 runtime
  failure report, heavy log, correction patch, isolated correction, and
  pre-propagation sources (the retired Python copy formerly under
  `provenance/pre-propagation/scripts/` is preserved under
  `.bloodos/work/python-retired/frozen/`; historical manifests retain its
  pre-retirement hash).
- `provenance/failed-tested/` — preserved F19 failed-tested candidate identity
  and failure evidence (public-sanitized preflight/heavy-result copies noted in
  `provenance/failed-evidence/README.md`).
- `evidence/warm-only/` — sanitized original warm-only host run;
  `evidence/independent-repro/` — sanitized independently reproduced warm-only
  host run, exact 16 identities, normalized comparison, preservation records,
  and sanitization hashes; independent review pending.
