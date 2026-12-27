# Handoff: components/vfs traversal and handle core (single-slot run passed)

## Dated correction (2026-12-27): Python static checker retired

The former `components/vfs/scripts/static_check.py` has been removed from the
public lane and preserved under
`.bloodos/work/python-retired/component-static/components/vfs/scripts/static_check.py`.
Active static source hygiene is now the Blood-native package under `scripts/`
(`package.blood`, `static_check.blood`), staged and built/run by `test.sh` with
the pinned compiler. The recorded `evidence/static-check.txt` command output is
historical frozen evidence from the retired Python checker and is unchanged;
the final heavy-gate test run referenced below predates this tooling-only
change and was not rerun here.

## Current state (this task)

- Implemented `components/vfs/vfs.blood`: pure Blood, no-heap bounded directory
  traversal and object-handle core with explicit mount identities/root
  boundaries, `Normal`/`Beneath`/`InRoot` confinement, `no_xdev`/`no_symlinks`/
  `no_magic_links`, bounded symlink/magic-link follow budget, final-link
  follow/no-follow and trailing-slash rules, generation-qualified stale
  handles, holder/rights attenuation, atomic preflight mutation, typed
  `VfsError`, and structural audit.
- Implemented `components/vfs/vfs_tests.blood` (10 host-process test blocks),
  `components/vfs/demo.blood` (standalone no-`std` demo), `package.blood`,
  `blood-lint.json`, `test.sh`, Blood-native static checker package under
  `scripts/`, `README.md`, `AGENTS.md`, `evidence/README.md`, and this handoff.
- Investigated Linux path-resolution/handle-authority primary sources
  (man-pages 6.20 `path_resolution(7)`, `openat2(2)`/`open_how(2type)`,
  `symlink(7)`, `open_by_handle_at(2)`, kernel pathname-lookup docs, plus
  Capsicum/EROS/object-capability summaries and `architecture/INTERFACES.md`
  §0); citations and adopted/non-adopted splits are in `README.md`.
- Ran the then-active lightweight static checker; command output is preserved
  in `components/vfs/evidence/static-check.txt` (see the dated correction above
  for its retirement and Blood-native replacement).
- In the explicitly authorized sole heavy slot: ran
  `python3 -B coordination/scripts/heavy_job.py preflight` (OK), then ran
  `python3 -B coordination/scripts/heavy_job.py run -- ./components/vfs/test.sh`.
  The first run passed tests but reported one lint advice (`unmarked_copy` on
  private `Trace`); fixed by deriving `Copy` on `Trace`, then reran serially
  through the gate. Final run: static checks pass, pinned Blood check pass,
  **0 lint findings**, 10/10 VM tests pass, standalone direct-x64 build and
  binary/host-run checks pass (`standalone_run_exit=0`, static/no dynamic/no
  writable LOAD/no foreign libc strings), and structural audit clean in all
  tests. Command output is preserved sanitized in
  `components/vfs/evidence/test-run.txt` (`<scratch>` for host scratch paths).
- Did not run QEMU, guest boot, persistence, or other lanes' suites. No Git
  writes, no delegation, and no files outside `components/vfs/` changed.

## Independent review handoff

Review the source/model against Linux primary behavior and these falsifiers
against the compiled run and evidence:

1. **Confinement split:** `ResolveMode.Beneath` must reject absolute input
   paths, absolute symlink targets, and `..` above the start handle
   (`RootEscape`), while still allowing `.` and paths that return to the start.
   `ResolveMode.InRoot` must anchor `/f`, `/`-rooted symlink targets, and `..`
   clamping at the start handle; `Normal` must let relative `..` escape and
   clamp `/..` at the global root. Verify tests fail if these modes are
   collapsed.
2. **Trailing slash/final link:** no-follow returns the final link object with
   `symlinks_followed == 0`; follow resolves to target kind and increments;
   `link_to_dir/` follows even under no-follow due to trailing slash;
   `link_to_file/` fails `NotDirectory`; `require_directory` forces directory
   resolution.
3. **Symlink budget:** budget N permits exactly N follows and fails the next
   with `SymlinkLoop`; loops fail; budget 0 or >40 fails `InvalidPolicy`; default
   constant is 40. Magic-link follows are conservatively charged; confirm this
   documented non-Linux-exact choice is acceptable for the future VFS contract.
4. **Magic links/flags:** `no_symlinks` and `no_magic_links` deny followed links
   with their typed variants; confined modes deny magic-link resolution; final
   no-follow still returns the link object; magic-link mount jumps obey
   `no_xdev` and crossing counts.
5. **Mount boundaries:** `mount_dir` gives the new root a distinct mount
   identity; descending into it and `..` out of it count crossings; `no_xdev`
   rejects both directions; BENEATH does not by itself block mount traversal;
   IN_ROOT clamps `..` at a mounted start root before mount exit; explicit
   mountpoint/root linkage is audited.
6. **Authority/staleness:** wrong holder, missing `search`/`manage`, empty
   rights, and escalation fail before table mutation; grant/open attenuate only;
   close marks revoked, `RevokedHandle` is observable, slot reuse increments
   generation, and old handles fail `StaleHandle`; forged handles fail stale;
   `from_parts` remains probe-only. Confirm no ambient path/numeric authority
   and no mutation on failures.
7. **Bounds/typed failures/audit:** Node/Handle/Mount limits fail atomically;
   invalid/duplicate names, empty symlink, long name/path, NUL path, invalid
   policy all return typed errors with unchanged counts; every test ends with
   `audit().count == 0`.
8. **Purity/dependency audit:** core/demo stay no-heap/no-`std`/no-FFI and
   demo is free of empty slice literals; `package.blood` keeps `caps: []` and
   `test.sh` keeps private `.bloodos` containment and a scratch-only `.git`
   boundary marker.

## Single-slot verification (completed; rerun only with a new slot)

From checkout root, only in an explicitly authorized single slot (mandatory
gate; do not run in parallel with other heavy work):

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- ./components/vfs/test.sh
# BLOODOS_VFS_STATIC_ONLY=1 inside the same gated command runs only the
# Blood-native static checker build/run phase.
```

`test.sh` performs, cheapest first and stops on first failure:

1. Blood-native static source audit (script package built/run with the pinned
   compiler);
2. private `.bloodos` staging of lane sources with scratch-only `.git` marker;
3. `blood --db <private> check .`;
4. `blood --db <private> lint .`;
5. `blood --db <private> test --engine vm .` (10 test blocks);
6. standalone direct-x64 `vfs.demo.main` build with stripped `PATH` (Clang
   absent), static-link/no-dynamic/no-writable-LOAD/no-foreign-libc-string
   checks, and host run expecting exit 0.

Actual latest result (sanitized command output in
`components/vfs/evidence/test-run.txt`): all six stages pass; 0 lint findings;
10/10 tests pass; `standalone_run_exit=0`; static binary with no dynamic
section, no writable LOAD, no foreign libc strings. Never hand-write a pass
log; any future failure must be fixed at the exact cause in this lane, not by
weakening tests.

## Coverage exercised by the compiled run

- normal traversal `.`/`..`, repeated slash, absolute/relative start, root
  clamp, trailing-slash directory forcing, empty/missing/non-directory paths;
- BENEATH vs Normal absolute/parent escape and `.`/return-to-start behavior;
- IN_ROOT anchored absolute path/absolute symlink/`..` clamping vs Normal root;
- final symlink follow/no-follow, link-object kind, trailing-slash follow and
  `NotDirectory`, `require_directory`;
- exact symlink-budget boundary, loops, invalid budgets 0/41;
- `no_symlinks`/`no_magic_links`/confined magic-link denial and final no-follow
  object exceptions;
- explicit mount crossing counts, mount-root `..` exit, `no_xdev` both
  directions, BENEATH mount behavior, IN_ROOT mounted-start clamp, magic-link
  mount jump;
- holder/wrong-holder checks, rights attenuation, grant escalation/empty
  rejection, open_path requested-rights attenuation, close/revoked/stale slot
  reuse and forged handles;
- count-preserving limit/typed-error preflights, name/path/NUL bounds, and
  clean structural audits.

## Owner gaps / follow-ups

- `coordination/` and root docs were not edited (other lane ownership). After
  a successful single-slot run, the coordination owner should decide whether to
  register a component-model entry/root cause/orchestration suite for
  `components/vfs/`; this lane makes no coordination claim.
- Future guest VFS owner must replace numeric principal IDs with authenticated
  authority, integrate kernel-protected handle storage/locking, add persistence,
  unlink/rmdir/rename/link, permissions/ownership, device/pipe/socket/procfs
  objects, race handling (`EAGAIN` on concurrent rename/mount), and actual
  syscall/ABI version negotiation. None are implemented here.
- No unbounded path/name growth, no caching, no performance/latency claim, no
  QEMU/guest or hardware evidence. `StaleObject` currently has no unlink path
  to exercise it beyond forged locators; stale handles are covered by
  close/reuse and forged IDs.
