# verification/vfs/ — independent review and tests for `components/vfs/`

**Status:** compiled and run in the authorized single heavy slot through the
mandatory gate. `blood check` passed, all 8 independent tests were listed and
passed `8/8` under `blood test --engine vm` (`failed=0`, `skipped=0`,
`refused=0`); see [`evidence/test-run.log`](evidence/test-run.log). No component
counterexamples were observed. These remain deterministic host Blood VM model
tests with bounded in-memory fixtures only — not kernel/syscall/guest evidence.

This lane independently reviews the bounded `components/vfs/` model against the
pinned Linux pathname-resolution and capability-contract sources cited in
[`components/vfs/README.md`](../../components/vfs/README.md) (man-pages 6.20
`path_resolution(7)`, `openat2(2)`/`open_how(2type)`, `symlink(7)`,
`open_by_handle_at(2)`, kernel pathname-lookup documentation, and
`architecture/INTERFACES.md` §0). Tests use only the published `vfs` API and
bounded in-memory fixtures; they perform **no host filesystem, procfs, syscall,
network, or external process probes**, and are deterministic host-process model
tests only, not kernel/VFS conformance or booted-OS evidence. Kernel VFS
integration and booted-guest enforcement are not yet implemented or verified here.

## Files

- [`tests/independent_tests.blood`](tests/independent_tests.blood) — namespace
  `vfs.verify`, 8 deterministic tests authored separately from
  `components/vfs/vfs_tests.blood`:
  1. **Root boundary:** `Normal` absolute start/global-root `..` clamp and
     relative escape; `InRoot` anchoring of absolute paths, absolute symlink
     targets, and `..` at shallow and deeper start handles; `Beneath` rejection
     of absolute input/targets and parent escape while keeping `.`, inward
     `..`, and return-to-start paths.
  2. **Symlink budgets:** exact default Linux-derived `MAXSYMLINKS` 40-follow
     boundary (40 succeeds; the next fails `SymlinkLoop`), custom budget 39
     boundary, self-loop failure, invalid budgets 0/41, and conservative shared
     budget charging for a magic-link step followed by a symlink step.
  3. **Nested mounts:** three mount identities (`root`, `m1`, `m2`), two-level
     descent crossing count, re-entry crossing count, `..` exits across both
     nested boundaries, local same-mount traversal, magic-link cross-mount jump,
     `no_xdev` denial in both directions and on magic jumps, `Beneath` explicit
     mount traversal vs start escape, and `InRoot` clamping at a mounted start
     handle before mount exit.
  4. **Trailing separators:** single/multiple trailing slashes on directories,
     repeated-slash and `.`/`..` combinations, directory forcing on files
     (`NotDirectory`), symlink/magic-link final no-follow object returns,
     trailing-slash forcing of final links, directory-only targets with slash,
     `require_directory`, and missing trailing-slash targets.
  5. **Handle reuse:** wrong-holder denial without mutation, closed-generation
     `RevokedHandle`, slot reuse incrementing generations across different
     holders and making old IDs `StaleHandle`, attenuation/empty/escalation
     checks, right-missing denials, reuse via `grant`/`open_path`, and forged,
     out-of-range, zero, and never-live handle IDs failing closed.
  6. **Denial atomicity:** handle-limit, node-limit, and mount-limit preflights
     leave counts/tables/audit unchanged and do not expose partial entries;
     wrong-holder, right-missing, empty/escalated-rights, invalid-name,
     duplicate, invalid-symlink, and escape denials preserve namespace and
     existing handles.
  7. **Typed errors:** invalid principal/config bounds (zero/over-max table
     caps and inclusive max config), empty/NUL/overlong paths, invalid and
     overlong names, empty/NUL/overlong symlink targets, duplicate names,
     missing/non-directory/dangling/looping/denied links, magic-link denial in
     confined modes and under `no_magic_links`, invalid rights, escalation,
     right-missing, and wrong-holder variants.
  8. **Policy flags:** `no_symlinks`, `no_magic_links`, `Beneath`/`InRoot`
     magic-link denial, final no-follow link-object returns, and permitted
     `Beneath` relative symlink resolution; every test ends with
     `audit().count == 0u64`.
- [`scripts/check_suite.py`](scripts/check_suite.py) — read-only lightweight
  static audit of the independent suite and harness (balanced delimiters,
  required semantic/typed markers, every test ending with a clean audit
  assertion, no heap/std/FFI/syscall or host-probe tokens, `.bloodos` scratch
  containment markers, and no-pass-claim documentation). It does not compile or
  run Blood.
- [`test.sh`](test.sh) — gated harness. It validates checkout-contained
  `.bloodos/{tmp,cache}` scratch/compiler overrides, runs both static checks,
  hashes the component and independent inputs, stages only the component core,
  package/demo/lint metadata, and independent tests in a private scratch
  workspace with a scratch-only `.git` marker, then runs pinned Blood `check`,
  `test --list`, and `test --engine vm`. Scratch and private cache are removed
  on exit; real Git metadata, component files, evidence, and shared toolchain
  cache are untouched.
- [`evidence/README.md`](evidence/README.md) — evidence policy and recorded-run
  command; runtime evidence is captured in `evidence/test-run.log`.

## Independent static review findings

Static inspection of `components/vfs/vfs.blood` found **no confirmed behavioral
defect** in the requested areas under the documented model contract:

- Path walking is iterative and bounded; `Normal`, `Beneath`, and `InRoot` keep
  distinct anchoring/clamping rules; absolute targets reset to the selected root
  and `Beneath` rejects them; `..` checks use the original start node boundary.
- Symlink and magic-link follows are charged before path replacement against a
  1..=40 budget; final-link follow/no-follow and trailing-slash forcing are
  separated; magic links are denied in confined modes/under flag.
- Mount identity is per-mount-root; descent/`..` crossing counts compare node
  mounts, `no_xdev` rejects crossings, `InRoot` clamps before exit, and magic
  jumps compare current/target mounts; nested mounts link/audit correctly.
- Handle validation checks presence/bounds, generation, state, then holder;
  close revokes/decrements; reuse increments generation; authority checks run
  before table assignment for creation, mounting, grants, and opening.
- Failure paths in `create_entry`, `mount_dir`, `grant`, and `open_path`
  complete all validation, slot lookup, and generation checks before first
  mutation; typed `VfsError` variants are distinct and deterministic.

Review observations/limitations (not asserted as pass/fail defects):

- `StaleObject` and `GenerationExhausted` have no reachable public-API path in
  this model today (no unlink/delete and generation wrap requires 2^64 slot
  reuses); tests therefore cover stale/revoked handles and forged IDs instead of
  claiming those variants are reachable.
- A magic link whose direct object target is itself a `Symlink` or `MagicLink`
  returns that target link object rather than chaining another follow/budget
  charge. `components/vfs/README.md` describes magic links as direct
  object-pointer nodes but does not specify nested-link chaining; a future VFS
  owner should clarify or constrain this case.
- A final magic link with `follow_final_symlink=false` returns the magic-link
  object before checking `no_magic_links`; this matches the model's documented
  final-object exception shape but is not claimed as exact Linux
  `RESOLVE_NO_MAGICLINKS`/procfs semantics. The independent suite avoids
  asserting the combined flag/no-follow corner.
- `create_magic_link` requires the actor to hold a live target handle (holder
  check) but does not require specific target-handle rights; resolving the
  created link likewise checks the directory/start-handle rights rather than
  target rights. This is consistent with the documented held-handle model but
  is a capability-design point for the future VFS owner.
- From the component's own scope: no DAC/ACL, persistence, unlink/rename,
  concurrency/locking, mount namespaces, real procfs magic links, syscall ABI,
  kernel enforcement, boot, or Ubuntu conformance is modeled or claimed. The
  tests here are host-process model tests only.

## Running (only when the single heavy slot is authorized)

From the checkout root:

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- ./verification/vfs/test.sh \
  > verification/vfs/evidence/test-run.log 2>&1
```

The recorded run executed the heavy-gate preflight and then
`python3 -B coordination/scripts/heavy_job.py run -- ./verification/vfs/test.sh`,
producing [`evidence/test-run.log`](evidence/test-run.log) with host scratch
paths sanitized to `<checkout>`/`<private-work>`/`<private-cache>`. No
component or harness files were changed to make the suite pass. Lightweight
static checks (also embedded in the log):

```sh
python3 -B verification/vfs/scripts/check_suite.py
python3 -B components/vfs/scripts/static_check.py
```
