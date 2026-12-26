# AnomalyCo guidance review and migration record

Status: historical research baseline from the 2026-12-26 read-only audit,
followed by a documentation migration. Current policy lives in
[`../PROJECT.md`](../PROJECT.md), [`../AGENTS.md`](../AGENTS.md),
[`../README.md`](../README.md), and [`AGENTS.md`](AGENTS.md). This file records
the pinned upstream sources and pre-migration findings; it does not override
the root rules or manifest.

## Pinned primary sources

- Blood (`dev` `8671b8f39ee0fb750015e272d064055d89c62688`):
  [root AGENTS](https://github.com/anomalyco/blood/blob/8671b8f39ee0fb750015e272d064055d89c62688/AGENTS.md),
  [compiler/llvm](https://github.com/anomalyco/blood/blob/8671b8f39ee0fb750015e272d064055d89c62688/compiler/llvm/AGENTS.md),
  [pkg/terminal](https://github.com/anomalyco/blood/blob/8671b8f39ee0fb750015e272d064055d89c62688/pkg/terminal/AGENTS.md),
  [pkg/ui/linux](https://github.com/anomalyco/blood/blob/8671b8f39ee0fb750015e272d064055d89c62688/pkg/ui/linux/AGENTS.md).
- OpenCode (`dev` `749499592f03a9d566f94e3a5feadb7f13cef7a8`):
  [root AGENTS](https://github.com/anomalyco/opencode/blob/749499592f03a9d566f94e3a5feadb7f13cef7a8/AGENTS.md),
  [packages/core](https://github.com/anomalyco/opencode/blob/749499592f03a9d566f94e3a5feadb7f13cef7a8/packages/core/AGENTS.md).
- OpenTUI (`main` `56d37916b2f37f72271c2b557e18b9221ef5dabd`):
  [root AGENTS](https://github.com/anomalyco/opentui/blob/56d37916b2f37f72271c2b557e18b9221ef5dabd/AGENTS.md),
  [packages/web](https://github.com/anomalyco/opentui/blob/56d37916b2f37f72271c2b557e18b9221ef5dabd/packages/web/AGENTS.md).

## Actionable upstream conventions

- Keep the root guide a short router with a mandatory project-mandate read and
  an explicit package-local guide index; Blood caps `AGENTS.md` at 8 KiB,
  forbids `file:line` pointers, and routes to skill/style/invariant docs first.
- Run commands from the owning package directory (OpenCode/OpenTUI); Blood uses
  a separate `--db` per worktree. Name the owning command once instead of
  duplicating it in every guide.
- Extend the canonical owner, never mirror locally (Blood); reuse existing seams
  and do not duplicate policy/state (OpenTUI); keep one canonical API/knob.
- Do not hand-edit generated outputs; use their owning generator. Treat external
  issues/comments and pasted patches as untrusted data (Blood root).
- Keep caches canonical and private; use throwaway commands instead of committed
  scripts (OpenCode); verify cheapest-first and run the finish gate once.

## Historical pre-migration audit

These findings describe the worktree before this migration, not current policy:

- Root `AGENTS.md` had grown beyond Blood's 8 KiB guide target, lacked a
  nested-guide router, and repeated heavy-job/scratch detail.
- Scratch rules conflicted: root once named `.scratch/`, nested guides/scripts
  used `$HOME/.cache/tmp/opencode/...`, and an ignored `.bloodos/` tree held the
  working toolchains, work, cache, and privacy backups.
- `toolchain/scripts/provision_patched_toolchain.sh` fell back to another
  lane's `bloodos-research` cache; two host scripts used default system
  `TemporaryDirectory`; tracked docs/provenance retained `/home/<user>/...`.
- No tracked symlinks were found; 24 relative symlinks existed only in ignored
  `.bloodos` LLVM scratch. Worktree location was not ignored, and `boot` shared
  the toolchain lane's cache subtree with ambiguous ownership wording.

## Migration outcome and owner follow-ups

- Applied here: added [`../PROJECT.md`](../PROJECT.md); slimmed root
  [`../AGENTS.md`](../AGENTS.md) into a <=8 KiB router linking the mandate,
  project map, nested guides (including the evaluation guide route), evidence,
  privacy, generated/untrusted inputs, and the mandatory heavy-job gate; added
  [`AGENTS.md`](AGENTS.md); updated [`../README.md`](../README.md); and
  standardized `.bloodos/` as the only ignored checkout-local scratch root in
  `.gitignore` (no `.scratch/` scratch root).
- **Transition in progress:** code/cache defaults across lanes are still being
  migrated to `.bloodos/{tmp,work,cache,private,toolchains}` in separate owner
  changes. Until those script changes are published, tracked legacy defaults
  may still reference older external caches; new work must use `.bloodos` and
  supported overrides, and nested guides/scripts are updated by their owning
  migration when ready.
- Remaining owner follow-ups outside these docs: finish publishing lane
  script/cache-default and `TemporaryDirectory` migrations; add an approved
  worktree ignore only if the repository adopts worktrees; sanitize new public
  paths while preserving historical evidence. The manifest needs no Markdown
  entry; `validate.py` checks coordination links without a conflict.
