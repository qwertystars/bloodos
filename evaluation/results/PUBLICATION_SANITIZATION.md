# Publication sanitization and freeze record

All evidence under `evaluation/results/` (old and new) was sanitized in place
before publication so public artifacts contain no hostnames, usernames/home
paths, raw scope/cgroup identifiers, numeric UIDs, boot IDs, or git working-tree
path listings.

## Original preservation

- The complete pre-sanitization `evaluation/results/` tree was archived privately
  **outside Git** under the approved host cache and is not included in the
  repository.
- Original archive (tar.gz) SHA-256:
  `31362c0b62938018361afb490f89c64b0aaeb00b9096799018b6f465f5f23551`
  (346,964 bytes).
- Original evidence is preserved privately for audit; public evidence contains
  only sanitized content and hash-change records (no raw identifier values).

## Transformations applied

- Host/user metadata replaced with stable placeholders: `<host>`, `<user>`,
  `<home>`, `<repo>`, `<approved-scratch>`, `<approved-temp>`,
  `<toolchain-cache>`, `<redacted-uid>`, `<uid>`, `<caller-scope>`,
  `<caller-cgroup-scope>`, `<cgroup-dir>`, `<cgroup-prefix>`, `<scope-unit>`,
  `bloodos-heavy-<uid>.scope`.
- Structured metadata minimized: JSON `hostname` normalized, `boot_id` cleared,
  numeric `uid`/`euid` redacted, git `status_short` path listing cleared.
- Text/JSON/JSONL/Markdown/raw log content redacted and all derived file-hash
  links rewritten to a fixed point (raw captures → results JSONL → summary/report
  → evidence artifact lists/reports).
- Binary artifacts (ELF/IMG) were not modified; their pinned hashes are
  unchanged and remain the integrity anchors for historical legacy-v1 and v2
  built artifacts.

## Change accounting

- Files scanned: **557** total; text files scanned **545**; binary files untouched
  **12**; files changed **208**.
- Every changed file's original and final SHA-256 and transformation categories
  are recorded in [`PUBLICATION_SANITIZATION.json`](PUBLICATION_SANITIZATION.json)
  (no raw identifiers are recorded).
- Transformations hit categories: `approved_scratch_path`,
  `approved_temp_path`, `boot_id`, `cgroup_scope_identifier`,
  `git_status_paths`, `hostname`, `raw_scope_identifier`, `repo_path`,
  `toolchain_cache_path`, `uid_field`, `username`.
- A static verification pass confirmed: zero raw identifiers across all
  `evaluation/`, all JSON/JSONL parse, **662** path/hash links verify, plan
  canonical hashes match, and legacy evidence statuses/artifact hashes remain
  intact.

## Future evidence minimization

- `evaluation/bloodos_eval/publicize.py` implements the same sanitizer and
  fixed-point hash-link updater for future generated evidence.
- Integrated into campaign summary/report/raw output, QEMU boot evidence,
  blood-payload artifact-only/v2 evidence writers, comparison output, human
  ingest result, and host fingerprint generation (which now emits placeholder
  host/user/boot/status fields).
- Public evidence should still avoid adding new raw host/user/cgroup/scope
  identifiers; transformation manifests must record categories/placeholders and
  hashes only.

## Freeze

- [`FROZEN_MANIFEST.json`](FROZEN_MANIFEST.json) lists every published evidence
  file under `evaluation/results/` (excluding the manifest and its checksum file)
  with final SHA-256 and byte size plus an aggregate SHA-256.
- [`FROZEN_MANIFEST.sha256`](FROZEN_MANIFEST.sha256) pins the frozen manifest's
  own SHA-256.
- No further edits to `evaluation/results/` are made after freeze.
