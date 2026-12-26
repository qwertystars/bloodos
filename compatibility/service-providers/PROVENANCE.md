# Provenance, licensing, tooling, and cleanup — service-providers lane

This lane owns only `compatibility/service-providers/`; it reads preserved
`inventory/` and `compatibility/` baseline artifacts read-only. Authoritative hashes
and exact record ties are in:

- [`debs.lock.json`](debs.lock.json): `#/inputs` pins the inventory sources lock,
  inventory binary index hash/size and `selection.json`; `#/packages` pins every
  additional provider `.deb` URL, path, SHA-256, byte size, exact `inventory_id`,
  canonical `inventory_record_sha256`, source, all origins and selected origin.
- [`dist/build.lock.json`](dist/build.lock.json): `#/inputs` pins inventory,
  selection, targets, provider lock, and preserved baseline build lock/debs lock/
  selection/files/services/summary hashes; `#/outputs` records SHA-256/bytes/record
  counts for every generated artifact (including stored license texts);
  `#/package_code_executed` is `false`.
- [`selection.json`](selection.json), [`targets.json`](targets.json): authored pinned
  provider package IDs and target path specifications.

The target release/snapshot identity is inherited from
`inventory/dist/build.lock.json#/target` (Ubuntu 26.04.1 LTS, 26.04, resolute, amd64,
snapshot `2026-12-26T07:15:00Z` / `20261226T071500Z`). Inventory re-verification and
the residual trust-anchor caveat remain owned by the inventory lane
(`inventory/PROVENANCE.md`).

## Authentication chain and preservation

1. Inventory source lock and index hashes are verified against the inventory build
   lock before reading selected/provider/baseline records.
2. Every additional provider `.deb` is fetched only from the pinned snapshot URL and
   verified against the exact inventory record SHA-256/byte size and matching archive
   origin; build re-verifies record canonical hashes and deb hashes.
3. Preserved baseline artifacts are verified against baseline
   `compatibility/dist/build.lock.json` and `compatibility/debs.lock.json`, and their
   hashes are pinned in this lane's build lock. Tests also verify baseline hashes are
   identical before and after a scratch rebuild.
4. Tampered provider deb/lock and tampered inventory index tests reject mismatches.

## License attribution

| Material | Attribution record |
|---|---|
| Additional provider `.deb`s (`primary/debs/`) | Ubuntu archive binaries pinned to inventory records; each package retains its own upstream license. |
| Provider copyright texts (`dist/licenses/*.copyright`, indexed by `dist/licenses.jsonl.gz`) | Verbatim `/usr/share/doc/*/copyright` payload bytes with SHA-256/bytes, upstream format (`dep5`/`freeform`), expressions, copyright lines and heuristic hints. `providers.jsonl.gz` records direct files and resolved doc-symlink attribution; `kmod` resolves `/usr/share/doc/kmod` to `libkmod2`'s copyright. All selected provider packages have direct or resolved attribution. |
| Common-license references | References found in stored texts are checked against preserved baseline `base-files` common-license paths; summary records any unresolved references. |
| `compatibility/service-providers/scripts/*`, `tests/*`, generated `dist/*` | No separate project license is asserted; project license decision remains pending (`G-LICENSE-02` in `inventory/GAPS.md`). |
| Host `python3` 3.14.4 | Python license; preinstalled, not redistributed; final pipeline uses stdlib only (`urllib`, `hashlib`, `gzip`, `tarfile`, `json`, `re`, `unittest`). |
| Preinstalled host `dpkg-query` | Used once read-only during development to inspect local `/etc/modules` ownership (no owner found); not used by the pipeline or tests, not redistributed, no host packages/files changed. |

## No package code execution and reproducibility

- Provider debs, copied files, and stored license texts are read generated in memory
  with a self-contained static `ar`/tar reader; maintainer scripts are never
  extracted or executed (`maintainer_scripts_not_executed: true`).
- `fetch_providers.py`/`build_providers.py` contain no `subprocess`, `os.system`,
  `os.exec*`, `pty`, `tarfile.extractall`, or `dpkg-deb`/`dpkg-query` invocation; tests
  enforce this by AST/source scan.
- Deterministic outputs: gzip `mtime=0`, sorted keys/records, no wall-clock
  timestamps. Tests rebuild into a private scratch directory and assert byte equality
  of every output and `build.lock.json`.

## Temporary tooling and cleanup

- **No system changes, commits, installations, or delegation**: no package
  installs/upgrades/removals, no writes under `/etc`, `/usr`, or `/var`, no repository
  commits.
- **No new host tools installed**: only pinned provider `.deb` artifacts were
  downloaded into this lane's `primary/debs/`; tests run with `python3 -B`.
- **Temporary scratch removed**: test scratch directories under
  `~/.cache/tmp/opencode/bloodos-providers-*` are removed automatically on exit;
  `__pycache__`/`.pyc`/`.part` files under `compatibility/service-providers/` are
  removed after verification and none are retained in the lane.
