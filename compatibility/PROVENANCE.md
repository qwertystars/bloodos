# Provenance, license attribution, host tooling, and cleanup

This lane (`compatibility/`) builds only from the authenticated primary inputs and
pinned metadata owned by `inventory/`. The authoritative machine-readable source and
artifact locks are:

- [`debs.lock.json`](debs.lock.json): every selected `.deb` URL, path, SHA-256, byte
  size, exact `inventory_id`, canonical `inventory_record_sha256`, source reference,
  all origins and selected origin. `#/inputs` records the pinned SHA-256 of
  `inventory/sources.lock.json`, `inventory/dist/inventory.jsonl.gz` and
  `selection.json`.
- [`dist/build.lock.json`](dist/build.lock.json): `#/inputs` records the current
  input hashes; `#/outputs` records SHA-256, bytes and record counts for every
  deterministic output, including every stored license text; `#/host_parser` records
  the Python stdlib parser identity and `package_code_executed: false`.
- `selection.json`: exact pinned package scope and categories.

The Ubuntu release/snapshot identity is inherited from
`inventory/dist/build.lock.json#/target`: Ubuntu 26.04.1 LTS (Resolute Raccoon),
codename `resolute`, amd64, snapshot `2026-12-26T07:15:00Z`
(`20261226T071500Z`). Upstream Ubuntu archive metadata and keyring provenance is
documented in [`../inventory/PROVENANCE.md`](../inventory/PROVENANCE.md).

## Authentication and exact record ties

- Ubuntu signatures and signed package-index checksums are verified by the inventory
  lane's `gpgv`/`InRelease`/`Release` chain (see `../inventory/PROVENANCE.md`).
- `fetch_debs.py` verifies that the current inventory `sources.lock.json` matches the
  inventory `build.lock.json` identity and that `inventory/dist/inventory.jsonl.gz`
  matches the hash/size in `inventory/dist/build.lock.json`.
- `debs.lock.json#/packages` pins each selected record's canonical full-record hash
  (`inventory_record_sha256`) and the `.deb` SHA-256/byte size from that record and
  its matching archive origin. Both `fetch_debs.py` and `build_interfaces.py`
  re-check these ties; `build_interfaces.py` does not fetch from the network.
- Tested fault injections: tampered `.deb` bytes/size, tampered lock record hash, and
  tampered inventory lock/index are rejected (`tests/test_interfaces.py`).
- The compatibility lane does not itself re-run `gpgv` on `InRelease`; this is
  recorded as `C-GAP-AUTH-01` in `dist/coverage.json`. Run the inventory verification
  (`python3 inventory/scripts/fetch_primary.py` and inventory tests) before this
  lane when producing a release artifact.

## License attribution

| Material | License/attribution record |
|---|---|
| Selected Ubuntu `.deb` files (`primary/debs/`) | Ubuntu archive binaries; each package keeps its own upstream license and copyright. The deb integrity and origin are recorded in `debs.lock.json`; attribution texts are extracted from each payload. |
| Extracted copyright texts (`dist/licenses/*.copyright`, indexed by `dist/licenses.jsonl.gz`) | Verbatim `/usr/share/doc/*/copyright` bytes from selected packages, with SHA-256, byte size, upstream format (`dep5` or `freeform`), license expressions/hints, DEP-5 `Copyright:` fields, and freeform copyright-notice lines extracted by a static text heuristic. `packages.jsonl.gz` ties direct files and cross-package `/usr/share/doc` symlink resolution (`resolved_license_attribution`) to exact inventory IDs. |
| `dist/coverage.json` (`C-GAP-LICENSE-01`) | Records that DEP-5 expressions are upstream strings and freeform text is preserved with heuristic hints, not legally reviewed SPDX conclusions. |
| Common license templates | `/usr/share/common-licenses/*` shipped by the selected `base-files` payload are in `dist/files.jsonl.gz`; their texts remain in the hash-verified deb. |
| `compatibility/scripts/*`, `tests/*`, `criteria/*`, generated `dist/*` | No separate license is asserted; project license decision is pending (`G-LICENSE-02` in `../inventory/GAPS.md`). |
| Host `python3` 3.14.4 | Python license; preinstalled, not redistributed; pipeline uses standard library only (`urllib`, `hashlib`, `gzip`, `lzma` via tarfile, `tarfile`, `struct`, `xml.etree.ElementTree`, `json`, `unittest`). |
| Host binutils `readelf`/`nm` 2.46 | GPL-3+ upstream tools; preinstalled, not redistributed. Used only during development cross-checks of the custom ELF reader against scratch-extracted primary ELF payloads (flags, classification, and all dynamic-symbol fields); not invoked by `fetch_debs.py`, `build_interfaces.py`, or tests. |
| Host `ar`/`tar`/`xz`/`zstd`/`dpkg-deb` | Not used by the final compatibility pipeline; `.deb` ar/tar/zstd payloads are read in memory by Python stdlib. Preinstalled packages were not installed, upgraded, or removed. |

## No package code execution

- The `.deb` data/control tarballs are read in memory; maintainer scripts are never
  extracted to disk or executed, and `packages.jsonl.gz` records only control member
  names with `maintainer_scripts_not_executed: true`.
- `build_interfaces.py` and `debstatic.py` contain no `subprocess`, `os.system`,
  `os.exec*`, `pty`, `tarfile.extractall`, or `dpkg-deb` invocation; an AST/source
  test enforces this. Behavioral criteria are specifications only
  (`behavior_criteria.json#/executed` is `false`).

## Reproducibility

- Gzip streams use fixed `mtime=0` and fixed compression level; JSON keys are sorted,
  record streams are sorted by stable keys, and no wall-clock timestamp is embedded.
- `tests/test_interfaces.py` rebuilds the complete dataset into a temporary directory
  and asserts byte equality with every committed `dist/` output and `build.lock.json`.
- `summary.json` and `build.lock.json` record input hashes; the inventory build lock
  file itself is not pinned in `debs.lock.json` (only the signed-index-derived
  `inventory.jsonl.gz` and `sources.lock.json` are pinned), while every build checks
  the current inventory build lock against that index.

## Temporary host tooling and cleanup

- **No system changes**: no `apt`/`dpkg` install/remove/upgrade, no writes under
  `/etc`, `/usr`, or `/var`, no repository commits, no delegation.
- **Temporary scratch removed**: development outputs and scratch-extracted
  `readelf`/`nm` cross-check files under
  `/home/srijan/.cache/tmp/opencode/bloodos-compat-dev/` and
  `/home/srijan/.cache/tmp/opencode/bloodos-compat-fix/` are deleted after
  verification. No temporary files are kept in the repository.
- **No new host tools installed**: `fetch_debs.py` downloads only pinned Ubuntu
  `.deb` primary artifacts into `compatibility/primary/debs/`; no downloaded tool,
  virtual environment, or package was installed. Python bytecode caches
  (`__pycache__`) under `compatibility/` are removed and tests are run with
  `python3 -B`.
