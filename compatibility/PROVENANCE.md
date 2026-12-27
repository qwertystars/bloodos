# Provenance, license attribution, host tooling, and cleanup

**Python retirement note (2026-12-27):** the Python pipeline/tests formerly in
`compatibility/scripts/` and `compatibility/tests/` were removed from the tracked tree
(copies archived under `.bloodos/work/python-retired/trust-research/`). Preserved locks,
generated artifacts, JSON metadata, and evidence remain unchanged. No active command in
this lane invokes Python; this file records the historical pipeline and reduced current
coverage (no active rebuild/fetch/test commands).

This lane (`compatibility/`) built only from the authenticated primary inputs and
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

- Ubuntu signatures and signed package-index checksums were verified by the inventory
  lane's historical `gpgv`/`InRelease`/`Release` chain (see `../inventory/PROVENANCE.md`;
  inventory Python tooling is also retired).
- The retired `fetch_debs.py` verified that the then-current inventory `sources.lock.json`
  matched the inventory `build.lock.json` identity and that
  `inventory/dist/inventory.jsonl.gz` matched the hash/size in
  `inventory/dist/build.lock.json`.
- `debs.lock.json#/packages` pins each selected record's canonical full-record hash
  (`inventory_record_sha256`) and the `.deb` SHA-256/byte size from that record and
  its matching archive origin. Both retired `fetch_debs.py` and `build_interfaces.py`
  re-checked these ties; `build_interfaces.py` did not fetch from the network.
- Historical fault injections tested tampered `.deb` bytes/size, tampered lock record hash,
  and tampered inventory lock/index and were rejected by the now-retired
  `tests/test_interfaces.py`; no active test suite remains.
- The compatibility lane did not itself re-run `gpgv` on `InRelease`; this is
  recorded as `C-GAP-AUTH-01` in `dist/coverage.json`. The former workflow required
  running the inventory verification before this lane when producing a release artifact;
  that Python tooling is now retired, so no active in-repo verification command remains.

## License attribution

| Material | License/attribution record |
|---|---|
| Selected Ubuntu `.deb` files (`primary/debs/`) | Ubuntu archive binaries; each package keeps its own upstream license and copyright. The deb integrity and origin are recorded in `debs.lock.json`; attribution texts are extracted from each payload. |
| Extracted copyright texts (`dist/licenses/*.copyright`, indexed by `dist/licenses.jsonl.gz`) | Verbatim `/usr/share/doc/*/copyright` bytes from selected packages, with SHA-256, byte size, upstream format (`dep5` or `freeform`), license expressions/hints, DEP-5 `Copyright:` fields, and freeform copyright-notice lines extracted by a static text heuristic. `packages.jsonl.gz` ties direct files and cross-package `/usr/share/doc` symlink resolution (`resolved_license_attribution`) to exact inventory IDs. |
| `dist/coverage.json` (`C-GAP-LICENSE-01`) | Records that DEP-5 expressions are upstream strings and freeform text is preserved with heuristic hints, not legally reviewed SPDX conclusions. |
| Common license templates | `/usr/share/common-licenses/*` shipped by the selected `base-files` payload are in `dist/files.jsonl.gz`; their texts remain in the hash-verified deb. |
| `criteria/*`, generated `dist/*` (retired `compatibility/scripts/*` and `tests/*` archived outside tracked tree) | No separate license is asserted; project license decision is pending (`G-LICENSE-02` in `../inventory/GAPS.md`). |
| Host `python3` 3.14.4 | Python license; preinstalled, not redistributed; historically used by the now-retired compatibility pipeline with standard library only (`urllib`, `hashlib`, `gzip`, `lzma` via tarfile, `tarfile`, `struct`, `xml.etree.ElementTree`, `json`, `unittest`). No active command uses it. |
| Host binutils `readelf`/`nm` 2.46 | GPL-3+ upstream tools; preinstalled, not redistributed. Used only during historical development cross-checks of the custom ELF reader against scratch-extracted primary ELF payloads (flags, classification, and all dynamic-symbol fields); not invoked by the now-retired `fetch_debs.py`, `build_interfaces.py`, or tests. |
| Host `ar`/`tar`/`xz`/`zstd`/`dpkg-deb` | Not used by the historical final compatibility pipeline; `.deb` ar/tar/zstd payloads were read in memory by Python stdlib. Preinstalled packages were not installed, upgraded, or removed. |

## No package code execution

- The `.deb` data/control tarballs are read in memory; maintainer scripts are never
  extracted to disk or executed, and `packages.jsonl.gz` records only control member
  names with `maintainer_scripts_not_executed: true`.
- The retired `build_interfaces.py` and `debstatic.py` contained no `subprocess`,
  `os.system`, `os.exec*`, `pty`, `tarfile.extractall`, or `dpkg-deb` invocation; an
  AST/source test (also retired) enforced this. Behavioral criteria remain specifications
  only (`behavior_criteria.json#/executed` is `false`).

## Reproducibility (historical; test suite retired)

- Gzip streams used fixed `mtime=0` and fixed compression level; JSON keys are sorted,
  record streams are sorted by stable keys, and no wall-clock timestamp was embedded.
- Historically, `tests/test_interfaces.py` rebuilt the complete dataset into a temporary
  directory and asserted byte equality with every committed `dist/` output and
  `build.lock.json`. That test suite was retired on 2026-12-27; byte-determinism is
  recorded evidence, not an active in-repo check.
- `summary.json` and `build.lock.json` record input hashes; the inventory build lock
  file itself is not pinned in `debs.lock.json` (only the signed-index-derived
  `inventory.jsonl.gz` and `sources.lock.json` are pinned), while every historical build
  checked the then-current inventory build lock against that index.

## Temporary host tooling and cleanup

- **No system changes**: no `apt`/`dpkg` install/remove/upgrade, no writes under
  `/etc`, `/usr`, or `/var`, no repository commits, no delegation.
- **Temporary scratch removed**: development outputs and scratch-extracted
  `readelf`/`nm` cross-check files under
  `/home/srijan/.cache/tmp/opencode/bloodos-compat-dev/` and
  `/home/srijan/.cache/tmp/opencode/bloodos-compat-fix/` are deleted after
  verification. No temporary files are kept in the repository.
- **No new host tools installed**: the retired `fetch_debs.py` downloaded only pinned
  Ubuntu `.deb` primary artifacts into `compatibility/primary/debs/`; no downloaded tool,
  virtual environment, or package was installed. Python bytecode caches (`__pycache__`)
  under `compatibility/` were removed and historical tests were run with `python3 -B`.
  After the 2026-12-27 retirement, no active in-repo command invokes Python and the
  scripts/tests are archived outside the tracked tree.
