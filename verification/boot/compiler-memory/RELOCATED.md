# Raw private evidence relocation and historical links

Date: 2026-12-26. The untracked raw cold-provision work and the raw
diagnostic trees were moved out of the public working tree into ignored,
mode-0700 private storage under `.bloodos/private/compiler-memory-20261226/`.
They were moved by same-filesystem rename after per-file SHA-256 snapshots;
post-move snapshots matched exactly (`loss_verified=true`). No raw private
logs, host paths, usernames, PIDs, or cgroup/session identifiers were copied
into `verification/boot/compiler-memory/`.

## Path mapping

| Historical/public-tree or scratch path | Private destination (relative to checkout) |
|---|---|
| `verification/boot/COLD-PROVISION-DIAGNOSIS.md` | `.bloodos/private/compiler-memory-20261226/verification/boot/COLD-PROVISION-DIAGNOSIS.md` |
| `verification/boot/COLD-PROVISION-HARNESS.md` | `.bloodos/private/compiler-memory-20261226/verification/boot/COLD-PROVISION-HARNESS.md` |
| `verification/boot/COLD-PROVISION-RUN-1.md` | `.bloodos/private/compiler-memory-20261226/verification/boot/COLD-PROVISION-RUN-1.md` |
| `verification/boot/cold-provision-evidence/` (30 files) | `.bloodos/private/compiler-memory-20261226/verification/boot/cold-provision-evidence/` |
| `verification/boot/cold-provision-harness.sh` | `.bloodos/private/compiler-memory-20261226/verification/boot/cold-provision-harness.sh` |
| `verification/boot/cold-provision-logcap.py` | `.bloodos/private/compiler-memory-20261226/verification/boot/cold-provision-logcap.py` |
| `verification/boot/cold-provision-monitor.py` | `.bloodos/private/compiler-memory-20261226/verification/boot/cold-provision-monitor.py` |
| `.bloodos/work/compiler-memory/runs/attempt-001/` (10,701 files) | `.bloodos/private/compiler-memory-20261226/work/compiler-memory/runs/attempt-001/` |
| `.bloodos/work/compiler-memory/phase-runs/probe-001/` (13,774 files) | `.bloodos/private/compiler-memory-20261226/work/compiler-memory/phase-runs/probe-001/` |

Public-safe file counts, byte totals, and manifest SHA-256 values are in
[`provenance/raw-relocation.tsv`](provenance/raw-relocation.tsv); the private
directory contains `relocation.json`, per-file manifests under `manifests/`,
and the unchanged raw trees. Historical references in earlier scratch docs
(`verification/boot/COLD-PROVISION-*`, `verification/boot/cold-provision-*`,
`runs/attempt-001`, `phase-runs/probe-001`) are preserved by this table and by
the public sanitized evidence under `verification/boot/compiler-memory/`.
Tracked `verification/PRIVACY-REDACTIONS.md` and its pinned manifest still
record those old paths as excluded historical untracked work; they were not
rewritten.

## Guard markers preserved

The old scratch directories are left as minimal non-symlink markers:

- `.bloodos/work/compiler-memory/runs/attempt-001/MOVED-TO-PRIVATE.txt`
- `.bloodos/work/compiler-memory/phase-runs/probe-001/MOVED-TO-PRIVATE.txt`

These keep the single-use reduced/phased scripts fail-closed if invoked in
this checkout; no retry is possible.

## Derived public extracts

- `evidence/cold/` was generated historically by the retired Python
  `scripts/sanitize_cold_evidence.py` (removed 2026-12-27; copy archived under
  `.bloodos/work/python-retired/verification-misc/`) from the relocated raw
  cold evidence directories; only whitelisted time, numeric, state, cache,
  event, and status fields were emitted. Existing sanitized evidence is
  preserved; regeneration is currently unavailable (reduced coverage).
- `evidence/reduced/` and `evidence/phased/` are unchanged copies of the
  already-sanitized samples produced during those diagnostics, authenticated
  by `provenance/SHA256SUMS` and the relocation manifests.
