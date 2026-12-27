# Isolated publication candidate evidence — attempt 4

This directory is the sanitized, binary-free evidence payload for the isolated
publication candidate (pending owner promotion), not a tracked checkout change.
It carries the actual attempt-4 own self-run gated evidence (`check_evidence=PASS`,
QEMU 10.2.1 all four 64M/64M/96M/128M runs raw `exit:161` -> guest status 80,
strict emitter raw scan, W^X, disassembly and inspection all PASS) plus the
integrated independent rerun from the preserved audit bundle (32 byte-identical
runtime files, sanitized provenance under `independent-rerun/`). Own self-run
emulator/model evidence only; independent review and tracked publication remain
pending. No booted-OS, kernel/VFS enforcement, persistence, security, hardware,
performance, or release claim is made.

## Evidence and immutable binding

- `run/evidence/results.json` (`f171ae25…`), `lightweight.txt`, all 25 logs,
  `run/artifacts/disassembly.json` (`8b878a8e…`), and
  `run/artifacts/inspection-before-qemu.json` (`f8663e14…`).
- `ATTEMPT4-REPORT.md` (two relative tokens sanitized: `xdg-cache/home` ->
  `xdg-cache/HOME` and the private early-check lane token -> `<review-check-lane>`),
  `attempt4-gated-run.log`, `attempt4-rc.txt`, `fast-preflight.log`,
  `oracle-verify.log`.
- `guest-image-geometry.json` (path-independent sanitized ELF32/geometry
  attestation; no binary bytes), `independent-rerun/` sanitized provenance,
  `TESTED-OVERLAY-SNAPSHOT.sha256`/`TESTED-SNAPSHOT.json` tested-vs-publication
  boundary, `PROVENANCE.json`, `PUBLICATION-ANCHORS.json`, and `MANIFEST.sha256`.
- `verify_public_evidence.py` pins the publication anchors digest, attestation,
  inspection/results/disassembly, overlay manifest/PROVENANCE and rerun manifest
  hashes in code, validates every public file against the anchored manifest,
  reuses unchanged overlay geometry/check_evidence validation (including full
  inspection recomputation checks), and separates observed
  `qemu_kernel_filename_len=93` from relocated-path geometry verification.
  External verification must independently hash the publication anchors/candidate
  manifest; a self-contained verifier can be rewritten with its own bundle.

## Excluded / sanitized

Binaries (`boot-emit`, guest image, guest payload) and private pre-run scratch
(`heavy-preflight.log`, `oracle-verify.json`, `verify_snapshot_oracle.py`,
wrong-path `preserved-before.log`, pre-run preservation log) are excluded and
hash-recorded in `PROVENANCE.json`. Overlay publication docs are updated in the
publication profile; all runtime-tested source/scripts/fixtures/staging/prior
evidence remain byte-identical to tested snapshot `90de2ea4…` as recorded in
`TESTED-SNAPSHOT.json`. Overlay live checkers are not modified or loosened.

## Historical attempt-3 preservation correction

The independent audit report's historical caveat applies to the live run path
overwritten by attempt 4. The full preserved attempt-3 failure copy still exists
and matches all 30 entries of its hash manifest; attempt-3 bytes are retained,
not lost.

Run:

```sh
python3 -B evidence/attempt4/verify_public_evidence.py
```
