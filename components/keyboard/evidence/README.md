# components/keyboard evidence

- [`test-run.txt`](test-run.txt) (SHA-256 `1c8c6338ca52594badf5bf351053763d7f1be01ed08af3e1bc45383863b25f1d`) — sanitized command-produced output assembled
  verbatim from the warm-only gated run1 logs of the independent
  `team-keyboard-repro` lane (which match the `team-keyboard-runtime` run6
  results after normalizing lane-local scratch paths). It records pinned Blood
  version, `check`, `lint`, exact 21 native test-list identities, 21/21 VM test
  summary, standalone static ELF64 build/binary checks/run, demo binary SHA-256,
  package source SHA-256s, and `status=PASS`. Lane/scratch paths are normalized
  to `<lane-scratch>`; no host paths, usernames, or private paths are included.
- [`../PROVENANCE.md`](../PROVENANCE.md) — exact five published file hashes,
  corrections, verification chain, preserved failure classifications, disputed
  pre-correction snapshot exclusion, and non-claims.

Scope labels: warm-only host-process Blood VM tests and standalone direct-x64
demo run; no QEMU, booted-OS, i8042 driver, console adapter, interrupt/LED,
hardware, performance, security, cold-build, or release evidence. Never
hand-edit these results; rerun through the authorized heavy gate in a new slot
if the verified source changes.
