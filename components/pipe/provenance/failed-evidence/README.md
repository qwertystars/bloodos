# Preserved failed evidence and provenance

These compact public-safe records preserve the failure history of the pipe
candidate without copying full historical trees, private logs, binaries,
bytecode, or host paths. The exact original snapshot manifests are under
`provenance/manifests/`.

- `runtime-heavy-run.log` — exact runtime heavy run log (sha256
  `8d53af5e0de0e2febeb18061ffdd909937d59a7e7ba1ece24087432d509b8984`);
  `blood check .` refused 14 definitions and stopped before lint/tests/build.
- `runtime-fix.patch` — exact isolated fix patch
  `028046e92b619548347adbd566e34fb58c1178e1deb974fcf180eaa9b1946f7d`.
- `runtime-HANDOFF.md` — exact failure classification handoff
  `62fd8b613343341579f9c8850fd4376794567da5d9bd5761747abe1d660796e9`.
- `compile-fix-heavy-run.log` — sanitized compile-fix heavy log: source sha256
  `89bfad6ef166d15593417fc535e04ff9e7dd8ede6fefbdb9676f02094d48857d`,
  sanitized only by replacing the host checkout prefix with `<checkout>`, copy
  sha256 `e45015926d3fe373e705b77153ac2913491fc12f6f3a0b47a0518a2ec884844b`.
  It shows check/lint/16 VM tests/standalone build passed then
  `standalone_run_exit=1` at demo root-Send assertion.
- `compile-fix-next-fix-demo.patch` — exact one-line creator-root close patch
  `998e658a496cdc350556cb3b25a7cc7a3ccac645aff5a4f19bcf7d09960cbd2c`.
- `compile-fix-next-fix-regression.txt` — exact model/static regression result
  `86b6edd746f1bdcfdaf950ba9d533aad11700502d779485438c8f103d387e123`.
- `failed-candidate-STATUS.md` — exact failed-candidate status
  `c16b96d7cd6283fb46ca9c9d315b52d233cc53077cd5fe891095c322d2a7dd8a`.
- `compile-fix-STATUS.md` — exact compile-fix status
  `0823aab75c4cec8b20f6019565063bca0a3d2b649a2c0be92b28449eb38c4a68`.

No host home/checkout paths, usernames, private keys, raw preflight scope
identifiers, binaries, or bytecode are present. Repository-relative historical
internal labels in these records and the preserved manifests are provenance
tokens only. Original warm-only host evidence is under `evidence/warm-only/`;
independently reproduced warm-only host evidence is under
`evidence/independent-repro/`; independent review pending.
