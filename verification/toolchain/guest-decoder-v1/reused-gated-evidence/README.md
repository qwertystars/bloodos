# Reused gated evidence (`attempt4`) — preserved separately

This directory preserves, byte-for-byte, the prior ignored-scratch gated evidence
from lane `team-decoder-runtime` (`evidence/attempt4/logs/` plus
`evidence/gate-attempt4.log`). It is **not** independent verification, was **not**
re-executed by this recheck, and is **not** a compiler/QEMU/boot claim for this
package.

`SHA256SUMS` pins every preserved file in this directory (`attempt4/logs/...`
and `gate-attempt4.log`). The original scratch lane's `preflight-final.txt` and
lane docs were not copied because the preflight log contains host/session
identifiers; only the sanitized gated logs are preserved.

What the preserved logs actually record:

- `attempt4/logs/RESULT`: `RUN_DECODER_RUNTIME_PASS label=attempt4`.
- `compiler-check.log`: `ok: check`.
- `compiler-test.log`: `ok listed=0 picked=13 executed=13 passed=13 failed=0
  skipped=0 refused=0`.
- `emitter-regressions.log`: `code_validation_regressions: 27/27`.
- `emitter-got-fixtures.log`: `fixture_manifest: 23/23`.
- `emitter-oracle-fixtures.log`: `fixture_manifest: 32/32`.
- `v3-image-match.txt`: `v3 image match: byte-identical`.

Limit: these logs do **not** contain a `blood test --list` receipt with
`listed=13 picked=13`; the stronger discovery/list check remains deferred. Only
`staged-sources.sha256` parity with the published overlay/support files is
checked by this recheck (`reused_evidence.exact_source_parity` in
`evidence/independent-verify.json`).
