# Single corrected warm-only host run receipts

These are sanitized real receipts from the single corrected warm-only host
run of the exact stage in `stage/` (manifest
`977a98e0d6f30835064da9cb3485ea184937271239894af3e9207dab74de36e7`).

Sanitization only: `<runtime-scratch>/art/clock-samples-demo-x64` replaces
the original scratch path in `build.log`/`standalone.txt`; `run.txt` uses
`lane=<owner-lane>` and `reconciled_review=<review-lane>`. The real lint
advice line, status, version, identities, VM summary, standalone properties,
binary hash, and verbatim scope line are preserved unchanged.

Verbatim scope:
`scope=warm-only check/lint/test-list/vm-tests/standalone-build-run; no QEMU/physical/cold claim`

Outcome: check ok; lint exit 0 with the single actual published
`clock.MonotonicClock: advice lint[unmarked_copy]` advice; exact 8 native
identities; VM 8/8 passed; standalone direct-x64 static ELF64 demo exit 0
(SHA-256 `6d722fb2253b5725ff5d924479d16a2e74337fd92ef467133341a7d1f686f4e1`);
scratch cleaned. No retry or independent reproduction is claimed.
