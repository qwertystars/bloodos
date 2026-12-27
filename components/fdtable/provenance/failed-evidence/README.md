# Preserved failed evidence and provenance

These compact public-safe records preserve the failed predecessor history of
the fdtable candidate without copying private logs, binaries, bytecode, host
paths, or raw numeric scope identifiers. Exact historical snapshot manifests
are under `provenance/manifests/`; sanitized public snapshot manifests are under
`provenance/public-manifests/`.

## Preserved F17 runtime failure

- `provenance/runtime/REPORT.md` — exact report SHA-256
  `cbecd9d2382141df3dc576f853778c0b211f4fd2933670988a421637d1b341ca`.
- `provenance/runtime/heavy-run.log` — exact failure log SHA-256
  `386e03d54171f809b00b518f8bfcfef1c6b11f4bac7fde3731bdc83421e3829b`
  (`error: 3 definition(s) refused` at `fdtable.blood:587`, `:612`,
  `fdtable_tests.blood:8`); `heavy-run.rc` = `1`.
- `provenance/runtime/correction-source.patch` — exact isolated correction
  patch SHA-256
  `e354b2659675a65c505a75c37ce286a6f3e0dc409b098dc37d343f2e12000e22`.
- `provenance/runtime/preflight.log` — sanitized numeric uid/slice/service and
  caller scope identifier to `<uid>`/`<caller-scope>`; source SHA-256
  `e62b926f61f2eebe9f38ae56924402dc79ec44c1b034ce1cd4d174187b8e915c` ->
  public SHA-256
  `9c149b8211d940d3e9585891b7af962bfa2946a7622da367545e2ca7bbe66e68`.
- `provenance/runtime/isolated-correction/` and
  `provenance/pre-propagation/` preserve the patched and pre-patch sources;
  `scripts/reconcile_runtime.py` verifies patch roundtrip exactness and the
  pre-propagation guard reproduces exactly three errors.

## Preserved F19 failed-tested candidate

- `provenance/failed-tested/demo.blood` — failed identity SHA-256
  `6745408ffa1705843f211e6f3e09a1b38a85dd8744c8011f0b2e0c302a7881ab`
  (direct `b"f"` arguments at lines 21/31).
- `provenance/failed-tested/heavy_run.log` — failure log SHA-256
  `77309628fe534d6cb07502af19ede05f51d8afbcd84d5fe62bafe6b2223f7c48`
  (rc 1; standalone direct-x64 build rejected with
  `requires LLVM-generated type glue (dev)`); `heavy_run.rc` = `1`.
- `provenance/failed-tested/heavy_preflight.log` — sanitized uid/scope;
  source SHA-256
  `6697009ea5cb4f60f4d9efeb694958a07de934860189361bb3919c19419b1d36` ->
  public SHA-256
  `88ae8f98c47c8578b16bb319bd313a5c803caf638420e18615f88083f9ea7eba`.
- `provenance/failed-tested/heavy_result.json` — sanitized research path
  prefixes only; source SHA-256
  `dbb64c5e5d9fbe497341b9bfb809ff1b47ca7fcf04a6e86023a1548bc32ed048` ->
  public SHA-256
  `d4d59232b1a687e761eb6210e3dd594c0aec339331f748ce784ca8ed61ba854e`.
- The failed tested candidate was not retried; corrected `demo.blood` uses a
  fixed byte array `let demo_name: [u8; 1] = [102u8]`, and preserved/runtime
  snapshots remain read-only.

## Independent reproduction preservation

- `provenance/manifests/REPRO-PRESERVED-ORIGINAL.sha256` — exact 200-file
  preserved original source-lane manifest SHA-256
  `65093f8e467b3ab8e791a2e05c8604b0b6b5e0a701a67b7e96db6040934bc95b`.
- `evidence/independent-repro/` — sanitized independent reproduction evidence
  (log/preflight/result/precheck/post-run scope sanitization documented in its
  README; exact copied identities/identification logs and reproduced candidate
  140-file manifest `fd8c52f5...`); `scripts/repro_check.py` binds it and
  rejects contradictory provenance or tampering. Warm-only host evidence;
  independent review pending. No host home/checkout paths, account names,
  raw numeric scope/uid identifiers, binaries, or bytecode are present.
  Historical repository-relative internal labels inside `provenance/` are
  provenance tokens only.
