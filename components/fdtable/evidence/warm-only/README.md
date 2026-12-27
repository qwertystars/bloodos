# Carried warm-only host evidence (original corrected lane)

This directory carries the public-safe copy of the single recorded warm heavy
run from the completed corrected fdtable lane. **Warm-only host** evidence
only; an independent reproduction of exact tested sources is carried under
`evidence/independent-repro/`; **independent review pending**.

## Sanitization chain and hashes

- `heavy_run.txt`: raw source log SHA-256
  `667f56deeaf985c851d1e9ce32bd84dbe982d7d703ce2b9a2cea4f65b1543920`;
  source-lane sanitized copy replaced only the host checkout prefix with
  `<checkout>` (SHA-256
  `3ae0ec7fb17710e87c0f21185905006f82180d0ec2c50821cc266c8405a42c96`); this
  public copy additionally replaces the numeric lane scratch PID with `<pid>`
  -> SHA-256
  `6fe7a4d37c6ddace0a07006f1681776ba2dd298b4dd5b6cd8d297caaae4f6f1f`.
  All recorded outcomes/markers are unchanged.
- `heavy_preflight.txt`: source SHA-256
  `7c5a14b601285b9cc8a429ce0fd67ce65484f6d59377de247d74b71571362683`;
  sanitized numeric uid/slice/service and caller scope identifier to
  `<uid>`/`<caller-scope>` -> SHA-256
  `ebda0f770b06ebb47c18ec409561fb791822563f1035a560debda7d22985b923`.
- `heavy_run.rc` / `heavy_preflight.rc`: `0` each (SHA-256
  `9a271f2a916b0b6ee6cecb2426f0b3206ef074578be55d9bc94f6f3fe3ab86aa`).
- `heavy_pre_manifest.sha256` == `heavy_post_manifest.sha256`: exact tested
  candidate manifests (SHA-256
  `1026ef27e272a449b0b5937e400c58a6d566e9cc993fd46afc28cc2fb68f6c92`).
- `heavy_cleanup.txt`: exact cleanup/scope-release observation (SHA-256
  `b10ca945f5ec48d697f1f459998f0f9a441d3a1a69e9defdc503a50860d79068`).
- `heavy_result.json` / `.txt`: regenerated from the sanitized logs and
  manifests by `scripts/heavy_result.py`; JSON SHA-256
  `e09fcc2863293af4bc347f22704a758ea1103e7e736abbda7511ba8a0c9c4d02`,
  text SHA-256
  `db8f51581001e68eb9a011bd3b74b430904203be20239cc64fa8441856feb9ec`.

## Recorded result

Static/model guards PASS; `blood check .` ok; `blood lint .` 0 findings;
`blood test --list .` exact 16 sorted qualified identities with
`ok listed=16 picked=16 executed=0 passed=0 failed=0 skipped=0 refused=0`;
VM `ok listed=0 picked=16 executed=16 passed=16 failed=0 skipped=0 refused=0`;
standalone direct-x64 build PASS without Clang on PATH; deterministic rebuild
hash matched
`1b1e895f7d6ed70987b102a5426dff971deb967dd745d7c8a3ce7cc5cc02b89f`; static
ELF, no dynamic section, no writable LOAD, `ldd_exit=1`,
`standalone_run_exit=0`, canonical demo binary hash matched, final marker
`fdtable/test: all checks passed`.

`scripts/evidence_check.py` binds these files and the tested source/stage
hashes; `scripts/repro_check.py` binds the separate independent reproduction.
**Independent review pending.** Warm-only host-process/VM model evidence only;
not cold build, QEMU/guest, booted-OS, kernel enforcement, syscall ABI, signal
delivery, blocking/concurrency, hardware, security, performance, compatibility,
or release evidence.
