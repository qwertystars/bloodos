# Independently reproduced warm-only host evidence

This directory carries sanitized evidence from the independent reproduction
lane (`resume-pipe-repro`), which ran the exact candidate package/stage sources
with the pinned warm toolchain in a single gated heavy run (no retry, slot
released). The candidate lane did not rerun the compiler/heavy gate; it verifies
the carried independent evidence against its own exact source identities and
retains the non-claims below.

## Exact tested sources and stage match

- Tested package source hashes are byte-identical to this candidate and to the
  original warm-only lane:
  - `pipe.blood` `3f5a3e5fc15c7711988662dd8d4fc38980086af5736ba9f83f2db8e009bc0839`
  - `pipe_tests.blood` `ded9b018e111f22a6a7551333c23cfeb68c2c7006f31005b8bb49c0863f84f08`
  - `demo.blood` `710a06528a445e9e0ec9ebacc969459aa01d71acc2bf77ae0d961f12afe29896`
  - `package.blood` `90531cfb577f54f145f02b520700adf7075b719e68858721bd1606993427addb`
  - `blood-lint.json` `8238e13a2e7a6e25349eea29bbc67d07847957bf47a423a9429fe913eb364d1e`
- Tested stage files are byte-identical (`stage/ipc.blood` `a36f1a1c...`,
  `stage/MANIFEST.sha256` `ccb91405...`, plus the five package files). The
  tested `stage.json` hash was
  `7342df35f65ca2f28b3f846a9a6f47415bb31e6ad33d7b3effaf5bd56052add5`;
  this candidate's public `stage.json` differs only in its `scope` string
  (normalizing that one field reproduces the tested hash exactly; file hashes,
  dependency set, manifest hash, and schema are unchanged).
- Preserved original snapshot manifest:
  `4b3d7e0d321940e00afa42d9dcc1870823dae3b1bab93e561de83dc8007fbf6a`.

## Independent runtime results and identity

Single warm gated run: preflight PASS (source log hash
`2e3de86e28ab16b73dc35c15c3a3b127cdea90ddea514158a06d547e0480447b`,
raw preflight scope identifiers omitted); `blood check .` ok; `blood lint .`
0 findings; `blood test --list .` exact 16 qualified sorted identities with
`ok listed=16 picked=16 executed=0 passed=0 failed=0 skipped=0 refused=0`;
VM `ok listed=0 picked=16 executed=16 passed=16 failed=0 skipped=0 refused=0`;
standalone direct-x64 build/run PASS; static stripped ELF64, no dynamic
section, no writable LOAD, `ldd_exit=1`, `standalone_run_exit=0`; ELF SHA-256
`17df51990ce71e5b0309e196dbd1c14112dc35869492508463bae55322002a31` exactly
matches the original warm run and pin. Source repro heavy log hash:
`8606d12ecb0b91b336b79ae74f8086218b4fd5788e6f2d96003d8139988175c3`
(public copy sanitizes only the host checkout prefix to `<checkout>`, sha256
`820ca86b00649423436d551aee2750f5561914af5d2edda5f9e5ec8cc8fa035a`).

## Distinguishing runner differences (not evidence mixing)

- Original lane runner: `static-audit` lightweight phase (no `blood test
  --list`), labels `pipe/test`, scratch `bloodos-pipe-lane-*`.
- Independent reproduction runner: `repro-ready` exact package/stage/tests/
  toolchain precheck, adds `blood test --list .`, labels `repro/test`, scratch
  `bloodos-pipe-repro-*`.
- Both use the same pinned warm `blood 0.0.23 (#304e45c1, store vintage
  #ce5d0f30)` toolchain and exact sources/stage. `log_comparison.json`/`.txt`
  report zero diffs across shared outcomes, summaries, program headers, and
  ELF hash; runner-only sections and paths are expected differences. Mixed
  logs/evidence from the two runs are rejected by `scripts/repro_check.py`
  and its negative controls.

## Carried files and non-claims

- `precheck.json`/`.txt` (exact repro precheck), `vm_identities.json`/`.txt`
  (exact source-ordered + runtime-qualified 16 identities and summaries),
  `log_comparison.json`/`.txt` (normalized original-vs-repro comparison),
  `repro_result.json`/`.txt` (consolidated PASS; `repro_result.json` source
  sha256 `2273e06820bd13a91549f9ff4702d2cb36b9408c26d257effc22d7c4fb43ad46`
  sanitized only for the numeric transient scope UID to
  `bloodos-heavy-<uid>.scope`, public sha256
  `9332085e727c9ba992e6c3c239763fbde2180d587f669841bf50d5213281b198`;
  `repro_result.txt` exact), `heavy_run.txt` (sanitized only for host checkout
  prefix; source `8606d12e...` -> public `820ca86b...`), and
  `post_run_check.txt` (sanitized only for `<uid>` in the transient scope name;
  source `88d68616...` -> public `2a3aef23...`; cleanup/scope inactive).
- This is independently reproduced **warm-only host** evidence for the bounded
  package run; **independent review pending**. It is not cold build/QEMU/
  guest, booted-OS, kernel enforcement, syscall ABI, signal, blocking,
  concurrency, hardware, security, performance, compatibility, or release
  evidence.
