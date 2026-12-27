# v3 integration and evaluation pin/path handoff

This pass integrated the isolated v3 candidate into the tracked `boot/` and `toolchain/`
paths using **static checks only**. No heavy build/QEMU/provisioning, Git writes, or
delegation occurred in the integration pass; the heavy isolated acceptance recorded under
`boot/evidence/v3-acceptance/` is prior self-run evidence from the assigned heavy slot.

## Preserved v2 (evaluation paths unchanged)

Pinned v2 artifacts, pins, and historical evidence remain at their original paths and
bytes unchanged:

| Path | Pin / contents |
|---|---|
| `boot/out/boot-image.elf` | SHA-256 `809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340` |
| `boot/out/kernel-payload.elf` | SHA-256 `fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a` |
| `boot/out/SHA256SUMS` | SHA-256 `101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6` |
| `boot/expected-sha256sums` | SHA-256 `101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6` |
| `boot/out/legacy-v1/`, `boot/evidence/legacy-v1/` | preserved v1 artifacts/evidence |
| `boot/evidence/v2-*.txt`, `boot/evidence/{image-and-payload,manual-qemu,test-run}.txt` | preserved v2/legacy evidence |
| `boot/V2-RUNTIME-FOLLOWUP.md` | preserved historical v2 follow-up record |

Frozen v2 source snapshot (self-contained restore map) is at
`boot/evidence/v2-source/` with manifest `boot/evidence/v2-source/SHA256SUMS` SHA-256
`bc5ec93e59e546adcf2ea72ace4c3cf00b262ef98757e2a07dfc8436468f642e`. It preserves the
tracked v2 `boot/kernel/main.blood`, `boot/tests/{negative,overflow}/`, `boot/test.sh`,
`boot/expected-sha256sums`, `toolchain/boot_emit/main.blood`,
`toolchain/scripts/provision_patched_toolchain.sh`,
`toolchain/patches/blood-freestanding.patch`, and v2 docs at the same relative paths
under `boot/evidence/v2-source/`. Restore those files into an isolated copy to reproduce
v2 source behavior; do not overwrite the current v3 files or the preserved v2/v3 artifacts.
Unchanged support pins: `boot/kernel/memory.blood` and `components/memory/memory.blood`
`8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125`; compiler/std patch
`c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0`; provision script
`899e469592d2f2765794480f9f37fe8f06829635b87a8375a21447ec0c61b3d1`.

## Integrated v3 candidate paths/pins

Current tracked source is v3:

- `boot/kernel/main.blood`, `toolchain/boot_emit/main.blood`
- `boot/test.sh` (v3 controls; publishes only `boot/out/v3/`, checks
  `boot/expected-sha256sums.v3`)
- `boot/MEMORY-HANDOFF.md`, `boot/hardening-specs/`, `boot/hardening-fixtures/`,
  `boot/tests/hardening/`
- `boot/out/v3/boot-image.elf` SHA-256
  `bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988`
- `boot/out/v3/kernel-payload.elf` SHA-256
  `67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6`
- `boot/out/v3/SHA256SUMS` and `boot/expected-sha256sums.v3` file SHA-256
  `321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790`

Evaluation can keep consuming v2 at the unchanged paths above; the v3 candidate is
additive at `boot/out/v3/` with its own pin file. Current `boot/test.sh` never overwrites
v2 `boot/out/` files or `boot/expected-sha256sums`.

## Checkout-local migration and cache guards

The current checkout-local path guards are preserved in `boot/test.sh`,
`toolchain/scripts/provision_patched_toolchain.sh`, and the AGENTS docs: dynamic checkout
discovery, `BLOODOS_WORKSPACE_ROOT` limited to this checkout or an isolated checkout under
`.bloodos/` (never `.bloodos/private`), `BLOODOS_TOOLCHAIN`/`BLOODOS_BOOT_WORK`/input
overrides validated inside checkout `.bloodos/` without symlink/traversal/external paths,
and per-job scratch/cache under checkout `.bloodos/tmp/` and `.bloodos/cache/`. The pinned
compiler rejects an explicit `BLOOD_CACHE_DIR` inside the git checkout, so v3 `boot/test.sh`
unsets it and sets `XDG_CACHE_HOME="$S/cache"` inside the allowed scratch; the warm pinned
toolchain remains reused without cold provisioning. No private host path or cache file is
integrated.

## Evidence labeling

- **Own checks:** `boot/evidence/v3-acceptance/SUMMARY.md` and sibling logs are self-run
  isolated acceptance checks from the previous heavy slot (87/0 `boot/test.sh` controls,
  53/0 independent QEMU/GDB/process checks). Integration itself performed static checks
  only.
- **Independent review:** the only tracked independent static review is
  `verification/boot/V2-STATIC-REVIEW.md` (v2 scope). No independent v3 review is claimed;
  independent v2 review predates v3 source and monotonic v2 artifacts/evidence remain
  available as above.
- **Offline synthetic early-map tests (historical, pre-Python-retirement):**
  `boot/hardening-fixtures/early_map_cases.json` and the retired
  `boot/tests/hardening/early_map_fixture_tests.py` were an offline synthetic reference
  harness (15/15), **not** booted guest fixtures. The Python reference model is retired
  (preserved under ignored `.bloodos/work/python-retired/boot-root-hardening/`); the shell
  validator now checks the fixed early-map fixture contract only (see the Python retirement
  section below). The real compiled guest positive boot exercises live early-map acceptance
  at `-m 64M/96M/128M`; a guest QEMU early-map rejection harness remains deferred.
- **Synthetic guest probes vs real compiled guest:** the 30 fixed ELF64 W^X/fault probe
  payloads are synthetic guest fixtures booted in real QEMU (plus GDB handler checks);
  positive/negative/overflow compiled Blood payloads and GDB positive-state checks are the
  real compiled guest controls.

## Static correction pass after independent v3 review (no heavy rerun)

Historical record: the Python helpers named below were retired in the later Python
retirement pass (see the section at the end of this file); their preserved copies live
under ignored `.bloodos/work/python-retired/boot-root-hardening/`, and current shell
replacements are listed below.

Independent static review findings in `verification/boot/v3/REPORT.md` were addressed
with static-only edits; no compiler, QEMU, heavy/gated job, or Git write was performed,
and prior self-run heavy evidence under `boot/evidence/v3-acceptance/` is preserved
unchanged (its earlier 87/0 log predates these static control edits; heavy rerun remains
deferred and independent v3 review remains pending):

- All QEMU execution wrappers in `boot/test.sh` (`run_qemu`, `run_qemu_mem`, hang control,
  raw-ELF64 control) now call `boot/tests/hardening/qemu_status.py`, which reports
  `exit:<N>` for normal process exits, `signal:<N>` for subprocess signal termination, and
  `timeout` for bounded timeout kills. `boot/tests/hardening/qemu_status_regression.py`
  verifies exit 137 vs SIGKILL 9, SIGBUS 7, and timeout cannot collide with expected exit
  codes and runs as a static check from `boot/test.sh` (test count increases by one when
  next gated).
- `boot/tests/hardening/check_emitted_wx.py` non-fixture mode now derives handoff payload
  ranges/count from the emitted ELF32 payload `PT_LOAD`s instead of hardcoding fixture-only
  ranges; it was statically validated on `boot/out/v3/boot-image.elf`. `--fixture-payload`
  remains the synthetic fixture check.
- `boot/hardening-specs/01-full-wx-page-permissions.md` now distinguishes actual v3 positive
  payload extents/pages (`0x400000..0x4012ef` / `0x402000..0x415d08`) from the one-page
  synthetic fixture, and separates intentional GDT/TSS/page-table RW+NX from IDT R+NX and
  boot RX failure rules.

Historical static correction hashes (pre-Python-retirement; v3 artifact pins above are
unchanged):

| Path | SHA-256 |
|---|---|
| `boot/test.sh` | `70dcd9f53b467179e51875d44bc136769932f2a6c51dd41d316bbdec67bf6f6e` |
| `boot/tests/hardening/qemu_status.py` | `89a082187721598602eebae3b87a85a68716d71d2858078bd364051644bdb5a5` |
| `boot/tests/hardening/qemu_status_regression.py` | `5cf33f0afaee0534c8a0273ffca4f289a21e201a769ab61419652e202dd0926a` |
| `boot/tests/hardening/check_emitted_wx.py` | `ce382c6a3ec546bdab01b8bb26444b463779d7b9ab3705ff8ba0586d02438ac0` |
| `boot/hardening-specs/01-full-wx-page-permissions.md` | `a03d9d2f71f28d862b3b2e99a0a3524ad93ccf8c2d64602591bc575afe7d2eab` |
| `boot/evidence/v3-acceptance/SUMMARY.md` (preserved prior evidence) | `4499245a29347e2ee6169a8b09f446d1fb69ddb9e89ba6b5c932d9a15fff26f2` |

Historical static correction checks run in that pass: `bash -n boot/test.sh`, Python
syntax compile, `qemu_status_regression.py`, `check_emitted_wx.py boot/out/v3/boot-image.elf`,
`validate_fixtures.py`, and offline `early_map_fixture_tests.py` (15/15). All Python files
named in that historical record are now retired from tracked paths.

## Python retirement and shell-only boot hardening helpers (static-only pass)

A later static-only pass removed every tracked Python file under `boot/tests/` and
`boot/hardening-fixtures/` after copying them to ignored scratch
`.bloodos/work/python-retired/boot-root-hardening/` with a `SHA256SUMS` manifest. No
compiler, heavy/preflight/scope job, QEMU, Git write, or delegation ran in this pass.

Retired files (no longer under tracked paths):

- `boot/hardening-fixtures/validate_fixtures.py`
- `boot/tests/hardening/check_emitted_wx.py`
- `boot/tests/hardening/early_map_fixture_tests.py`
- `boot/tests/hardening/make_probe_fixtures.py`
- `boot/tests/hardening/qemu_status.py`
- `boot/tests/hardening/qemu_status_regression.py`

Shell replacements/current helpers:

- `boot/hardening-fixtures/validate_fixtures.sh`: static fixture hash/ELF/W^X/fault/early-map
  schema checks (including the 15-case early-map fixture contract). It does **not** execute
  the retired offline early-map reference model; that is reduced coverage.
- `boot/tests/hardening/check_emitted_wx.sh`: shell port of the emitted-image effective
  permission/page-table/GDT/TSS/IDT/handoff v2 checker (static-validated against
  `boot/out/v3/boot-image.elf` in non-fixture mode).
- `boot/tests/hardening/make_probe_fixtures.sh`: fixed synthetic ELF64 probe generator
  (30 controls, byte-identical fixed base/header layout).
- `boot/tests/hardening/qemu_status.sh` and `qemu_status_regression.sh`: bounded
  timeout/signal-safe status wrapper and static regression (raw wait status via a Perl
  waitpid helper; `exit:<N>`, `signal:<N>`, `timeout` remain distinct, including exit 137
  vs SIGKILL 9).
- `boot/test.sh`: removes all inline Python and boot-owned Python invocations; keeps
  artifact/pin/hash controls, staged publication, scratch cleanup, heavy-gate re-exec
  (the external coordination `coordination/scripts/heavy_job.py` remains Python-owned and
  is the sole Python gate invocation), QEMU bounds/controls, ELF/W^X/no-syscall/image/
  payload byte-copy checks in shell. The offline early-map reference-model control is
  replaced by static fixture-contract validation and a visible NOTE about reduced coverage.

Preserved frozen evidence/provenance (`boot/evidence/v3-acceptance/`, v2 frozen source,
pins/artifacts) is unchanged; historical 87/0 and 88/0 logs predate this shell-only pass
and are not rerun here. A gated heavy rerun of the retooled suite remains deferred.
