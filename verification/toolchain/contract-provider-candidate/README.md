# Journal contract-provider acceptance harness (verification)

Standalone, portable, fail-closed end-to-end acceptance harness and synthetic
failure suite for a **future verified** contract-provider candidate toolchain
that unblocks the published blocked journal/recovery guest overlay. This package
is verification evidence and tooling only; it is not a runtime, activation,
security, or release claim. The candidate package remains uncompiled, inactive,
and blocked pending cold measurement and gated validation.

## Inputs (read-only)

- `toolchain/contract-provider-candidate/` — inactive candidate package
  (manifest, delta pins, generated evidence, acceptance gate).
- `boot/journal-guest-v1/` — published blocked journal/recovery overlay (pins,
  staging, recovery golden vector, QEMU/W^X helpers, failed-attempt record).
- Checkout published sources pinned by the journal and candidate manifests.
- An explicit future candidate-provisioned `--toolchain-cache` under checkout
  `.bloodos/toolchains/` containing `blood`, `std-store/sysroot.k2`, and `stamp`.
  No default cache discovery, environment fallback, or cold-provisioning path
  exists in the harness.

Own generated fixtures live in `fixtures/` and are produced only by
`generate_fixtures.py`; `fixtures/MANIFEST.json` and the full fixture-set
identity are bound into the harness constants and every acceptance result.

## Behavior

`acceptance.py` refuses before any scratch/build/QEMU action unless all identity
gates pass:

1. Candidate manifest schema/version/full pins/delta/checksums/file hashes,
   `build_status: uncompiled`, and acceptance status
   `accepted_with_measured_hashes_and_gated_validation`; newly measured compiler
   and std-store hashes distinct, non-null, and not rejected warm pins; bound v2
   gated-validation receipt with valid non-empty hashed evidence references.
2. Published journal pins, staged journal/recovery byte identity, blocked
   failed-attempt record exact SHA-256 identity, layout constants (pass status
   90, QEMU exit 181, QEMU 10.2.1, 8 s bound), and cross-pin recovery identity.
3. Fixture identity: regenerate the three golden-vector fixtures from published
   recovery inputs, require the checked-in `fixtures/` tree to match the owning
   generator byte-for-byte and its manifest/full-set SHA-256 identities to match
   the pinned constants, and emit the fixture identity in preflight output.
4. Explicit candidate toolchain cache: no symlink/traversal/private/external
   path, executable compiler, std-store sysroot, stamp identity, and actual
   compiler/std-store hashes matching the accepted manifest; warm hashes refused.

Only after those gates, under the heavy gate (`BLOODOS_HEAVY_SERIAL=1`,
`BLOODOS_BUILD_JOBS=1`), the future path regenerates fixtures from the published
golden vector, re-checks copied fixture source hashes, builds/emits/runs them
with the candidate compiler and pinned QEMU, and requires:

- `valid`: golden checksum path `exit:181` (debug code 90);
- `invalid_short` (95-byte) and `invalid_long` (97-byte): genuine
  `requires data.len == BODY_BYTES` trap `exit:11` (debug code 5);
- payload static checks: ELF64 ET_EXEC, no foreign libc strings, no decoded
  syscall instructions (including prefixed forms), exact `mov edi,5; ud2; hlt;
  jmp $` trap stub, returning `__blood_blame` stub, emitted image W^X static
  success;
- strict canonical status tokens (`exit:N`/`signal:N` without leading zeros, or
  `timeout`) distinguishing signals, timeouts, malformed/noncanonical tokens,
  and wrong exits from contract results;
- result identity binding: each fixture entry must bind its fixture-set
  identity, fixture file/body hashes, payload/image hashes, raw QEMU wrapper log
  hash/token, W^X log hash/marker, and static-check marker. The QEMU wrapper log
  must contain exactly `rc=0` and the raw canonical token; the W^X log must
  contain the exact published success line. Matching exit tokens or a
  token-only result are refused, and result validation re-checks the actual
  artifacts/logs. Result records `activation_performed: false` and
  `harness_cold_provisioning_performed: false`.

## Usage

Current candidate (must refuse; no runtime/toolchain work):

```sh
python3 -B verification/toolchain/contract-provider-candidate/acceptance.py --root "$PWD"
python3 -B verification/toolchain/contract-provider-candidate/acceptance.py --root "$PWD" --preflight-only
```

Future owner only, after independent verification and a candidate-provisioned
cache exists, inside the serialized heavy gate:

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- \
  python3 -B verification/toolchain/contract-provider-candidate/acceptance.py \
  --root "$PWD" \
  --toolchain-cache "$PWD/.bloodos/toolchains/<candidate-cache>" \
  --qemu "$(command -v qemu-system-x86_64)"
```

Fixtures are generated only by `generate_fixtures.py`:

```sh
python3 -B verification/toolchain/contract-provider-candidate/generate_fixtures.py --root "$PWD" --write
python3 -B verification/toolchain/contract-provider-candidate/generate_fixtures.py --root "$PWD" --check
```

Synthetic failure tests (no compiler/build/QEMU/scope/provisioning/network;
default scratch under ignored checkout `.bloodos/tmp/contract-provider-acceptance-tests`,
optional `BLOODOS_CONTRACT_TEST_SCRATCH` constrained under checkout
`.bloodos/{tmp,work}`):

```sh
TMPDIR="$PWD/.bloodos/tmp" \
PYTHONDONTWRITEBYTECODE=1 \
python3 -B -m unittest discover \
  -s verification/toolchain/contract-provider-candidate/tests -v
```

## Evidence and boundaries

Generated evidence is under `evidence/`: fixture generation/check logs,
synthetic failure test outputs (`self-check.txt` prior 16/16 record preserved,
`self-check-hardening.txt` current 22/22), refusal stdout/stderr/rc for default
and preflight-only current-candidate runs, read-only input hashes, and harness
input hashes (`harness-inputs.txt` prior record preserved; hardening-prefixed
current record). See `STATUS.md` for measured-evidence, activation, and
publication dependencies.

All execution in this package is static Python/unittest and read-only input
validation. No Blood compile/check/build/emission, QEMU run, heavy scope, cold
provisioning, Git write, external scratch, delegation, or wait occurred. The
current candidate remains uncompiled, inactive, and blocked; the journal guest
runtime remains pending/blocked and is not executed here. No runtime, booted-OS,
activation, security, performance, or release claim is made.
