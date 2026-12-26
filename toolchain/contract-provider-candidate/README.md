# Contract-provider opt-in candidate (`contract-provider-candidate` 1.0.0)

Self-contained, public-safe, **uncompiled** opt-in candidate delta for the freestanding
standalone `__blood_blame` provider, with distributed owner generation and deterministic
static regressions. It is additive only: the active compiler patch, provisioner, compiler
and std-store pins are inspected and required to stay unchanged. Nothing here activates
the candidate or claims a build, emission, guest, or release result.

## Scope and non-claims

Static packaging and verification only. No Blood compiler was invoked, no toolchain was
built or provisioned, no QEMU run occurred, and no heavy scope, Git write, external scratch,
delegation, or wait was used. The warm compiler `5b1a8e55…98749` and std-store
`d61d7221…216dc` remain bound to the baseline patch and still fail the real guest with
`requires provider symbol __blood_blame (dev)`. Candidate acceptance is **blocked** until a
cold reprovision measures new compiler/std-store hashes and gated validation evidence is
recorded.

This package avoids duplicating upstream source: it ships only the cleaned candidate delta
patch, generator/verifier/regression tools, manifest and generated evidence. The pinned
Blood source tarball, the tracked baseline patch, staged patched source files, and a
combined replacement patch are not copied here. Baseline and candidate trees are derived
only in temporary validated checkout scratch from the pinned inputs below.

## Contents

| Path | Role |
|---|---|
| `patches/candidate-delta.patch` | Cleaned, timestamp-free unified delta (`f5bae7d0…0ea76`) applying on the tracked baseline patch; modifies only `compiler/dev_x64/elf.blood`, `compiler/dev_x64/elf_tests.blood`, `compiler/emit/dev/x64.blood` |
| `patches/SHA256SUMS` | Generated delta pin |
| `manifest.json` | Generated schema/version/pin/acceptance manifest with explicit `build_status: uncompiled` |
| `tools/make_candidate.py` | Owner generator (`--check`/`--write`; optional measured-hash + gated-validation acceptance; optional pinned provider-delta provenance re-derivation) |
| `tools/verify_candidate.py` | Independent static verifier (pins, patch/tree derivation, ABI/flow semantics, privacy/no-duplication, provisioner preservation, acceptance gate) |
| `tools/tamper_tests.py` | Deterministic tamper/provenance/refusal/clean-staging/privacy regressions |
| `evidence/` | Generated command logs |

## Pinned inputs and provenance

| Input | Pin |
|---|---|
| Blood source tarball | `18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178` |
| Tracked `toolchain/patches/blood-freestanding.patch` | `c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0` |
| Candidate delta (`patches/candidate-delta.patch`) | `f5bae7d052d8a9b2049398f41ef547f08e8c2fa905fd3ee58aa8601beba0ea76` |
| Upstream provider delta input (not bundled) | `684578fec6c86834aa1bdaa7ae01c5100b0b26c0d1c2bd5f6af027a727c71e07` |
| Provider combined historical patch (not bundled) | `970f1bfc4e30b197b16cbf6793317fb3682aa7ee3890e49df64e9e2cd6d3bf6c` |
| Reference release combined patch (not bundled) | `8438c965021ad1910d094a18ec997423f508a80ffb2938bbfb9ac0e54690719f` |
| `components/recovery/recovery.blood` / `recovery_tests.blood` | `82e8b156…38fce` / `ce60ae90…06a6e` |
| `toolchain/scripts/provision_patched_toolchain.sh` (unchanged) | `899e469592d2f2765794480f9f37fe8f06829635b87a8375a21447ec0c61b3d1` |
| Active warm compiler / std-store (unchanged, rejected for acceptance) | `5b1a8e55…98749` / `d61d7221…216dc` |

Independent static review of the release input reconciled the delta against the pinned
tarball, tracked baseline patch, provider delta and release staged bytes: applying the
tracked baseline patch then the delta yields the same bytes as applying the provider delta
or the historical combined patch, and every affected file hash matches the published
provider staging. The reference combined hash differs only by removal of timestamped
`diff -ruN` headers for portable unified diffs. Those upstream/staged files are not
duplicated in this package.

## Semantics checked statically

- Direct x64 has one `__blood_blame` call site (`compiler/asm/native.blood:164`) with
  comment-stripped `.Trap` terminator code requiring exactly `blame` before `failure` and
  `jump`; the cold trap path calls the trap stub then executes `ud2`.
- Freestanding startup/trap stubs are compared to the pinned baseline, contain no Linux
  syscall opcode anywhere before their Linux branch, the freestanding trap stub encodes
  `requires_violation` = 5 / `ensures_violation` = 6 as `mov edi, code; ud2; hlt; jmp $`,
  and the returning blame stub is `c3` + 15 `cc` padding bytes; trap stub emission must
  precede the blame stub.
- Freestanding-only gating is verified for every `__blood_blame` handling site (no
  unguarded extra branch), the standalone pre-scan skip (single guarded occurrence, no
  extra scan path), layer-1 scan refusal, two exact scan call sites, and GOT/direct target
  handling; Linux standalone still refuses `__blood_blame`. LLVM freestanding no-op blame
  precedent, `--strip-blame` refusal, reserved `__blood_` export rules, and no warm-only
  bypass remain pinned from the tarball.
- Recovery golden vector/checksum and `frame_checksum` requirement/contract pins are
  re-derived from tracked recovery sources.

## Acceptance and activation gate

`manifest.json` starts at
`acceptance.status = blocked_pending_cold_build_and_gated_validation` with null measured
hashes and `gated_validation.status = not_run`. `--require-acceptance` fails closed.

To record acceptance after real owner work (never from this static lane), the owner must
supply **all** of:

1. A newly measured 64-hex lowercase compiler SHA-256 and std-store SHA-256, distinct from
   each other and from both rejected warm pins (a hash from either warm artifact is
   rejected in either slot).
2. A bound gated-validation receipt JSON under package `evidence/` with schema
   `bloodos.contract-provider-candidate.gated-validation.v2`, `status: "passed"`,
   `heavy_job_gated: true`, `package_version: "1.0.0"`, the candidate delta/source
   tarball/tracked baseline patch bindings below, measured hashes matching the flags, and
   a non-empty `evidence` list of objects pinning each existing non-empty referenced
   evidence file (relative under `evidence/`, not the receipt itself):

```json
{
  "schema": "bloodos.contract-provider-candidate.gated-validation.v2",
  "status": "passed",
  "heavy_job_gated": true,
  "package_version": "1.0.0",
  "candidate_delta_sha256": "f5bae7d052d8a9b2049398f41ef547f08e8c2fa905fd3ee58aa8601beba0ea76",
  "source_tarball_sha256": "18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178",
  "tracked_baseline_patch_sha256": "c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0",
  "measured_compiler_sha256": "<new-measured-compiler-64-hex>",
  "measured_std_store_sha256": "<new-measured-std-store-64-hex>",
  "evidence": [
    {
      "path": "evidence/<gated-log>.txt",
      "sha256": "<referenced-file-64-hex>"
    }
  ]
}
```

Legacy v1 receipts, receipts missing/mismatching the bindings, and receipts with missing,
empty, symlinked, duplicate, self-referential, or hash-mismatched evidence references fail
closed. Static validation still cannot prove that a receipt came from a real heavy-job run;
the owner and independent review must inspect the referenced raw logs before acceptance.

Only then may the owner run:

```sh
python3 -B toolchain/contract-provider-candidate/tools/make_candidate.py --write --accept \
  --measured-compiler <new-64-hex> --measured-std <new-64-hex> \
  --gated-evidence evidence/<gated-receipt>.json
python3 -B toolchain/contract-provider-candidate/tools/verify_candidate.py --require-acceptance
```

Acceptance records candidate readiness only (`owner_activation_performed: false`,
`active_toolchain_modified: false`). Activating the patch in
`toolchain/patches/blood-freestanding.patch`, updating the provisioner pins/cache key,
cold-reprovisioning under `coordination/scripts/heavy_job.py`, and regenerating dependent
pins/profiles remain separate authorized owner steps. No synthetic or static check counts
as gated validation; the deterministic regressions exercise the gate only on disposable
copies and never write accepted state to this package.

## Scratch, refusal paths, and privacy

- Scratch is created only under checkout `.bloodos/tmp` or `.bloodos/work` (default
  `.bloodos/tmp/contract-provider-candidate`, override `--scratch` or
  `BLOODOS_CONTRACT_SCRATCH`). External, tracked-tree, traversal, symlink-containing, and
  private scratch paths are refused before writes; temporary directories are removed.
- The generator/verifier refuse symlinked package paths, unexpected files in `patches/`,
  non-portable patch headers, substituted tarball/baseline/provisioner inputs, duplicated
  upstream source/staging trees, and manifest/acceptance/gated-evidence tamper.
- Output is deterministic and contains only relative labels/hashes, no host paths. Package
  text is scanned for host/user paths, private scratch tokens, generalized sibling-lane
  references (`team-*` names, concrete `.bloodos/work/<lane>` paths, and relative sibling
  directory paths); host account names come from the account database, never a synthetic or
  symlink-aliased HOME basename, so isolated HOME directories and legitimate workspace-relative
  values remain accepted while real private paths/user names fail verification.

## Reproduce lightweight checks

```sh
python3 -B toolchain/contract-provider-candidate/tools/make_candidate.py --check
python3 -B toolchain/contract-provider-candidate/tools/make_candidate.py --write
python3 -B toolchain/contract-provider-candidate/tools/verify_candidate.py
python3 -B toolchain/contract-provider-candidate/tools/tamper_tests.py
python3 -B toolchain/contract-provider-candidate/tools/verify_candidate.py --require-acceptance  # expected FAIL while blocked
```

Optional provenance re-derivation against a pinned provider delta file (read-only input,
not bundled) adds `--provider-delta <path>` to `make_candidate.py`/`verify_candidate.py`.
In a clean checkout copy, pass `--root <copy>` and `--tarball <pinned-tarball>`; the tools
require no ignored sibling lane.

## Future gated owner sequence (deferred; not run here)

All heavy work is serial, owner-authorized, and only through
`coordination/scripts/heavy_job.py`; stop at the first failure and report the exact log.
See `STATUS.md` for the dependency list. Expected on real success only:
`contract-fixtures: PASS`, valid QEMU `exit:181`, invalid_short/invalid_long `exit:11`,
and `check_evidence: PASS` with `qemu=exit:181` for all three journal-guest runs. No claim
is made that these paths were run or will pass.
