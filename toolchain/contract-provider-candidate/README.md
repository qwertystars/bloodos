# Contract-provider opt-in candidate (`contract-provider-candidate` 1.0.0)

Self-contained, public-safe, **uncompiled** opt-in candidate delta for the
freestanding standalone `__blood_blame` provider, with frozen pre-retirement
static verification evidence. It is additive only: the active compiler patch,
provisioner, compiler and std-store pins are inspected and required to stay
unchanged. Nothing here activates the candidate or claims a build, emission,
guest, or release result.

## Python retirement (2026-12-27)

Under the no-Python-files rule, the three active tracked Python tools in this
package were removed after byte-exact preservation under the ignored archival
path `.bloodos/work/python-retired/toolchain/` (not tracked, not active): the
former generator, verifier, and tamper-regression tools from the removed
`tools/` directory (exact removed paths are recorded in `manifest.json`
`retirement.removed_python_tools`). No active command in this package invokes Python and
no active generator, verifier, acceptance recorder, or regression command
exists. The manifest's active `generated_by` reference was cleared with dated
retirement metadata in `manifest.json` `retirement`; historical provenance is
retained in `generated_by_historical`. Frozen `evidence/` logs,
`patches/candidate-delta.patch`, and `patches/SHA256SUMS` remain unchanged as
pre-retirement provenance; they were produced/checked by the now-retired tools
and were not regenerated or re-run in this pass. A Blood replacement generator
and verifier are pending.

## Scope and non-claims

Historical static packaging and verification only; frozen pre-retirement
evidence is retained unchanged. No Blood compiler was invoked, no toolchain was
built or provisioned, no QEMU run occurred, and no heavy scope, Git write,
external scratch, delegation, or wait was used. The warm compiler `5b1a8e55…98749`
and std-store `d61d7221…216dc` remain bound to the baseline patch and still fail
the real guest with `requires provider symbol __blood_blame (dev)`. Candidate
acceptance is **blocked** until a cold reprovision measures new
compiler/std-store hashes and gated validation evidence is recorded. Python
retirement adds an open dependency: the acceptance generator and verifier no
longer have active implementations.

This package avoids duplicating upstream source: it ships only the cleaned
candidate delta patch, manifest, frozen evidence, and documentation. The pinned
Blood source tarball, the tracked baseline patch, staged patched source files,
and a combined replacement patch are not copied here. Baseline and candidate
trees were historically derived only in temporary validated checkout scratch
from the pinned inputs below.

## Contents

| Path | Role |
|---|---|
| `patches/candidate-delta.patch` | Cleaned, timestamp-free unified delta (`f5bae7d0…0ea76`) applying on the tracked baseline patch; modifies only `compiler/dev_x64/elf.blood`, `compiler/dev_x64/elf_tests.blood`, `compiler/emit/dev/x64.blood` |
| `patches/SHA256SUMS` | Frozen generated delta pin (unchanged) |
| `manifest.json` | Schema/version/pin/acceptance manifest with explicit `build_status: uncompiled`; active `generated_by` cleared and dated Python-retirement metadata added |
| `evidence/` | Frozen pre-retirement generated command logs (unchanged; no active command regenerates them) |
| `README.md`, `STATUS.md` | Scope, provenance, acceptance gate, retirement status, and non-claims |

Removed Python tools (preserved under
`.bloodos/work/python-retired/toolchain/toolchain/contract-provider-candidate/tools/`):
former owner generator/checker, independent static verifier, and deterministic
tamper/provenance/refusal/clean-staging/privacy regressions.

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

Independent static review of the release input (historical, performed before
Python retirement) reconciled the delta against the pinned tarball, tracked
baseline patch, provider delta and release staged bytes: applying the tracked
baseline patch then the delta yields the same bytes as applying the provider
delta or the historical combined patch, and every affected file hash matches
the published provider staging. The reference combined hash differs only by
removal of timestamped `diff -ruN` headers for portable unified diffs. Those
upstream/staged files are not duplicated in this package.

## Semantics checked statically (historical, verifier retired)

These checks were performed by the now-retired Python verifier and are frozen
in `evidence/`; no active command reruns them until a Blood replacement exists.

- Direct x64 has one `__blood_blame` call site (`compiler/asm/native.blood:164`)
  with comment-stripped `.Trap` terminator code requiring exactly `blame`
  before `failure` and `jump`; the cold trap path calls the trap stub then
  executes `ud2`.
- Freestanding startup/trap stubs are compared to the pinned baseline, contain
  no Linux syscall opcode anywhere before their Linux branch, the freestanding
  trap stub encodes `requires_violation` = 5 / `ensures_violation` = 6 as
  `mov edi, code; ud2; hlt; jmp $`, and the returning blame stub is `c3` + 15
  `cc` padding bytes; trap stub emission must precede the blame stub.
- Freestanding-only gating is verified for every `__blood_blame` handling site
  (no unguarded extra branch), the standalone pre-scan skip (single guarded
  occurrence, no extra scan path), layer-1 scan refusal, two exact scan call
  sites, and GOT/direct target handling; Linux standalone still refuses
  `__blood_blame`. LLVM freestanding no-op blame precedent, `--strip-blame`
  refusal, reserved `__blood_` export rules, and no warm-only bypass remain
  pinned from the tarball.
- Recovery golden vector/checksum and `frame_checksum` requirement/contract pins
  are re-derived from tracked recovery sources.

## Acceptance and activation gate

`manifest.json` starts at
`acceptance.status = blocked_pending_cold_build_and_gated_validation` with null
measured hashes and `gated_validation.status = not_run`. The former
`--require-acceptance` verifier failed closed and is now retired with its
Python tool.

To record acceptance after real owner work (never from this static lane), the
owner must supply **all** of:

1. A newly measured 64-hex lowercase compiler SHA-256 and std-store SHA-256,
   distinct from each other and from both rejected warm pins (a hash from
   either warm artifact is rejected in either slot).
2. A bound gated-validation receipt JSON under package `evidence/` with schema
   `bloodos.contract-provider-candidate.gated-validation.v2`, `status: "passed"`,
   `heavy_job_gated: true`, `package_version: "1.0.0"`, the candidate
   delta/source tarball/tracked baseline patch bindings recorded in the
   pre-retirement gate, measured hashes matching the flags, and a non-empty
   `evidence` list of objects pinning each existing non-empty referenced
   evidence file (relative under `evidence/`, not the receipt itself). Legacy
   v1 receipts, missing/mismatched bindings, and missing, empty, symlinked,
   duplicate, self-referential, or hash-mismatched evidence references must
   fail closed. Static validation still cannot prove that a receipt came from a
   real heavy-job run; the owner and independent review must inspect the
   referenced raw logs before acceptance.

The active generator/verifier commands that previously recorded acceptance are
retired (preserved only under `.bloodos/work/python-retired/toolchain/`).
Acceptance cannot be recorded by an active command in this package until a
Blood replacement generator/verifier is provided by the owner. Acceptance
records candidate readiness only (`owner_activation_performed: false`,
`active_toolchain_modified: false`). Activating the patch in
`toolchain/patches/blood-freestanding.patch`, updating the provisioner
pins/cache key, cold-reprovisioning under the shared heavy gate, and
regenerating dependent pins/profiles remain separate authorized owner steps. No
synthetic or static check counts as gated validation; the retired deterministic
regressions historically exercised the gate only on disposable copies and never
wrote accepted state to this package.

## Scratch, refusal paths, and privacy (historical)

- Historical scratch was created only under checkout `.bloodos/tmp` or
  `.bloodos/work` (default `.bloodos/tmp/contract-provider-candidate`, override
  `--scratch` or `BLOODOS_CONTRACT_SCRATCH`). External, tracked-tree,
  traversal, symlink-containing, and private scratch paths were refused before
  writes; temporary directories were removed. The active tool implementing
  those refusals is retired.
- The retired generator/verifier refused symlinked package paths, unexpected
  files in `patches/`, non-portable patch headers, substituted
  tarball/baseline/provisioner inputs, duplicated upstream source/staging
  trees, and manifest/acceptance/gated-evidence tamper.
- Output was deterministic and contained only relative labels/hashes, no host
  paths. Package text was scanned for host/user paths, private scratch tokens,
  generalized sibling-lane references (`team-*` names, concrete
  `.bloodos/work/<lane>` paths, and relative sibling directory paths); host
  account names came from the account database, never a synthetic or
  symlink-aliased HOME basename. These are frozen historical checks; no active
  scanner runs now.

## Reproduce lightweight checks (retired)

No active reproduction command exists: all three Python tools were removed
under the no-Python-files rule and preserved under the archival path. Frozen
pre-retirement evidence remains under `evidence/`:

- `evidence/generation-check.txt`
- `evidence/verify-candidate.txt`
- `evidence/patch-provenance.txt`
- `evidence/tamper-regressions.txt`
- `evidence/acceptance-blocked.txt`

Those transcripts are historical pre-retirement results (including prior
`make_candidate --check`, `verify_candidate`, and 56/56 tamper regressions) and
are not re-run or regenerated after retirement. Do not claim a post-retirement
verification result from them.

## Future gated owner sequence (deferred; not run here)

All heavy work is serial, owner-authorized, and only through the shared heavy
gate owned by coordination; stop at the first failure and report the exact log.
See `STATUS.md` for the dependency list. Expected on real success only:
`contract-fixtures: PASS`, valid QEMU `exit:181`, invalid_short/invalid_long
`exit:11`, and `check_evidence: PASS` with `qemu=exit:181` for all three
journal-guest runs. A Blood replacement generator/verifier/regression harness
is required before this lane can record or re-check acceptance. No claim is
made that these paths were run or will pass.
