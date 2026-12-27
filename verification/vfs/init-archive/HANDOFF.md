# init_vfs public candidate gated handoff

## Status and scope

Isolated portable publication candidate complete to the lightweight/static/
model boundary. Owned writes are restricted to the publication work lane and
this candidate tree; frozen `team-init-vfs-ready`, `team-init-vfs-runtime`,
other lanes, pins, tracked files, and Git metadata were read-only. No compiler,
build, QEMU, heavy scope, host extraction, device access, external scratch,
worktree, Git write, or delegation ran in this publication pass.

Carried warm-only gated evidence from frozen `team-init-vfs-runtime` run2 is
bound under `evidence/runtime-run2/` and `evidence/runtime-binding.json`; run1
earliest failure is preserved under `evidence/runtime-run1/`. This lane did
not independently rerun Blood; no independent runtime claim is made.
Embedded `REVIEW.md` authorship/independence remains **UNKNOWN** per
`PROVENANCE.md`. Exact frozen failure evidence is preserved under
`evidence/preserved/`.

## Lightweight verification (PASS, no compiler)

From the package root (or a relocated public path under a checkout with
`PROJECT.md`):

```sh
bash scripts/check.sh
```

`check.sh` runs pins, deterministic fixture generation check, clean
regeneration, parser-rule derivation from the bundled corrected parser,
differential verification against bundled frozen snapshots, three-finding
reproduction with source/model vs harness classification, native test
discovery (exact nine ordered identities), stage check, privacy controls
(positive/negative), static contract audit, and unit/regression tests. All
temp copies stay under package-local `tmp` and are removed before exit.

## Deferred gated handoff (do not claim done)

Run only in an explicitly authorized serial heavy slot after preflight:

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- \
  <public-path>/scripts/run_gated.sh
```

`run_gated.sh` fails closed unless already in the verified
`bloodos-heavy-<uid>.scope` with exact 4/3 GiB, swap 0, tasks 256 limits;
validates checkout-local `.bloodos` scratch/cache containment, private `0700`
directories and pinned env bindings; reruns `scripts/check.sh`; verifies stage
manifest and privacy scan; stages the package under `.bloodos/tmp`; runs
`blood check`, scoped lint, `test --list` with nine-identity validation,
`blood test --engine vm` with 9/9 summary validation, and standalone
direct-x64 `init_vfs.demo.main` build/static/execution checks with no dynamic
section, no writable `LOAD`, no foreign libc strings, exit 0 and SHA-256
reporting. It stops at the first failure, rejects cache fallback, cleans
scratch/cache on exit, and never modifies frozen lanes, pins, tracked files, or
Git metadata. On failure fix the owning source/package, regenerate stage via
`scripts/stage.py --replace`, rerun all lightweight checks, and re-gate; never
weaken parser/VFS safeguards, ordering, privacy, tests, or lint gates.

## Post-publication binding integration (2026-12-27)

The post-publication audit reproduced seven persistent semantic false accepts
by the published lightweight verifier after mechanical pins regeneration and
classified the earliest as a verification/evidence-binding coverage gap (not
source/model). The reviewed correction is integrated in
`scripts/verify_ready.py` (`semantic_binding_checks` plus immutable runtime
evidence anchors for the carried static demo hash and exact test-list/VM
summaries/ordered identities) and `tests/test_ready.py` (permanent file,
binding, and anchor mutation regressions). Actual sources, historical evidence
bytes, and parser/VFS safeguards are preserved unchanged. Verification:
`bash scripts/check.sh` PASS under lane-pinned temp/cache (41 unit tests; 159
package verification checks); all seven false accepts and derived
consistent-rotation/paired-summary controls rejected. No compiler/build/QEMU/
scope/extraction/Git/delegation; gated Blood rerun remains deferred.

## Publisher notes and non-claims

The publisher decides tracked promotion and coordination registration. This
package is self-contained and relocatable to a public path (for example a
verification or component package directory) as long as it remains under a
checkout with `PROJECT.md`; no checkout-scratch dependencies remain. Retained
atomic visibility, parser-first earliest failures, corrected parser/trailer
safeguards, and the published VFS pin are unchanged. No
booted-OS, kernel/initramfs loader, persistence, DAC, extraction, device,
security, compatibility, performance, hardware, independent runtime, or
release claim is made. Temps cleaned; no `__pycache__`, bytecode, binaries, or
external scratch retained.
