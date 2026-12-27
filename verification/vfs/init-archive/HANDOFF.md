# init_vfs public candidate gated handoff

> **Python retirement note (2026-12-27, complete).** All active tracked lane
> Python tooling (`scripts/*.py` — 16 files — and `tests/*.py` — 4 files) was
> removed and preserved byte-exact under
> `.bloodos/work/python-retired/vfs-lanes/`. The final frozen pinned Python
> snapshot `inputs/frozen/fix/reference.py` was removed on 2026-12-27 and
> preserved byte-exact under
> `.bloodos/work/python-retired/frozen/verification/vfs/init-archive/inputs/frozen/fix/reference.py`
> plus Git history; no `.py` remains in the lane. Frozen historical
> `inputs/frozen/*/run_gated.sh` copies, remaining frozen inputs, and preserved
> evidence remain byte-unchanged; historical pins/manifests retain the
> pre-retirement `reference.py` hash unchanged (not rewritten).
> `scripts/check.sh` is a reduced shell-only hash/manifest/parity check that
> verifies remaining frozen files and rejects any `.py`; `scripts/run_gated.sh`
> is a fail-closed retirement stub. Blood sources, stage, fixtures, and frozen
> evidence are unchanged. Historical `.py`/script/test references below
> describe pre-retirement work and archived tools.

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

## Lightweight verification (reduced shell-only check; no compiler)

From the package root (or a relocated public path under a checkout with
`PROJECT.md`):

```sh
bash scripts/check.sh
```

`check.sh` is a reduced shell-only check: required files, key remaining
pinned/frozen snapshot hashes (including preserved review hashes and remaining
frozen inputs; retired `fix/reference.py` is not required), frozen
stage/fixture manifests, source/input/stage byte parity, and absence of any
Python file in the lane. It writes only to stdout and leaves frozen evidence
untouched. Historically, before Python retirement, `check.sh` also ran pins,
deterministic fixture generation check, clean regeneration, parser-rule
derivation from the bundled corrected parser, differential verification,
three-finding reproduction, native test discovery, privacy controls, static
contract audit, and unit/regression tests. Those Python tools and tests are
removed and preserved under `.bloodos/work/python-retired/vfs-lanes/`; that
coverage is not currently runnable until Blood-native replacements exist.

## Retired deferred gated handoff (do not claim done)

The former gated handoff ran in an explicitly authorized serial heavy slot
after preflight and invoked Python privacy/sanitization/gate-output helpers.
Those helpers were removed under the no-Python-files rule, and
`scripts/run_gated.sh` is now a fail-closed retirement stub (exit 2) that
invokes no interpreter, compiler, or QEMU. Historical pre-retirement behavior:
it failed closed unless already in the verified `bloodos-heavy-<uid>.scope`
with exact 4/3 GiB, swap 0, tasks 256 limits; validated checkout-local
`.bloodos` scratch/cache containment, private `0700` directories and pinned env
bindings; reran `scripts/check.sh`; verified stage manifest and privacy scan;
staged the package under `.bloodos/tmp`; ran `blood check`, scoped lint,
`test --list` with nine-identity validation, `blood test --engine vm` with 9/9
summary validation, and standalone direct-x64 `init_vfs.demo.main`
build/static/execution checks with no dynamic section, no writable `LOAD`, no
foreign libc strings, exit 0 and SHA-256 reporting. It stopped at the first
failure, rejected cache fallback, cleaned scratch/cache on exit, and never
modified frozen lanes, pins, tracked files, or Git metadata. Historically, on
failure one fixed the owning source/package, regenerated stage via the retired
`scripts/stage.py --replace`, reran all lightweight checks, and re-gated; never
weaken parser/VFS safeguards, ordering, privacy, tests, or lint gates. No
active gated path exists until a Blood-native replacement is written.

## Post-publication binding integration (2026-12-27)

The post-publication audit reproduced seven persistent semantic false accepts
by the published lightweight verifier after mechanical pins regeneration and
classified the earliest as a verification/evidence-binding coverage gap (not
source/model). The reviewed correction was integrated in the now-retired
`scripts/verify_ready.py` (`semantic_binding_checks` plus immutable runtime
evidence anchors for the carried static demo hash and exact test-list/VM
summaries/ordered identities) and retired `tests/test_ready.py` (file, binding,
and anchor mutation regressions); both are preserved under
`.bloodos/work/python-retired/vfs-lanes/`. Actual sources, historical evidence
bytes, and parser/VFS safeguards are preserved unchanged. Historical
verification before retirement: `bash scripts/check.sh` PASS under lane-pinned
temp/cache (41 unit tests; 159 package verification checks); all seven false
accepts and derived consistent-rotation/paired-summary controls rejected. No
compiler/build/QEMU/scope/extraction/Git/delegation; gated Blood rerun remains
deferred and the active check is now shell-only reduced coverage.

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
