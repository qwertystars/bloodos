# Early fast preflight — coordination integration handoff

Date: 2026-12-27 (UTC). Scope: `coordination/` early preflight integration only,
reconciling the portable candidate against all five independent audit findings
with the superseding introspection-receipt correction.

## Integration decisions

- Promoted `coordination/scripts/fast_preflight.py` and
  `coordination/tests/test_fast_preflight.py`.
- Promoted test-only `.blood` input fixtures under
  `coordination/tests/fixtures/early-preflight/`:
  `literal_array_false_positive.blood`,
  `session_unused_false_positive.blood`,
  `broken/session/unused_binding.blood`, and
  `broken/vfs/nonliteral_array.blood`.
- Added evidence under `coordination/evidence/early-preflight/` and indexed the
  script, tests, guide, handoff, and key evidence in `coordination/manifest.json`.
- No compiler, build, QEMU, live heavy preflight, scope, Git write, external
  scratch, or delegation was used. All scratch stayed under repo-local
  `.bloodos/tmp`.

## Reconciliation of the five audit findings

1. **Public-HEAD clean subset versus hydrated overlays.** Tests no longer
   require hydrated `vfs` or `introspection` overlays to pass. Self-test runs
   deployed components only (explicit `SKIP` for absent overlays) and exercises
   the introspection receipt interface with synthetic mock resources only.
   Isolated roots built under `.bloodos/tmp` prove the public-HEAD clean
   `sessions`/`pipe` subset; a clean exported HEAD checked separately shows
   `pipe`/`sessions` passing, `--all` failing closed on missing overlays, and
   self-test passing with VFS skipped. Evidence files explicitly label
   public-HEAD export versus current hydrated checkout.
2. **Privacy leak in evidence/output.** `list_components` text and JSON now
   emit repository-relative roots and missing-path messages; absolute checkout
   paths are not printed. The synthetic HOME placeholder was replaced with a
   non-host path under `/var/empty/...`. List evidence was regenerated with no
   absolute host paths, and tests scan promoted files for private tokens.
3. **Stale copied pipe policy fixture.** Removed the stored
   `pipe-candidate` copy (including its stale validator and demo). Self-test and
   tests copy canonical `components/pipe` files (including canonical
   `scripts/public_paths.py`) at runtime into repo-local scratch, mutate the
   scratch copy for broken-input proof, and keep production validation on the
   canonical owner module. Stale-validator coverage uses a minimal synthetic
   stale file, not copied owner policy.
4. **Ignored-lane references in fixtures.** Removed copied broken VFS/env and
   introspection owner fixtures. The promoted fixture tree contains only four
   `.blood` input fixtures and no ignored-lane tokens or private paths. Tests
   scan the promoted script, tests, fixtures, and evidence for ignored-lane and
   private tokens, and verify the fixture tree has no non-`.blood` copies.
5. **Integration paths and repo-local scratch.** Script fixtures resolve from
   the promoted `coordination/tests/fixtures/early-preflight/` location;
   self-test and tests use validated repo-local `.bloodos/tmp` scratch only.
   No `coordination/.../tmp` path or lane-local scratch directory is created.
   External module dependencies are loaded fail-closed (for example missing
   `components/pipe/scripts/public_paths.py` is reported as a required input).
   Recheck containment findings are closed: `--root` is restricted to the
   checkout or approved isolated local copies in checkout `.bloodos` `tmp`/
   `work` subdirectories; non-canonical/traversal/symlink-parent roots,
   symlinked `.bloodos`/`tmp` scratch, and symlinked component or receipt
   parents are rejected before writes or owner-module imports. Sentinel tests
   assert no outside-directory changes and no import-marker side effects. The
   unnecessary receipt override was removed; the owner manifest path is fixed
   under the validated root.

## Superseding introspection correction

The portable candidate's synthetic positive-control fixture was rejected for
promotion despite its initial audit approval. No introspection receipt fixture
was carried into `coordination/`. The owner now supplies real pinned receipts at
`boot/introspection-guest-v1/fixtures/discovery-receipts/manifest.json` plus six
sibling stdout/stderr/rc files (schema
`bloodos.introspection.discovery-receipts.v1`); preflight uses that fixed
manifest path under the validated root with no override option.

Preflight fail-closed loading checks path containment/symlinks and verifies
manifest schema, safe non-symlink sibling names, exact byte counts/SHA-256
digests, exact rc-file text, and UTF-8 streams before importing owner modules,
then delegates receipt semantics to the current owner `discovery_check.py`
functions with explicit stdout/stderr arguments (`validate_guest_output(rc,
stdout, stderr)` and `validate_probe_output(rc, stdout,
POSITIVE_TEST_NAMES, stderr)`). Missing, malformed, digest-tampered,
wrong-return-code, swapped-header, or swapped-stream receipts fail nonzero.
Tests cover real owner receipts in isolated local copies (including swapped
headers, swapped guest/positive streams, and digest tamper) plus mock
valid/tampered/missing resources; no receipt bytes are copied into
`coordination/`. On the current checkout the owner real receipts pass; an
isolated local root with the manifest absent fails closed with
`introspection_receipts_missing`. Clean public-HEAD `sessions`/`pipe` checks
remain independent of introspection receipts.

## Tested commands

From checkout root:

```sh
python3 -B coordination/scripts/fast_preflight.py --self-test
python3 -B coordination/scripts/fast_preflight.py --list-components
python3 -B coordination/scripts/fast_preflight.py \
  --check --component sessions --component pipe
python3 -B coordination/scripts/fast_preflight.py --check --component vfs
python3 -B coordination/scripts/fast_preflight.py --check --component introspection
TMPDIR="$PWD/.bloodos/tmp" python3 -B -m unittest discover \
  -s coordination/tests -p 'test_fast_preflight.py' -v
python3 -B coordination/scripts/validate.py
```

Expected current results: `sessions`/`pipe`, deployed `vfs`, and
`introspection` (through owner real receipts) pass; an isolated local root
without the manifest fails closed; self-test and this lane's tests pass;
public-HEAD export clean subset passes with missing overlays failing closed.
The promoted evidence keeps only this lane's tests and validator output;
unrelated concurrent-worktree failures in the full coordination suite/profile
checks are reported to the owner rather than copied into public evidence.

## Evidence files

- `public-head-list-components.txt`, `public-head-check-sessions-pipe.txt`,
  `public-head-check-all-fails-closed.txt`, `public-head-self-test.txt` —
  clean public-HEAD export evidence.
- `current-list-components.txt`, `current-check-sessions-pipe.txt`,
  `current-check-vfs.txt`, `current-check-introspection.txt`,
  `current-check-introspection-missing-fails-closed.txt`, `self-test.txt` —
  current hydrated checkout evidence (including untracked local VFS and
  introspection overlays/receipts, labeled as such).
- `tests.txt`, `validate.txt` — lightweight verification logs from this
  integration pass (this lane's tests and coordination validator).

## Deferred / owner follow-up

- Introspection owner maintains real pinned receipts under
  `boot/introspection-guest-v1/fixtures/discovery-receipts/` (manifest plus six
  sibling files) from the authorized pinned-compiler run. Preflight consumes
  that fixed contained path fail-closed and does not copy them into
  `coordination/`; if the owner withdraws or changes receipts, rerun
  preflight/tests and preserve failures rather than synthesizing or weakening
  receipts.
- No live heavy preflight, heavy tests, compiler, scope, or booted runtime was
  run in this pass. `boot/vfs-guest-v1` was subsequently tracked at public HEAD
  `0494820`, so public `sessions`/`pipe`/`vfs` is now the clean tracked subset;
  `boot/introspection-guest-v1` and its owner receipts remain an unpublished
  additive overlay, and the historical `public-head-*` evidence files preserve
  the earlier pre-0494820 state where VFS was absent.
- `validate.txt` records `coordination validation OK` (validator rc=0) after
  the index owner's separate repair of the stale selector; this lane's
  manifest, Markdown link, duplicate-metric validation, and
  `test_fast_preflight.py` also pass.
- Static/lexical preflight only; not compiler, VM, native, QEMU, booted-OS,
  security, enforcement, performance, hardware, or release evidence.
