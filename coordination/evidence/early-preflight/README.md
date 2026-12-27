# Early fast preflight

Cheap, static/lexical, read-only preflight checks over canonical component
owners. The script only orchestrates owner-local validators; it does not
duplicate their parsing/regex policy. No compiler, build, QEMU, heavy
gate/preflight command, live scope, Git write, or delegation is used.

## Commands from checkout root

```sh
# List canonical component roots/availability with repository-relative paths
python3 -B coordination/scripts/fast_preflight.py --list-components

# Public-HEAD clean subset (sessions, pipe, and tracked VFS guest overlay are present at 0494820+)
python3 -B coordination/scripts/fast_preflight.py \
  --check --component sessions --component pipe --component vfs

# Prove broken/fixed/false-positive behavior using current owner validators
python3 -B coordination/scripts/fast_preflight.py --self-test

# VFS overlay check (tracked at public HEAD 0494820+; omitted from older public-head historical snapshots)
python3 -B coordination/scripts/fast_preflight.py --check --component vfs

# Introspection uses owner real receipts when present; fails closed when missing
python3 -B coordination/scripts/fast_preflight.py --check --component introspection

# This lane's tests (repo-local scratch under .bloodos/tmp)
TMPDIR="$PWD/.bloodos/tmp" python3 -B -m unittest discover \
  -s coordination/tests -p 'test_fast_preflight.py' -v
```

`--all` requests every canonical component and fails closed if any requested
component root or required input is missing. `boot/vfs-guest-v1` is tracked at
public HEAD since `0494820` and is part of the clean public `sessions`/`pipe`/
`vfs` subset; `boot/introspection-guest-v1` and its owner receipts remain an
additive unpublished overlay and are not assumed on clean public HEAD. The
`public-head-*` evidence files below are preserved historical snapshots from
before `boot/vfs-guest-v1` was tracked and still record VFS missing there.

`--root` is contained before any read/import/write: it must be the checkout
root or an isolated local copy in a subdirectory of the checkout `.bloodos`
scratch roots (`tmp` or `work`); non-canonical paths, `..`/`.` segments,
traversal, symlinked path components, and outside paths are rejected. Self-test
validates `<root>/.bloodos` and `<root>/.bloodos/tmp` components and rejects
symlinks/non-directories before creating scratch or importing any owner
module; component and receipt paths are likewise checked for symlinked
components and root containment before reads/imports. No receipt-path override
is accepted.

## Canonical components and owner-local reuse

| Component | Canonical root | Reused owner-local validator / inputs |
|---|---|---|
| `vfs` | `boot/vfs-guest-v1` | `scripts/static_tests.py::array_length_issues`; staged `.blood` under `staging/`; `tests/test_ready_resume_regressions.py::run` inherited-env check |
| `pipe` | `components/pipe` | `scripts/compile_conventions.py::check_lane_sources` (with canonical `scripts/public_paths.py` dependency); `pipe.blood`, `demo.blood`, `pipe_tests.blood` |
| `sessions` | `verification/sessions/bounded-storage` | `tests/test_fixture_owner_regressions.py::unused_non_underscore_locals`; `inputs/deltas` and `inputs/frozen`; `scripts/run_gated.py::filtered_env` |
| `introspection` | `boot/introspection-guest-v1` | `tools/discovery_check.py::validate_guest_output` / `validate_probe_output`; exact owner-supplied receipts only |

The promoted `coordination/tests/fixtures/early-preflight/` directory contains
only small `.blood` input fixtures (broken and false-positive inputs). It does
not carry copied owner validator/helper logic, private-lane references, or
introspection receipt fixtures. Pipe broken-input proof copies canonical
`components/pipe` files at test time into `.bloodos/tmp` scratch.

## Introspection exact-receipt handoff interface

Introspection preflight does not bundle any receipt fixture in `coordination/`
(and specifically does not carry the rejected synthetic positive-control
fixture). When `introspection` is requested, it reads the owner's real pinned
receipts from the checkout-relative default manifest
`boot/introspection-guest-v1/fixtures/discovery-receipts/manifest.json` plus
its six sibling `guest.*`/`positive.*` stdout/stderr/rc files. There is no
receipt-path override: the manifest location is fixed under the validated
root, and its manifest/sibling paths are checked for containment, symlinks,
byte counts, SHA-256 digests, exact rc text, and UTF-8 streams before owner
validators are imported or invoked.

The owner manifest schema is `bloodos.introspection.discovery-receipts.v1` and
its `receipts` map has `guest` and `positive` entries with `returncode`,
`rc_file`/`rc_sha256`, `stdout_file`/`stdout_sha256`/`stdout_bytes`, and
`stderr_file`/`stderr_sha256`/`stderr_bytes`. Preflight fail-closed loading
requires a non-symlink manifest, safe sibling filenames, exact byte counts and
SHA-256 digests, exact `<returncode>\n` rc file, and UTF-8 stream text. It then
delegates receipt semantics to the current owner validator
`tools/discovery_check.py`: `validate_guest_output(returncode, stdout, stderr)`
and `validate_probe_output(returncode, stdout, POSITIVE_TEST_NAMES, stderr)`.
It does not duplicate their header/line policy. Swapped headers or swapped
stdout/stderr streams, wrong return codes, extra/missing lines, digest
tampering, malformed manifests, and missing receipts all fail closed nonzero.
If the owner overlay or manifest is absent, `--component introspection`
reports `introspection_receipts_missing`/required input failure; clean
public-HEAD `sessions`/`pipe` checks never depend on introspection receipts.

## Failure behavior

- Missing requested component root, validator, dependency, fixture root,
  source root, or receipt file fails nonzero with an explicit message.
- Empty requested input trees fail nonzero instead of being treated as clean.
- Stale validators (missing required functions) fail nonzero with
  `stale validator` diagnostics.
- Unselected components are not checked, so the clean `sessions`/`pipe` subset
  works without VFS or introspection overlays.
- Paths in list/JSON/failure output are repository-relative; no absolute host
  paths are printed.
- Root/scratch/component/receipt symlink-parent and traversal rejection happens
  before writes or owner-module imports; sentinel tests verify no marker import
  and no outside-directory changes.
- Self-test uses validated repo-local `<root>/.bloodos/tmp` scratch and removes
  its temporary directory.

## Evidence map and scope labels

| Evidence | Scope |
|---|---|
| [`public-head-list-components.txt`](public-head-list-components.txt) | Clean public-HEAD export: `pipe`/`sessions` present, `vfs`/`introspection` missing; relative paths only |
| [`public-head-check-sessions-pipe.txt`](public-head-check-sessions-pipe.txt) | Historical pre-0494820 clean public-HEAD export: sessions/pipe subset passes (VFS tracked public afterward) |
| [`public-head-check-all-fails-closed.txt`](public-head-check-all-fails-closed.txt) | Clean public-HEAD export: `--all` fails closed on absent overlays |
| [`public-head-self-test.txt`](public-head-self-test.txt) | Clean public-HEAD export: deployed pipe/session self-tests pass; VFS skipped |
| [`current-list-components.txt`](current-list-components.txt) | Current hydrated checkout roots including owner introspection receipts |
| [`current-check-sessions-pipe.txt`](current-check-sessions-pipe.txt) | Current checkout clean deployed subset passes |
| [`current-check-vfs.txt`](current-check-vfs.txt) | Current VFS overlay check passes (tracked at public HEAD 0494820+) |
| [`current-check-introspection.txt`](current-check-introspection.txt) | Current owner real receipts validate through current owner validators |
| [`current-check-introspection-missing-fails-closed.txt`](current-check-introspection-missing-fails-closed.txt) | Isolated local root without receipt manifest fails closed nonzero |
| [`self-test.txt`](self-test.txt) | Current checkout self-test: current deployed validators, input fixtures, mock receipt interface |
| [`tests.txt`](tests.txt) | `test_fast_preflight.py` lightweight unit/integration tests |
| [`validate.txt`](validate.txt) | Coordination validator output: `coordination validation OK` (rc=0); early-preflight manifest/markdown/metrics checks pass |

## Non-claims

Static/lexical preflight only; not Blood compiler, type-checker, lint, VM,
native, QEMU, booted-OS, security, enforcement, performance, or release
evidence. Introspection receipt validation is limited to owner manifest/file
integrity plus the current owner validators over exact owner-supplied real
receipts; this lane does not run the compiler or create/modify receipts.
Pipe/session/VFS checks are lightweight host-static checks, not component
runtime verification.
