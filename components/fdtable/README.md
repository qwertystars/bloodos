# fdtable — public bounded process descriptor/OFD table candidate

Status: public-safe, path-relocatable `components/fdtable` candidate carrying
the single recorded **warm-only host** heavy result from the completed corrected
fdtable lane and an **independently reproduced** warm-only host run from the
separate reproduction lane against exact tested sources/stage/test.sh: pinned
Blood `ok: check`, `ok: 0 lint findings`, exact 16 sorted qualified test
identities, `16/16` VM tests, standalone direct-x64 build, deterministic rebuild
hash match, static ELF/host-run exit 0, and canonical demo binary hash
(`1b1e895f7d6ed70987b102a5426dff971deb967dd745d7c8a3ce7cc5cc02b89f`). The prior
F17 runtime failure and F19 failed-tested identity are preserved under
[`provenance/`](provenance/). This publication lane ran no compiler, VM/native,
QEMU, preflight/scope, or heavy rerun; **independent review pending**. It is a bounded no-heap process descriptor/open-file-description
table model over published `components/vfs` handles, not a kernel, syscall/ABI,
filesystem/devices, fork/SCM_RIGHTS/`close_range`, signal/lock, concurrency/SMP,
booted OS, security proof, performance result, or release evidence.

Published `components/vfs/vfs.blood` SHA-256
`5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184` is the only
staged dependency; `stage/vfs.blood` is byte-identical. Public scripts use
upward `PROJECT.md` root discovery and relative paths; the minimal relocation
dependency set is `PROJECT.md` plus `components/vfs/vfs.blood`.

## Scope, dependency order, and §0 contract reconciliation

- **Dependency order:** `components/vfs/vfs.blood` is the only staged
  dependency (pinned above). Archived reviewed VFS input docs/source and the
  reviewed lane snapshot live under [`provenance/`](provenance/) for pins
  without requiring live host docs.
- **§0 common contract rules (logical model only):** operations carry explicit
  owner/principal and held VFS handles, never infer ambient root/path/numeric
  authority; tokens are opaque generation-qualified handles; typed structured
  outcomes (`FdError`/`vfs.VfsError`) and structural audit replace silent
  no-ops; generation preconditions/staleness fail closed; unsupported
  operations (fork/clone, `close_range`, file I/O, devices, concurrency) fail
  explicitly by non-adoption rather than pretending to work. This is a bounded
  mechanism model, not a frozen ABI/version-negotiated service.
- **Mock resources cheap-first:** the host Python `VfsModel` mirrors the
  published VFS subset (owner files, handle open/info/close/audit/generation)
  and `FdTableModel` mirrors `fdtable.blood`; all public checks are local
  static/model traces before any compiler slot. No whole-corpus loads, no
  external scratch, no live gate/preflight command.
- **Scoped guards:** `compile_conventions.py`, `unused_bindings_check.py`,
  `demo_contract.py`, `native_assertions.py`, `standalone_glue.py`,
  `make_reference.py`, `make_standalone_reference.py`, `static_check.py`,
  `evidence_check.py`, `privacy_check.py`, `check_paths.py`, and
  `negative_controls.py` cover pinned Blood grammar/mut/try conventions, unused
  locals/private helpers, demo single-failure main/catch semantics, every
  native/demo assertion trace, reachable-path byte/string/owning-type glue
  scans, pinned direct-x64/VFS reference metadata, public-API-only tests/no
  backdoors, core purity, exact carried evidence/source/ELF bindings, snapshot
  preservation, whole-tree privacy/path rules, and behavioral/tamper
  regressions. No lint allowance was widened (`blood-lint.json` unchanged).

## What changed across the preserved failure history

| Class | Defect / correction | Permanent regression |
|---|---|---|
| F1–F11 | Preserved earliest host-model failures (3 PASS / 20 FAIL baseline): missing VFS handle release, split OFD/refcount, fixed slot generations, early target mutation in `dup2`, missing `dup3` validation, ignored `F_DUPFD` minimum, strict `F_SETFD` masking, wrong `exec` teardown, duplicate `attach`, missing backing-handle audit/preflight, and generation-exhaustion atomicity. | Preserved baseline/model/diff under `evidence/pre_correction/`, `evidence/earliest_failures.txt`, `evidence/source-correction.diff`; original 23 fixtures pass corrected model and reproduce baseline in `scripts/verify.py`. |
| F12 | Native test 3 expected reused descriptor generation `2` after slot reuse at generation `2`; correct monotonic generation is `3` so stale token `(0,2)` cannot alias. | `native_assertions.py` executes every assertion and exposed the mismatch; test repaired to `3u64`. |
| F13 | Native tests/demo used `try` over methods declaring two failure types and redundant `(try ...)?`; demo used `match (try run())`. | Explicit catch-arm assertion blocks and single-failure demo `run_checked`; `compile_conventions.py` + negative controls. |
| F14 | `dup2` skipped target backing preflight when overwritten target OFD had `refs > 1`, allowing mutation on revoked authority. | `replace_target` always preflights distinct open target backing before generation/VFS/table mutation; fixtures/oracle/native/legacy model regression. |
| F15 | Teardown ordering/preflight indirectly tested. | `exec` preflights every live backing before closing any handle/fd; close-before-OFD-free ordering tested; failure leaves table/VFS unchanged. |
| F16 | Failed open/attach live ownership and same-OFD distinct-target `dup2`/`dup3` semantics lacked direct coverage. | Extended ownership fixtures, native tests, oracle scenarios, generation-exhaustion preflight regressions. |
| F17 | Prior runtime heavy `blood check .` refused 3 bare failing calls lacking explicit `?` (`replace_target` in `dup2`/`dup3`, `vfs.Vfs.new` in `base_vfs`); tail position is not implicit propagation. | Preserved runtime report/patch/log and pre-propagation sources under `provenance/`; patch applied byte-identically; propagation scanner (397 sites: 393 `?`/`??`, 4 direct `try`, 0 missing) and pinned grammar reference. |
| F18 | `test.sh` checked compiler exit status, not exact identities/summaries/demo hash. | `scripts/check_heavy.py` 22-control selftest and exact capture checks in `test.sh`. |
| F19 | Prior failed-tested lane passed check/lint/16 VM tests but direct-x64 standalone build failed `requires LLVM-generated type glue (dev)`: direct UTF-8 `b"f"` demo literals in `[u8]` slots coerce to temporary `str` owning-buffer glue; core/VFS had none. | Failed-tested identity/evidence preserved under `provenance/failed-tested/` (failure log SHA-256 `77309628…`, rc 1, failure `demo.blood` `6745408f…`) and not retried. Corrected demo uses fixed `let demo_name: [u8; 1] = [102u8]` for both `create_file` and `Path.from_bytes`; reachable-path scan (`demo.blood`, `fdtable.blood`, `stage/vfs.blood`) requires zero byte/string literals and zero owning/heap/ambient tokens; 11 pinned compiler/VFS anchors in `references/standalone_glue.json`; corrected warm-only run PASS with standalone ELF SHA-256 `1b1e895f7d6ed70987b102a5426dff971deb967dd745d7c8a3ce7cc5cc02b89f`. |

All 213 native test assertions and 10 demo `need(...)` assertions (223 total)
are executed against the model by `scripts/native_assertions.py`; all pass.
Original 23 fixtures still pass corrected model and produce the preserved
baseline 3 PASS / 20 FAIL in `evidence/earliest_failures.txt`; seven ownership
fixtures pass on corrected model (revoked shared-target fixture fails legacy).

## Files

| Path | Role |
|---|---|
| `fdtable.blood` | Pure bounded no-heap descriptor/OFD table over public VFS handle API (preflight/target backing fix included) |
| `fdtable_tests.blood` | 16 public-API-only native Blood regressions |
| `demo.blood` | Standalone no-`std` smoke demo (`fdtable.demo.main`) with fixed byte-array F19 fix and single-failure `run_checked` main convention |
| `package.blood`, `blood-lint.json` | Pure package `fdtable`, `caps: []`, unchanged scoped lint allowances |
| `PRIMARY-SOURCE.md`, `REFERENCES.md` | Linux man-pages/kernel comparison anchors, adopted/non-adopted decisions, public-safe pinned reference metadata |
| `INVARIANTS.md`, `FAILURES.md`, `UNREACHABLE.md`, `PROVENANCE.md` | Requirement mapping, §0 reconciliation, F1–F19 history, reachability/non-claims, provenance/public-safety boundary |
| `fixtures/regressions.json`, `fixtures/ownership_regressions.json` | Original 23 preserved fixtures + 7 ownership/dup2-cloexec/teardown/generation fixtures |
| `scripts/fd_model.py`, `run_fixtures.py`, `oracle.py` | Host model, fixture runner, 15-scenario/585-sweep oracle |
| `scripts/compile_conventions.py`, `unused_bindings_check.py`, `demo_contract.py`, `native_assertions.py`, `standalone_glue.py` | Permanent shift-left convention, unused-binding, demo, all-assertion model-trace, and F19 glue guards |
| `scripts/heavy_result.py`, `evidence_check.py`, `repro_check.py`, `privacy_check.py`, `check_paths.py`, `negative_controls.py` | Carried original/independent warm-only evidence binding, public privacy/path/claims checks, tamper/preservation/mixed-run regressions |
| `scripts/make_reference.py`, `make_standalone_reference.py`, `references/*.json` | Public-safe pinned grammar and direct-x64/VFS reference metadata validation (validate-only in public copy) |
| `scripts/reconcile_runtime.py`, `preserve_inputs.py`, `make_pins.py`, `stage.py`, `verify.py`, `public_paths.py` | Runtime failure reconciliation, public snapshot manifests, pins/stage generation, full lightweight verifier, root/scratch helpers |
| `provenance/` | Exact historical manifests + sanitized public snapshot manifests, preserved reviewed lane/inputs, F17 runtime failure/patch/pre-propagation, and F19 failed-tested identity/evidence |
| `evidence/warm-only/` | Sanitized original warm-only host run log, preflight, rc, pre/post manifests, cleanup observation, result, and provenance note |
| `evidence/independent-repro/` | Sanitized independent reproduction warm-only host run log, preflight, result, exact identities, normalized comparison, preservation records, and provenance note |
| `evidence/` | Preserved baseline evidence plus command-produced public lightweight logs/JSON from `scripts/verify.py` and owning scripts |
| `stage/` | Clean portable stage: 5 package files + pinned `vfs.blood` + `MANIFEST.sha256` + `stage.json` (byte-identical to tested stage) |
| `test.sh` | Cheap static/model/public guards first; compiler check/lint/list/VM/standalone+demo hash only via authorized serial heavy gate; exact heavy output checks; `BLOODOS_FDTABLE_STATIC_ONLY=1` static path |

## Reproduce public lightweight checks (no compiler)

```sh
python3 -B scripts/verify.py                 # read-only verification (isolated copy)
python3 -B scripts/verify.py --write-evidence # explicit owner evidence write
BLOODOS_FDTABLE_STATIC_ONLY=1 ./test.sh      # cheap static/model/public-only entry
```

`verify.py` defaults to **read-only verification**: it runs the full suite in an
isolated temporary copy under a validated checkout `.bloodos` scratch root,
cleans scratch on exit, leaves candidate evidence and frozen timing untouched,
and checks the candidate tree hash is unchanged. Explicit
`python3 -B scripts/verify.py --write-evidence` is the owner write path
(`--preserve-timing` keeps existing `unit_tests.log` timing bytes when test
output matches, preserving frozen timing evidence); derived
`public_checks` cannot publish PASS on a forced/omitted public-check failure.
The suite runs pins, public snapshot manifests, stage verify, static audit,
reference validation, reachable-path glue scan, compile conventions, unused
bindings, demo contract, native-assertion model trace, runtime failure
reconciliation, carried warm-only evidence binding (`evidence_check.py`),
independent reproduction binding (`repro_check.py`), original 23 + ownership 7
fixtures, deterministic oracle, preserved earliest-failure equality,
legacy-model regression, correction diff, shell syntax, unit tests,
negative/tamper controls (including F1 contradictory-wording and forced
public-check failure controls), portable relocation to `components/fdtable`
and a path with spaces using only `PROJECT.md` + `components/vfs/vfs.blood`,
whole-tree privacy scan, script-path checks, and no-clutter check.

## Carried warm-only host evidence and independent reproduction

`evidence/warm-only/` holds the public-safe copy of the single recorded warm
heavy run from the completed corrected lane. `evidence/independent-repro/`
holds the sanitized independent reproduction from the separate reproduction
lane against exact tested package/stage/`test.sh` sources (`test.sh` SHA-256
`5a40ad6b...`, reproduced candidate non-evidence manifest `fd8c52f5...`,
preserved original 200-file manifest `65093f8e...`), with matching 16
identities, summaries, and standalone ELF/rebuild hash. Sanitization and
source/public hashes are documented in the two READMEs: host checkout prefix
-> `<checkout>`, numeric lane temp PID -> `<pid>`, and raw preflight numeric
uid/caller scope -> `<uid>`/`<caller-scope>`. Sanitized original and
reproduction heavy logs are both SHA-256
`6fe7a4d37c6ddace0a07006f1681776ba2dd298b4dd5b6cd8d297caaae4f6f1f`;
preflight hashes are `ebda0f77...` (original) and `6086ba13...` (repro);
standalone ELF SHA-256:
`1b1e895f7d6ed70987b102a5426dff971deb967dd745d7c8a3ce7cc5cc02b89f`.
Logs check/lint/16 VM tests/standalone build/rebuild/run/demo hash;
pre/post tested-source manifests are equal; cleanup/scope release is recorded.
`scripts/evidence_check.py` and `scripts/repro_check.py` bind exact tested
source/stage/runner hashes, 16 identities, ELF hash, original and reproduction
log/preflight/result hashes, preservation manifests, contradictory-provenance
absence, and reject status/hash/summary/preservation/mixed-run/privacy tamper.
**Independent review pending; this publication lane performed no compiler or
heavy rerun.**

## Non-claims

Pure Blood source plus host Python model/oracle/static/trace evidence and two
carried warm-only host results (original plus separate-lane independent
reproduction: check/lint/16 VM tests, standalone direct-x64 build/rebuild/run
and demo binary hash PASS); prior F19 failed tested identity is preserved and
was not retried. This is warm-only host-process/VM
model evidence only; not kernel or syscall/ABI, POSIX/libc conformance, file
data/persistent filesystem/devices/permissions, fork/multi-process/SCM_RIGHTS,
`close_range`, concurrency/thread/SMP, signals/locks, performance, security
proof, Ubuntu compatibility, booted-OS/enforcement, independent review, or
release evidence.
