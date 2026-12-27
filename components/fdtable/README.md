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

**Python retirement (2026-12-27, complete).** Active Python host tools (the
former `scripts/*.py` checks and `tests/test_fdtable.py`, 25 files) and the 11
frozen historical `.py` copies formerly under `evidence/` and `provenance/`
were removed from the lane tree and are archived/available in Git history;
copies are preserved under ignored `.bloodos/work/python-retired/fdtable/` and
`.bloodos/work/python-retired/frozen/` respectively. No `.py` remains in the
lane. Historical manifests and logs (including `pins.json`, `evidence/ready.json`,
and the preserved provenance/evidence manifests) retain their pre-retirement
hashes unchanged and were not rewritten. Active verification is the Blood-only
shell flow in `test.sh`; removed tools are not invoked.

Published `components/vfs/vfs.blood` SHA-256
`5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184` is the only
staged dependency; `stage/vfs.blood` is byte-identical. Active `test.sh` uses
validated checkout `.bloodos` scratch/toolchain guards and relative paths; the
retired Python scripts (archived in Git history) used upward `PROJECT.md` root
discovery. The lane remains path-relocatable; the minimal relocation dependency
set is `PROJECT.md` plus `components/vfs/vfs.blood`.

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
- **Mock resources cheap-first (historical):** the retired host Python
  `VfsModel` mirrored the published VFS subset (owner files, handle
  open/info/close/audit/generation) and `FdTableModel` mirrored `fdtable.blood`;
  those tools are archived in Git history and their preserved model/oracle/
  fixture evidence remains under `evidence/` and `provenance/`. Active checks
  are shell-only static/pin checks in `test.sh` before any compiler slot. No
  whole-corpus loads, no external scratch, no live gate/preflight command.
- **Scoped guards (historical, retired):** the former Python guards covered
  pinned Blood grammar/mut/try conventions, unused locals/private helpers, demo
  single-failure main/catch semantics, every native/demo assertion trace,
  reachable-path byte/string/owning-type glue scans, pinned direct-x64/VFS
  reference metadata, public-API-only tests/no backdoors, core purity, exact
  carried evidence/source/ELF bindings, snapshot preservation, whole-tree
  privacy/path rules, and behavioral/tamper regressions. Those tools are
  archived in Git history and Python retirement completed on 2026-12-27; their
  preserved evidence remains unchanged. Active `test.sh` retains shell-only
  required-file and pin checks (core/stage/reference/fixture hashes, stage
  manifest, and no `.py`), exact Blood check/lint/list/VM/demo output checks, and
  deterministic standalone rebuild/hash checks. No lint allowance was widened
  (`blood-lint.json` unchanged).

## What changed across the preserved failure history

| Class | Defect / correction | Permanent regression |
|---|---|---|
| F1–F11 | Preserved earliest host-model failures (3 PASS / 20 FAIL baseline): missing VFS handle release, split OFD/refcount, fixed slot generations, early target mutation in `dup2`, missing `dup3` validation, ignored `F_DUPFD` minimum, strict `F_SETFD` masking, wrong `exec` teardown, duplicate `attach`, missing backing-handle audit/preflight, and generation-exhaustion atomicity. | Preserved baseline/model/diff under `evidence/pre_correction/`, `evidence/earliest_failures.txt`, `evidence/source-correction.diff`; the retired host Python verifier (archived in Git history) passed original 23 fixtures and reproduced the baseline. |
| F12 | Native test 3 expected reused descriptor generation `2` after slot reuse at generation `2`; correct monotonic generation is `3` so stale token `(0,2)` cannot alias. | The retired host assertion-trace tool (archived in Git history) executed every assertion and exposed the mismatch; test repaired to `3u64`. |
| F13 | Native tests/demo used `try` over methods declaring two failure types and redundant `(try ...)?`; demo used `match (try run())`. | Explicit catch-arm assertion blocks and single-failure demo `run_checked`; retired Python convention guard (archived in Git history) + negative controls. |
| F14 | `dup2` skipped target backing preflight when overwritten target OFD had `refs > 1`, allowing mutation on revoked authority. | `replace_target` always preflights distinct open target backing before generation/VFS/table mutation; fixtures/oracle/native/legacy model regression. |
| F15 | Teardown ordering/preflight indirectly tested. | `exec` preflights every live backing before closing any handle/fd; close-before-OFD-free ordering tested; failure leaves table/VFS unchanged. |
| F16 | Failed open/attach live ownership and same-OFD distinct-target `dup2`/`dup3` semantics lacked direct coverage. | Extended ownership fixtures, native tests, oracle scenarios, generation-exhaustion preflight regressions. |
| F17 | Prior runtime heavy `blood check .` refused 3 bare failing calls lacking explicit `?` (`replace_target` in `dup2`/`dup3`, `vfs.Vfs.new` in `base_vfs`); tail position is not implicit propagation. | Preserved runtime report/patch/log and pre-propagation sources under `provenance/`; patch applied byte-identically; historical propagation scan (397 sites: 393 `?`/`??`, 4 direct `try`, 0 missing) and pinned grammar reference. |
| F18 | `test.sh` checked compiler exit status, not exact identities/summaries/demo hash. | Exact capture checks now implemented in shell in `test.sh` (the retired Python output checker and its 22-control selftest are archived in Git history). |
| F19 | Prior failed-tested lane passed check/lint/16 VM tests but direct-x64 standalone build failed `requires LLVM-generated type glue (dev)`: direct UTF-8 `b"f"` demo literals in `[u8]` slots coerce to temporary `str` owning-buffer glue; core/VFS had none. | Failed-tested identity/evidence preserved under `provenance/failed-tested/` (failure log SHA-256 `77309628…`, rc 1, failure `demo.blood` `6745408f…`) and not retried. Corrected demo uses fixed `let demo_name: [u8; 1] = [102u8]` for both `create_file` and `Path.from_bytes`; historical reachable-path scan (`demo.blood`, `fdtable.blood`, `stage/vfs.blood`) required zero byte/string literals and zero owning/heap/ambient tokens; 11 pinned compiler/VFS anchors in `references/standalone_glue.json`; corrected warm-only run PASS with standalone ELF SHA-256 `1b1e895f7d6ed70987b102a5426dff971deb967dd745d7c8a3ce7cc5cc02b89f`. |

Historically, all 213 native test assertions and 10 demo `need(...)` assertions
(223 total) were executed against the host model by retired Python tooling
(archived in Git history); all passed. Original 23 fixtures still pass the
corrected model and produce the preserved baseline 3 PASS / 20 FAIL in
`evidence/earliest_failures.txt`; seven ownership fixtures pass on the
corrected model (revoked shared-target fixture fails legacy).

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
| `references/*.json` | Public-safe pinned grammar and direct-x64/VFS reference metadata (frozen; former Python validators archived in Git history) |
| `provenance/` | Exact historical manifests + sanitized public snapshot manifests, preserved reviewed lane/inputs, F17 runtime failure/patch/pre-propagation, and F19 failed-tested identity/evidence (frozen historical bytes; historical manifests retain pre-retirement hashes; retired frozen `.py` copies preserved under `.bloodos/work/python-retired/frozen/`) |
| `evidence/warm-only/` | Sanitized original warm-only host run log, preflight, rc, pre/post manifests, cleanup observation, result, and provenance note (frozen bytes) |
| `evidence/independent-repro/` | Sanitized independent reproduction warm-only host run log, preflight, result, exact identities, normalized comparison, preservation records, and provenance note (frozen bytes) |
| `evidence/` | Preserved baseline evidence plus command-produced public lightweight logs/JSON from the retired Python tooling (frozen historical bytes; retired frozen `.py` copies preserved under `.bloodos/work/python-retired/frozen/`) |
| `stage/` | Clean portable stage: 5 package files + pinned `vfs.blood` + `MANIFEST.sha256` + `stage.json` (byte-identical to tested stage) |
| `test.sh` | Shell-only static/pin checks (required files, pinned hashes, stage manifest, no `.py`) first; Blood check/lint/list/VM/standalone+demo hash only via authorized serial heavy gate; exact shell output checks; `BLOODOS_FDTABLE_STATIC_ONLY=1` static path |
| Retired Python tooling | Former `scripts/*.py` host model/oracle/static/trace/evidence/privacy/reference tools and `tests/test_fdtable.py` (25) plus 11 frozen historical `.py` copies were removed from the lane tree; archived/available in Git history and preserved under ignored `.bloodos/work/python-retired/fdtable/` and `.bloodos/work/python-retired/frozen/`; Python retirement complete 2026-12-27 |

## Reproduce public lightweight checks (no compiler)

```sh
bash -n test.sh                              # shell syntax check
BLOODOS_FDTABLE_STATIC_ONLY=1 ./test.sh      # shell-only static/pin checks, no compiler
```

The former Python verifier and its full host-model/oracle/static/trace/
negative-control suite are retired and archived in Git history; their
preserved evidence and frozen timing bytes remain untouched under `evidence/`
and `provenance/`. Python retirement completed on 2026-12-27 (the 11 frozen
historical `.py` copies were also removed and preserved under
`.bloodos/work/python-retired/frozen/`); historical manifests retain their
pre-retirement hashes unchanged. The active lightweight entry is `test.sh` with
`BLOODOS_FDTABLE_STATIC_ONLY=1`, which runs shell-only required-file/pin checks,
stage manifest verification, and the no-`.py` guard before any compiler step.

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
The former Python evidence/reproduction binding tools (archived in Git history)
bound exact tested source/stage/runner hashes, 16 identities, ELF hash,
original and reproduction log/preflight/result hashes, preservation manifests,
contradictory-provenance absence, and rejected status/hash/summary/preservation/
mixed-run/privacy tamper; their preserved evidence remains unchanged. Active
`test.sh` shell checks verify current pinned source/stage/reference/fixture
hashes and exact heavy output identities/summaries/demo hash; re-binding the
historical logs is an owner gap pending Blood replacement. **Independent review
pending; this publication lane performed no compiler or heavy rerun.**

## Non-claims

Pure Blood source plus preserved historical host Python model/oracle/static/
trace evidence (retired tools archived in Git history; Python retirement
complete 2026-12-27) and two carried warm-only host results (original plus
separate-lane independent reproduction: check/lint/16 VM tests, standalone
direct-x64 build/rebuild/run and demo binary hash PASS); prior F19 failed tested
identity is preserved and was not retried. The 11 frozen historical `.py` copies
formerly under `evidence/` and `provenance/` were removed on 2026-12-27 and
preserved under `.bloodos/work/python-retired/frozen/`; historical manifests
retain pre-retirement hashes; no `.py` remains in the lane and no Python tooling
is invoked. This is warm-only host-process/VM model evidence only; not kernel or
syscall/ABI, POSIX/libc conformance, file data/persistent
filesystem/devices/permissions, fork/multi-process/SCM_RIGHTS, `close_range`,
concurrency/thread/SMP, signals/locks, performance, security proof, Ubuntu
compatibility, booted-OS/enforcement, independent review, or release evidence.
