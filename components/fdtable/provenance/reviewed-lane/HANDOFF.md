# HANDOFF — team-fd-table

## Completed in this lightweight pass

- Bounded pure Blood process descriptor table `fdtable.blood` over published
  `components/vfs/vfs.blood` public API (`open_path`, `handle_info`,
  `close_handle`, `audit`), fixed `MAX_FDS`/`MAX_OFDS = 16`, owner/bounded
  config, generation-safe `FdId`/`OfdId`, shared OFD offset/refcount, per-fd
  close-on-exec, last-reference VFS handle release, `dup`/`dup2`/`dup3`/
  `F_DUPFD`/`F_DUPFD_CLOEXEC`, `F_GETFD`/`F_SETFD` Linux mask, `exec`
  close-on-exec filter, duplicate-handle rejection, and structural audit.
- Uncompiled native Blood regressions `fdtable_tests.blood` (12), standalone
  `demo.blood`, pure `package.blood` (`caps: []`, no FFI), scoped
  `blood-lint.json`.
- `PRIMARY-SOURCE.md` compares Linux man-pages 6.17 and pinned kernel
  `a79543c10b2022bbe6bc557a4c2f945f3b959e9e` (`fs/file.c`, `fs/fcntl.c`,
  `fs/open.c`, `fs/exec.c`) and documents adopted/non-adopted mechanisms.
- Deterministic Python model `scripts/fd_model.py`, 23 direct fixture regressions
  (`fixtures/regressions.json`, `scripts/run_fixtures.py`), preserved
  pre-correction baseline model/source (`evidence/pre_correction/`), earliest
  failures (`evidence/earliest_failures.txt`, classified F1–F11 in
  `FAILURES.md`), corrected fixtures (`evidence/fixtures.txt`), source diff
  (`evidence/source-correction.diff`), 12-scenario + 585-sequence oracle
  (`scripts/oracle.py` → `evidence/oracle.json`), static/pin/stage/verify
  scripts, and `tests/test_oracle.py` (5 contract tests).
- Generated `pins.json`, clean `stage/` (5 lane files + read-only published
  `vfs.blood`, manifest/stage.json), and `evidence/lightweight.txt` PASS.
  Lane `tmp/` pinned and cleaned; no generated clutter, compiler, heavy job,
  external scratch, Git write, worktree, or delegation.

## Lightweight verification already run (no compiler)

```sh
mkdir -p .bloodos/work/team-fd-table/tmp
TMPDIR="$PWD/.bloodos/work/team-fd-table/tmp" \
  PYTHONDONTWRITEBYTECODE=1 python3 -B \
  .bloodos/work/team-fd-table/scripts/verify_lightweight.py
```

Individual commands from checkout root:

```sh
python3 -B .bloodos/work/team-fd-table/scripts/static_check.py
python3 -B .bloodos/work/team-fd-table/scripts/make_pins.py --check
python3 -B .bloodos/work/team-fd-table/scripts/stage.py --verify-only
python3 -B .bloodos/work/team-fd-table/scripts/run_fixtures.py
python3 -B .bloodos/work/team-fd-table/scripts/run_fixtures.py \
  --model .bloodos/work/team-fd-table/evidence/pre_correction/fd_model_baseline.py
python3 -B .bloodos/work/team-fd-table/scripts/oracle.py
python3 -B .bloodos/work/team-fd-table/scripts/run_fixtures.py \
  --out .bloodos/work/team-fd-table/evidence/fixtures.txt
```

## Deferred serialized heavy handoff (NOT run; compiler/VM/native UNKNOWN)

Run only in an authorized serialized heavy slot from checkout root, with pinned
warm toolchain/isolated `.bloodos` scratch/cache under this lane, using the
generated clean `stage/` (read-only published VFS + lane sources; no shared
cache writes). Do not modify published inputs; correct only lane files and
regenerate pins/stage/evidence if compile reveals Blood syntax/type/borrow
issues:

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- bash -lc '
  set -euo pipefail
  ROOT="$PWD"
  BASE="$ROOT/.bloodos/work/team-fd-table"
  python3 -B "$BASE/scripts/stage.py" --verify-only
  SC="$BASE/gated"
  rm -rf "$SC"
  mkdir -p -m 0700 "$SC/tmp" "$SC/cache" "$SC/cache/pkg" "$SC/xdg" \
    "$SC/db-check" "$SC/db-test" "$SC/db-lint" "$SC/art"
  export TMPDIR="$SC/tmp" TMP="$SC/tmp" TEMP="$SC/tmp"
  export XDG_CACHE_HOME="$SC/xdg"
  export BLOOD_CACHE_DIR="$SC/cache" BLOOD_PKG_CACHE="$SC/cache/pkg"
  export BLOOD_JOBS=1 BLOOD_THREADS=1 PYTHONDONTWRITEBYTECODE=1
  source "$ROOT/.bloodos/toolchains/bloodos-toolchain/env.sh"
  ( cd "$BASE/stage" && blood --db "$SC/db-check" check . )
  ( cd "$BASE/stage" && blood --db "$SC/db-lint" lint . )
  ( cd "$BASE/stage" && blood --db "$SC/db-test" test --engine vm . )
  ( cd "$BASE/stage" && BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 \
      BLOOD_DEV_STANDALONE=freestanding blood --db "$SC/db-test" \
      build --dev fdtable.demo.main -o "$SC/art/fdtable-demo" )
  "$SC/art/fdtable-demo"
  rm -rf "$SC"
'
```

The exact toolchain env invocation and DB path syntax must be validated against
the current pinned `env.sh` before running; do not bypass the heavy gate. No
compiler was invoked in this lightweight pass.

## Open items / non-claims

- Blood `check`/`lint`/VM tests and standalone `fdtable.demo` build/run remain
  deferred; source/tests/demo are uncompiled, so hidden Blood borrow/type/lint
  issues may still exist. The stage's `vfs.blood` alone may require package
  layout/toolchain staging adjustments during the gated handoff.
- Host Python model/oracle/fixtures are not Blood execution, kernel/syscall/ABI,
  filesystem/file data/devices/permissions, fork/multi-process, close_range,
  concurrency/thread/SMP, security, performance, Ubuntu compatibility, or
  booted-OS/release evidence.
- Primary source comparison is research input; no Linux compatibility claim.
