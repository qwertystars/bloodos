#!/bin/bash
# Warm-only gated handoff for team-clock-runtime isolated published verification copy.
# Run only through coordination/scripts/heavy_job.py run -- <this script>.
# Never nested; fail-closed outside the verified heavy scope. Stops at first failure.
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
LANE="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)"
ROOT=""
d="$LANE"
while [ "$d" != "/" ]; do
    if [ -f "$d/PROJECT.md" ]; then ROOT="$d"; break; fi
    d="$(dirname -- "$d")"
done
fail() { printf 'run_gated: %s\n' "$*" >&2; exit 2; }
[ -n "$ROOT" ] || fail "cannot locate checkout root"
[ "$(CDPATH= cd -- "$LANE" && pwd -P)" = "$LANE" ] || fail "lane path not canonical"
case "$LANE" in
    "$ROOT/<ignored-root>/private"|"$ROOT/<ignored-root>/private/"*) fail "private lane forbidden";;
    "$ROOT/<ignored-root>/work/"*) ;;
    *) fail "lane must remain under checkout <ignored-root>/work";;
esac

# Fail closed unless already inside the verified heavy-job serial scope.
[ "${BLOODOS_HEAVY_SERIAL:-}" = "1" ] || fail "must run through coordination/scripts/heavy_job.py"
[ "${BLOODOS_BUILD_JOBS:-}" = "1" ] || fail "serial BLOODOS_BUILD_JOBS=1 missing"
uid="$(id -u)"
cg_rel="$(sed -n 's/^0:://p' /proc/self/cgroup 2>/dev/null | head -n 1)"
[ -n "$cg_rel" ] || fail "cannot observe cgroup v2 membership"
[ "${cg_rel##*/}" = "bloodos-heavy-${uid}.scope" ] || fail "not inside bloodos-heavy-${uid}.scope"
cg="/sys/fs/cgroup/${cg_rel#/}"
[ -d "$cg" ] || fail "owned cgroup path missing: $cg"
[ "$(cat "$cg/memory.max" 2>/dev/null || true)" = "4294967296" ] || fail "cgroup memory.max is not 4 GiB"
[ "$(cat "$cg/memory.high" 2>/dev/null || true)" = "3221225472" ] || fail "cgroup memory.high is not 3 GiB"
[ "$(cat "$cg/memory.swap.max" 2>/dev/null || true)" = "0" ] || fail "cgroup memory.swap.max is not 0"
[ "$(cat "$cg/pids.max" 2>/dev/null || true)" = "256" ] || fail "cgroup pids.max is not 256"

TOOL="${BLOODOS_TOOLCHAIN:-$ROOT/<ignored-root>/toolchains/bloodos-toolchain}"
case "$TOOL" in /*) ;; *) fail "BLOODOS_TOOLCHAIN must be absolute";; esac
TOOL_REAL="$(realpath -m -- "$TOOL")" || fail "cannot resolve toolchain"
[ "$TOOL_REAL" = "$TOOL" ] || fail "toolchain path is not canonical"
[ ! -L "$TOOL" ] || fail "toolchain must not be a symlink"
case "$TOOL" in
    "$ROOT/<ignored-root>"|"$ROOT/<ignored-root>/"|"$ROOT/<ignored-root>/private"|"$ROOT/<ignored-root>/private/"*) fail "forbidden toolchain path";;
    "$ROOT/<ignored-root>/"*) ;;
    *) fail "toolchain must stay inside checkout <ignored-root>";;
esac

STAGE="$LANE/stage"
[ -d "$STAGE" ] || fail "stage directory missing"
[ ! -L "$STAGE" ] || fail "stage must not be a symlink"
[ -f "$STAGE/MANIFEST.sha256" ] || fail "stage manifest missing"
( cd "$STAGE" && sha256sum -c MANIFEST.sha256 >/dev/null ) || fail "stage manifest mismatch"
python3 -B "$LANE/scripts/stage_candidate.py" --verify-only >/dev/null || fail "stage verify failed"
if grep -R -n -E '<user-home>/[A-Za-z0-9._-]+/' "$STAGE/components/scheduler" >/dev/null 2>&1; then
    fail "portable stage contains host path"
fi
[ -f "$LANE/evidence/native-identities.json" ] || fail "native identities missing"

RUN_ID="${BLOODOS_CLOCK_RUNTIME_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$$}"
case "$RUN_ID" in */*|*..*) fail "invalid BLOODOS_CLOCK_RUNTIME_RUN_ID";; esac
EV="$LANE/evidence/gated/$RUN_ID"
[ ! -e "$EV" ] || fail "gated evidence directory already exists"
mkdir -p -m 0700 "$EV"

SCR="$LANE/.gated-scratch"
case "$SCR" in
    "$ROOT/<ignored-root>/private"|"$ROOT/<ignored-root>/private/"*) fail "private scratch forbidden";;
esac
bash "$LANE/scripts/prepare_scratch.sh" "$SCR" || fail "scratch preparation failed"
[ "$(CDPATH= cd -- "$SCR" && pwd -P)" = "$SCR" ] || fail "scratch path escaped lane"
[ "$(stat -c %a "$SCR/cache")" = "700" ] || fail "scratch cache directory is not private (0700)"
cleanup() { rm -rf "$SCR"; }
trap cleanup EXIT

WORK="$SCR/work"
WORKSPACE="$WORK/workspace"
DB="$WORK/db"
DEMO="$SCR/art/scheduler-demo-x64"
cp -a "$STAGE/components/scheduler/." "$WORKSPACE/"

{
    printf 'lane=<lane>\n'
    printf 'published_commit=1478fe0b1a23dd1f25550e168654c63f7c024fb791fe9eaf4e5f716078e92dc1\n'
    printf 'tail_isolation=isolated-copy-of-published-verification-scheduler-deadline-queue\n'
    printf 'scope=warm-only check/lint/test-list/vm-tests/standalone-build-run; no QEMU/physical/cold claim\n'
    printf 'scratch=cleaned-on-exit\n'
    printf 'stage_manifest_sha256=%s\n' "$(sha256sum "$STAGE/MANIFEST.sha256" | cut -d' ' -f1)"
} > "$EV/run.txt"

if [ -f "$TOOL/env.sh" ]; then
    # shellcheck disable=SC1090
    . "$TOOL/env.sh"
fi
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
[ -x "$BLOOD" ] || fail "missing pinned Blood compiler: $BLOOD"
# Per-job caches/temp/home stay under this lane scratch; never use shared caches.
export BLOOD_CACHE_DIR="$SCR/cache"
export BLOOD_PKG_CACHE="$SCR/cache/pkgcache"
export TMPDIR="$WORK/tmp" TMP="$WORK/tmp" TEMP="$WORK/tmp"
export HOME="$SCR/home" XDG_CACHE_HOME="$SCR/cache/xdg"
export BLOOD_JOBS=1 BLOOD_THREADS=1 PYTHONDONTWRITEBYTECODE=1
export BLOODOS_SANITIZE_ROOT="$ROOT" BLOODOS_SANITIZE_LANE="$LANE"

status_file="$EV/status.txt"
sanitize() { python3 -B "$LANE/scripts/sanitize_stream.py"; }
mark_fail() {
    local step="$1" rc="$2"
    [ "$rc" -ne 0 ] || rc=1
    printf 'status=FAIL\nearliest_failure_step=%s\nrc=%s\nscratch=cleaned\n' "$step" "$rc" \
        > "$status_file"
    printf 'GATED_HANDOFF_FAIL step=%s rc=%s evidence=evidence/gated/%s\n' "$step" "$rc" "$RUN_ID" >&2
    exit "$rc"
}
run_step() {
    local step="$1"; shift
    local rc=0
    set +e
    ( cd "$WORKSPACE" && "$@" ) 2>&1 | sanitize > "$EV/$step.log"
    rc=${PIPESTATUS[0]}
    set -e
    if grep -q "ignoring cache directory" "$EV/$step.log"; then
        mark_fail "${step}-cache-isolation" 1
    fi
    [ "$rc" -eq 0 ] || mark_fail "$step" "$rc"
}

run_step static-check python3 -B scripts/static_check.py
run_step version "$BLOOD" --version
run_step check "$BLOOD" --db "$DB" check .
run_step lint "$BLOOD" --db "$DB" lint .
run_step test-list "$BLOOD" --db "$DB" test --list .
set +e
python3 -B "$LANE/scripts/check_gate_output.py" list "$EV/test-list.log" \
    "$LANE/evidence/native-identities.json" 2>&1 | sanitize > "$EV/identity-check.log"
id_rc=${PIPESTATUS[0]}
set -e
[ "$id_rc" -eq 0 ] || mark_fail identity-check "$id_rc"

run_step test-vm timeout 180 "$BLOOD" --db "$DB" test --engine vm .
set +e
python3 -B "$LANE/scripts/check_gate_output.py" vm "$EV/test-vm.log" \
    "$LANE/evidence/native-identities.json" 2>&1 | sanitize > "$EV/vm-summary-check.log"
vm_rc=${PIPESTATUS[0]}
set -e
[ "$vm_rc" -eq 0 ] || mark_fail vm-summary "$vm_rc"

if PATH="/usr/bin:/bin" command -v clang >/dev/null 2>&1; then
    mark_fail build-clang-on-path 1
fi
set +e
( cd "$WORKSPACE" && PATH="/usr/bin:/bin" BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 \
    BLOOD_DEV_STANDALONE=1 "$BLOOD" --db "$DB" build --dev scheduler.demo.main \
    -o "$DEMO" ) 2>&1 | sanitize > "$EV/build.log"
build_rc=${PIPESTATUS[0]}
set -e
[ "$build_rc" -eq 0 ] || mark_fail build "$build_rc"
[ -x "$DEMO" ] || mark_fail build-missing-binary 1

prop_rc=0
(
    printf '== file ==\n'
    file "$DEMO" || prop_rc=1
    printf '== readelf -d ==\n'
    readelf -d "$DEMO" || prop_rc=1
    printf '== readelf -l ==\n'
    readelf -l "$DEMO" || prop_rc=1
    printf '== ldd ==\n'
    set +e
    ldd "$DEMO" 2>&1
    ldd_rc=$?
    set -e
    printf 'ldd_exit=%s\n' "$ldd_rc"
    printf '== run ==\n'
    set +e
    ( cd "$SCR/art" && ./scheduler-demo-x64 )
    run_rc=$?
    set -e
    printf 'standalone_run_exit=%s\n' "$run_rc"
    [ "$run_rc" -eq 0 ] || prop_rc=1
    printf '== checks ==\n'
    if ! file "$DEMO" | grep -q "statically linked"; then
        printf 'FAIL standalone binary is not static\n'; prop_rc=1
    fi
    if ! readelf -d "$DEMO" | grep -qi "no dynamic section"; then
        printf 'FAIL standalone binary has a dynamic section\n'; prop_rc=1
    fi
    if readelf -l "$DEMO" | grep -q "LOAD.*RW"; then
        printf 'FAIL standalone binary has a writable load segment\n'; prop_rc=1
    fi
    if strings -a "$DEMO" | grep -Eiq 'libc\.so|ld-linux|glibc'; then
        printf 'FAIL standalone binary contains foreign libc strings\n'; prop_rc=1
    fi
    printf '== sha256 ==\n'
    sha256sum "$DEMO" || prop_rc=1
    exit "$prop_rc"
) > "$SCR/standalone.raw" 2>&1 || prop_rc=$?
sanitize < "$SCR/standalone.raw" > "$EV/standalone.txt"
[ "$prop_rc" -eq 0 ] || mark_fail standalone "$prop_rc"
sha256sum "$DEMO" | cut -d' ' -f1 > "$EV/demo-sha256.txt"
( cd "$WORKSPACE" && sha256sum *.blood scripts/static_check.py test.sh blood-lint.json \
    package.blood ) 2>&1 | sanitize > "$EV/pkg-sha256.txt" || true

printf 'status=PASS\ndemo_exit=0\nnative_identities=22\nmodel_verified=host-python-only\nscratch=cleaned\n' \
    > "$status_file"
printf 'GATED_HANDOFF_PASS evidence=evidence/gated/%s\n' "$RUN_ID"
