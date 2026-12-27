#!/bin/bash
# Warm-only gated rerun for the portable verification/ipc/waitset-timed
# publication package. Run only through coordination/scripts/heavy_job.py
# run -- <this script>; never nested and fail-closed outside the verified
# default heavy scope.
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
LANE="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)"
ROOT=""
d="$LANE"
while [ "$d" != "/" ]; do
    if [ -f "$d/PROJECT.md" ]; then ROOT="$d"; break; fi
    d="$(dirname -- "$d")"
done
lanes_scratch=".bloodos"
lane_fail() { printf 'run_gated: %s\n' "$*" >&2; exit 2; }
[ -n "$ROOT" ] || lane_fail "cannot locate checkout root"
[ "$(CDPATH= cd -- "$LANE" && pwd -P)" = "$LANE" ] || lane_fail "lane path not canonical"
case "$LANE" in
    "$ROOT/$lanes_scratch/private"|"$ROOT/$lanes_scratch/private/"*) lane_fail "private lane forbidden";;
    "$ROOT/$lanes_scratch/work/"*) ;;
    "$ROOT/verification/ipc/waitset-timed") ;;
    "$ROOT/verification/ipc/waitset-timed/"*) lane_fail "lane must be the package root";;
    *) lane_fail "lane must be verification package root or checkout scratch work lane";;
esac

# Fail closed unless already inside the verified default heavy-job scope.
[ "${BLOODOS_HEAVY_SERIAL:-}" = "1" ] || lane_fail "must run through coordination/scripts/heavy_job.py"
[ "${BLOODOS_BUILD_JOBS:-}" = "1" ] || lane_fail "serial BLOODOS_BUILD_JOBS=1 missing"
uid="$(id -u)"
cg_rel="$(sed -n 's/^0:://p' /proc/self/cgroup 2>/dev/null | head -n 1)"
[ -n "$cg_rel" ] || lane_fail "cannot observe cgroup v2 membership"
[ "${cg_rel##*/}" = "bloodos-heavy-${uid}.scope" ] || lane_fail "not inside bloodos-heavy-${uid}.scope"
cg="/sys/fs/cgroup/${cg_rel#/}"
[ -d "$cg" ] || lane_fail "owned cgroup path missing"
[ "$(cat "$cg/memory.max" 2>/dev/null || true)" = "4294967296" ] || lane_fail "cgroup memory.max is not 4 GiB"
[ "$(cat "$cg/memory.high" 2>/dev/null || true)" = "3221225472" ] || lane_fail "cgroup memory.high is not 3 GiB"
[ "$(cat "$cg/memory.swap.max" 2>/dev/null || true)" = "0" ] || lane_fail "cgroup memory.swap.max is not 0"
[ "$(cat "$cg/pids.max" 2>/dev/null || true)" = "256" ] || lane_fail "cgroup pids.max is not 256"

TOOL="${BLOODOS_TOOLCHAIN:-$ROOT/$lanes_scratch/toolchains/bloodos-toolchain}"
case "$TOOL" in /*) ;; *) lane_fail "BLOODOS_TOOLCHAIN must be absolute";; esac
TOOL_REAL="$(realpath -m -- "$TOOL")" || lane_fail "cannot resolve toolchain"
[ "$TOOL_REAL" = "$TOOL" ] || lane_fail "toolchain path is not canonical"
[ ! -L "$TOOL" ] || lane_fail "toolchain must not be a symlink"
case "$TOOL" in
    "$ROOT/$lanes_scratch"|"$ROOT/$lanes_scratch/"|"$ROOT/$lanes_scratch/private"|"$ROOT/$lanes_scratch/private/"*) lane_fail "forbidden toolchain path";;
    "$ROOT/$lanes_scratch/"*) ;;
    *) lane_fail "toolchain must stay inside checkout scratch";;
esac

STAGE="$LANE/stage"
[ -d "$STAGE" ] || lane_fail "stage directory missing"
[ ! -L "$STAGE" ] || lane_fail "stage must not be a symlink"
[ -f "$STAGE/MANIFEST.sha256" ] || lane_fail "stage manifest missing"
( cd "$STAGE" && sha256sum -c MANIFEST.sha256 >/dev/null ) || lane_fail "stage manifest mismatch"
PRIV_PAT="/""home/|/""sri""jan|\\""$lanes_scratch/"
if grep -R -n -E "$PRIV_PAT" "$STAGE" >/dev/null 2>&1; then
    lane_fail "portable stage contains host path"
fi

RUN_ID="${BLOODOS_WAITSET_TIMED_RUNTIME_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$$}"
case "$RUN_ID" in ''|*/*|*..*|*' '*) lane_fail "invalid BLOODOS_WAITSET_TIMED_RUNTIME_RUN_ID";; esac
EV="$LANE/evidence/gated/$RUN_ID"
[ ! -e "$EV" ] || lane_fail "gated evidence directory already exists"
SCR="$LANE/.gated-scratch-$RUN_ID"
case "$SCR" in
    "$ROOT/$lanes_scratch/private"|"$ROOT/$lanes_scratch/private/"*) lane_fail "private scratch forbidden";;
esac
[ ! -e "$SCR" ] && [ ! -L "$SCR" ] || lane_fail "gated scratch already exists"
mkdir -p -m 0700 "$SCR" "$SCR/tmp" "$SCR/home" "$SCR/cache" "$SCR/pkg" "$SCR/art" \
    "$SCR/db/check" "$SCR/db/lint" "$SCR/db/test" "$SCR/db/build"
chmod 0700 "$SCR" "$SCR/tmp" "$SCR/home" "$SCR/cache" "$SCR/pkg" "$SCR/art" \
    "$SCR/db" "$SCR/db/check" "$SCR/db/lint" "$SCR/db/test" "$SCR/db/build"
[ "$(realpath -m -- "$SCR")" = "$SCR" ] || lane_fail "scratch path not canonical"
[ "$(realpath -m -- "$SCR")" = "$LANE/.gated-scratch-$RUN_ID" ] || lane_fail "scratch path escaped lane"
cleanup() {
    if [ -n "${SCR:-}" ]; then rm -rf -- "$SCR"; fi
}
trap cleanup EXIT

mkdir -p -m 0700 "$EV"
mkdir -p -m 0700 "$LANE/evidence/gated"
chmod 0700 "$EV"

# Pin private 0700 tmp, private home and cache inside this lane; reject fallbacks.
export HOME="$SCR/home"
export TMPDIR="$SCR/tmp" TMP="$SCR/tmp" TEMP="$SCR/tmp"
export XDG_CACHE_HOME="$SCR/cache"
export BLOODOS_TOOLCHAIN="$TOOL"
export BLOODOS_TMPDIR="$SCR/tmp"
export BLOOD_CACHE_DIR="$SCR/cache"
if [ -f "$TOOL/env.sh" ]; then
    # shellcheck disable=SC1090
    . "$TOOL/env.sh"
fi
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
unset BLOOD_CACHE_DIR BLOOD_PKG_CACHE BLOOD_OBJ_CACHE BLOOD_STD_STORE
export HOME="$SCR/home"
export TMPDIR="$SCR/tmp" TMP="$SCR/tmp" TEMP="$SCR/tmp"
export XDG_CACHE_HOME="$SCR/cache"
export BLOOD_JOBS=1 BLOOD_THREADS=1
[ -x "$BLOOD" ] || lane_fail "missing pinned Blood compiler"

validate_private_env() {
    [ "${HOME:-}" = "$SCR/home" ] || lane_fail "HOME escaped private lane home"
    [ "${TMPDIR:-}" = "$SCR/tmp" ] || lane_fail "TMPDIR escaped private lane tmp"
    [ "${TMP:-}" = "$SCR/tmp" ] || lane_fail "TMP escaped private lane tmp"
    [ "${TEMP:-}" = "$SCR/tmp" ] || lane_fail "TEMP escaped private lane tmp"
    [ "${XDG_CACHE_HOME:-}" = "$SCR/cache" ] || lane_fail "XDG_CACHE_HOME escaped private lane cache"
    [ "${BLOODOS_TMPDIR:-}" = "$SCR/tmp" ] || lane_fail "BLOODOS_TMPDIR escaped private lane tmp"
    for key in BLOOD_CACHE_DIR BLOOD_PKG_CACHE BLOOD_OBJ_CACHE BLOOD_STD_STORE; do
        if [ -n "${!key+x}" ]; then lane_fail "explicit cache override must be unset: $key"; fi
    done
    case "$HOME" in
        "$ROOT/$lanes_scratch/tmp/heavy-job"|"$ROOT/$lanes_scratch/cache/heavy-job"|"$ROOT/$lanes_scratch/work/heavy-job/home"|"$ROOT/$lanes_scratch/tmp"|"$ROOT/$lanes_scratch/cache")
            lane_fail "fallback private path rejected";;
    esac
    for dir in "$SCR" "$SCR/tmp" "$SCR/home" "$SCR/cache"; do
        [ -d "$dir" ] && [ ! -L "$dir" ] || lane_fail "private directory missing/symlink"
        [ "$(stat -c %a "$dir")" = "700" ] || lane_fail "private directory mode not 0700"
        [ "$(stat -c %u "$dir")" = "$uid" ] || lane_fail "private directory owner mismatch"
        [ "$(realpath -m -- "$dir")" = "$dir" ] || lane_fail "private directory not canonical"
        case "$dir" in "$SCR"|"$SCR"/*) ;; *) lane_fail "private directory outside scratch";; esac
    done
    case "$SCR" in "$LANE"/.gated-scratch-*) ;; *) lane_fail "scratch outside lane";; esac
    [ -x "$BLOOD" ] || lane_fail "compiler unavailable"
}

sanitize() {
    local user
    user="$(id -un)"
    awk -v root="$ROOT" -v lane="$LANE" -v user="$user" '
    function rep(s, from, to,    out, idx) {
        if (from == "") return s
        out = ""
        while ((idx = index(s, from)) > 0) {
            out = out substr(s, 1, idx - 1) to
            s = substr(s, idx + length(from))
        }
        return out s
    }
    {
        line = $0
        line = rep(line, lane, "<lane>")
        line = rep(line, root, "<root>")
        gsub(/\/home\/[A-Za-z0-9._-]+/, "/home/<user>", line)
        line = rep(line, user, "<user>")
        print line
    }'
}

RUN_START="$EV/run.txt"
{
    printf 'lane=%s\n' "${LANE#"$ROOT"/}"
    printf 'isolation=isolated-copy-of-portable-publication-candidate\n'
    printf 'scope=warm-only Blood check/lint/test-list/vm-tests/standalone-x64-build-run\n'
    printf 'private_binding=HOME,TMPDIR,TMP,TEMP,XDG_CACHE_HOME private 0700 dirs inside lane scratch; explicit cache env unset\n'
    printf 'fallback_rejection=env mismatch/symlink/mode/owner and compiler ignoring-cache-directory marker fail closed\n'
    printf 'injected_exhaustion=model-only; native stage next_order absent\n'
    printf 'scratch=cleaned-on-exit\n'
    printf 'stage_manifest_sha256=%s\n' "$(sha256sum "$STAGE/MANIFEST.sha256" | cut -d' ' -f1)"
} > "$RUN_START"

cp -a "$STAGE"/. "$SCR/pkg/"
validate_private_env
{
    "$LANE/scripts/static_preflight.sh"
} 2>&1 | sanitize > "$EV/static-preflight.log" \
    || lane_fail "static preflight failed inside scope (shell-native reduced-coverage check)"
grep -q '^pins: PASS ' "$EV/static-preflight.log" || lane_fail "pins preflight did not pass"
grep -q '^stage: PASS ' "$EV/static-preflight.log" || lane_fail "stage preflight did not pass"
grep -q '^STATIC_PREFLIGHT_PASS ' "$EV/static-preflight.log" || lane_fail "static preflight did not pass"

status_file="$EV/status.txt"
mark_fail() {
    local step="$1" rc="$2"
    [ "$rc" -ne 0 ] || rc=1
    printf 'status=FAIL\nearliest_failure_step=%s\nrc=%s\nscratch=cleaned-on-exit\n' \
        "$step" "$rc" > "$status_file"
    printf 'GATED_HANDOFF_FAIL step=%s rc=%s evidence=evidence/gated/%s\n' \
        "$step" "$rc" "$RUN_ID" >&2
    exit "$rc"
}

run_step() {
    local step="$1"; shift
    validate_private_env
    local rc=0
    set +e
    ( cd "$SCR/pkg" && "$@" ) 2>&1 | sanitize > "$EV/$step.log"
    rc=${PIPESTATUS[0]}
    set -e
    if grep -q "ignoring cache directory" "$EV/$step.log"; then
        printf 'REFUSED compiler cache external fallback marker in %s\n' "$step" >> "$EV/$step.log"
        mark_fail "${step}-cache-fallback" 2
    fi
    [ "$rc" -eq 0 ] || mark_fail "$step" "$rc"
}

require_contract() {
    local step="$1" kind="$2"
    local file="${3:-$EV/$step.log}"
    local rc=0
    set +e
    "$LANE/scripts/gate_contract.sh" "$kind" "$file" \
        >> "$EV/contract-check.log" 2>&1
    rc=$?
    set -e
    [ "$rc" -eq 0 ] || mark_fail "${step}-contract" "$rc"
}

run_step check "$BLOOD" --db "$SCR/db/check" check .
require_contract check check
run_step lint "$BLOOD" --db "$SCR/db/lint" lint .
require_contract lint lint
run_step test-list "$BLOOD" --db "$SCR/db/test" test --list .
require_contract test-list test-list
run_step test-vm timeout 180 "$BLOOD" --db "$SCR/db/test" test --engine vm .
require_contract test-vm test-vm
run_step build env PATH="/usr/bin:/bin" BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 \
    BLOOD_DEV_STANDALONE=1 "$BLOOD" --db "$SCR/db/build" \
    build --dev waitset_deadlines.demo.main -o "$SCR/art/waitset-deadlines-demo"
[ -x "$SCR/art/waitset-deadlines-demo" ] || mark_fail build-missing-binary 1
{
    file "$SCR/art/waitset-deadlines-demo" || true
    readelf -h "$SCR/art/waitset-deadlines-demo" || true
    readelf -lW "$SCR/art/waitset-deadlines-demo" || true
    readelf -d "$SCR/art/waitset-deadlines-demo" || true
    sha256sum "$SCR/art/waitset-deadlines-demo" || true
} 2>&1 | sanitize > "$EV/binary.txt"
require_contract binary binary "$EV/binary.txt"
validate_private_env
set +e
( cd "$SCR/pkg" && "$SCR/art/waitset-deadlines-demo" ) 2>&1 | sanitize > "$EV/demo-run.log"
demo_rc=${PIPESTATUS[0]}
set -e
printf 'demo_exit=%s\n' "$demo_rc" >> "$EV/demo-run.log"
[ "$demo_rc" -eq 0 ] || mark_fail demo-run "$demo_rc"
run_step pkg-sha256 sha256sum -c MANIFEST.sha256
require_contract pkg-sha256 pkg-sha256

printf 'status=PASS\ndemo_exit=0\nscratch=cleaned-on-exit\n' > "$status_file"
printf 'GATED_HANDOFF_PASS evidence=evidence/gated/%s\n' "$RUN_ID"
