#!/usr/bin/env bash
# Bounded phase-measurement probe using existing seed-compiler profile primitives.
# This script only runs `load --stage-only` and scoped `check` requests; it never
# builds, links, emits objects, writes a std-store, retries, or falls back.
# Launch only through the default heavy gate:
#   python3 -B coordination/scripts/heavy_job.py run -- \
#     bash .bloodos/work/compiler-memory/phase_probe.sh
set -euo pipefail
umask 077
LC_ALL=C
export LC_ALL

die() {
    printf 'phase-probe: %s\n' "$*" >&2
    exit 2
}

SELF_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)" || die "cannot resolve script directory"
ROOT="$(CDPATH= cd -- "$SELF_DIR/../../.." && pwd -P)" || die "cannot resolve repository root"
[ "$(realpath -e -- "$ROOT")" = "$ROOT" ] || die "repository root must be physical"
for d in "$ROOT/.bloodos" "$ROOT/.bloodos/work" "$ROOT/.bloodos/work/compiler-memory" "$SELF_DIR"; do
    [ -d "$d" ] && [ ! -L "$d" ] || die "refusing missing or symlinked path $d"
done
[ "$(realpath -e -- "$SELF_DIR")" = "$ROOT/.bloodos/work/compiler-memory" ] || die "script is not in the task directory"
WATCHDOG="$SELF_DIR/phase_probe_watchdog.py"
SELF="$SELF_DIR/phase_probe.sh"
[ -f "$WATCHDOG" ] && [ ! -L "$WATCHDOG" ] || die "missing watchdog $WATCHDOG"

heavy_gate_verified() {
    [ "${BLOODOS_HEAVY_SERIAL:-}" = "1" ] || return 1
    [ "${BLOODOS_BUILD_JOBS:-}" = "1" ] || return 1
    local uid rel cg base
    uid="$(id -u)"
    rel="$(sed -n 's/^0:://p' /proc/self/cgroup 2>/dev/null | head -n 1)"
    [ -n "$rel" ] || return 1
    base="${rel##*/}"
    [ "$base" = "bloodos-heavy-${uid}.scope" ] || return 1
    cg="/sys/fs/cgroup/${rel#/}"
    [ -d "$cg" ] || return 1
    [ "$(cat "$cg/memory.max" 2>/dev/null)" = "4294967296" ] || return 1
    [ "$(cat "$cg/memory.high" 2>/dev/null)" = "3221225472" ] || return 1
    [ "$(cat "$cg/memory.swap.max" 2>/dev/null)" = "0" ] || return 1
    [ "$(cat "$cg/pids.max" 2>/dev/null)" = "256" ] || return 1
    return 0
}

if ! heavy_gate_verified; then
    die "refusing ungated run; use: python3 -B $ROOT/coordination/scripts/heavy_job.py run -- bash $SELF"
fi

for cmd in python3 sha256sum stat find cp diff mkdir rm sed awk grep tar patch readlink id env sh realpath; do
    command -v "$cmd" >/dev/null 2>&1 || die "missing required command: $cmd"
done

SHARED_TOOL="$ROOT/.bloodos/toolchains/bloodos-toolchain"
TARBALL="$SHARED_TOOL/source/blood-main-full.tar.gz"
PATCH="$ROOT/toolchain/patches/blood-freestanding.patch"
SEED_ARCHIVE="$SHARED_TOOL/blood-0.0.23-linux-x86_64.tar.gz"
SEED_BLOOD="$SHARED_TOOL/v0.0.23/blood"
CLANG_BIN="$SHARED_TOOL/temp-deps/root/usr/lib/llvm-21/bin"
DEBS_DIR="$SHARED_TOOL/temp-deps/debs"
CLANG_DEB="$DEBS_DIR/clang-21_1%3a21.1.8-6ubuntu1_amd64.deb"
LLD_DEB="$DEBS_DIR/lld-21_1%3a21.1.8-6ubuntu1_amd64.deb"

PIN_PATCH="c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0"
PIN_TARBALL="18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178"
PIN_SEED_ARCHIVE="22bc7b4896607dfc0d69dab91db54416b94367b81646e77d12054f682866ec9a"
PIN_SEED_COMPILER="94a976eface5c6d2aa6e47ecc67791e0efbd041c6cc01b56c430428855e3d654"
PIN_CLANG="412bbe8c60571a1eb06f48fde89635033621caeb01a9b4ee76d46711bae8e932"
PIN_LLD="6a65863a9eba1af6b6e8969f8e96a5ad4df0e8b705f98491a28b1790ce35718c"
PIN_CLANG_DEB="792701d9c82e5f237879cc0bda552d8a127ea24b0c7d520e815aff14bd314b03"
PIN_LLD_DEB="eb4f4208329364938c91d958fcdc3226db032c88ae3529adce13c4f3983c0603"
PIN_STAGE_SCRIPT="34cd8f5b69e35b6e8247209ae1b92dd22893e0f59fa7be228c80f82fbf663207"
PIN_BOOTSTRAP_MEMBERS="f3bbff46d3da4f464b03917b7f75d6452562643f55e6c0bb4e11644e0212fa6b"

check_pin() {
    local path="$1" want="$2" label="$3" mode="${4:-file}" got
    [ -f "$path" ] && [ -r "$path" ] || die "missing or unreadable $label: $path"
    if [ "$mode" = "exec" ]; then
        [ -x "$path" ] || die "not executable $label: $path"
    fi
    got="$(sha256sum -- "$path" | awk '{print $1}')"
    [ "$got" = "$want" ] || die "$label hash mismatch: got $got want $want"
}

check_pin "$PATCH" "$PIN_PATCH" "patch"
check_pin "$TARBALL" "$PIN_TARBALL" "source tarball"
check_pin "$SEED_ARCHIVE" "$PIN_SEED_ARCHIVE" "seed archive"
check_pin "$SEED_BLOOD" "$PIN_SEED_COMPILER" "seed compiler" exec
check_pin "$CLANG_BIN/clang" "$PIN_CLANG" "temporary Clang" exec
check_pin "$CLANG_BIN/lld" "$PIN_LLD" "temporary LLD" exec
check_pin "$CLANG_DEB" "$PIN_CLANG_DEB" "temporary Clang deb"
check_pin "$LLD_DEB" "$PIN_LLD_DEB" "temporary LLD deb"
[ -L "$CLANG_BIN/ld.lld" ] || die "expected ld.lld symlink in pinned Clang bin"
[ "$(readlink -- "$CLANG_BIN/ld.lld")" = "lld" ] || die "unexpected ld.lld symlink target"
[ -x "$CLANG_BIN/ld.lld" ] || die "ld.lld symlink is not executable"

tar_member_sha() {
    local member="$1" got
    got="$(tar -xzOf "$TARBALL" "$member" | sha256sum | awk '{print $1}')" || die "cannot read $member from tarball"
    printf '%s\n' "$got"
}
[ "$(tar_member_sha blood-dev/tools/stage-bootstrap-ws.sh)" = "$PIN_STAGE_SCRIPT" ] || die "tarball stage-bootstrap-ws.sh hash mismatch"
[ "$(tar_member_sha blood-dev/tools/bootstrap-members.txt)" = "$PIN_BOOTSTRAP_MEMBERS" ] || die "tarball bootstrap-members.txt hash mismatch"

PHASE_ROOT="$SELF_DIR/phase-runs"
[ ! -L "$PHASE_ROOT" ] || die "refusing symlinked phase-runs directory"
if [ -e "$PHASE_ROOT" ]; then
    [ -d "$PHASE_ROOT" ] || die "phase-runs path is not a directory"
    existing="$(find "$PHASE_ROOT" -mindepth 1 -maxdepth 1 -print -quit)"
    [ -z "$existing" ] || die "single phase probe already used ($existing); refusing retry"
else
    mkdir -m 0700 "$PHASE_ROOT" || die "cannot create phase-runs directory"
fi
[ "$(realpath -e -- "$PHASE_ROOT")" = "$PHASE_ROOT" ] || die "phase-runs directory escaped task directory"
PROBE="$PHASE_ROOT/probe-001"
[ ! -e "$PROBE" ] && [ ! -L "$PROBE" ] || die "phase probe already exists; refusing retry"
mkdir -m 0700 "$PROBE" || die "cannot reserve phase probe directory"
[ "$(realpath -e -- "$PROBE")" = "$PROBE" ] || die "probe path escaped task directory"
for d in evidence evidence/probes src staged out home tmp xdg-cache xdg-config xdg-data xdg-state; do
    mkdir -m 0700 "$PROBE/$d" || die "cannot create probe subdirectory $d"
    [ ! -L "$PROBE/$d" ] || die "symlinked probe subdirectory $d"
done
EV="$PROBE/evidence"
PROBES="$EV/probes"
SRC="$PROBE/src/blood-dev"
STAGED="$PROBE/staged"
OUT_BLOOD="$PROBE/out/blood"
CACHE_ROOT="$PROBE/xdg-cache/blood"

write_input_state() {
    local out="$1"
    local paths=(
        "patch=$PATCH"
        "source_tarball=$TARBALL"
        "seed_archive=$SEED_ARCHIVE"
        "seed_compiler=$SEED_BLOOD"
        "temp_clang=$CLANG_BIN/clang"
        "temp_lld=$CLANG_BIN/lld"
        "temp_ld_lld=$CLANG_BIN/ld.lld"
        "temp_clang_deb=$CLANG_DEB"
        "temp_lld_deb=$LLD_DEB"
    )
    {
        for entry in "${paths[@]}"; do
            role="${entry%%=*}"
            path="${entry#*=}"
            printf '%s path=%s\n' "$role" "$path"
            if [ -L "$path" ]; then
                printf 'link=%s\n' "$(readlink -- "$path")"
            fi
            if [ -e "$path" ]; then
                stat -Lc 'stat=%F size=%s mtime=%Y' -- "$path"
                if [ -f "$path" ]; then
                    sha256sum -- "$path"
                fi
            else
                printf 'stat=absent\n'
            fi
        done
        for p in "$SHARED_TOOL" "$SHARED_TOOL/source" "$SHARED_TOOL/v0.0.23" "$SHARED_TOOL/temp-deps" "$SHARED_TOOL/freestanding-toolchain"; do
            if [ -e "$p" ]; then
                stat -c 'dir=%n type=%F mtime=%Y' -- "$p"
            else
                printf 'dir=%s absent\n' "$p"
            fi
        done
    } > "$out"
}

attempt_fail() {
    local reason="$1" rc="${2:-2}"
    if [ -n "${EV:-}" ] && [ -d "$EV" ]; then
        {
            printf 'RESULT=FAIL\nreason=%s\nexit_code=%s\n' "$reason" "$rc"
        } > "$EV/summary.log" 2>/dev/null || true
        if [ -f "$EV/inputs-before.log" ]; then
            write_input_state "$EV/inputs-after.log" 2>/dev/null || true
            diff -u "$EV/inputs-before.log" "$EV/inputs-after.log" > "$EV/inputs-preservation.diff" 2>/dev/null || true
        fi
    fi
    printf 'phase-probe: FAIL: %s\n' "$reason" >&2
    exit "$rc"
}

write_input_state "$EV/inputs-before.log"
{
    printf 'started_utc=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf 'repo_root=%s\n' "$ROOT"
    printf 'probe=%s\n' "$PROBE"
    printf 'self_sha256=%s\n' "$(sha256sum -- "$SELF" | awk '{print $1}')"
    printf 'watchdog_sha256=%s\n' "$(sha256sum -- "$WATCHDOG" | awk '{print $1}')"
    printf 'single_probe=probe-001\n'
    printf 'commands=load --stage-only; scoped check only (no build/compile/emit)\n'
    printf 'retry=forbidden\n'
    printf 'fallback_full_build=forbidden\n'
    printf 'cgroup=%s\n' "$(tr '\n' ';' < /proc/self/cgroup)"
    printf 'rel_cgroup=%s\n' "$(sed -n 's/^0:://p' /proc/self/cgroup | head -n 1)"
    printf 'memory.high=%s\n' "$(cat "/sys/fs/cgroup/$(sed -n 's/^0:://p' /proc/self/cgroup | head -n 1 | sed 's#^/##')/memory.high")"
    printf 'memory.max=%s\n' "$(cat "/sys/fs/cgroup/$(sed -n 's/^0:://p' /proc/self/cgroup | head -n 1 | sed 's#^/##')/memory.max")"
    printf 'memory.swap.max=%s\n' "$(cat "/sys/fs/cgroup/$(sed -n 's/^0:://p' /proc/self/cgroup | head -n 1 | sed 's#^/##')/memory.swap.max")"
    printf 'pids.max=%s\n' "$(cat "/sys/fs/cgroup/$(sed -n 's/^0:://p' /proc/self/cgroup | head -n 1 | sed 's#^/##')/pids.max")"
} > "$EV/context.log"

if ! tar -xzf "$TARBALL" -C "$PROBE/src" blood-dev > "$EV/extract.log" 2>&1; then
    attempt_fail "pinned tarball extraction failed" 43
fi
[ -d "$SRC" ] && [ ! -L "$SRC" ] || attempt_fail "extracted source root missing" 43
[ -f "$SRC/package.blood" ] && [ ! -L "$SRC/package.blood" ] || attempt_fail "staging input package.blood missing" 43
[ -f "$SRC/tools/stage-bootstrap-ws.sh" ] && [ ! -L "$SRC/tools/stage-bootstrap-ws.sh" ] || attempt_fail "staging script missing" 43
[ -f "$SRC/tools/bootstrap-members.txt" ] && [ ! -L "$SRC/tools/bootstrap-members.txt" ] || attempt_fail "member list missing" 43
[ "$(sha256sum -- "$SRC/tools/stage-bootstrap-ws.sh" | awk '{print $1}')" = "$PIN_STAGE_SCRIPT" ] || attempt_fail "extracted staging script hash mismatch" 43
[ "$(sha256sum -- "$SRC/tools/bootstrap-members.txt" | awk '{print $1}')" = "$PIN_BOOTSTRAP_MEMBERS" ] || attempt_fail "extracted member list hash mismatch" 43
expected_members="$(printf '%s\n' std compiler pkg/binfmt pkg/core pkg/diff pkg/verify)"
actual_members="$(sed -e 's/[[:space:]]*$//' -e '/^[[:space:]]*#/d' -e '/^[[:space:]]*$/d' "$SRC/tools/bootstrap-members.txt")"
[ "$actual_members" = "$expected_members" ] || attempt_fail "unexpected bootstrap member list" 43
if ! { ( CDPATH= cd -- "$SRC" && patch -p1 --batch --forward --no-backup-if-mismatch < "$PATCH" ); } > "$EV/patch.log" 2>&1; then
    attempt_fail "pinned patch apply failed" 44
fi
[ "$(sha256sum -- "$SRC/tools/stage-bootstrap-ws.sh" | awk '{print $1}')" = "$PIN_STAGE_SCRIPT" ] || attempt_fail "patch changed staging script" 44
[ "$(sha256sum -- "$SRC/tools/bootstrap-members.txt" | awk '{print $1}')" = "$PIN_BOOTSTRAP_MEMBERS" ] || attempt_fail "patch changed member list" 44
if ! sh "$SRC/tools/stage-bootstrap-ws.sh" "$STAGED" "$SRC" > "$EV/staging.log" 2>&1; then
    attempt_fail "pinned bootstrap staging failed" 45
fi
[ -d "$STAGED" ] && [ ! -L "$STAGED" ] || attempt_fail "staged workspace missing" 45
[ "$(cat "$STAGED/workspace.blood" 2>/dev/null)" = 'Workspace { members: ["std", "compiler", "pkg/*"] }' ] || attempt_fail "staged workspace manifest mismatch" 45
for p in compiler/ir compiler/drive_core compiler/query compiler/emit; do
    [ -d "$STAGED/$p" ] || attempt_fail "phase target directory missing: $p" 45
done

REL_CG="$(sed -n 's/^0:://p' /proc/self/cgroup | head -n 1)"
[ -n "$REL_CG" ] || attempt_fail "cannot derive cgroup path" 46
CG_DIR="/sys/fs/cgroup/${REL_CG#/}"
[ -d "$CG_DIR" ] || attempt_fail "cgroup directory missing" 46
PYTHON_BIN="$(command -v python3)"
ENV_BIN="$(command -v env)"
CHILD_PATH="$CLANG_BIN:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
PROBE_START="$(date +%s)"
TOTAL_BUDGET_S=900
PHASES_RUN=0
PHASES_OK=1
FAILED_PHASE="none"
FAILED_RC=0

run_phase() {
    local name="$1"
    shift
    local now elapsed
    now="$(date +%s)"
    elapsed=$((now - PROBE_START))
    if [ "$elapsed" -ge "$TOTAL_BUDGET_S" ]; then
        printf 'skipped=budget\nelapsed_s=%s\n' "$elapsed" > "$PROBES/$name.meta"
        FAILED_PHASE="$name"
        FAILED_RC=79
        return 79
    fi
    local log="$PROBES/$name.progress.log"
    local build_log="$PROBES/$name.stdout.log"
    local result="$PROBES/$name.watchdog.json"
    local console_log="$PROBES/$name.console.log"
    local rc=0
    printf 'phase=%s elapsed_before_s=%s\n' "$name" "$elapsed" >> "$EV/steps.log"
    set +e
    "$ENV_BIN" -i \
        PATH="$CHILD_PATH" \
        HOME="$PROBE/home" \
        TMPDIR="$PROBE/tmp" TMP="$PROBE/tmp" TEMP="$PROBE/tmp" \
        XDG_CACHE_HOME="$PROBE/xdg-cache" \
        XDG_CONFIG_HOME="$PROBE/xdg-config" \
        XDG_DATA_HOME="$PROBE/xdg-data" \
        XDG_STATE_HOME="$PROBE/xdg-state" \
        BLOOD_STD_STORE=0 \
        BLOOD_OBJ_CACHE=0 \
        BLOOD_JOBS=1 \
        BLOOD_THREADS=1 \
        BLOOD_JOBSERVER=0 \
        BLOOD_QUERY_PROFILE=1 \
        PYTHONDONTWRITEBYTECODE=1 \
        LANG=C LC_ALL=C \
        "$PYTHON_BIN" -B "$WATCHDOG" \
            --repo-root "$ROOT" \
            --allow-write-root "$PROBE" \
            --cgroup-dir "$CG_DIR" \
            --child-cwd "$STAGED" \
            --out-path "$OUT_BLOOD" \
            --cache-root "$CACHE_ROOT" \
            --log "$log" \
            --result "$result" \
            --build-log "$build_log" \
            --interval 5 \
            --wall-timeout 300 \
            --stall-window 90 \
            --log-max-bytes 1048576 \
            --build-log-max-bytes 1048576 \
            -- "$SEED_BLOOD" --self-profile-json "$@" \
        > "$console_log" 2>&1
    rc=$?
    set -e
    PHASES_RUN=$((PHASES_RUN + 1))
    {
        printf 'phase=%s\nrc=%s\nelapsed_after_s=%s\n' "$name" "$rc" "$(( $(date +%s) - PROBE_START ))"
    } > "$PROBES/$name.meta"
    if grep -q '^{"profile":1,' "$build_log" 2>/dev/null; then
        printf 'profile_json=present\n' >> "$PROBES/$name.meta"
    else
        printf 'profile_json=absent\n' >> "$PROBES/$name.meta"
    fi
    if grep -qE '^(query files=|ns |admit |v2 roots=|query_release )' "$build_log" 2>/dev/null; then
        printf 'query_profile_lines=present\n' >> "$PROBES/$name.meta"
    else
        printf 'query_profile_lines=absent\n' >> "$PROBES/$name.meta"
    fi
    if [ "$rc" -ne 0 ]; then
        FAILED_PHASE="$name"
        FAILED_RC="$rc"
        PHASES_OK=0
    fi
    return "$rc"
}

if ! run_phase load_stage load --stage-only .; then PHASES_OK=0; fi
if [ "$PHASES_OK" -eq 1 ]; then if ! run_phase check_compiler_ir check compiler/ir; then PHASES_OK=0; fi; fi
if [ "$PHASES_OK" -eq 1 ]; then if ! run_phase check_compiler_drive_core check compiler/drive_core; then PHASES_OK=0; fi; fi
if [ "$PHASES_OK" -eq 1 ]; then if ! run_phase check_compiler_query check compiler/query; then PHASES_OK=0; fi; fi
if [ "$PHASES_OK" -eq 1 ]; then if ! run_phase check_compiler_emit check compiler/emit; then PHASES_OK=0; fi; fi
if [ "$PHASES_OK" -eq 1 ]; then if ! run_phase check_compiler_all check compiler/; then PHASES_OK=0; fi; fi
if [ "$PHASES_OK" -eq 1 ]; then if ! run_phase check_workspace_all check .; then PHASES_OK=0; fi; fi

PROFILE_JSON="$PROBES/profiles.jsonl"
QUERY_PROFILE="$PROBES/query-profile.txt"
: > "$PROFILE_JSON"
: > "$QUERY_PROFILE"
for f in "$PROBES"/*.stdout.log; do
    [ -f "$f" ] || continue
    grep '^{"profile":1,' "$f" >> "$PROFILE_JSON" 2>/dev/null || true
    grep -E '^(query files=|ns |admit |v2 roots=|query_release |phase )' "$f" >> "$QUERY_PROFILE" 2>/dev/null || true
done

write_input_state "$EV/inputs-after.log"
PRESERVED=1
if ! diff -u "$EV/inputs-before.log" "$EV/inputs-after.log" > "$EV/inputs-preservation.diff" 2>/dev/null; then
    PRESERVED=0
fi
if [ "$PRESERVED" -ne 1 ]; then
    RESULT="FAIL_INPUT_CHANGED"
    EXIT_CODE=42
elif [ "$PHASES_OK" -eq 1 ]; then
    RESULT="PASS_PHASE_PROBE_COMPLETED"
    EXIT_CODE=0
else
    RESULT="FAIL_PHASE_PROBE_STOPPED"
    EXIT_CODE="$FAILED_RC"
fi
{
    printf 'RESULT=%s\n' "$RESULT"
    printf 'phases_run=%s\n' "$PHASES_RUN"
    printf 'failed_phase=%s\n' "$FAILED_PHASE"
    printf 'failed_rc=%s\n' "$FAILED_RC"
    printf 'exit_code=%s\n' "$EXIT_CODE"
    printf 'inputs_preserved=%s\n' "$([ "$PRESERVED" -eq 1 ] && echo yes || echo no)"
    printf 'single_probe=probe-001\n'
    printf 'build_command_run=no\n'
    printf 'fallback_full_build=no\n'
    printf 'retry_performed=no\n'
    printf 'probe=%s\n' "$PROBE"
} > "$EV/summary.log"
printf 'phase-probe: %s phases=%s failed=%s rc=%s evidence=%s\n' "$RESULT" "$PHASES_RUN" "$FAILED_PHASE" "$EXIT_CODE" "$EV" >&2
exit "$EXIT_CODE"
