#!/bin/bash
# Warm-only gated reproduction for verification/ipc/waitset.
# Run only through coordination/scripts/heavy_job.py run -- <this script> [run-id].
# Never nested; fail-closed outside the verified heavy scope.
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
[ "$LANE" = "$ROOT/verification/ipc/waitset" ] || fail "lane must be verification/ipc/waitset"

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

TOOL="${BLOODOS_TOOLCHAIN:-$ROOT/.bloodos/toolchains/bloodos-toolchain}"
case "$TOOL" in /*) ;; *) fail "BLOODOS_TOOLCHAIN must be absolute";; esac
TOOL_REAL="$(realpath -m -- "$TOOL")" || fail "cannot resolve toolchain"
[ "$TOOL_REAL" = "$TOOL" ] || fail "toolchain path is not canonical"
[ ! -L "$TOOL" ] || fail "toolchain must not be a symlink"
case "$TOOL" in
    "$ROOT/.bloodos"|"$ROOT/.bloodos/"|"$ROOT/.bloodos/private"|"$ROOT/.bloodos/private/"*) fail "forbidden toolchain path";;
    "$ROOT/.bloodos/"*) ;;
    *) fail "toolchain must stay inside checkout .bloodos";;
esac

STAGE="$LANE/stage"
[ -d "$STAGE" ] || fail "stage directory missing"
[ ! -L "$STAGE" ] || fail "stage must not be a symlink"
[ -f "$STAGE/MANIFEST.sha256" ] || fail "stage manifest missing"
( cd "$STAGE" && sha256sum -c MANIFEST.sha256 >/dev/null ) || fail "stage manifest mismatch"
if grep -R -n -E '[/]home[/]|[/]Users[/]|[.]bloodos[/]' "$STAGE" >/dev/null 2>&1; then
    fail "portable stage contains host path"
fi
"$LANE/scripts/check_stage.sh" >/dev/null \
    || fail "stage verify/audit failed (shell-native reduced-coverage check)"

TMPBASE="$ROOT/.bloodos/tmp"
[ -d "$TMPBASE" ] && [ ! -L "$TMPBASE" ] || fail "checkout .bloodos/tmp missing or symlinked"
SCR="$TMPBASE/waitset-gated-$$"
case "$SCR" in
    "$ROOT/.bloodos/private"|"$ROOT/.bloodos/private/"*) fail "private scratch forbidden";;
    "$ROOT/.bloodos/tmp/"*) ;;
    *) fail "scratch must remain under checkout .bloodos/tmp";;
esac
[ ! -e "$SCR" ] && [ ! -L "$SCR" ] || fail "scratch path already exists"
mkdir -p -m 0700 "$SCR/tmp" "$SCR/cache" "$SCR/pkg" "$SCR/art" \
    "$SCR/db-check" "$SCR/db-lint" "$SCR/db-test" "$SCR/db-build"
[ "$(CDPATH= cd -- "$SCR" && pwd -P)" = "$SCR" ] || fail "scratch path escaped checkout"
cleanup() { rm -rf "$SCR"; }
trap cleanup EXIT

RUN_ID="${1:-${BLOODOS_WAITSET_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$$}}"
case "$RUN_ID" in */*|*..*) fail "invalid run id";; esac
EV="$LANE/evidence/gated/$RUN_ID"
[ ! -e "$EV" ] || fail "gated evidence directory already exists"
mkdir -p -m 0700 "$EV"
EV_REL="${EV#"$ROOT"}"
EV_DISPLAY="<checkout>${EV_REL}"
sanitize_log() {
    local file="$1" tmp="$1.tmp.$$"
    awk -v root="$ROOT" -v home="$HOME" '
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
        line = rep(line, root, "<checkout>")
        line = rep(line, home, "<home>")
        print line
    }' "$file" > "$tmp" && mv -- "$tmp" "$file"
}
run_logged() {
    local step="$1" logfile="$2"
    shift 2
    set +e
    "$@" > "$EV/$logfile" 2>&1
    local rc=$?
    set -e
    sanitize_log "$EV/$logfile"
    [ "$rc" -eq 0 ] || mark_fail "$step" "$rc"
}
RUN_START="$EV/run.txt"
{
    printf 'lane=verification/ipc/waitset\n'
    printf 'tail_isolation=independently-reproduced-candidate\n'
    printf 'scope=warm-only check/lint/test-list/vm-tests/standalone-build-run; no QEMU/physical/cold claim\n'
    printf 'vm_tests=separate-from-standalone-demo\n'
    printf 'scratch=cleaned-on-exit\n'
    printf 'stage_manifest_sha256=%s\n' "$(sha256sum "$STAGE/MANIFEST.sha256" | cut -d' ' -f1)"
} > "$RUN_START"

cp -a "$STAGE"/*.blood "$STAGE/blood-lint.json" "$STAGE/MANIFEST.sha256" "$STAGE/stage.json" "$SCR/pkg/"

if [ -f "$TOOL/env.sh" ]; then
    # shellcheck disable=SC1090
    . "$TOOL/env.sh"
fi
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
[ -x "$BLOOD" ] || fail "missing pinned Blood compiler: $BLOOD"
# Per-job caches/temp stay under this lane scratch; the pinned compiler rejects
# an explicit BLOOD_CACHE_DIR inside the enclosing checkout, so use XDG_CACHE_HOME.
unset BLOOD_CACHE_DIR BLOOD_PKG_CACHE BLOOD_OBJ_CACHE
export XDG_CACHE_HOME="$SCR/cache"
export TMPDIR="$SCR/tmp" TMP="$SCR/tmp" TEMP="$SCR/tmp"
export BLOOD_JOBS=1 BLOOD_THREADS=1
if [ -d "$TOOL/temp-deps/root/usr/lib/llvm-21/bin" ]; then
    export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
fi
cd "$SCR/pkg"

status_file="$EV/status.txt"
mark_fail() {
    local step="$1" rc="$2"
    printf 'status=FAIL\nearliest_failure_step=%s\nrc=%s\nscratch=cleaned\n' "$step" "$rc" > "$status_file"
    printf 'GATED_HANDOFF_FAIL step=%s rc=%s evidence=%s\n' "$step" "$rc" "$EV_DISPLAY" >&2
    exit "$rc"
}
check_criteria() {
    local step="$1" errors=0 names expected count unique line
    case "$step" in
        check)
            grep -Fq "ok: check" "$EV/check.log" \
                || { printf 'gated-criteria FAIL check: check.log missing ok: check\n' >&2; errors=1; }
            ;;
        lint)
            grep -Fq "ok: 0 lint findings" "$EV/lint.log" \
                || { printf 'gated-criteria FAIL lint: lint.log missing ok: 0 lint findings\n' >&2; errors=1; }
            if grep -Eq "(warning|advice) lint\[" "$EV/lint.log"; then
                printf 'gated-criteria FAIL lint: lint.log contains lint findings\n' >&2
                errors=1
            fi
            ;;
        test-list)
            grep -Fq "ok listed=13 picked=13 executed=0 passed=0 failed=0 skipped=0 refused=0" \
                "$EV/test-list.log" \
                || { printf 'gated-criteria FAIL test-list: missing exact 13-test summary\n' >&2; errors=1; }
            names="$(sed -n 's/^waitset\.tests\.\(.*\) (depth 0, Direct) native$/\1/p' \
                "$EV/test-list.log" | LC_ALL=C sort)"
            expected="$(cat <<'EOF' | LC_ALL=C sort
bounded config, entry capacity, snapshots, clear and init
readiness-before-block picks lowest ready index and cancels earlier tokens
blocked wait uses serialized notify and deterministic resolve winner
explicit cancellation cancels tokens wakes owner and prevents dispatch
revocation wakes blocked owner and deterministically reports cancellation or ready winner
rollback on waitset and realm waiter capacity exhaustion and revoked handle
task cancellation and slot reuse reject stale waitset and clean tokens
stale notify after external wake and key reuse preserves other waiter
arm rejects duplicate wait key while another task is blocked
armed init rejects busy and preserves token ownership
failed notify WrongOwner keeps blocked obligation and retries after wait-slot reuse
failed cancel under waiter exhaustion reclaims slot and retry wakes owner
stale token after endpoint close and waiter slot reuse preserves new waiter
EOF
)"
            count="$(printf '%s\n' "$names" | grep -c . || true)"
            unique="$(printf '%s\n' "$names" | sort -u | grep -c . || true)"
            if [ "$count" -ne 13 ] || [ "$unique" -ne 13 ] || [ "$names" != "$expected" ]; then
                printf 'gated-criteria FAIL test-list: names differ count=%s unique=%s\n' \
                    "$count" "$unique" >&2
                errors=1
            fi
            ;;
        test-vm)
            grep -Fq "ok listed=0 picked=13 executed=13 passed=13 failed=0 skipped=0 refused=0" \
                "$EV/test-vm.log" \
                || { printf 'gated-criteria FAIL test-vm: missing exact 13/13 VM summary\n' >&2; errors=1; }
            ;;
        build)
            grep -Fq "ok: built waitset.demo.main" "$EV/build.log" \
                || { printf 'gated-criteria FAIL build: build.log missing success\n' >&2; errors=1; }
            grep -Fq "ELF 64-bit LSB executable" "$EV/binary.txt" \
                || { printf 'gated-criteria FAIL build: binary is not ELF64 executable\n' >&2; errors=1; }
            grep -Fq "statically linked" "$EV/binary.txt" \
                || { printf 'gated-criteria FAIL build: binary is not statically linked\n' >&2; errors=1; }
            grep -Fq "There is no dynamic section" "$EV/binary.txt" \
                || { printf 'gated-criteria FAIL build: binary has a dynamic section\n' >&2; errors=1; }
            if ! awk '
                function flush_block(   flags) {
                    if (block != "") {
                        nblocks++
                        if (match(block, /(^|[[:space:]])(RWE|RW|R E|R|W|E)([[:space:]]|$)/)) {
                            flags = substr(block, RSTART, RLENGTH)
                            if (index(flags, "W") > 0) bad = 1
                        } else bad = 1
                    }
                    block = ""
                }
                /^[[:space:]]*LOAD[[:space:]]/ { flush_block(); block = $0; inblock = 1; next }
                inblock {
                    if ($0 ~ /^[[:space:]]*$/) { flush_block(); inblock = 0; next }
                    if ($0 ~ /^[[:space:]]*[A-Z][A-Z0-9_]*[[:space:]]/) { flush_block(); inblock = 0; next }
                    if ($0 ~ /^[[:space:]]/) { block = block " " $0; next }
                    flush_block(); inblock = 0
                }
                END { flush_block(); exit (bad || nblocks == 0) ? 1 : 0 }
            ' "$EV/binary.txt"; then
                printf 'gated-criteria FAIL build: writable/unparsed/missing LOAD segment\n' >&2
                errors=1
            fi
            ;;
        demo-run)
            grep -Fq "demo_exit=0" "$EV/demo-run.log" \
                || { printf 'gated-criteria FAIL demo-run: missing demo_exit=0\n' >&2; errors=1; }
            ;;
        status)
            for line in \
                "status=PASS" "check=ok" "lint_findings=0" "test_list=13" \
                "vm_tests=13/13" "standalone_demo_exit=0" "scratch=cleaned"; do
                grep -Fq "$line" "$EV/status.txt" \
                    || { printf 'gated-criteria FAIL status: status.txt missing %s\n' "$line" >&2; errors=1; }
            done
            ;;
        *)
            printf 'gated-criteria FAIL %s: unknown step\n' "$step" >&2
            errors=1
            ;;
    esac
    [ "$errors" -eq 0 ] || return 1
    printf 'gated-criteria PASS %s\n' "$step"
}
criteria() {
    local step="$1" rc=0
    check_criteria "$step" || rc=$?
    [ "$rc" -eq 0 ] || mark_fail "$step-criteria" "$rc"
}

run_logged check check.log "$BLOOD" --db "$SCR/db-check" check .
criteria check
run_logged lint lint.log "$BLOOD" --db "$SCR/db-lint" lint .
criteria lint
run_logged test-list test-list.log "$BLOOD" --db "$SCR/db-test" test --list .
criteria test-list
run_logged test-vm test-vm.log timeout 180 "$BLOOD" --db "$SCR/db-test" test --engine vm .
criteria test-vm
run_logged build build.log env PATH="/usr/bin:/bin" BLOOD_DEV_STRICT=1 \
    BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 \
    "$BLOOD" --db "$SCR/db-build" build --dev waitset.demo.main \
    -o "$SCR/art/waitset-demo"
[ -x "$SCR/art/waitset-demo" ] || mark_fail build-missing-binary 1
{
    file "$SCR/art/waitset-demo" || true
    readelf -h "$SCR/art/waitset-demo" || true
    readelf -lW "$SCR/art/waitset-demo" || true
    readelf -d "$SCR/art/waitset-demo" || true
    sha256sum "$SCR/art/waitset-demo" || true
} > "$EV/binary.txt" 2>&1
sanitize_log "$EV/binary.txt"
criteria build
set +e
"$SCR/art/waitset-demo" > "$EV/demo-run.log" 2>&1
demo_rc=$?
set -e
printf 'demo_exit=%s\n' "$demo_rc" >> "$EV/demo-run.log"
sanitize_log "$EV/demo-run.log"
[ "$demo_rc" -eq 0 ] || mark_fail demo-run "$demo_rc"
criteria demo-run
( cd "$SCR/pkg" && sha256sum *.blood ) > "$EV/pkg-sha256.txt" 2>&1

printf 'status=PASS\ncheck=ok\nlint_findings=0\ntest_list=13\nvm_tests=13/13\nstandalone_demo_exit=0\nscratch=cleaned\n' > "$status_file"
criteria status
printf 'GATED_HANDOFF_PASS evidence=%s\n' "$EV_DISPLAY"
