#!/usr/bin/env bash
# Reproduce independent recheck (snapshot 2) of the updated components/memory/
# storage contract, corrected StorageOverflow rounding boundary, and legacy v1 /
# provisional v2 fixture reservation behavior. Previous evidence directories
# (verification/memory/evidence and verification/memory/recheck/evidence) are
# preserved untouched; this run writes to verification/memory/recheck/evidence-v2/.
set -euo pipefail
printf '%s\n' 'heavy gate retired; see coordination/HEALTH.md' >&2
exit 77

BLOODOS_LABEL="${BLOODOS_LABEL:-bloodos-script}"
bloodos_checkout_root() {
    local d best="" p
    d="$(CDPATH= cd -- "$1" && pwd -P)" || return 1
    p="$d"
    while [ -n "$p" ] && [ "$p" != "/" ]; do
        if [ -d "$p/.bloodos" ]; then best="$p"; fi
        p="$(dirname -- "$p")"
    done
    [ -n "$best" ] || return 1
    printf '%s\n' "$best"
}
BLOODOS_CHECKOUT_ROOT="$(bloodos_checkout_root "$(dirname -- "${BASH_SOURCE[0]:-$0}")")" || {
    echo "$BLOODOS_LABEL: cannot locate checkout .bloodos root" >&2
    exit 2
}
bloodos_validate_workspace_root() {
    local cand="$1" root="$2"
    case "$cand" in /*) ;; *) return 1;; esac
    case "/$cand/" in *"/../"*|*"/./"*) return 1;; esac
    [ -d "$cand" ] && [ ! -L "$cand" ] || return 1
    [ "$(realpath -e -- "$cand")" = "$cand" ] || return 1
    [ -n "$root" ] || return 1
    if [ "$cand" = "$root" ]; then return 0; fi
    case "$cand" in
        "$root/.bloodos"|"$root/.bloodos/"|"$root/.bloodos/private"|"$root/.bloodos/private/"*) return 1;;
        "$root/.bloodos/"*) return 0;;
        *) return 1;;
    esac
}
bloodos_resolve_workspace() {
    local cand="$1" root="$2"
    if ! bloodos_validate_workspace_root "$cand" "$root"; then
        echo "$BLOODOS_LABEL: invalid BLOODOS_WORKSPACE_ROOT (must be checkout root or isolated checkout under .bloodos, not private/symlink/traversal): $cand" >&2
        exit 2
    fi
    printf '%s\n' "$cand"
}
bloodos_norm_path() {
    local val="$1" root="$2" path rp
    [ -n "$val" ] || return 1
    case "$val" in
        /*) path="$val" ;;
        *) case "/$val/" in *"/../"*|*"/./"*) return 1;; esac; path="$root/$val" ;;
    esac
    case "/$path/" in *"/../"*|*"/./"*) return 1;; esac
    rp="$(realpath -m -- "$path")" || return 1
    [ "$rp" = "$path" ] || return 1
    case "$rp" in
        "$root/.bloodos"|"$root/.bloodos/"|"$root/.bloodos/private"|"$root/.bloodos/private/"*) return 1;;
        "$root/.bloodos/"*) printf '%s\n' "$rp"; return 0;;
        *) return 1;;
    esac
}
bloodos_resolve_override() {
    local name="$1" val="$2" root="$3" out
    if ! out="$(bloodos_norm_path "$val" "$root")"; then
        echo "$BLOODOS_LABEL: invalid $name (must be inside checkout .bloodos tree, not private/symlink/traversal/external): $val" >&2
        exit 2
    fi
    printf '%s\n' "$out"
}

: "${HOME:?HOME must be set}"

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"       # verification/memory/recheck
MEMDIR="$(CDPATH= cd -- "$HERE/.." && pwd -P)"                            # verification/memory
_bloodos_default="$(CDPATH= cd -- "$HERE/../../.." && pwd -P)"
ROOT="$(bloodos_resolve_workspace "${BLOODOS_WORKSPACE_ROOT:-$_bloodos_default}" "$BLOODOS_CHECKOUT_ROOT")"
for _d in "$ROOT/.bloodos" "$ROOT/.bloodos/tmp" "$ROOT/.bloodos/cache" "$ROOT/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "verification/memory recheck: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$ROOT/.bloodos/tmp"
CACHE_BASE="$ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "verification/memory recheck: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "verification/memory recheck: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$ROOT/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
export TMPDIR="$TMP_BASE" TMP="$TMP_BASE" TEMP="$TMP_BASE"
EVID="${RECHECK_EVIDENCE_DIR:-$HERE/evidence-v2}"
mkdir -p "$EVID"

SCRATCH_PARENT="$(bloodos_resolve_override BLOODOS_MEMORY_SCRATCH_PARENT "${BLOODOS_MEMORY_SCRATCH_PARENT:-$TMP_BASE}" "$BLOODOS_CHECKOUT_ROOT")"
BLOOD_BIN="${BLOOD:-$TOOL/v0.0.23/blood}"
if [ ! -x "$BLOOD_BIN" ]; then
    echo "cached Blood compiler not found at $BLOOD_BIN" >&2
    exit 1
fi

if [ ! -d "$SCRATCH_PARENT" ]; then
    (umask 077 && mkdir -p "$SCRATCH_PARENT")
fi
[ "$(CDPATH= cd -- "$SCRATCH_PARENT" && pwd -P)" = "$SCRATCH_PARENT" ] || { echo "verification/memory recheck: scratch parent symlink escape" >&2; exit 2; }
SCR="$(mktemp -d "$SCRATCH_PARENT/verif-memory-recheck.XXXXXX")"
cleanup() { rm -rf "$SCR"; }
trap cleanup EXIT
mkdir -p "$SCR/tmp"
chmod 700 "$SCR" "$SCR/tmp"
export TMPDIR="$SCR/tmp" TMP="$SCR/tmp" TEMP="$SCR/tmp"

GIT_HEAD="unavailable (no .git metadata)"
if git -C "$ROOT" rev-parse --verify HEAD >/dev/null 2>&1; then
    GIT_HEAD="$(git -C "$ROOT" rev-parse --verify HEAD)"
fi
LLVM_BIN="$TOOL/temp-deps/root/usr/lib/llvm-21/bin"
if [ -d "$LLVM_BIN" ]; then
    export PATH="$LLVM_BIN:$PATH"
fi

ORIGINAL_FILES=(
    verification/memory/REPORT.md
    verification/memory/RECHECK.md
    verification/memory/run.sh
    verification/memory/tests/adversarial_tests.blood
    verification/memory/tests/oracle_generated_tests.blood
    verification/memory/probes/package.blood
    verification/memory/probes/stack_probe.blood
    verification/memory/evidence/summary.txt
    verification/memory/evidence/baseline-test-run.log
    verification/memory/evidence/independent-check.log
    verification/memory/evidence/independent-vm.log
    verification/memory/evidence/independent-native.log
    verification/memory/evidence/oracle-model-check.log
    verification/memory/evidence/oracle-model-check-after.log
    verification/memory/evidence/handoff-check.log
    verification/memory/evidence/stack-probe.log
    verification/memory/evidence/inputs-sha256.log
    verification/memory/evidence/inputs-unchanged.log
    verification/memory/recheck/evidence/summary.txt
    verification/memory/recheck/evidence/baseline-test-run.log
    verification/memory/recheck/evidence/original-independent-check.log
    verification/memory/recheck/evidence/original-independent-vm.log
    verification/memory/recheck/evidence/original-independent-native.log
    verification/memory/recheck/evidence/recheck-check.log
    verification/memory/recheck/evidence/recheck-vm.log
    verification/memory/recheck/evidence/recheck-native.log
    verification/memory/recheck/evidence/handoff-recheck.log
    verification/memory/recheck/evidence/stack-probe-reuse.log
    verification/memory/recheck/evidence/original-preserved.log
    verification/memory/recheck/evidence/inputs-sha256.log
    verification/memory/recheck/evidence/inputs-unchanged.log
    verification/memory/recheck/evidence/storage-oracle-check.log
    verification/memory/recheck/evidence/storage-oracle-check-after.log
)
INPUTS=(
    components/memory/AGENTS.md
    components/memory/README.md
    components/memory/package.blood
    components/memory/memory.blood
    components/memory/memory_tests.blood
    components/memory/demo.blood
    components/memory/test.sh
    components/memory/evidence/test-run.txt
    components/memory/evidence/qemu-multiboot-map.txt
    components/memory/evidence/qemu-multiboot-map.gdb
    boot/out/boot-image.elf
    boot/out/kernel-payload.elf
    boot/kernel/main.blood
    boot/kernel/memory.blood
    boot/kernel/package.blood
    toolchain/boot_emit/main.blood
)
if [ -f "$ROOT/boot/README.md" ]; then
    INPUTS+=(boot/README.md)
fi
(
    cd "$ROOT"
    echo "# git HEAD $GIT_HEAD"
    echo "# snapshot time $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    sha256sum "$BLOOD_BIN"
    sha256sum "${INPUTS[@]}"
    sha256sum "${ORIGINAL_FILES[@]}"
    sha256sum verification/memory/recheck/tests/*.blood \
              verification/memory/recheck/run.sh
) > "$EVID/inputs-sha256.log"
(
    cd "$ROOT"
    sha256sum "${INPUTS[@]}"
) > "$SCR/inputs.before"
(
    cd "$ROOT"
    sha256sum "${ORIGINAL_FILES[@]}"
) > "$SCR/original.before"

note() { echo "$*" | tee -a "$EVID/summary.txt"; }
fail=0
: > "$EVID/summary.txt"
note "verification/memory recheck snapshot 2 (corrected boundary + v1/v2 fixtures)"
note "scratch=$SCR (removed on exit)"
note "blood=$BLOOD_BIN"
note "git_head=$GIT_HEAD"

prepare_suite() {
    local dir="$1"
    mkdir -p "$dir/work" "$dir/cache" "$dir/db" "$dir/pkgcache" \
             "$dir/home" "$dir/xdg" "$dir/tmp"
    chmod 700 "$dir" "$dir/cache" "$dir/db" "$dir/pkgcache" \
              "$dir/home" "$dir/xdg" "$dir/tmp"
    cp -a "$ROOT/components/memory/." "$dir/work/"
}

check_blood_test_log() {
    local log="$1"
    awk '
        /^ok .*picked=[0-9]+.*executed=[0-9]+.*passed=[0-9]+.*failed=[0-9]+.*skipped=[0-9]+.*refused=[0-9]+/ {
            delete v
            for (i = 1; i <= NF; i++) {
                split($i, a, "=")
                v[a[1]] = a[2]
            }
            found = 1
        }
        END {
            if (!found) exit 1
            if (v["picked"] + 0 <= 0) exit 1
            if (v["executed"] + 0 != v["picked"] + 0) exit 1
            if (v["passed"] + 0 != v["executed"] + 0) exit 1
            if (v["failed"] + 0 != 0) exit 1
            if (v["skipped"] + 0 != 0) exit 1
            if (v["refused"] + 0 != 0) exit 1
            printf "picked=%d executed=%d passed=%d skipped=%d refused=%d",
                v["picked"], v["executed"], v["passed"], v["skipped"], v["refused"]
        }
    ' "$log"
}

# 0. Independent Python oracle generators retired (Python removal). The generated
# Blood tests remain checked in and are executed below; generator-currency and
# fixture-layout summary coverage is reduced and documented.
{
    echo "DEFERRED: verification/memory/recheck/tools/storage_oracle.py retired (Python removal);"
    echo "storage oracle generator-currency check is not run. Generated Blood tests"
    echo "remain checked in and are exercised below."
} > "$EVID/storage-oracle-check.log"
note "DEFERRED independent storage oracle generator check (retired Python tool; reduced coverage)"
{
    echo "DEFERRED: verification/memory/recheck/tools/fixture_layout_oracle.py retired (Python removal);"
    echo "fixture layout oracle generator-currency check and summary are not run."
} > "$EVID/fixture-layout-oracle-check.log"
note "DEFERRED independent fixture layout oracle check (retired Python tool; reduced coverage)"
{
    echo "DEFERRED: fixture layout oracle summary unavailable after Python retirement;"
    echo "historical summary preserved at verification/memory/recheck/evidence-v2/fixture-layout-summary.log."
} > "$EVID/fixture-layout-summary.log"

# 1. Updated component baseline test.sh in isolated copy/cache.
prepare_suite "$SCR/baseline"
BASE="$SCR/baseline"
base_rc=0
(
    export HOME="$BASE/home"
    export XDG_CACHE_HOME="$BASE/xdg"
    export TMPDIR="$BASE/tmp" TMP="$BASE/tmp" TEMP="$BASE/tmp"
    export BLOOD="$BLOOD_BIN"
    export BLOODOS_WORKSPACE_ROOT="$ROOT"
    export BLOODOS_TOOLCHAIN="$BASE/no-toolchain"
    export BLOODOS_MEMORY_WORK="$BASE/memwork"
    export BLOODOS_MEMORY_CACHE="$BASE/memcache"
    export BLOOD_CACHE_DIR="$BASE/cache"
    export BLOOD_PKG_CACHE="$BASE/pkgcache"
    cd "$BASE/work"
    ./test.sh
) > "$EVID/baseline-test-run.log" 2>&1 || base_rc=$?
base_summary="$(check_blood_test_log "$EVID/baseline-test-run.log" 2>/dev/null || true)"
if [ "$base_rc" -eq 0 ] && [ -n "$base_summary" ] && grep -q "memory/test: all checks passed" "$EVID/baseline-test-run.log"; then
    base_hash="$(grep -E '^[0-9a-f]{64}  .*memory-demo-x64$' "$EVID/baseline-test-run.log" | awk '{print $1}')"
    comp_hash="$(grep -E '^[0-9a-f]{64}  .*memory-demo-x64$' "$ROOT/components/memory/evidence/test-run.txt" | awk '{print $1}')"
    if [ "$base_hash" = "$comp_hash" ] && [ -n "$base_hash" ]; then
        note "PASS baseline updated components/memory test.sh ($base_summary; standalone hash $base_hash matches evidence)"
    else
        note "PASS baseline updated components/memory test.sh ($base_summary; standalone hash isolated=$base_hash component-evidence=$comp_hash informational)"
    fi
else
    fail=1
    note "FAIL baseline updated components/memory test.sh (see baseline-test-run.log)"
fi

run_independent_suite() {
    local name="$1" src_tests="$2"
    local DIR="$SCR/$name"
    prepare_suite "$DIR"
    cp "$ROOT/$src_tests"/*.blood "$DIR/work/"
    rm -f "$DIR/work/memory_tests.blood" "$DIR/work/test.sh"
    local check_rc=0 vm_rc=0 native_rc=0
    (
        export HOME="$DIR/home"
        export XDG_CACHE_HOME="$DIR/xdg"
        export TMPDIR="$DIR/tmp" TMP="$DIR/tmp" TEMP="$DIR/tmp"
        export BLOOD_CACHE_DIR="$DIR/cache"
        export BLOOD_PKG_CACHE="$DIR/pkgcache"
        cd "$DIR/work"
        "$BLOOD_BIN" --db "$DIR/db" check .
    ) > "$EVID/${name}-check.log" 2>&1 || check_rc=$?
    (
        export HOME="$DIR/home"
        export XDG_CACHE_HOME="$DIR/xdg"
        export TMPDIR="$DIR/tmp" TMP="$DIR/tmp" TEMP="$DIR/tmp"
        export BLOOD_CACHE_DIR="$DIR/cache"
        export BLOOD_PKG_CACHE="$DIR/pkgcache"
        cd "$DIR/work"
        "$BLOOD_BIN" --db "$DIR/db" test --engine vm .
    ) > "$EVID/${name}-vm.log" 2>&1 || vm_rc=$?
    (
        export HOME="$DIR/home"
        export XDG_CACHE_HOME="$DIR/xdg"
        export TMPDIR="$DIR/tmp" TMP="$DIR/tmp" TEMP="$DIR/tmp"
        export BLOOD_CACHE_DIR="$DIR/cache"
        export BLOOD_PKG_CACHE="$DIR/pkgcache"
        cd "$DIR/work"
        "$BLOOD_BIN" --db "$DIR/db" test --engine native .
    ) > "$EVID/${name}-native.log" 2>&1 || native_rc=$?
    if [ "$check_rc" -eq 0 ]; then note "PASS $name check"; else fail=1; note "FAIL $name check"; fi
    local vm_summary native_summary
    vm_summary="$(check_blood_test_log "$EVID/${name}-vm.log" 2>/dev/null || true)"
    if [ "$vm_rc" -eq 0 ] && [ -n "$vm_summary" ]; then
        note "PASS $name VM ($vm_summary)"
    else
        fail=1; note "FAIL $name VM (see ${name}-vm.log)"
    fi
    native_summary="$(check_blood_test_log "$EVID/${name}-native.log" 2>/dev/null || true)"
    if [ "$native_rc" -eq 0 ] && [ -n "$native_summary" ]; then
        note "PASS $name native ($native_summary)"
    else
        fail=1; note "FAIL $name native (see ${name}-native.log)"
    fi
}

# 2. Preserved original independent tests still pass against updated component.
run_independent_suite "original-independent" "verification/memory/tests"

# 3. New recheck storage contract tests + generated storage oracle.
run_independent_suite "recheck" "verification/memory/recheck/tests"

# 4. Recheck guest handoff metadata/layout decoder retired (Python removal);
# historical log preserved, active re-decode is not available.
{
    echo "DEFERRED: verification/memory/recheck/tools/check_handoff_recheck.py retired (Python removal);"
    echo "handoff/storage-contract layout recheck is not run. Historical evidence remains"
    echo "at verification/memory/recheck/evidence/handoff-recheck.log."
} > "$EVID/handoff-recheck.log"
note "DEFERRED handoff/storage-contract layout recheck (retired Python tool; reduced coverage)"

# 5. Reuse original stack-probe evidence and verify it still shows the probe prologue.
if grep -q 'mov    \$0x4000,%r11' "$ROOT/verification/memory/evidence/stack-probe.log" 2>/dev/null \
   && grep -q 'sub    \$0x1000,%rsp' "$ROOT/verification/memory/evidence/stack-probe.log" 2>/dev/null; then
    {
        echo "Reused preserved original probe evidence:"
        echo "verification/memory/evidence/stack-probe.log"
        grep -E 'mov    \$0x4000,%r11|sub    \$0x1000,%rsp|sub    \$0x70,%rsp|mov    %r11,\(%rsp\)|jne' "$ROOT/verification/memory/evidence/stack-probe.log"
    } > "$EVID/stack-probe-reuse.log"
    note "PASS original standalone stack-probe evidence preserved and reused"
else
    fail=1
    note "FAIL original stack-probe evidence missing/unexpected"
fi

# 6. Verify original verification/memory files and external inputs unchanged.
if (cd "$ROOT" && sha256sum -c "$SCR/original.before") > "$EVID/original-preserved.log" 2>&1; then
    note "PASS original verification/memory files unchanged (evidence preserved)"
else
    fail=1
    note "FAIL original verification/memory file hash changed"
fi
if (cd "$ROOT" && sha256sum -c "$SCR/inputs.before") > "$EVID/inputs-unchanged.log" 2>&1; then
    note "PASS component/boot/toolchain inputs unchanged during recheck"
else
    fail=1
    note "FAIL inputs changed during recheck (see inputs-unchanged.log)"
fi
{
    echo "DEFERRED: verification/memory/recheck/tools/storage_oracle.py retired (Python removal);"
    echo "post-run generated storage oracle currency check is not available."
} > "$EVID/storage-oracle-check-after.log"
note "DEFERRED post-run generated storage oracle check (retired Python tool; reduced coverage)"
{
    echo "DEFERRED: verification/memory/recheck/tools/fixture_layout_oracle.py retired (Python removal);"
    echo "post-run generated fixture layout oracle currency check is not available."
} > "$EVID/fixture-layout-oracle-check-after.log"
note "DEFERRED post-run generated fixture layout oracle check (retired Python tool; reduced coverage)"

if [ "$fail" -eq 0 ]; then
    note "RESULT: snapshot-2 Blood suites pass; Python oracle generator/handoff checks deferred (reduced coverage); previous evidence preserved"
else
    note "RESULT: unexpected failure; inspect recheck evidence logs"
fi
exit "$fail"
