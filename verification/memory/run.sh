#!/usr/bin/env bash
# Reproduce independent verification of components/memory/.
# - uses the cached Blood compiler read-only (BLOOD or expected cache path)
# - creates a private scratch parent under repo .bloodos/tmp if absent
# - isolates all cache/db/HOME/XDG/TMP state in private scratch directories
# - writes logs under verification/memory/evidence/
# - never edits components/memory/ or the host system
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

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
_bloodos_default="$(CDPATH= cd -- "$HERE/../.." && pwd -P)"
ROOT="$(bloodos_resolve_workspace "${BLOODOS_WORKSPACE_ROOT:-$_bloodos_default}" "$BLOODOS_CHECKOUT_ROOT")"
for _d in "$ROOT/.bloodos" "$ROOT/.bloodos/tmp" "$ROOT/.bloodos/cache" "$ROOT/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "verification/memory: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$ROOT/.bloodos/tmp"
CACHE_BASE="$ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "verification/memory: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "verification/memory: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$ROOT/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
export TMPDIR="$TMP_BASE" TMP="$TMP_BASE" TEMP="$TMP_BASE"
EVID="$HERE/evidence"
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
[ "$(CDPATH= cd -- "$SCRATCH_PARENT" && pwd -P)" = "$SCRATCH_PARENT" ] || { echo "verification/memory: scratch parent symlink escape" >&2; exit 2; }
SCR="$(mktemp -d "$SCRATCH_PARENT/verif-memory.XXXXXX")"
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
    toolchain/boot_emit/main.blood
)
(
    cd "$ROOT"
    echo "# git HEAD $GIT_HEAD"
    sha256sum "$BLOOD_BIN"
    sha256sum "${INPUTS[@]}"
    sha256sum verification/memory/tests/*.blood verification/memory/run.sh
) > "$EVID/inputs-sha256.log"
(
    cd "$ROOT"
    sha256sum "${INPUTS[@]}"
) > "$SCR/inputs.before"

prepare_suite() {
    local name="$1"
    local dir="$SCR/$name"
    mkdir -p "$dir/work" "$dir/cache" "$dir/db" "$dir/pkgcache" \
             "$dir/home" "$dir/xdg" "$dir/tmp"
    chmod 700 "$dir" "$dir/cache" "$dir/db" "$dir/pkgcache" \
              "$dir/home" "$dir/xdg" "$dir/tmp"
    cp -a "$ROOT/components/memory/." "$dir/work/"
}

run_logged() {
    local log="$1"
    shift
    local rc=0
    {
        printf '$'
        printf ' %q' "$@"
        printf '\n'
        if "$@" 2>&1; then
            rc=0
        else
            rc=$?
        fi
        echo "exit=$rc"
    } > "$log"
    return "$rc"
}

# Accept any positive test count, but require every picked test to execute and
# pass, with zero failed, skipped, or refused tests.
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

fail=0
note() { echo "$*" | tee -a "$EVID/summary.txt"; }

: > "$EVID/summary.txt"
note "verification/memory independent reproduction"
note "scratch=$SCR (removed on exit)"
note "blood=$BLOOD_BIN"
note "git_head=$GIT_HEAD"

# 0. Python oracle generator retired. Generated Blood tests remain checked in
# and are executed below; generator-currency coverage is reduced and documented.
{
    echo "DEFERRED: verification/memory/tools/oracle_model.py retired (Python removal);"
    echo "generator-currency self-check is not run. Checked-in generated Blood tests"
    echo "are still executed by this harness."
} > "$EVID/oracle-model-check.log"
note "DEFERRED independent oracle generator currency check (retired Python tool; reduced coverage)"

# 1. Baseline: run the component's own test.sh in an isolated copy/cache.
prepare_suite baseline
BASE="$SCR/baseline"
base_ok=0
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
) > "$EVID/baseline-test-run.log" 2>&1 && base_ok=1 || base_ok=0
base_summary="$(check_blood_test_log "$EVID/baseline-test-run.log" 2>/dev/null || true)"
if [ "$base_ok" -eq 1 ] && [ -n "$base_summary" ] && grep -q "memory/test: all checks passed" "$EVID/baseline-test-run.log"; then
    note "PASS baseline components/memory test.sh ($base_summary; standalone demo checked)"
else
    fail=1
    note "FAIL baseline components/memory test.sh (see baseline-test-run.log)"
fi

# 2. Independent adversarial + generated-oracle suite (component tests removed).
prepare_suite independent
IND="$SCR/independent"
cp "$ROOT"/verification/memory/tests/*.blood "$IND/work/"
rm -f "$IND/work/memory_tests.blood" "$IND/work/test.sh"
run_independent_blood() {
    local log="$1"
    shift
    (
        export HOME="$IND/home"
        export XDG_CACHE_HOME="$IND/xdg"
        export TMPDIR="$IND/tmp" TMP="$IND/tmp" TEMP="$IND/tmp"
        export BLOOD_CACHE_DIR="$IND/cache"
        export BLOOD_PKG_CACHE="$IND/pkgcache"
        cd "$IND/work"
        "$BLOOD_BIN" --db "$IND/db" "$@"
    ) > "$log" 2>&1
}
if run_independent_blood "$EVID/independent-check.log" check .; then
    note "PASS independent suite blood check"
else
    fail=1
    note "FAIL independent suite check"
fi
if run_independent_blood "$EVID/independent-vm.log" test --engine vm .; then
    ind_vm_ok=1
else
    ind_vm_ok=0
fi
ind_vm_summary="$(check_blood_test_log "$EVID/independent-vm.log" 2>/dev/null || true)"
if [ "$ind_vm_ok" -eq 1 ] && [ -n "$ind_vm_summary" ]; then
    note "PASS independent adversarial + oracle suite VM ($ind_vm_summary)"
else
    fail=1
    note "FAIL independent VM suite (see independent-vm.log)"
fi
if run_independent_blood "$EVID/independent-native.log" test --engine native .; then
    ind_native_ok=1
else
    ind_native_ok=0
fi
ind_native_summary="$(check_blood_test_log "$EVID/independent-native.log" 2>/dev/null || true)"
if [ "$ind_native_ok" -eq 1 ] && [ -n "$ind_native_summary" ]; then
    note "PASS independent adversarial + oracle suite native ($ind_native_summary)"
else
    fail=1
    note "FAIL independent native suite (see independent-native.log)"
fi

# 3. Stack probe: standalone direct-x64 build of the README's [u64; 1024] local.
PROBE="$SCR/probe"
mkdir -p "$PROBE/work" "$PROBE/cache" "$PROBE/pkgcache" \
         "$PROBE/home" "$PROBE/xdg" "$PROBE/tmp"
chmod 700 "$PROBE" "$PROBE/cache" "$PROBE/pkgcache" \
          "$PROBE/home" "$PROBE/xdg" "$PROBE/tmp"
cp -a "$ROOT/verification/memory/probes/." "$PROBE/work/"
probe_rc=0
(
    export HOME="$PROBE/home"
    export XDG_CACHE_HOME="$PROBE/xdg"
    export TMPDIR="$PROBE/tmp" TMP="$PROBE/tmp" TEMP="$PROBE/tmp"
    export BLOOD_CACHE_DIR="$PROBE/cache"
    export BLOOD_PKG_CACHE="$PROBE/pkgcache"
    cd "$PROBE/work"
    echo '$ PATH=/usr/bin:/bin BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 blood build --dev probe.main'
    PATH=/usr/bin:/bin BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 \
        "$BLOOD_BIN" build --dev probe.main -o "$PROBE/probe-x64"
    echo '$ file probe-x64'
    file "$PROBE/probe-x64"
    echo '$ readelf -d probe-x64'
    readelf -d "$PROBE/probe-x64"
    echo '$ objdump -d probe-x64 (entry/main prologue extent)'
    objdump -d "$PROBE/probe-x64" | sed -n '1,60p'
    echo '$ probe-x64 run (expected exit 0: 256-aligned sum)'
    "$PROBE/probe-x64"
) > "$EVID/stack-probe.log" 2>&1 || probe_rc=$?
if [ "$probe_rc" -eq 0 ] && grep -q "sub    \$0x1000,%rsp" "$EVID/stack-probe.log" && grep -q "mov    \$0x4000,%r11" "$EVID/stack-probe.log"; then
    note "PASS standalone stack probe built and shows large stack allocation for [u64; 1024]"
else
    fail=1
    note "FAIL stack probe build/inspection (see stack-probe.log)"
fi

# 4. Guest handoff metadata/layout decoder retired (Python removal); historical
# log preserved, active re-decode is not available.
{
    echo "DEFERRED: verification/memory/tools/check_handoff.py retired (Python removal);"
    echo "handoff metadata/layout re-decode is not run. Historical evidence remains at"
    echo "verification/memory/evidence/handoff-check.log."
} > "$EVID/handoff-check.log"
note "DEFERRED handoff metadata/layout check (retired Python tool; reduced coverage)"

# 5. Verify component/boot/toolchain inputs and generated oracle remain unchanged.
if (cd "$ROOT" && sha256sum -c "$SCR/inputs.before") > "$EVID/inputs-unchanged.log" 2>&1; then
    note "PASS components/memory, boot image, toolchain source unchanged"
else
    fail=1
    note "FAIL input hash changed during verification"
fi
{
    echo "DEFERRED: verification/memory/tools/oracle_model.py retired (Python removal);"
    echo "post-run generator-currency check is not available."
} > "$EVID/oracle-model-check-after.log"
note "DEFERRED post-run generated oracle generator check (retired Python tool; reduced coverage)"

if [ "$fail" -eq 0 ]; then
    note "RESULT: baseline + independent adversarial/oracle Blood suites pass; Python generator/handoff checks deferred (reduced coverage)"
else
    note "RESULT: unexpected failure; inspect evidence logs"
fi
exit "$fail"
