#!/usr/bin/env bash
# Reproduce independent verification of components/memory/.
# - uses the cached Blood compiler read-only (BLOOD or expected cache path)
# - creates a private scratch parent under HOME if absent (works with fresh HOME)
# - isolates all cache/db/HOME/XDG/TMP state in private scratch directories
# - writes logs under verification/memory/evidence/
# - never edits components/memory/ or the host system
set -euo pipefail

: "${HOME:?HOME must be set}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
EVID="$HERE/evidence"
mkdir -p "$EVID"

BLOOD_BIN="${BLOOD:-$HOME/.cache/tmp/opencode/bloodos-toolchain/v0.0.23/blood}"
if [ ! -x "$BLOOD_BIN" ]; then
    echo "cached Blood compiler not found at $BLOOD_BIN" >&2
    exit 1
fi

SCRATCH_PARENT="${BLOODOS_MEMORY_SCRATCH_PARENT:-$HOME/.cache/tmp/opencode}"
if [ ! -d "$SCRATCH_PARENT" ]; then
    (umask 077 && mkdir -p "$SCRATCH_PARENT")
fi
SCR="$(mktemp -d "$SCRATCH_PARENT/verif-memory.XXXXXX")"
cleanup() { rm -rf "$SCR"; }
trap cleanup EXIT
chmod 700 "$SCR"

GIT_HEAD="unavailable (no .git metadata)"
if git -C "$ROOT" rev-parse --verify HEAD >/dev/null 2>&1; then
    GIT_HEAD="$(git -C "$ROOT" rev-parse --verify HEAD)"
fi

LLVM_BIN="${BLOODOS_TOOLCHAIN:-$HOME/.cache/tmp/opencode/bloodos-toolchain}/temp-deps/root/usr/lib/llvm-21/bin"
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
    sha256sum verification/memory/tests/*.blood verification/memory/tools/*.py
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

# 0. Generator/oracle self-check (must match checked-in generated tests).
if python3 -B "$HERE/tools/oracle_model.py" --check > "$EVID/oracle-model-check.log" 2>&1; then
    note "PASS independent Python oracle generator current"
else
    fail=1
    note "FAIL oracle generator check"
fi

# 1. Baseline: run the component's own test.sh in an isolated copy/cache.
prepare_suite baseline
BASE="$SCR/baseline"
base_ok=0
(
    export HOME="$BASE/home"
    export XDG_CACHE_HOME="$BASE/xdg"
    export TMPDIR="$BASE/tmp"
    export BLOOD="$BLOOD_BIN"
    export BLOODOS_TOOLCHAIN="$BASE/no-toolchain"
    export BLOODOS_MEMORY_WORK="$BASE/memwork"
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
        export TMPDIR="$IND/tmp"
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
    export TMPDIR="$PROBE/tmp"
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

# 4. Guest handoff metadata/layout review against observed transcript and artifact.
if python3 -B "$HERE/tools/check_handoff.py" > "$EVID/handoff-check.log" 2>&1; then
    note "PASS handoff metadata/layout check (see handoff-check.log; includes documented handoff warnings)"
else
    fail=1
    note "FAIL handoff metadata/layout check (see handoff-check.log)"
fi

# 5. Verify component/boot/toolchain inputs and generated oracle remain unchanged.
if (cd "$ROOT" && sha256sum -c "$SCR/inputs.before") > "$EVID/inputs-unchanged.log" 2>&1; then
    note "PASS components/memory, boot image, toolchain source unchanged"
else
    fail=1
    note "FAIL input hash changed during verification"
fi
if python3 -B "$HERE/tools/oracle_model.py" --check > "$EVID/oracle-model-check-after.log" 2>&1; then
    note "PASS generated oracle test still matches generator"
else
    fail=1
    note "FAIL generated oracle test drift during run"
fi

if [ "$fail" -eq 0 ]; then
    note "RESULT: baseline + independent adversarial/oracle suites pass; handoff warnings recorded"
else
    note "RESULT: unexpected failure; inspect evidence logs"
fi
exit "$fail"
