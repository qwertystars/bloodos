#!/bin/bash
# Prepared reproducible verification harness for components/vm.
#
# SOURCE-ONLY STATUS: this script was prepared without compiling or running Blood
# tests because the heavy slot was held by boot. Only run under the mandatory
# heavy-job gate after authorization.
#
# All compiler scratch, staged sources, cache, and db stay under checkout
# .bloodos/{tmp,cache}/verification-vm-* and are removed on exit. It never edits
# components/vm, components/elf, components/memory, or Git metadata.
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
        echo "$BLOODOS_LABEL: invalid BLOODOS_WORKSPACE_ROOT: $cand" >&2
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
        echo "$BLOODOS_LABEL: invalid $name: $val" >&2
        exit 2
    fi
    printf '%s\n' "$out"
}

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
_bloodos_default="$(CDPATH= cd -- "$HERE/../.." && pwd -P)"
ROOT="$(bloodos_resolve_workspace "${BLOODOS_WORKSPACE_ROOT:-$_bloodos_default}" "$BLOODOS_CHECKOUT_ROOT")"
for _d in "$ROOT/.bloodos" "$ROOT/.bloodos/tmp" "$ROOT/.bloodos/cache" "$ROOT/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "verification/vm: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$ROOT/.bloodos/tmp"
CACHE_BASE="$ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "verification/vm: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "verification/vm: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$ROOT/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
export TMPDIR="$TMP_BASE" TMP="$TMP_BASE" TEMP="$TMP_BASE"
BLOOD_BIN="${BLOOD:-$TOOL/v0.0.23/blood}"
LLVM_BIN="$TOOL/temp-deps/root/usr/lib/llvm-21/bin"

# Direct invocation must occur inside the verified heavy-job scope. The
# coordination gate is owned outside this lane and is not invoked by this script
# after Python retirement; outside a verified scope we fail closed.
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
    echo "verification/vm: refusing direct run; execute only inside an already-verified bloodos-heavy-<uid>.scope (this lane no longer invokes Python)" >&2
    exit 2
fi

if [ ! -x "$BLOOD_BIN" ]; then
    echo "verification/vm: missing cached Blood compiler at $BLOOD_BIN" >&2
    exit 2
fi
EVID="$HERE/evidence"
mkdir -p "$EVID"
SCR="$(mktemp -d "$TMP_BASE/verification-vm.XXXXXX")"
cleanup() { rm -rf -- "$SCR"; }
trap cleanup EXIT
mkdir -p "$SCR/tmp" "$SCR/cache" "$SCR/home" "$SCR/pkg"
chmod 700 "$SCR" "$SCR/tmp" "$SCR/cache" "$SCR/home"
[ "$(CDPATH= cd -- "$SCR" && pwd -P)" = "$SCR" ] || { echo "verification/vm: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$SCR/tmp" TMP="$SCR/tmp" TEMP="$SCR/tmp"
export XDG_CACHE_HOME="$SCR/cache" HOME="$SCR/home"
unset BLOOD_CACHE_DIR BLOOD_PKG_CACHE BLOOD_OBJ_CACHE
if [ -d "$LLVM_BIN" ]; then
    export PATH="$LLVM_BIN:$PATH"
fi

# Hash inputs and confirm components remain untouched after the run.
(
    cd "$ROOT"
    echo "# git HEAD $(git rev-parse --verify HEAD 2>/dev/null || echo unavailable)"
    "$BLOOD_BIN" --version
    sha256sum "$BLOOD_BIN"
    find components/vm components/elf components/memory -type f -print0 | sort -z | xargs -0 sha256sum
    sha256sum verification/vm/tests/*.blood verification/vm/run.sh
) > "$EVID/inputs-sha256.log"
(
    cd "$ROOT"
    find components/vm components/elf components/memory -type f -print0 | sort -z | xargs -0 sha256sum
) > "$SCR/inputs.before"

fail=0
note() { echo "$*" | tee -a "$EVID/summary.txt"; }
: > "$EVID/summary.txt"
note "verification/vm independent harness (source prepared; execution requires authorization)"
note "scope: host-process mapping-plan model over real elf/placement/memory contracts; no mapping/guest/boot claim"
note "scratch=$SCR (removed on exit)"

# 1. Cheapest checks first (no compiler). The independent Python oracle and
# self-check tools were retired; generated Blood tests remain staged and run below.
# Generator-currency/oracle-semantics coverage is reduced and documented.
{
    echo "DEFERRED: verification/vm/tools/vm_oracle.py retired (Python removal);"
    echo "generated Blood test generator-currency check is not run. The checked-in"
    echo "generated and adversarial Blood suites are staged and executed below."
} > "$EVID/oracle-check.log"
note "DEFERRED independent vm oracle generator check (retired Python tool; reduced coverage)"
{
    echo "DEFERRED: verification/vm/tools/check_vm_oracle.py retired (Python removal);"
    echo "Python oracle/static self-checks are not run."
} > "$EVID/python-check.log"
note "DEFERRED independent Python oracle/static self-checks (retired Python tool; reduced coverage)"

# 2. Stage the actual owning sources beside the component and independent tests.
cp "$ROOT/components/elf/elf.blood" "$SCR/pkg/elf.blood"
cp "$ROOT/components/elf/placement.blood" "$SCR/pkg/placement.blood"
cp "$ROOT/components/elf/fixtures/ubuntu_fixtures.blood" "$SCR/pkg/ubuntu_fixtures.blood"
cp "$ROOT/components/memory/memory.blood" "$SCR/pkg/memory.blood"
cp "$ROOT/components/vm/vm.blood" "$SCR/pkg/vm.blood"
cp "$ROOT/components/vm/demo.blood" "$SCR/pkg/demo.blood"
cp "$ROOT/components/vm/package.blood" "$SCR/pkg/package.blood"
cp "$ROOT/components/vm/blood-lint.json" "$SCR/pkg/blood-lint.json"
cp "$ROOT"/verification/vm/tests/*.blood "$SCR/pkg/"
cmp -s "$SCR/pkg/elf.blood" "$ROOT/components/elf/elf.blood"
cmp -s "$SCR/pkg/placement.blood" "$ROOT/components/elf/placement.blood"
cmp -s "$SCR/pkg/ubuntu_fixtures.blood" "$ROOT/components/elf/fixtures/ubuntu_fixtures.blood"
cmp -s "$SCR/pkg/memory.blood" "$ROOT/components/memory/memory.blood"
cmp -s "$SCR/pkg/vm.blood" "$ROOT/components/vm/vm.blood"

# 3. Independent Blood VM suite (component tests intentionally not staged).
if (cd "$SCR/pkg" && timeout 240 "$BLOOD_BIN" --db "$SCR/db" check .) > "$EVID/independent-check.log" 2>&1; then
    note "PASS independent vm suite blood check"
else
    fail=1
    note "FAIL independent vm suite check (see independent-check.log)"
fi
if (cd "$SCR/pkg" && timeout 240 "$BLOOD_BIN" --db "$SCR/db" test --engine vm .) > "$EVID/independent-vm.log" 2>&1; then
    note "PASS independent vm suite blood test --engine vm"
else
    fail=1
    note "FAIL independent vm suite (see independent-vm.log)"
fi

# 4. Baseline component harness in private scratch (optional if BLOODOS_VM_SKIP_BASELINE=1).
if [ "${BLOODOS_VM_SKIP_BASELINE:-0}" != "1" ]; then
    if (
        export BLOODOS_WORKSPACE_ROOT="$ROOT" BLOODOS_TOOLCHAIN="$TOOL" BLOOD="$BLOOD_BIN"
        export BLOODOS_VM_WORK="$SCR/baseline-work" BLOODOS_VM_CACHE="$SCR/baseline-cache"
        timeout 300 "$ROOT/components/vm/test.sh"
    ) > "$EVID/baseline-test-run.log" 2>&1; then
        note "PASS baseline components/vm/test.sh (see baseline-test-run.log)"
    else
        fail=1
        note "FAIL baseline components/vm/test.sh (see baseline-test-run.log)"
    fi
fi

# 5. Prove the upstream/component inputs were not modified.
(
    cd "$ROOT"
    find components/vm components/elf components/memory -type f -print0 | sort -z | xargs -0 sha256sum
) > "$SCR/inputs.after"
if cmp -s "$SCR/inputs.before" "$SCR/inputs.after"; then
    printf 'OK inputs unchanged\n' > "$EVID/inputs-unchanged.log"
    note "PASS component/upstream inputs unchanged"
else
    diff -u "$SCR/inputs.before" "$SCR/inputs.after" > "$EVID/inputs-unchanged.log" || true
    fail=1
    note "FAIL inputs changed (see inputs-unchanged.log)"
fi

if [ "$fail" -eq 0 ]; then
    note "RESULT: PASS (host-process mapping-plan Blood tests only; Python oracle checks deferred/reduced coverage; not booted-guest evidence)"
    exit 0
fi
note "RESULT: FAIL"
exit 1
