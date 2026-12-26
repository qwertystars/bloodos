#!/usr/bin/env bash
# Reproduce independent verification of components/elf/.
# - uses the cached Blood compiler read-only
# - copies components/elf into private scratch; all caches/db/work are inside scratch
# - writes logs only under verification/elf/evidence/
# - never executes Ubuntu package payloads, maintainer scripts, or extracted binaries
# - never edits components/elf/ or the host system, never commits
set -euo pipefail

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

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
_bloodos_default="$(CDPATH= cd -- "$HERE/../.." && pwd -P)"
ROOT="$(bloodos_resolve_workspace "${BLOODOS_WORKSPACE_ROOT:-$_bloodos_default}" "$BLOODOS_CHECKOUT_ROOT")"
for _d in "$ROOT/.bloodos" "$ROOT/.bloodos/tmp" "$ROOT/.bloodos/cache" "$ROOT/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "verification/elf: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$ROOT/.bloodos/tmp"
CACHE_BASE="$ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "verification/elf: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "verification/elf: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$ROOT/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
export TMPDIR="$TMP_BASE" TMP="$TMP_BASE" TEMP="$TMP_BASE"
EVID="$HERE/evidence"
mkdir -p "$EVID"

BLOOD_BIN="${BLOOD:-$TOOL/v0.0.23/blood}"
LLVM_BIN="$TOOL/temp-deps/root/usr/lib/llvm-21/bin"
if [ ! -x "$BLOOD_BIN" ]; then
    echo "cached Blood compiler not found at $BLOOD_BIN" >&2
    exit 1
fi

SCR="$(mktemp -d "$TMP_BASE/verif-elf.XXXXXX")"
cleanup() { rm -rf "$SCR"; }
trap cleanup EXIT
mkdir -p "$SCR/tmp"
chmod 700 "$SCR" "$SCR/tmp"
[ "$(CDPATH= cd -- "$SCR" && pwd -P)" = "$SCR" ] || { echo "verification/elf: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$SCR/tmp" TMP="$SCR/tmp" TEMP="$SCR/tmp"

export PYTHONDONTWRITEBYTECODE=1

# Record tool/input identities and snapshot inputs before any test run.
(
    cd "$ROOT"
    echo "# git HEAD $(git rev-parse HEAD)"
    python3 --version
    "$BLOOD_BIN" --version
    sha256sum "$BLOOD_BIN"
    find components/elf -type f -print0 | sort -z | xargs -0 sha256sum
    sha256sum compatibility/debs.lock.json compatibility/dist/elf.jsonl.gz compatibility/primary/debs/*.deb
    sha256sum verification/elf/run.sh verification/elf/tools/*.py verification/elf/tests/*.py \
              verification/elf/tests/*.blood 2>/dev/null || true
) > "$EVID/inputs-sha256.log"
(
    cd "$ROOT"
    find components/elf -type f -print0 | sort -z | xargs -0 sha256sum
    sha256sum compatibility/debs.lock.json compatibility/dist/elf.jsonl.gz compatibility/primary/debs/*.deb
) > "$SCR/inputs.before"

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

fail=0
note() { echo "$*" | tee -a "$EVID/summary.txt"; }

: > "$EVID/summary.txt"
note "verification/elf independent reproduction"
note "scratch=$SCR (removed on exit)"
note "blood=$BLOOD_BIN python=$(python3 --version 2>&1)"

# 0. Independent oracle/generator/fixture-source check (static, in-memory only).
if python3 -B "$HERE/tools/elf_oracle.py" --check > "$EVID/oracle-check.log" 2>&1; then
    note "PASS independent oracle + fixture source + generated suite check"
else
    fail=1
    note "FAIL independent oracle check (see oracle-check.log)"
fi
if python3 -B "$HERE/tools/elf_oracle.py" --scan > "$EVID/oracle-scan.json" 2>&1; then
    note "PASS independent pinned-ELF scan (see oracle-scan.json)"
else
    fail=1
    note "FAIL independent pinned-ELF scan"
fi

# 1. Independent Python tooling tests.
if (cd "$ROOT" && python3 -B -m unittest discover -s verification/elf/tests -v) > "$EVID/python-tests.log" 2>&1; then
    note "PASS independent Python oracle/tooling tests"
else
    fail=1
    note "FAIL independent Python tests (see python-tests.log)"
fi

# 2. Baseline: component's own test.sh in a private scratch copy.
mkdir -p "$SCR/baseline/components"
cp -a "$ROOT/components/elf" "$SCR/baseline/components/elf"
ln -s "$ROOT/compatibility" "$SCR/baseline/compatibility"
if (
    export BLOOD="$BLOOD_BIN"
    export BLOODOS_TOOLCHAIN="$TOOL"
    export BLOODOS_WORKSPACE_ROOT="$ROOT"
    export BLOODOS_ELF_WORK="$SCR/baseline/elf-work"
    cd "$SCR/baseline/components/elf"
    ./test.sh
) > "$EVID/baseline-test-run.log" 2>&1 && \
   grep -q "elf/test: all checks passed" "$EVID/baseline-test-run.log" && \
   grep -q "passed=5 failed=0" "$EVID/baseline-test-run.log"; then
    note "PASS baseline components/elf test.sh (5 VM tests + extractor tests + standalone demo)"
else
    fail=1
    note "FAIL baseline components/elf test.sh (see baseline-test-run.log)"
fi

# 3. Independent conformance suite (component tests replaced; no package execution).
IND="$SCR/independent"
mkdir -p "$IND/work" "$IND/cache" "$IND/db" "$IND/pkgcache"
chmod 700 "$IND" "$IND/cache" "$IND/db" "$IND/pkgcache"
cp -a "$ROOT/components/elf/." "$IND/work/"
rm -f "$IND/work/elf_tests.blood" "$IND/work/test.sh"
cp "$HERE/tests/adversarial_tests.blood" "$HERE/tests/generated_conformance_tests.blood" "$IND/work/"
(
    export PATH="$LLVM_BIN:$PATH"
    export BLOOD_CACHE_DIR="$IND/cache"
    export BLOOD_PKG_CACHE="$IND/pkgcache"
    cd "$IND/work"
    "$BLOOD_BIN" --db "$IND/db" check .
) > "$EVID/independent-check.log" 2>&1 && ind_check=1 || ind_check=0
if [ "$ind_check" -eq 1 ]; then
    note "PASS independent suite blood check"
else
    fail=1
    note "FAIL independent suite check (see independent-check.log)"
fi
(
    export PATH="$LLVM_BIN:$PATH"
    export BLOOD_CACHE_DIR="$IND/cache"
    export BLOOD_PKG_CACHE="$IND/pkgcache"
    cd "$IND/work"
    timeout 180 "$BLOOD_BIN" --db "$IND/db" test --engine vm .
) > "$EVID/independent-vm.log" 2>&1 && ind_vm=1 || ind_vm=0
if [ "$ind_vm" -eq 1 ] && grep -q "passed=32 failed=0" "$EVID/independent-vm.log"; then
    note "PASS independent conformance suite VM (32/32: 27 generated + 5 adversarial/atomicity)"
else
    fail=1
    note "FAIL independent VM suite (see independent-vm.log)"
fi

# 4. Prove inputs were not modified and generated suite stayed current.
if (cd "$ROOT" && sha256sum -c "$SCR/inputs.before") > "$EVID/inputs-unchanged.log" 2>&1; then
    note "PASS components/elf, pinned compatibility inputs, and toolchain compiler unchanged"
else
    fail=1
    note "FAIL input hash changed during verification"
fi
if python3 -B "$HERE/tools/elf_oracle.py" --check > "$EVID/oracle-check-after.log" 2>&1; then
    note "PASS generated conformance suite still current after run"
else
    fail=1
    note "FAIL generated conformance suite drifted during run"
fi

if [ "$fail" -eq 0 ]; then
    note "RESULT: baseline + independent conformance pass; static load-plan verification only (no loader/guest execution)"
else
    note "RESULT: unexpected failure; inspect evidence logs"
fi
exit "$fail"
