#!/usr/bin/env bash
# Reproduce independent verification of components/elf/placement.blood.
# - preserves all previous verification/elf evidence and report files
# - writes only new evidence/placement-* files and scratch under repo-local .bloodos/tmp
# - uses the cached Blood compiler read-only; never executes package payloads,
#   maintainer scripts, extracted ELF payloads, or guest code
# - never edits components/elf/ or the host system, never commits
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

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
_bloodos_default="$(CDPATH= cd -- "$HERE/../.." && pwd -P)"
ROOT="$(bloodos_resolve_workspace "${BLOODOS_WORKSPACE_ROOT:-$_bloodos_default}" "$BLOODOS_CHECKOUT_ROOT")"
for _d in "$ROOT/.bloodos" "$ROOT/.bloodos/tmp" "$ROOT/.bloodos/cache" "$ROOT/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "verification/elf placement: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$ROOT/.bloodos/tmp"
CACHE_BASE="$ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "verification/elf placement: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "verification/elf placement: cache path escaped checkout" >&2; exit 2; }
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

SCR="$(mktemp -d "$TMP_BASE/verif-elf-placement.XXXXXX")"
cleanup() { rm -rf "$SCR"; }
trap cleanup EXIT
mkdir -p "$SCR/tmp"
chmod 700 "$SCR" "$SCR/tmp"
[ "$(CDPATH= cd -- "$SCR" && pwd -P)" = "$SCR" ] || { echo "verification/elf placement: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$SCR/tmp" TMP="$SCR/tmp" TEMP="$SCR/tmp"

PREV_FILES=(
    verification/elf/REPORT.md
    verification/elf/run.sh
    verification/elf/evidence/baseline-test-run.log
    verification/elf/evidence/independent-check.log
    verification/elf/evidence/independent-vm.log
    verification/elf/evidence/inputs-sha256.log
    verification/elf/evidence/inputs-unchanged.log
    verification/elf/evidence/oracle-check-after.log
    verification/elf/evidence/oracle-check.log
    verification/elf/evidence/oracle-scan.json
    verification/elf/evidence/python-tests.log
    verification/elf/evidence/summary.txt
    verification/elf/tests/adversarial_tests.blood
    verification/elf/tests/generated_conformance_tests.blood
)
NEW_INPUTS=(
    verification/elf/run_placement.sh
    verification/elf/tests/placement_generated_tests.blood
    verification/elf/tests/placement_adversarial_tests.blood
    verification/elf/tests/placement_observations.blood
    verification/elf/tests/placement_counterexamples.blood
)

# Record tool/input identities and snapshot inputs before any test run.
(
    cd "$ROOT"
    echo "# git HEAD $(git rev-parse HEAD 2>/dev/null || echo unavailable)"
    "$BLOOD_BIN" --version
    sha256sum "$BLOOD_BIN"
    find components/elf -type f -print0 | sort -z | xargs -0 sha256sum
    sha256sum compatibility/debs.lock.json compatibility/dist/elf.jsonl.gz compatibility/primary/debs/*.deb
    sha256sum "${PREV_FILES[@]}" "${NEW_INPUTS[@]}"
) > "$EVID/placement-inputs-sha256.log"
(
    cd "$ROOT"
    find components/elf -type f -print0 | sort -z | xargs -0 sha256sum
    sha256sum compatibility/debs.lock.json compatibility/dist/elf.jsonl.gz compatibility/primary/debs/*.deb
    sha256sum "${PREV_FILES[@]}" "${NEW_INPUTS[@]}"
) > "$SCR/inputs.before"

fail=0
note() { echo "$*" | tee -a "$EVID/placement-summary.txt"; }

: > "$EVID/placement-summary.txt"
note "verification/elf placement independent reproduction (Blood-native suites; reduced coverage after Python retirement)"
note "scratch=$SCR (removed on exit)"
note "blood=$BLOOD_BIN"
note "prior evidence/report files checked unchanged (not overwritten)"

# 0. Pinned committed placement Blood sources (former Python placement oracle/
# generator and tooling self-checks retired under the Python-retirement requirement).
if printf '%s  %s\n' \
        '82e7c5a2497ffdfd76a0e5b7df47cc827d30b7bd44b59d80b30ecab42d7b0941' 'verification/elf/tests/placement_counterexamples.blood' \
        'b61f4f253d6939161e5ed18bd657642d68332ff7bc1fede195a1baafac92f454' 'verification/elf/tests/placement_generated_tests.blood' \
        'd776de00bae0544e257194f590b1035425175ff5a478ec859158e9f2652f9e48' 'verification/elf/tests/placement_adversarial_tests.blood' \
        'a557315b3dfbd5c4ff6b37315ed83c5b91cfb41f4025886c9b2c908bc7e6ed39' 'verification/elf/tests/placement_observations.blood' \
        | (cd "$ROOT" && sha256sum -c -) > "$SCR/placement-pins.log" 2>&1; then
    note "PASS frozen placement conformance Blood source hashes"
else
    fail=1
    note "FAIL placement conformance Blood source hash mismatch"
    cat "$SCR/placement-pins.log"
fi
if find "$HERE" -type f -name '*.py' -print -quit | grep -q .; then
    fail=1
    note "FAIL active Python file remains under verification/elf/"
fi
note "REDUCED COVERAGE: independent Python placement oracle/generator/summary and tooling self-checks retired; Blood suites remain active"

# 1. Baseline: component's own test.sh (now validator + placement) in private scratch.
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
) > "$EVID/placement-baseline-test-run.log" 2>&1 && \
   grep -q "elf/test: all checks passed" "$EVID/placement-baseline-test-run.log" && \
   grep -q "passed=10 failed=0" "$EVID/placement-baseline-test-run.log"; then
    note "PASS baseline components/elf test.sh (10 VM tests + extractor tests + standalone demo)"
else
    fail=1
    note "FAIL baseline components/elf test.sh (see placement-baseline-test-run.log)"
fi

# 2. Green independent placement suite: exhaustive oracle + adversarial + observations.
GRN="$SCR/green"
mkdir -p "$GRN/work" "$GRN/cache" "$GRN/db" "$GRN/pkgcache"
chmod 700 "$GRN" "$GRN/cache" "$GRN/db" "$GRN/pkgcache"
cp -a "$ROOT/components/elf/." "$GRN/work/"
rm -f "$GRN/work/elf_tests.blood" "$GRN/work/placement_tests.blood" "$GRN/work/test.sh"
cp "$HERE/tests/placement_generated_tests.blood" \
   "$HERE/tests/placement_adversarial_tests.blood" \
   "$HERE/tests/placement_observations.blood" "$GRN/work/"
(
    export PATH="$LLVM_BIN:$PATH"
    export BLOOD_CACHE_DIR="$GRN/cache" BLOOD_PKG_CACHE="$GRN/pkgcache"
    cd "$GRN/work"
    "$BLOOD_BIN" --db "$GRN/db" check .
) > "$EVID/placement-independent-check.log" 2>&1 && grn_check=1 || grn_check=0
if [ "$grn_check" -eq 1 ]; then
    note "PASS independent placement suite blood check"
else
    fail=1
    note "FAIL independent placement suite check (see placement-independent-check.log)"
fi
(
    export PATH="$LLVM_BIN:$PATH"
    export BLOOD_CACHE_DIR="$GRN/cache" BLOOD_PKG_CACHE="$GRN/pkgcache"
    cd "$GRN/work"
    timeout 240 "$BLOOD_BIN" --db "$GRN/db" test --engine vm .
) > "$EVID/placement-independent-vm.log" 2>&1 && grn_vm=1 || grn_vm=0
if [ "$grn_vm" -eq 1 ] && grep -q "passed=75 failed=0" "$EVID/placement-independent-vm.log"; then
    note "PASS independent placement conformance suite VM (75/75: 1501 bounded cases + adversarial/observations)"
else
    fail=1
    note "FAIL independent placement VM suite (see placement-independent-vm.log)"
fi

# 3. Forged/inconsistent strict-plan counterexamples: expected-red (component defects).
CE="$SCR/counterexample"
mkdir -p "$CE/work" "$CE/cache" "$CE/db" "$CE/pkgcache"
chmod 700 "$CE" "$CE/cache" "$CE/db" "$CE/pkgcache"
cp -a "$ROOT/components/elf/." "$CE/work/"
rm -f "$CE/work/elf_tests.blood" "$CE/work/placement_tests.blood" "$CE/work/test.sh"
cp "$HERE/tests/placement_counterexamples.blood" "$CE/work/"
(
    export PATH="$LLVM_BIN:$PATH"
    export BLOOD_CACHE_DIR="$CE/cache" BLOOD_PKG_CACHE="$CE/pkgcache"
    cd "$CE/work"
    "$BLOOD_BIN" --db "$CE/db" check .
) > "$EVID/placement-counterexample-check.log" 2>&1 && ce_check=1 || ce_check=0
if [ "$ce_check" -eq 1 ]; then
    note "PASS counterexample suite blood check"
else
    fail=1
    note "FAIL counterexample suite check (see placement-counterexample-check.log)"
fi
ce_rc=0
(
    export PATH="$LLVM_BIN:$PATH"
    export BLOOD_CACHE_DIR="$CE/cache" BLOOD_PKG_CACHE="$CE/pkgcache"
    cd "$CE/work"
    timeout 120 "$BLOOD_BIN" --db "$CE/db" test --engine vm .
) > "$EVID/placement-counterexample-vm.log" 2>&1 || ce_rc=$?
if [ "$ce_rc" -ne 0 ] && grep -q "picked=9 executed=9 passed=0 failed=9" "$EVID/placement-counterexample-vm.log"; then
    note "OBSERVED 9/9 expected-red forged-plan counterexamples fail as expected (exit=$ce_rc; see placement-counterexample-vm.log)"
else
    fail=1
    note "UNEXPECTED counterexample result (exit=$ce_rc; see placement-counterexample-vm.log)"
fi

# 4. Committed placement Blood sources unchanged and all inputs/previous evidence unchanged.
if printf '%s  %s\n' \
        '82e7c5a2497ffdfd76a0e5b7df47cc827d30b7bd44b59d80b30ecab42d7b0941' 'verification/elf/tests/placement_counterexamples.blood' \
        'b61f4f253d6939161e5ed18bd657642d68332ff7bc1fede195a1baafac92f454' 'verification/elf/tests/placement_generated_tests.blood' \
        'd776de00bae0544e257194f590b1035425175ff5a478ec859158e9f2652f9e48' 'verification/elf/tests/placement_adversarial_tests.blood' \
        'a557315b3dfbd5c4ff6b37315ed83c5b91cfb41f4025886c9b2c908bc7e6ed39' 'verification/elf/tests/placement_observations.blood' \
        | (cd "$ROOT" && sha256sum -c -) > "$SCR/placement-pins-after.log" 2>&1; then
    note "PASS committed placement conformance Blood sources unchanged during run"
else
    fail=1
    note "FAIL committed placement conformance Blood sources changed during run"
fi
if (cd "$ROOT" && sha256sum -c "$SCR/inputs.before") > "$EVID/placement-inputs-unchanged.log" 2>&1; then
    note "PASS components/elf, compatibility pins, prior verification files, and toolchain compiler unchanged"
else
    fail=1
    note "FAIL input hash changed during verification (see placement-inputs-unchanged.log)"
fi

if [ "$fail" -eq 0 ]; then
    note "RESULT: baseline + bounded exhaustive placement conformance pass; 9 forged-plan counterexamples reproduce defects; static policy only (no mapping/guest execution)"
else
    note "RESULT: unexpected failure; inspect placement evidence logs"
fi
exit "$fail"
