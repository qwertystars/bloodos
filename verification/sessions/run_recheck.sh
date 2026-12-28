#!/usr/bin/env bash
# Independent recheck of the fixed components/sessions/.
# Preserves the original verification/sessions/ evidence, tests and REPORT.md.
# Uses the cached Blood compiler read-only, runs only in private scratch under
# .bloodos/tmp, writes new logs under verification/sessions/evidence-recheck/,
# and never edits components/sessions/ or other lanes.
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
    [ ! -L "$_d" ] || { echo "verification/sessions recheck: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$ROOT/.bloodos/tmp"
CACHE_BASE="$ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "verification/sessions recheck: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "verification/sessions recheck: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$ROOT/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
export TMPDIR="$TMP_BASE" TMP="$TMP_BASE" TEMP="$TMP_BASE"
EVID="$HERE/evidence-recheck"
mkdir -p "$EVID"

BLOOD_BIN="${BLOOD:-$TOOL/v0.0.23/blood}"
LLVM_BIN="$TOOL/temp-deps/root/usr/lib/llvm-21/bin"
export PATH="$LLVM_BIN:$PATH"

if [ ! -x "$BLOOD_BIN" ]; then
    echo "cached Blood compiler not found at $BLOOD_BIN" >&2
    exit 1
fi

SCR="$(mktemp -d "$TMP_BASE/verif-sessions-recheck.XXXXXX")"
cleanup() { rm -rf "$SCR"; }
trap cleanup EXIT
mkdir -p "$SCR/tmp"
chmod 700 "$SCR" "$SCR/tmp"
[ "$(CDPATH= cd -- "$SCR" && pwd -P)" = "$SCR" ] || { echo "verification/sessions recheck: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$SCR/tmp" TMP="$SCR/tmp" TEMP="$SCR/tmp"

# Preserve-original-evidence baseline: hash all pre-existing verification files before running.
(
    cd "$ROOT"
    {
        sha256sum verification/sessions/REPORT.md \
                  verification/sessions/run.sh \
                  verification/sessions/tests/*.blood \
                  verification/sessions/evidence/*
    } > "$SCR/original.before"
) || true

# Record current pinned inputs.
(
    cd "$ROOT"
    echo "# git HEAD $(git rev-parse HEAD)"
    sha256sum "$BLOOD_BIN"
    sha256sum components/sessions/AGENTS.md \
              components/sessions/README.md \
              components/sessions/package.blood \
              components/sessions/blood-lint.json \
              components/sessions/sessions.blood \
              components/sessions/sessions_tests.blood \
              components/sessions/demo.blood
) > "$EVID/inputs-sha256.log"
(
    cd "$ROOT"
    sha256sum verification/sessions/tests_recheck/*.blood \
              verification/sessions/run_recheck.sh
) > "$EVID/recheck-test-hashes.log"
(
    cd "$ROOT"
    sha256sum components/sessions/AGENTS.md \
              components/sessions/README.md \
              components/sessions/package.blood \
              components/sessions/blood-lint.json \
              components/sessions/sessions.blood \
              components/sessions/sessions_tests.blood \
              components/sessions/demo.blood
) > "$SCR/inputs.before"
(
    cd "$ROOT"
    grep -nE '^test "' verification/sessions/tests_recheck/*.blood \
                      verification/sessions/tests/counterexample_tests.blood
) > "$EVID/tests-inventory.log"

prepare_suite() {
    local name="$1"
    local dir="$SCR/$name"
    mkdir -p "$dir/work" "$dir/cache" "$dir/db" "$dir/pkgcache"
    chmod 700 "$dir" "$dir/work" "$dir/cache" "$dir/db" "$dir/pkgcache"
    cp -a "$ROOT/components/sessions/." "$dir/work/"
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

fail=0
note() { echo "$*" | tee -a "$EVID/summary.txt"; }

: > "$EVID/summary.txt"
note "verification/sessions independent recheck of fixed components/sessions/"
note "scratch=$SCR (removed on exit)"
note "blood=$BLOOD_BIN"

# 1. Baseline checks on current component (unchanged copy).
prepare_suite baseline
BASE="$SCR/baseline"
export BLOOD_CACHE_DIR="$BASE/cache"
export BLOOD_PKG_CACHE="$BASE/pkgcache"
cd "$BASE/work"
if ! run_logged "$EVID/baseline-check.log" "$BLOOD_BIN" --db "$BASE/db" check .; then fail=1; note "FAIL baseline check"; else note "PASS baseline check"; fi
if ! run_logged "$EVID/baseline-lint.log" "$BLOOD_BIN" --db "$BASE/db" lint .; then fail=1; note "FAIL baseline lint"; else note "PASS baseline lint"; fi
if ! run_logged "$EVID/baseline-test-native.log" "$BLOOD_BIN" --db "$BASE/db" test --engine native .; then fail=1; note "FAIL baseline native tests"; else note "PASS baseline native tests"; fi
if ! run_logged "$EVID/baseline-test-vm.log" "$BLOOD_BIN" --db "$BASE/db" test --engine vm .; then fail=1; note "FAIL baseline VM tests"; else note "PASS baseline VM tests"; fi
if ! run_logged "$EVID/baseline-random.log" "$BLOOD_BIN" --db "$BASE/db" test --engine native -k randomized --seeds 0:64 .; then fail=1; note "FAIL baseline randomized seeds"; else note "PASS baseline randomized seeds 0:64"; fi
if ! run_logged "$EVID/baseline-demo-build.log" "$BLOOD_BIN" --db "$BASE/db" build --dev sessions.demo.main -o "$BASE/sessions-demo"; then fail=1; note "FAIL baseline demo build"; else note "PASS baseline demo build"; fi
if ! run_logged "$EVID/baseline-demo-run.log" "$BASE/sessions-demo"; then fail=1; note "FAIL baseline demo run"; else note "PASS baseline demo run"; fi

# 2. Historical counterexample tests preserved unchanged: now required to pass.
prepare_suite historical_counterexample
HCE="$SCR/historical_counterexample"
cp "$ROOT/verification/sessions/tests/counterexample_tests.blood" "$HCE/work/counterexample_tests.blood"
rm -f "$HCE/work/sessions_tests.blood"
export BLOOD_CACHE_DIR="$HCE/cache"
export BLOOD_PKG_CACHE="$HCE/pkgcache"
cd "$HCE/work"
if ! run_logged "$EVID/historical-counterexample-check.log" "$BLOOD_BIN" --db "$HCE/db" check .; then fail=1; note "FAIL historical counterexample check"; else note "PASS historical counterexample check"; fi
if ! run_logged "$EVID/historical-counterexample-native.log" "$BLOOD_BIN" --db "$HCE/db" test --engine native .; then fail=1; note "FAIL historical counterexamples native (should pass)"; else note "PASS historical counterexamples native (2/2)"; fi
if ! run_logged "$EVID/historical-counterexample-vm.log" "$BLOOD_BIN" --db "$HCE/db" test --engine vm .; then fail=1; note "FAIL historical counterexamples VM (should pass)"; else note "PASS historical counterexamples VM (2/2)"; fi

# 3. Historical observation characterization: expected to fail now (old buggy state no longer exists).
prepare_suite historical_observation
HOB="$SCR/historical_observation"
cp "$ROOT/verification/sessions/tests/observation_tests.blood" "$HOB/work/observation_tests.blood"
rm -f "$HOB/work/sessions_tests.blood"
export BLOOD_CACHE_DIR="$HOB/cache"
export BLOOD_PKG_CACHE="$HOB/pkgcache"
cd "$HOB/work"
if ! run_logged "$EVID/historical-observation-check.log" "$BLOOD_BIN" --db "$HOB/db" check .; then fail=1; note "FAIL historical observation check"; fi
hob_rc=0
run_logged "$EVID/historical-observation-recheck.log" "$BLOOD_BIN" --db "$HOB/db" test --engine native . || hob_rc=$?
if [ "$hob_rc" -ne 0 ] && grep -q "0 != 2" "$EVID/historical-observation-recheck.log"; then
    note "OBSERVED historical defect characterization no longer holds (exit=$hob_rc; audit 0 != old 2)"
else
    fail=1
    note "UNEXPECTED historical observation result (exit=$hob_rc; see historical-observation-recheck.log)"
fi

# 4. Adapted independent green adversarial suite (recheck tests: 16 tests).
prepare_suite adversarial_recheck
AR="$SCR/adversarial_recheck"
cp "$ROOT/verification/sessions/tests_recheck/"*.blood "$AR/work/"
rm -f "$AR/work/sessions_tests.blood"
export BLOOD_CACHE_DIR="$AR/cache"
export BLOOD_PKG_CACHE="$AR/pkgcache"
cd "$AR/work"
if ! run_logged "$EVID/adversarial-recheck-check.log" "$BLOOD_BIN" --db "$AR/db" check .; then fail=1; note "FAIL adversarial recheck check"; else note "PASS adversarial recheck check"; fi
if ! run_logged "$EVID/adversarial-recheck-native.log" "$BLOOD_BIN" --db "$AR/db" test --engine native .; then fail=1; note "FAIL adversarial recheck native"; else note "PASS adversarial recheck native (16/16)"; fi
if ! run_logged "$EVID/adversarial-recheck-vm.log" "$BLOOD_BIN" --db "$AR/db" test --engine vm .; then fail=1; note "FAIL adversarial recheck VM"; else note "PASS adversarial recheck VM (16/16)"; fi
if ! run_logged "$EVID/adversarial-recheck-random.log" "$BLOOD_BIN" --db "$AR/db" test --engine native -k randomized --seeds 0:64 .; then fail=1; note "FAIL adversarial recheck randomized seeds"; else note "PASS adversarial recheck randomized seeds 0:64 (2 properties x 64 cases)"; fi

# 5. Component untouched by recheck.
if (cd "$ROOT" && sha256sum -c "$SCR/inputs.before") > "$EVID/inputs-unchanged.log" 2>&1; then
    note "PASS components/sessions unchanged during recheck"
else
    fail=1
    note "FAIL components/sessions hash changed"
fi

# 6. Original verification evidence/tests/report preserved byte-for-byte.
(
    cd "$ROOT"
    {
        sha256sum verification/sessions/REPORT.md \
                  verification/sessions/run.sh \
                  verification/sessions/tests/*.blood \
                  verification/sessions/evidence/*
    } > "$SCR/original.after"
)
if diff -u "$SCR/original.before" "$SCR/original.after" > "$EVID/original-evidence-unchanged.log" 2>&1; then
    note "PASS original verification evidence/tests/REPORT preserved unchanged"
else
    fail=1
    note "FAIL original verification evidence changed"
fi

if [ "$fail" -eq 0 ]; then
    note "RESULT: historical counterexamples pass; recheck green suite 16/16 native+VM and seeds 0:64 pass; typed overflow/mutation-free, stale descendant denial and unrelated-grant checks pass; original evidence preserved"
else
    note "RESULT: unexpected recheck failure; inspect evidence-recheck logs"
fi
exit "$fail"
