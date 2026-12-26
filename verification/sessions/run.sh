#!/usr/bin/env bash
# Reproduce independent verification of components/sessions/.
# - uses the cached Blood compiler read-only
# - builds/tests only in a private scratch directory under ~/.cache/tmp/opencode
# - writes logs under verification/sessions/evidence/
# - never edits components/sessions/ or the host system
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
EVID="$HERE/evidence"
mkdir -p "$EVID"

BLOOD_BIN="${BLOOD:-$HOME/.cache/tmp/opencode/bloodos-toolchain/v0.0.23/blood}"
LLVM_BIN="$HOME/.cache/tmp/opencode/bloodos-toolchain/temp-deps/root/usr/lib/llvm-21/bin"
export PATH="$LLVM_BIN:$PATH"
export BLOOD_CACHE_DIR=""
export BLOOD_PKG_CACHE=""

if [ ! -x "$BLOOD_BIN" ]; then
    echo "cached Blood compiler not found at $BLOOD_BIN" >&2
    exit 1
fi

mkdir -p "$HOME/.cache/tmp/opencode"
SCR="$(mktemp -d "$HOME/.cache/tmp/opencode/verif-sessions.XXXXXX")"
cleanup() { rm -rf "$SCR"; }
trap cleanup EXIT
chmod 700 "$SCR"

# Record exact source/compiler inputs and prove components/sessions is unchanged afterwards.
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
    sha256sum components/sessions/AGENTS.md \
              components/sessions/README.md \
              components/sessions/package.blood \
              components/sessions/blood-lint.json \
              components/sessions/sessions.blood \
              components/sessions/sessions_tests.blood \
              components/sessions/demo.blood
) > "$SCR/inputs.before"

prepare_suite() {
    local name="$1"
    local dir="$SCR/$name"
    mkdir -p "$dir/work" "$dir/cache" "$dir/db" "$dir/pkgcache"
    chmod 700 "$dir" "$dir/cache" "$dir/db" "$dir/pkgcache"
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
note "verification/sessions independent reproduction"
note "scratch=$SCR (removed on exit)"
note "blood=$BLOOD_BIN"

# 1. Baseline component checks (unchanged copy of components/sessions).
prepare_suite baseline
BASE="$SCR/baseline"
BASE_WORK="$BASE/work"
export BLOOD_CACHE_DIR="$BASE/cache"
export BLOOD_PKG_CACHE="$BASE/pkgcache"
cd "$BASE_WORK"
if ! run_logged "$EVID/baseline-check.log" "$BLOOD_BIN" --db "$BASE/db" check .; then fail=1; note "FAIL baseline check (see baseline-check.log)"; else note "PASS baseline check"; fi
if ! run_logged "$EVID/baseline-lint.log" "$BLOOD_BIN" --db "$BASE/db" lint .; then fail=1; note "FAIL baseline lint"; else note "PASS baseline lint"; fi
if ! run_logged "$EVID/baseline-test-native.log" "$BLOOD_BIN" --db "$BASE/db" test --engine native .; then fail=1; note "FAIL baseline native tests"; else note "PASS baseline native tests"; fi
if ! run_logged "$EVID/baseline-test-vm.log" "$BLOOD_BIN" --db "$BASE/db" test --engine vm .; then fail=1; note "FAIL baseline VM tests"; else note "PASS baseline VM tests"; fi
if ! run_logged "$EVID/baseline-random.log" "$BLOOD_BIN" --db "$BASE/db" test --engine native -k randomized --seeds 0:64 .; then fail=1; note "FAIL baseline randomized seeds"; else note "PASS baseline randomized seeds 0:64"; fi
if ! run_logged "$EVID/baseline-demo-build.log" "$BLOOD_BIN" --db "$BASE/db" build --dev sessions.demo.main -o "$BASE/sessions-demo"; then fail=1; note "FAIL baseline demo build"; else note "PASS baseline demo build"; fi
if ! run_logged "$EVID/baseline-demo-run.log" "$BASE/sessions-demo"; then fail=1; note "FAIL baseline demo run"; else note "PASS baseline demo run"; fi

# 2. Independent green adversarial policy tests (no component tests in this suite).
prepare_suite adversarial
ADV="$SCR/adversarial"
cp "$HERE/tests/adversarial_tests.blood" "$ADV/work/adversarial_tests.blood"
rm -f "$ADV/work/sessions_tests.blood"
export BLOOD_CACHE_DIR="$ADV/cache"
export BLOOD_PKG_CACHE="$ADV/pkgcache"
cd "$ADV/work"
if ! run_logged "$EVID/adversarial-check.log" "$BLOOD_BIN" --db "$ADV/db" check .; then fail=1; note "FAIL adversarial check"; else note "PASS adversarial check"; fi
if ! run_logged "$EVID/adversarial-test-native.log" "$BLOOD_BIN" --db "$ADV/db" test --engine native .; then fail=1; note "FAIL adversarial native tests"; else note "PASS adversarial native tests"; fi
if ! run_logged "$EVID/adversarial-test-vm.log" "$BLOOD_BIN" --db "$ADV/db" test --engine vm .; then fail=1; note "FAIL adversarial VM tests"; else note "PASS adversarial VM tests"; fi
if ! run_logged "$EVID/adversarial-random.log" "$BLOOD_BIN" --db "$ADV/db" test --engine native -k randomized --seeds 0:64 .; then fail=1; note "FAIL adversarial randomized seeds"; else note "PASS adversarial randomized seeds 0:64"; fi

# 3. Observed-defect characterization (expected to pass and document current behavior).
prepare_suite observation
OBS="$SCR/observation"
cp "$HERE/tests/observation_tests.blood" "$OBS/work/observation_tests.blood"
rm -f "$OBS/work/sessions_tests.blood"
export BLOOD_CACHE_DIR="$OBS/cache"
export BLOOD_PKG_CACHE="$OBS/pkgcache"
cd "$OBS/work"
if ! run_logged "$EVID/observation-check.log" "$BLOOD_BIN" --db "$OBS/db" check .; then fail=1; note "FAIL observation check"; else note "PASS observation check"; fi
if ! run_logged "$EVID/observation-test.log" "$BLOOD_BIN" --db "$OBS/db" test --engine native .; then fail=1; note "FAIL observation test"; else note "PASS observation characterization"; fi

# 4. Counterexample policy tests: expected to fail against the current prototype.
prepare_suite counterexample
CE="$SCR/counterexample"
cp "$HERE/tests/counterexample_tests.blood" "$CE/work/counterexample_tests.blood"
rm -f "$CE/work/sessions_tests.blood"
export BLOOD_CACHE_DIR="$CE/cache"
export BLOOD_PKG_CACHE="$CE/pkgcache"
cd "$CE/work"
if ! run_logged "$EVID/counterexample-check.log" "$BLOOD_BIN" --db "$CE/db" check .; then fail=1; note "FAIL counterexample check"; else note "PASS counterexample check"; fi
ce_rc=0
run_logged "$EVID/counterexample-test.log" "$BLOOD_BIN" --db "$CE/db" test --engine native . || ce_rc=$?
if [ "$ce_rc" -ne 0 ] && grep -q "2 != 0" "$EVID/counterexample-test.log" && grep -q "failed=2" "$EVID/counterexample-test.log"; then
    note "OBSERVED counterexample failures as expected (exit=$ce_rc; audit 2 != 0; 2 tests failed)"
else
    fail=1
    note "UNEXPECTED counterexample result (exit=$ce_rc; see counterexample-test.log)"
fi

# 5. Clock-overflow boundary probe: expected to trap rather than fail explicitly.
prepare_suite boundary
BND="$SCR/boundary"
cp "$HERE/tests/boundary_clock_tests.blood" "$BND/work/boundary_clock_tests.blood"
rm -f "$BND/work/sessions_tests.blood"
export BLOOD_CACHE_DIR="$BND/cache"
export BLOOD_PKG_CACHE="$BND/pkgcache"
cd "$BND/work"
if ! run_logged "$EVID/boundary-check.log" "$BLOOD_BIN" --db "$BND/db" check .; then fail=1; note "FAIL boundary check"; else note "PASS boundary check"; fi
bnd_rc=0
run_logged "$EVID/boundary-test.log" "$BLOOD_BIN" --db "$BND/db" test --engine native . || bnd_rc=$?
if [ "$bnd_rc" -ne 0 ] && grep -q "integer_overflow" "$EVID/boundary-test.log"; then
    note "OBSERVED boundary clock overflow trap as expected (exit=$bnd_rc)"
else
    fail=1
    note "UNEXPECTED boundary clock result (exit=$bnd_rc; see boundary-test.log)"
fi

# 6. Verify inputs were not modified by this run.
if (cd "$ROOT" && sha256sum -c "$SCR/inputs.before") > "$EVID/inputs-unchanged.log" 2>&1; then
    note "PASS components/sessions unchanged during verification"
else
    fail=1
    note "FAIL components/sessions hash changed"
fi

if [ "$fail" -eq 0 ]; then
    note "RESULT: baseline and adversarial green suites pass; counterexample and clock-boundary probes reproduce observed defects/limits"
else
    note "RESULT: unexpected failure; inspect evidence logs"
fi
exit "$fail"
