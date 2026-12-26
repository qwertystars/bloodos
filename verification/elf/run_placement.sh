#!/usr/bin/env bash
# Reproduce independent verification of components/elf/placement.blood.
# - preserves all previous verification/elf evidence and report files
# - writes only new evidence/placement-* files and scratch under ~/.cache/tmp/opencode
# - uses the cached Blood compiler read-only; never executes package payloads,
#   maintainer scripts, extracted ELF payloads, or guest code
# - never edits components/elf/ or the host system, never commits
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
EVID="$HERE/evidence"
mkdir -p "$EVID"

BLOOD_BIN="${BLOOD:-$HOME/.cache/tmp/opencode/bloodos-toolchain/v0.0.23/blood}"
LLVM_BIN="$HOME/.cache/tmp/opencode/bloodos-toolchain/temp-deps/root/usr/lib/llvm-21/bin"
if [ ! -x "$BLOOD_BIN" ]; then
    echo "cached Blood compiler not found at $BLOOD_BIN" >&2
    exit 1
fi

mkdir -p "$HOME/.cache/tmp/opencode"
SCR="$(mktemp -d "$HOME/.cache/tmp/opencode/verif-elf-placement.XXXXXX")"
cleanup() { rm -rf "$SCR"; }
trap cleanup EXIT
chmod 700 "$SCR"
export PYTHONDONTWRITEBYTECODE=1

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
    verification/elf/tools/elf_oracle.py
    verification/elf/tests/adversarial_tests.blood
    verification/elf/tests/generated_conformance_tests.blood
    verification/elf/tests/test_oracle.py
)
NEW_INPUTS=(
    verification/elf/tools/placement_oracle.py
    verification/elf/tools/check_placement.py
    verification/elf/run_placement.sh
    verification/elf/tests/placement_generated_tests.blood
    verification/elf/tests/placement_adversarial_tests.blood
    verification/elf/tests/placement_observations.blood
    verification/elf/tests/placement_counterexamples.blood
)

# Record tool/input identities and snapshot inputs before any test run.
(
    cd "$ROOT"
    echo "# git HEAD $(git rev-parse HEAD)"
    python3 --version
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
note "verification/elf placement independent reproduction"
note "scratch=$SCR (removed on exit)"
note "blood=$BLOOD_BIN python=$(python3 --version 2>&1)"
note "prior evidence/report files checked unchanged (not overwritten)"

# 0. Independent placement oracle/generator checks and Python oracle self-checks.
if python3 -B "$HERE/tools/placement_oracle.py" --check > "$EVID/placement-oracle-check.log" 2>&1; then
    note "PASS independent placement oracle + generated conformance files current"
else
    fail=1
    note "FAIL placement oracle check (see placement-oracle-check.log)"
fi
if python3 -B "$HERE/tools/placement_oracle.py" --summary > "$EVID/placement-oracle-summary.json" 2>&1; then
    note "PASS placement oracle summary recorded"
else
    fail=1
    note "FAIL placement oracle summary"
fi
if python3 -B "$HERE/tools/check_placement.py" > "$EVID/placement-python-check.log" 2>&1; then
    note "PASS independent Python oracle/tooling checks"
else
    fail=1
    note "FAIL independent Python placement checks (see placement-python-check.log)"
fi

# 1. Baseline: component's own test.sh (now validator + placement) in private scratch.
mkdir -p "$SCR/baseline/components"
cp -a "$ROOT/components/elf" "$SCR/baseline/components/elf"
ln -s "$ROOT/compatibility" "$SCR/baseline/compatibility"
if (
    export BLOOD="$BLOOD_BIN"
    export BLOODOS_TOOLCHAIN="$HOME/.cache/tmp/opencode/bloodos-toolchain"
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

# 4. Generated files still current and all inputs/previous evidence unchanged.
if python3 -B "$HERE/tools/placement_oracle.py" --check > "$EVID/placement-oracle-check-after.log" 2>&1; then
    note "PASS generated placement conformance files still current after run"
else
    fail=1
    note "FAIL placement generator drift during run"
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
