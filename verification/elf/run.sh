#!/usr/bin/env bash
# Reproduce independent verification of components/elf/.
# - uses the cached Blood compiler read-only
# - copies components/elf into private scratch; all caches/db/work are inside scratch
# - writes logs only under verification/elf/evidence/
# - never executes Ubuntu package payloads, maintainer scripts, or extracted binaries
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
SCR="$(mktemp -d "$HOME/.cache/tmp/opencode/verif-elf.XXXXXX")"
cleanup() { rm -rf "$SCR"; }
trap cleanup EXIT
chmod 700 "$SCR"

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
    export BLOODOS_TOOLCHAIN="$HOME/.cache/tmp/opencode/bloodos-toolchain"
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
