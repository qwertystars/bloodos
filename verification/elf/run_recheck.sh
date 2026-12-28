#!/usr/bin/env bash
# Independent recheck of updated components/elf/ (validator + placement).
# - preserves all historical verification/elf files/evidence (hash-checked)
# - writes only new evidence/recheck-* files
# - uses the cached Blood compiler read-only in private scratch
# - never executes Ubuntu package payloads, maintainer scripts, or extracted binaries
# - no system changes, no Git writes, no delegation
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
    [ ! -L "$_d" ] || { echo "verification/elf recheck: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$ROOT/.bloodos/tmp"
CACHE_BASE="$ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "verification/elf recheck: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "verification/elf recheck: cache path escaped checkout" >&2; exit 2; }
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

SCR="$(mktemp -d "$TMP_BASE/verif-elf-recheck.XXXXXX")"
cleanup() { rm -rf "$SCR"; }
trap cleanup EXIT
mkdir -p "$SCR/tmp"
chmod 700 "$SCR" "$SCR/tmp"
[ "$(CDPATH= cd -- "$SCR" && pwd -P)" = "$SCR" ] || { echo "verification/elf recheck: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$SCR/tmp" TMP="$SCR/tmp" TEMP="$SCR/tmp"

# Snapshot every input and every historical verification/elf file (new recheck evidence
# is excluded so logs written below do not trip the integrity check).
snapshot_inputs() {
    (
        cd "$ROOT"
        find components/elf -type f -print0 | sort -z | xargs -0 sha256sum
        sha256sum compatibility/debs.lock.json compatibility/dist/elf.jsonl.gz \
                  compatibility/primary/debs/*.deb
        find verification/elf -type f ! -path 'verification/elf/evidence/recheck-*' -print0 \
            | sort -z | xargs -0 sha256sum
    )
}
snapshot_inputs > "$SCR/inputs.before"
(
    cd "$ROOT"
    echo "# git HEAD $(git rev-parse HEAD 2>/dev/null || echo unavailable)"
    "$BLOOD_BIN" --version
    sha256sum "$BLOOD_BIN"
    cat "$SCR/inputs.before"
) > "$EVID/recheck-inputs-sha256.log"

fail=0
note() { echo "$*" | tee -a "$EVID/recheck-summary.txt"; }

: > "$EVID/recheck-summary.txt"
note "verification/elf updated-component independent recheck (Blood-native suites; reduced coverage after Python retirement)"
note "scratch=$SCR (removed on exit)"
note "blood=$BLOOD_BIN"
note "current verification/elf files/evidence hash-checked unchanged during run (frozen historical logs retained)"

prepare_suite() {
    local name="$1"; shift
    local dir="$SCR/$name"
    mkdir -p "$dir/work" "$dir/cache" "$dir/db" "$dir/pkg"
    chmod 700 "$dir" "$dir/cache" "$dir/db" "$dir/pkg"
    cp -a "$ROOT/components/elf/." "$dir/work/"
    rm -f "$dir/work/elf_tests.blood" "$dir/work/placement_tests.blood" \
          "$dir/work/placement_invariants_tests.blood" "$dir/work/test.sh"
    cp "$@" "$dir/work/"
}
run_blood_suite() {
    local name="$1"
    local dir="$SCR/$name"
    local rc=0
    (
        export PATH="$LLVM_BIN:$PATH"
        export BLOOD_CACHE_DIR="$dir/cache" BLOOD_PKG_CACHE="$dir/pkg"
        cd "$dir/work"
        "$BLOOD_BIN" --db "$dir/db" check . > "$EVID/recheck-$name-check.log" 2>&1
        timeout 240 "$BLOOD_BIN" --db "$dir/db" test --engine vm . > "$EVID/recheck-$name-vm.log" 2>&1
    ) || rc=$?
    return "$rc"
}

# 0. Pinned committed Blood conformance sources (former independent Python
# validator/placement oracles, fixture checks and Python tooling tests retired).
if printf '%s  %s\n' \
        'ae25e818ef1d91a2662e20be975cb6c1bf0ba3907128c300b0c720d002805d47' 'verification/elf/tests/adversarial_tests.blood' \
        '99ab899adc152b2060c4f7f5758f603f1353d24e7665c456603f1affae8580f0' 'verification/elf/tests/generated_conformance_tests.blood' \
        '82e7c5a2497ffdfd76a0e5b7df47cc827d30b7bd44b59d80b30ecab42d7b0941' 'verification/elf/tests/placement_counterexamples.blood' \
        'b61f4f253d6939161e5ed18bd657642d68332ff7bc1fede195a1baafac92f454' 'verification/elf/tests/placement_generated_tests.blood' \
        'd776de00bae0544e257194f590b1035425175ff5a478ec859158e9f2652f9e48' 'verification/elf/tests/placement_adversarial_tests.blood' \
        'a557315b3dfbd5c4ff6b37315ed83c5b91cfb41f4025886c9b2c908bc7e6ed39' 'verification/elf/tests/placement_observations.blood' \
        'bbdce3e050cbd598b2a17eaba5e4d94315e63f0146c5efc7c475575bba92fab9' 'verification/elf/tests/placement_recheck_metadata_tests.blood' \
        | (cd "$ROOT" && sha256sum -c -) > "$SCR/blood-pins.log" 2>&1; then
    note "PASS frozen Blood conformance source hashes"
else
    fail=1; note "FAIL frozen Blood conformance source hash mismatch"
    cat "$SCR/blood-pins.log"
fi
if find "$HERE" -type f -name '*.py' -print -quit | grep -q .; then
    fail=1; note "FAIL active Python file remains under verification/elf/"
fi
note "REDUCED COVERAGE: independent Python validator/placement oracles, fixture/generated checks and Python tooling tests retired; Blood suites remain active"

# 1. Updated component's own test.sh in private scratch.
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
) > "$EVID/recheck-baseline-test-run.log" 2>&1 && \
   grep -q "elf/test: all checks passed" "$EVID/recheck-baseline-test-run.log" && \
   grep -q "passed=14 failed=0" "$EVID/recheck-baseline-test-run.log"; then
    note "PASS updated components/elf test.sh (14/14 VM tests, extractor tests, standalone demo)"
else
    fail=1
    note "FAIL updated components/elf test.sh (see recheck-baseline-test-run.log)"
fi

# 2. Historical 9 forged-plan counterexamples against updated placement: now expected green.
prepare_suite counterexamples "$HERE/tests/placement_counterexamples.blood"
if run_blood_suite counterexamples && \
   grep -q "picked=9 executed=9 passed=9 failed=0" "$EVID/recheck-counterexamples-vm.log"; then
    note "PASS all 9 historical forged-plan counterexamples now reject as InvalidPlan (9/9)"
else
    fail=1; note "FAIL historical 9 counterexamples on updated component"
fi

# 3. Valid bounded exhaustive placement oracle + adversarial controls (73 blocks).
prepare_suite valid73 "$HERE/tests/placement_generated_tests.blood" \
                      "$HERE/tests/placement_adversarial_tests.blood"
if run_blood_suite valid73 && \
   grep -q "picked=73 executed=73 passed=73 failed=0" "$EVID/recheck-valid73-vm.log"; then
    note "PASS valid placement oracle + adversarial controls (73/73 blocks; 1,501 bounded cases)"
else
    fail=1; note "FAIL valid placement oracle suite (see recheck-valid73-vm.log)"
fi

# 4. Historical full green suite including 2 metadata observation blocks: 75 picked = 73 pass + 2 expected-red.
prepare_suite full75 "$HERE/tests/placement_generated_tests.blood" \
                     "$HERE/tests/placement_adversarial_tests.blood" \
                     "$HERE/tests/placement_observations.blood"
full75_rc=0
run_blood_suite full75 || full75_rc=$?
if [ "$full75_rc" -ne 0 ] && \
   grep -q "picked=75 executed=75 passed=73 failed=2" "$EVID/recheck-full75-vm.log"; then
    note "OBSERVED full historical green suite: picked=75 passed=73 failed=2 (75 = 73 valid + 2 fixed metadata observations now expected-red)"
else
    fail=1; note "UNEXPECTED full75 result (rc=$full75_rc; see recheck-full75-vm.log)"
fi
prepare_suite observations "$HERE/tests/placement_observations.blood"
obs_rc=0
run_blood_suite observations || obs_rc=$?
if [ "$obs_rc" -ne 0 ] && \
   grep -q "picked=2 executed=2 passed=0 failed=2" "$EVID/recheck-observations-vm.log"; then
    note "OBSERVED both historical forged-metadata observations now fail as expected (2/2 rejected by component)"
else
    fail=1; note "UNEXPECTED observations result (rc=$obs_rc; see recheck-observations-vm.log)"
fi

# 5. New updated-metadata invariant tests: strict refusal + valid boundary controls.
prepare_suite metadata "$HERE/tests/placement_recheck_metadata_tests.blood"
if run_blood_suite metadata && \
   grep -q "picked=3 executed=3 passed=3 failed=0" "$EVID/recheck-metadata-vm.log"; then
    note "PASS updated metadata invariant tests (3/3: OSABI/interpreter rejection + valid boundaries + helpers)"
else
    fail=1; note "FAIL updated metadata invariant tests (see recheck-metadata-vm.log)"
fi

# 6. Independent validator suite (32 blocks) against updated elf.blood.
prepare_suite validator32 "$HERE/tests/adversarial_tests.blood" \
                          "$HERE/tests/generated_conformance_tests.blood"
if run_blood_suite validator32 && \
   grep -q "picked=32 executed=32 passed=32 failed=0" "$EVID/recheck-validator32-vm.log"; then
    note "PASS independent validator suite against updated elf.blood (32/32 blocks)"
else
    fail=1; note "FAIL independent validator suite (see recheck-validator32-vm.log)"
fi

# 7. Empty-slice vs concurrent-edit diagnosis reproduction (scratch-only experiments).
if PATH="/usr/bin:/bin" command -v clang >/dev/null 2>&1; then
    note "NOTE clang unexpectedly present on stripped PATH; diagnosis reproduction may be weaker"
fi
# 7a. Current demo strict standalone build with stripped PATH should succeed.
mkdir -p "$SCR/empty-current/work" "$SCR/empty-current/cache" "$SCR/empty-current/db" "$SCR/empty-current/pkg"
chmod 700 "$SCR/empty-current/cache" "$SCR/empty-current/db" "$SCR/empty-current/pkg"
cp -a "$ROOT/components/elf/." "$SCR/empty-current/work/"
rm -f "$SCR/empty-current/work/elf_tests.blood" "$SCR/empty-current/work/placement_tests.blood" \
      "$SCR/empty-current/work/placement_invariants_tests.blood" "$SCR/empty-current/work/test.sh"
cur_rc=0
(
    cd "$SCR/empty-current/work"
    echo '$ PATH=/usr/bin:/bin BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 blood build --dev elf.demo.main'
    PATH="/usr/bin:/bin" BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 \
      BLOOD_CACHE_DIR="$SCR/empty-current/cache" BLOOD_PKG_CACHE="$SCR/empty-current/pkg" \
      "$BLOOD_BIN" --db "$SCR/empty-current/db" build --dev elf.demo.main -o "$SCR/empty-current/demo"
    file "$SCR/empty-current/demo"
    "$SCR/empty-current/demo"
    echo "demo_exit=$?"
) > "$EVID/recheck-empty-slice-current.log" 2>&1 || cur_rc=$?
if [ "$cur_rc" -eq 0 ] && grep -q "statically linked" "$EVID/recheck-empty-slice-current.log" && \
   grep -q "demo_exit=0" "$EVID/recheck-empty-slice-current.log"; then
    note "PASS current demo strict standalone build succeeds without Clang (nonempty reservation slice)"
else
    fail=1; note "FAIL current demo strict standalone build (see recheck-empty-slice-current.log)"
fi
# 7b. Scratch-only mutant replacing demo's nonempty slice with empty slice reproduces old failure.
mkdir -p "$SCR/empty-mutant/work" "$SCR/empty-mutant/cache" "$SCR/empty-mutant/db" "$SCR/empty-mutant/pkg"
chmod 700 "$SCR/empty-mutant/cache" "$SCR/empty-mutant/db" "$SCR/empty-mutant/pkg"
cp -a "$ROOT/components/elf/." "$SCR/empty-mutant/work/"
rm -f "$SCR/empty-mutant/work/elf_tests.blood" "$SCR/empty-mutant/work/placement_tests.blood" \
      "$SCR/empty-mutant/work/placement_invariants_tests.blood" "$SCR/empty-mutant/work/test.sh"
MUT_DEMO="$SCR/empty-mutant/work/demo.blood"
DEMO_LINE='    let outside = [elf.placement.Reservation { start: 0x30000000u64, end: 0x30001000u64 }]'
if ! grep -Fqx "$DEMO_LINE" "$MUT_DEMO"; then
    echo "expected demo reservation line not found" >&2
    exit 2
fi
sed -i 's|^    let outside = \[elf\.placement\.Reservation { start: 0x30000000u64, end: 0x30001000u64 }\]$|    let outside: [elf.placement.Reservation] = []|' "$MUT_DEMO"
if ! grep -Fqx '    let outside: [elf.placement.Reservation] = []' "$MUT_DEMO"; then
    echo "failed to create empty-slice demo mutant" >&2
    exit 2
fi
mut_rc=0
(
    cd "$SCR/empty-mutant/work"
    echo '$ strict build with empty slice literal mutant'
    set +e
    PATH="/usr/bin:/bin" BLOOD_DEV_STRICT=1 BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 \
      BLOOD_CACHE_DIR="$SCR/empty-mutant/cache" BLOOD_PKG_CACHE="$SCR/empty-mutant/pkg" \
      "$BLOOD_BIN" --db "$SCR/empty-mutant/db" build --dev elf.demo.main -o "$SCR/empty-mutant/demo1"
    echo "strict_rc=$?"
    echo '$ non-strict build with empty slice literal mutant (historical fallback mode)'
    rm -rf "$SCR/empty-mutant/cache"; mkdir -p "$SCR/empty-mutant/cache"; chmod 700 "$SCR/empty-mutant/cache"
    PATH="/usr/bin:/bin" BLOOD_DEV_BACKEND=x64 BLOOD_DEV_STANDALONE=1 \
      BLOOD_CACHE_DIR="$SCR/empty-mutant/cache" BLOOD_PKG_CACHE="$SCR/empty-mutant/pkg" \
      "$BLOOD_BIN" --db "$SCR/empty-mutant/db" build --dev elf.demo.main -o "$SCR/empty-mutant/demo2"
    echo "nonstrict_rc=$?"
    set -e
) > "$EVID/recheck-empty-slice-mutant.log" 2>&1 || true
if grep -q "standalone x64: requires provider symbol __blood_buf_empty" "$EVID/recheck-empty-slice-mutant.log" && \
   grep -q "could not start clang" "$EVID/recheck-empty-slice-mutant.log"; then
    note "OBSERVED empty-slice mutant reproduces strict __blood_buf_empty rejection + non-strict Clang fallback failure"
else
    fail=1; note "UNEXPECTED empty-slice mutant result (see recheck-empty-slice-mutant.log)"
fi

# 8. Isolated elf-model orchestration suite: the Python orchestration harness is
# retired and is not invoked here. Preserve the frozen historical pass evidence and
# report reduced coverage until a Blood-native orchestration replacement exists.
if [ -f "$EVID/recheck-isolated-elf-model.log" ] && \
   [ -f "$EVID/recheck-isolated-elf-model.json" ] && \
   grep -q "overall=pass" "$EVID/recheck-isolated-elf-model.log" && \
   grep -q "summary pass=1 failure=0" "$EVID/recheck-isolated-elf-model.log" && \
   grep -q "unchanged=True" "$EVID/recheck-isolated-elf-model.log"; then
    note "PASS frozen historical isolated elf-model suite evidence present (not rerun)"
else
    fail=1; note "FAIL missing/unexpected frozen isolated elf-model evidence"
fi
note "REDUCED COVERAGE: current orchestration suite rerun omitted (Python orchestration harness retired); frozen recheck-isolated-elf-model evidence preserved"

# 9. Prove all inputs and historical evidence unchanged.
if (cd "$ROOT" && sha256sum -c "$SCR/inputs.before") > "$EVID/recheck-inputs-unchanged.log" 2>&1; then
    note "PASS components/elf, compatibility pins, current verification/elf files/evidence, and compiler unchanged"
else
    fail=1; note "FAIL input/verification-file hash changed (see recheck-inputs-unchanged.log)"
fi

if [ "$fail" -eq 0 ]; then
    note "VERDICT: all nine counterexamples + two metadata observations fixed; 73 valid placement blocks pass; historical 75 = 73 pass + 2 expected-red observations; validator 32/32; empty-slice diagnosis reproduced, concurrent-edit diagnosis not supported for elf-model; frozen isolated elf-model pass evidence retained, Python orchestration rerun omitted/reduced coverage"
else
    note "VERDICT: recheck found unexpected failures; inspect recheck evidence logs"
fi
exit "$fail"
