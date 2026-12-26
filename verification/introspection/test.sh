#!/usr/bin/env bash
# Repeatable independent verification for components/introspection/.
#
# Uses only verification/introspection/ inputs plus the preserved cached Blood v0.0.23
# compiler and read-only component sources. All builds/tests run in a private scratch
# directory under ~/.cache/tmp/opencode/bloodos-introspection-verify/ that is removed on
# exit. Logs are written under verification/introspection/evidence/.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
EVID="$HERE/evidence"
TOOL="${BLOODOS_TOOLCHAIN:-$HOME/.cache/tmp/opencode/bloodos-toolchain}"
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
SCRATCH_PARENT="$HOME/.cache/tmp/opencode/bloodos-introspection-verify"
WORK="$SCRATCH_PARENT/run"
COMP_INTRO="$REPO/components/introspection"
COMP_SESS="$REPO/components/sessions"

if [ ! -x "$BLOOD" ]; then
    echo "verification/introspection: missing cached Blood compiler at $BLOOD" >&2
    exit 2
fi
if [ ! -f "$COMP_INTRO/introspection.blood" ] || [ ! -f "$COMP_SESS/sessions.blood" ]; then
    echo "verification/introspection: missing component sources" >&2
    exit 2
fi

case "$SCRATCH_PARENT" in
    "$HOME/.cache/tmp/opencode/"*) ;;
    *)
        echo "verification/introspection: scratch root escaped approved cache path" >&2
        exit 2
        ;;
esac

cleanup() {
    rm -rf -- "$WORK"
    rmdir -- "$SCRATCH_PARENT" 2>/dev/null || true
}
trap cleanup EXIT

rm -rf -- "$WORK"
mkdir -p "$EVID" "$WORK/cache" "$WORK/pkgcache" "$WORK/db" "$WORK/stages"
chmod 700 "$WORK" "$WORK/cache" "$WORK/pkgcache" "$WORK/db"
chmod go-w "$WORK/cache" "$WORK/db" "$WORK/pkgcache"
export BLOOD_CACHE_DIR="$WORK/cache"
export BLOOD_PKG_CACHE="$WORK/pkgcache"
if [ -d "$TOOL/temp-deps/root/usr/lib/llvm-21/bin" ]; then
    export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
fi

SUMMARY="$EVID/summary.txt"
: > "$SUMMARY"
note() {
    printf '%s\n' "$*" | tee -a "$SUMMARY"
}
fail=0

run_in_log() {
    local log="$1"
    local dir="$2"
    shift 2
    local rc=0
    {
        printf '$ (cd %q &&' "$dir"
        printf ' %q' "$@"
        printf ')\n'
        if (cd "$dir" && "$@") 2>&1; then
            rc=0
        else
            rc=$?
        fi
        echo "exit=$rc"
    } > "$log"
    return "$rc"
}

stage_suite() {
    local name="$1"
    shift
    local stage="$WORK/stages/$name"
    local ws="$stage/ws"
    mkdir -p "$ws/introspection" "$ws/sessions" "$ws/verify" "$stage/db"
    cp "$COMP_INTRO"/*.blood "$COMP_INTRO/blood-lint.json" "$ws/introspection/"
    cp "$COMP_SESS"/*.blood "$COMP_SESS/blood-lint.json" "$ws/sessions/"
    printf 'Workspace { members: ["introspection", "sessions", "verify"] }\n' \
        > "$ws/workspace.blood"
    cat > "$ws/verify/package.blood" <<'EOF'
Package {
    name: "verify",
    src: ".",
    caps: [],
    deps: [Dep { name: "introspection" }, Dep { name: "sessions" }],
}
EOF
    local f
    for f in "$@"; do
        cp "$f" "$ws/verify/"
    done
    printf '%s\n' "$ws"
}

note "verification/introspection independent verification"
note "scratch=$WORK (removed on exit)"

echo "== pinned compiler and inputs =="
"$BLOOD" --version
(
    cd "$REPO"
    {
        echo "# git HEAD $(git rev-parse HEAD)"
        echo "# compiler"
        "$BLOOD" --version
        sha256sum "$BLOOD"
        echo "# component and verification inputs"
        sha256sum \
            components/introspection/AGENTS.md \
            components/introspection/README.md \
            components/introspection/package.blood \
            components/introspection/blood-lint.json \
            components/introspection/introspection.blood \
            components/introspection/introspection_tests.blood \
            components/introspection/demo.blood \
            components/introspection/evidence/test-run.txt \
            components/sessions/AGENTS.md \
            components/sessions/README.md \
            components/sessions/package.blood \
            components/sessions/blood-lint.json \
            components/sessions/sessions.blood \
            components/sessions/sessions_tests.blood \
            components/sessions/demo.blood \
            verification/introspection/test.sh \
            verification/introspection/tests/adversarial_tests.blood \
            verification/introspection/tests/observation_tests.blood \
            verification/introspection/probes/*.blood
    } > "$EVID/inputs-sha256.log"
    sha256sum \
        components/introspection/AGENTS.md \
        components/introspection/README.md \
        components/introspection/package.blood \
        components/introspection/blood-lint.json \
        components/introspection/introspection.blood \
        components/introspection/introspection_tests.blood \
        components/introspection/demo.blood \
        components/introspection/evidence/test-run.txt \
        components/sessions/AGENTS.md \
        components/sessions/README.md \
        components/sessions/package.blood \
        components/sessions/blood-lint.json \
        components/sessions/sessions.blood \
        components/sessions/sessions_tests.blood \
        components/sessions/demo.blood \
        verification/introspection/test.sh \
        verification/introspection/tests/adversarial_tests.blood \
        verification/introspection/tests/observation_tests.blood \
        verification/introspection/probes/*.blood \
        > "$WORK/inputs.before"
)
note "PASS recorded compiler/component/verification input hashes"

echo "== static boundary scan =="
static_rc=0
(
    set -e
    echo "-- package metadata --"
    grep -n 'caps: \[\]' "$COMP_INTRO/package.blood"
    grep -n 'deps' "$COMP_INTRO/package.blood"
    echo "-- forbidden foreign/libc/asm/ffi scan --"
    if grep -nE 'std\.os\.Libc|\bextern\b|\bffi\b|\basm\b' \
        "$COMP_INTRO/package.blood" \
        "$COMP_INTRO/introspection.blood" \
        "$COMP_INTRO/demo.blood"; then
        echo "forbidden pattern found"
        exit 1
    fi
    echo "none found"
    echo "-- let mut scan (lane sources) --"
    if grep -nE '(^|[^[:alnum:]_])let mut[[:space:]]' \
        "$COMP_INTRO/introspection.blood" \
        "$COMP_INTRO/introspection_tests.blood" \
        "$COMP_INTRO/demo.blood"; then
        echo "let mut found"
        exit 1
    fi
    echo "none found"
    echo "-- public surface (introspection.blood) --"
    grep -nE '^pub (fn|enum|struct|const)' "$COMP_INTRO/introspection.blood"
) > "$EVID/static-boundary-scan.log" 2>&1 || static_rc=$?
if [ "$static_rc" -ne 0 ]; then
    fail=1
    note "FAIL static boundary scan (see static-boundary-scan.log)"
else
    note "PASS static boundary scan"
fi

echo "== baseline component harness =="
if run_in_log "$EVID/baseline-component-harness.log" "$REPO" \
    env BLOODOS_TOOLCHAIN="$TOOL" BLOOD="$BLOOD" \
        BLOODOS_INTROSPECTION_WORK="$WORK/baseline" \
        "$REPO/components/introspection/test.sh"; then
    note "PASS baseline component harness (check/lint/VM/native/demo)"
else
    fail=1
    note "FAIL baseline component harness (see baseline-component-harness.log)"
fi

echo "== independent adversarial conformance suite (VM + native) =="
ADV_WS="$(stage_suite adversarial "$HERE/tests/adversarial_tests.blood")"
ADV_DB="$WORK/stages/adversarial/db"
if run_in_log "$EVID/adversarial-check.log" "$ADV_WS/verify" \
    "$BLOOD" --db "$ADV_DB" check .; then
    note "PASS adversarial suite check"
else
    fail=1
    note "FAIL adversarial suite check"
fi
if run_in_log "$EVID/adversarial-list.log" "$ADV_WS/verify" \
    "$BLOOD" --db "$ADV_DB" test --list .; then
    note "PASS adversarial suite inventory"
else
    fail=1
    note "FAIL adversarial suite inventory"
fi
if run_in_log "$EVID/adversarial-test-vm.log" "$ADV_WS/verify" \
    "$BLOOD" --db "$ADV_DB" test --engine vm .; then
    note "PASS adversarial suite VM"
else
    fail=1
    note "FAIL adversarial suite VM"
fi
if run_in_log "$EVID/adversarial-test-native.log" "$ADV_WS/verify" \
    "$BLOOD" --db "$ADV_DB" test --engine native .; then
    note "PASS adversarial suite native"
else
    fail=1
    note "FAIL adversarial suite native"
fi

echo "== observation/characterization suite (VM + native) =="
OBS_WS="$(stage_suite observation "$HERE/tests/observation_tests.blood")"
OBS_DB="$WORK/stages/observation/db"
if run_in_log "$EVID/observation-check.log" "$OBS_WS/verify" \
    "$BLOOD" --db "$OBS_DB" check .; then
    note "PASS observation suite check"
else
    fail=1
    note "FAIL observation suite check"
fi
if run_in_log "$EVID/observation-test-vm.log" "$OBS_WS/verify" \
    "$BLOOD" --db "$OBS_DB" test --engine vm .; then
    note "PASS observation characterization VM"
else
    fail=1
    note "FAIL observation characterization VM"
fi
if run_in_log "$EVID/observation-test-native.log" "$OBS_WS/verify" \
    "$BLOOD" --db "$OBS_DB" test --engine native .; then
    note "PASS observation characterization native"
else
    fail=1
    note "FAIL observation characterization native"
fi

echo "== negative compile probes (private Caller boundary) =="
for entry in \
    "private_caller_construct_probe:privacy_violation" \
    "private_caller_field_probe:sealed_field_read"; do
    probe="${entry%%:*}"
    pattern="${entry##*:}"
    WS="$(stage_suite "neg-$probe" "$HERE/probes/$probe.blood")"
    DB="$WORK/stages/neg-$probe/db"
    LOG="$EVID/$probe.log"
    rc=0
    if run_in_log "$LOG" "$WS/verify" "$BLOOD" --db "$DB" check .; then
        rc=0
    else
        rc=$?
    fi
    if [ "$rc" -eq 0 ]; then
        fail=1
        note "FAIL $probe unexpectedly compiled"
    elif grep -q "$pattern" "$LOG"; then
        note "PASS $probe rejected with $pattern"
    else
        fail=1
        note "FAIL $probe failed without $pattern (see $probe.log)"
    fi
done

echo "== expected-fail conformance probes =="
for probe in \
    cross_service_caller_conformance \
    capability_existence_metadata_conformance \
    hidden_display_oracle_conformance; do
    WS="$(stage_suite "probe-$probe" "$HERE/probes/$probe.blood")"
    DB="$WORK/stages/probe-$probe/db"
    TEST_LOG="$EVID/$probe-test.log"
    if ! run_in_log "$EVID/$probe-check.log" "$WS/verify" \
        "$BLOOD" --db "$DB" check .; then
        fail=1
        note "FAIL $probe did not compile (see $probe-check.log)"
        continue
    fi
    rc=0
    if run_in_log "$TEST_LOG" "$WS/verify" \
        "$BLOOD" --db "$DB" test --engine vm .; then
        rc=0
    else
        rc=$?
    fi
    if [ "$rc" -eq 0 ]; then
        fail=1
        note "FAIL $probe unexpectedly passed (defect may be fixed; update REPORT)"
    elif grep -q "failed=1" "$TEST_LOG" && grep -q "assertion_failed" "$TEST_LOG"; then
        note "OBSERVED $probe fails as expected (exit=$rc; conformance gap reproduced)"
    else
        fail=1
        note "FAIL $probe failed unexpectedly (see $probe-test.log)"
    fi
done

echo "== input preservation check =="
if (cd "$REPO" && sha256sum -c "$WORK/inputs.before") > "$EVID/inputs-unchanged.log" 2>&1; then
    note "PASS all component/verification inputs unchanged during run"
else
    fail=1
    note "FAIL input hashes changed during run (see inputs-unchanged.log)"
fi

echo "== recorded scope =="
{
    echo "scope: host Blood VM/native structured-query policy-model prototype over real sessions model"
    echo "not_claimed: OS enforcement, booted guest, authentication/secret broker, durable or tamper-evident audit, I5/I2/G3/G6 conformance"
    echo "native_note: native test/demo link uses cached Clang/LLD and host libc per research/blood/REPORT.md section 4"
} | tee -a "$SUMMARY"

if [ "$fail" -eq 0 ]; then
    note "RESULT: baseline, independent adversarial VM/native suites, observation characterizations, and expected-fail conformance probes all behaved as documented"
else
    note "RESULT: unexpected failure; inspect evidence logs"
fi
exit "$fail"
