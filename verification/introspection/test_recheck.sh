#!/usr/bin/env bash
# Prepared recheck harness for updated components/introspection/.
#
# DO NOT run directly on a shared host without the memory gate; invoke as:
#   python3 -B coordination/scripts/heavy_job.py run -- ./verification/introspection/test_recheck.sh
# Logs are written only under verification/introspection/evidence-recheck/.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
EVID="$HERE/evidence-recheck"
TOOL="${BLOODOS_TOOLCHAIN:-$HOME/.cache/tmp/opencode/bloodos-toolchain}"
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
SCRATCH_PARENT="$HOME/.cache/tmp/opencode/bloodos-introspection-recheck"
WORK="$SCRATCH_PARENT/run"
COMP_INTRO="$REPO/components/introspection"
COMP_SESS="$REPO/components/sessions"

if [ ! -x "$BLOOD" ]; then
    echo "verification/introspection recheck: missing Blood compiler at $BLOOD" >&2
    exit 2
fi

case "$SCRATCH_PARENT" in
    "$HOME/.cache/tmp/opencode/"*) ;;
    *)
        echo "verification/introspection recheck: scratch escaped approved cache path" >&2
        exit 2
        ;;
esac

cleanup() {
    rm -rf -- "$WORK"
    rmdir -- "$SCRATCH_PARENT" 2>/dev/null || true
}
trap cleanup EXIT

rm -rf -- "$WORK"
mkdir -p "$EVID" "$WORK/cache" "$WORK/pkgcache" "$WORK/stages"
chmod 700 "$WORK" "$WORK/cache" "$WORK/pkgcache"
chmod go-w "$WORK/cache" "$WORK/pkgcache"
export BLOOD_CACHE_DIR="$WORK/cache"
export BLOOD_PKG_CACHE="$WORK/pkgcache"
if [ -d "$TOOL/temp-deps/root/usr/lib/llvm-21/bin" ]; then
    export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
fi

run_in_log() {
    local log="$1"
    local dir="$2"
    shift 2
    local rc=0
    {
        printf '$ (cd %q &&' "$dir"
        printf ' %q' "$@"
        printf ')\n'
        if (cd "$dir" && "$@") 2>&1; then rc=0; else rc=$?; fi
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
    for f in "$@"; do cp "$f" "$ws/verify/"; done
    printf '%s\n' "$ws"
}

echo "== recheck inputs =="
(
    cd "$REPO"
    sha256sum \
        components/introspection/introspection.blood \
        components/introspection/introspection_tests.blood \
        components/introspection/package.blood \
        components/sessions/sessions.blood \
        verification/introspection/tests_recheck/*.blood \
        verification/introspection/probes_recheck/*.blood
) > "$EVID/recheck-inputs.sha256"

echo "== recheck conformance suite (VM + native) =="
WS="$(stage_suite recheck "$HERE/tests_recheck/recheck_conformance_tests.blood")"
DB="$WORK/stages/recheck/db"
run_in_log "$EVID/recheck-check.log" "$WS/verify" "$BLOOD" --db "$DB" check .
run_in_log "$EVID/recheck-test-vm.log" "$WS/verify" "$BLOOD" --db "$DB" test --engine vm .
run_in_log "$EVID/recheck-test-native.log" "$WS/verify" "$BLOOD" --db "$DB" test --engine native .

echo "== observation recheck suite (VM + native) =="
OBS_WS="$(stage_suite observation "$HERE/tests_recheck/observation_recheck_tests.blood")"
OBS_DB="$WORK/stages/observation/db"
run_in_log "$EVID/observation-recheck-check.log" "$OBS_WS/verify" \
    "$BLOOD" --db "$OBS_DB" check .
run_in_log "$EVID/observation-recheck-vm.log" "$OBS_WS/verify" \
    "$BLOOD" --db "$OBS_DB" test --engine vm .
run_in_log "$EVID/observation-recheck-native.log" "$OBS_WS/verify" \
    "$BLOOD" --db "$OBS_DB" test --engine native .

echo "== expected-fail recheck probes (VM) =="
for probe in \
    default_identical_history_conformance \
    default_omitted_config_key_conformance \
    audit_sequence_leak_conformance \
    summary_degraded_projection_conformance; do
    PWS="$(stage_suite "probe-$probe" "$HERE/probes_recheck/$probe.blood")"
    PDB="$WORK/stages/probe-$probe/db"
    if ! run_in_log "$EVID/$probe-check.log" "$PWS/verify" \
        "$BLOOD" --db "$PDB" check .; then
        echo "FAIL: $probe did not compile" >&2
        exit 1
    fi
    rc=0
    if run_in_log "$EVID/$probe-test.log" "$PWS/verify" \
        "$BLOOD" --db "$PDB" test --engine vm .; then
        rc=0
    else
        rc=$?
    fi
    if [ "$rc" -eq 0 ]; then
        echo "FAIL: $probe unexpectedly passed; update RECHECK/report" >&2
        exit 1
    fi
    if ! grep -q 'failed=1' "$EVID/$probe-test.log" || \
       ! grep -q 'assertion_failed' "$EVID/$probe-test.log"; then
        echo "FAIL: $probe did not fail with one assertion (see $probe-test.log)" >&2
        exit 1
    fi
    echo "OBSERVED: $probe failed as expected"
done

echo "== historical evidence preservation check =="
( cd "$REPO" && python3 -B "$HERE/privacy_redaction_check.py" \
    --root "$REPO" \
    --manifest "$HERE/evidence-recheck/historical-preserved.sha256" ) \
    > "$EVID/historical-preserved-unchanged.log"
echo "recheck scope: host Blood VM/native policy model only; not I5/I2/G3/G6 conformance"
