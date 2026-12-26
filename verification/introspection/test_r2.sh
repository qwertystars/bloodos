#!/usr/bin/env bash
# Verdict recheck harness for updated components/introspection/ (R1–R4 fixes and F1–F3).
#
# Invoke via the default heavy-job gate only:
#   python3 -B coordination/scripts/heavy_job.py run -- \
#       ./verification/introspection/test_r2.sh
# Logs go under verification/introspection/evidence-r2/ and historical files are untouched.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
EVID="$HERE/evidence-r2"
TOOL="${BLOODOS_TOOLCHAIN:-$HOME/.cache/tmp/opencode/bloodos-toolchain}"
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
SCRATCH_PARENT="$HOME/.cache/tmp/opencode/bloodos-introspection-r2"
WORK="$SCRATCH_PARENT/run"
COMP_INTRO="$REPO/components/introspection"
COMP_SESS="$REPO/components/sessions"

if [ ! -x "$BLOOD" ]; then
    echo "verification/introspection r2: missing Blood compiler at $BLOOD" >&2
    exit 2
fi

case "$SCRATCH_PARENT" in
    "$HOME/.cache/tmp/opencode/"*) ;;
    *)
        echo "verification/introspection r2: scratch escaped approved cache path" >&2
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

echo "== r2 run inputs =="
(
    cd "$REPO"
    sha256sum \
        components/introspection/introspection.blood \
        components/introspection/introspection_tests.blood \
        components/introspection/README.md \
        components/introspection/AGENTS.md \
        components/sessions/sessions.blood \
        verification/introspection/tests_r2/*.blood \
        verification/introspection/test_r2.sh
) > "$EVID/run-inputs.sha256"

echo "== R1-R4 / F1-F3 conformance suite (VM + native) =="
WS="$(stage_suite conformance "$HERE/tests_r2/r2_conformance_tests.blood")"
DB="$WORK/stages/conformance/db"
run_in_log "$EVID/conformance-check.log" "$WS/verify" "$BLOOD" --db "$DB" check .
run_in_log "$EVID/conformance-list.log" "$WS/verify" "$BLOOD" --db "$DB" test --list .
run_in_log "$EVID/conformance-test-vm.log" "$WS/verify" "$BLOOD" --db "$DB" test --engine vm .
run_in_log "$EVID/conformance-test-native.log" "$WS/verify" "$BLOOD" --db "$DB" test --engine native .

echo "== key-reuse trust observation suite (VM + native) =="
OBS_WS="$(stage_suite observation "$HERE/tests_r2/observation_r2_tests.blood")"
OBS_DB="$WORK/stages/observation/db"
run_in_log "$EVID/observation-check.log" "$OBS_WS/verify" \
    "$BLOOD" --db "$OBS_DB" check .
run_in_log "$EVID/observation-test-vm.log" "$OBS_WS/verify" \
    "$BLOOD" --db "$OBS_DB" test --engine vm .
run_in_log "$EVID/observation-test-native.log" "$OBS_WS/verify" \
    "$BLOOD" --db "$OBS_DB" test --engine native .

echo "== negative Caller-sealing compile probes =="
for entry in \
    "private_caller_construct_probe:privacy_violation" \
    "private_caller_field_probe:sealed_field_read"; do
    probe="${entry%%:*}"
    pattern="${entry##*:}"
    WS="$(stage_suite "neg-$probe" "$HERE/probes/$probe.blood")"
    DB="$WORK/stages/neg-$probe/db"
    LOG="$EVID/$probe.log"
    rc=0
    if run_in_log "$LOG" "$WS/verify" "$BLOOD" --db "$DB" check .; then rc=0; else rc=$?; fi
    if [ "$rc" -eq 0 ]; then
        echo "FAIL: $probe unexpectedly compiled" >&2
        exit 1
    fi
    if ! grep -q "$pattern" "$LOG"; then
        echo "FAIL: $probe lacked $pattern" >&2
        exit 1
    fi
done

echo "== historical evidence preservation check =="
( cd "$REPO" && python3 -B "$HERE/privacy_redaction_check.py" \
    --root "$REPO" \
    --manifest "$HERE/evidence-r2/historical-preserved.sha256" ) \
    > "$EVID/historical-preserved-unchanged.log"

echo "r2 scope: host Blood VM/native policy model only; not I5/I2/G3/G6 conformance"
