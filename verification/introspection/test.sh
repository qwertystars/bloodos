#!/usr/bin/env bash
# Repeatable independent verification for components/introspection/.
#
# Uses only verification/introspection/ inputs plus the preserved cached Blood v0.0.23
# compiler and read-only component sources. All builds/tests run in a private scratch
# directory under repo-local .bloodos/tmp/bloodos-introspection-verify-<pid>/ that is removed on
# exit. Logs are written under verification/introspection/evidence/.
#
# The retired Python coordination heavy-job gate and its marker acceptance were removed
# with the public Python tree. No reviewed Blood-native gate replacement exists yet, so
# this entry point fails closed unconditionally with exit 77 before any scratch write or
# external tool invocation. There is no environment-variable or marker bypass; the
# underlying verification suite below is preserved unchanged for a future reviewed gate.
set -euo pipefail

printf '%s\n' 'verification/introspection/test: heavy gate retired; no reviewed Blood-native replacement; refusing to run (exit 77)' >&2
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
REPO="$(bloodos_resolve_workspace "${BLOODOS_WORKSPACE_ROOT:-$_bloodos_default}" "$BLOODOS_CHECKOUT_ROOT")"
for _d in "$REPO/.bloodos" "$REPO/.bloodos/tmp" "$REPO/.bloodos/cache" "$REPO/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "verification/introspection: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$REPO/.bloodos/tmp"
CACHE_BASE="$REPO/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "verification/introspection: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "verification/introspection: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$REPO/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
export TMPDIR="$TMP_BASE" TMP="$TMP_BASE" TEMP="$TMP_BASE"
EVID="$HERE/evidence"
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
SCRATCH_PARENT="$TMP_BASE/bloodos-introspection-verify-$$"
WORK="$SCRATCH_PARENT/run"
CACHE="$CACHE_BASE/bloodos-introspection-verify-$$/cache"
PKGCACHE="$CACHE_BASE/bloodos-introspection-verify-$$/pkgcache"
case "$WORK" in "$TMP_BASE"/*) ;; *) echo "verification/introspection: scratch escaped checkout tmp" >&2; exit 2;; esac
[ ! -L "$WORK" ] && [ ! -L "$CACHE" ] && [ ! -L "$PKGCACHE" ] || { echo "verification/introspection: refusing symlinked scratch/cache" >&2; exit 2; }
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

cleanup() {
    rm -rf -- "$WORK" "$SCRATCH_PARENT" "$CACHE" "$PKGCACHE"
}
trap cleanup EXIT

rm -rf -- "$WORK" "$SCRATCH_PARENT" "$CACHE" "$PKGCACHE"
mkdir -p "$EVID" "$WORK/tmp" "$WORK/db" "$WORK/stages" "$CACHE" "$PKGCACHE"
chmod 700 "$WORK" "$WORK/tmp" "$SCRATCH_PARENT" "$WORK/db" "$CACHE" "$PKGCACHE"
chmod go-w "$CACHE" "$WORK/db" "$PKGCACHE"
[ "$(CDPATH= cd -- "$WORK" && pwd -P)" = "$WORK" ] || { echo "verification/introspection: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$WORK/tmp" TMP="$WORK/tmp" TEMP="$WORK/tmp"
export BLOOD_CACHE_DIR="$CACHE"
export BLOOD_PKG_CACHE="$PKGCACHE"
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
    env BLOODOS_WORKSPACE_ROOT="$REPO" BLOODOS_TOOLCHAIN="$TOOL" BLOOD="$BLOOD" \
        BLOODOS_INTROSPECTION_WORK="$WORK/baseline" \
        BLOODOS_INTROSPECTION_CACHE="$CACHE/baseline-cache" \
        BLOODOS_INTROSPECTION_PKGCACHE="$CACHE/baseline-pkgcache" \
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
