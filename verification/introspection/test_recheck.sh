#!/usr/bin/env bash
# Prepared recheck harness for updated components/introspection/.
#
# DO NOT run directly on a shared host without the memory gate; run only inside
# an already-verified heavy-job scope. This lane no longer invokes Python gate
# code directly. Logs are written only under verification/introspection/evidence-recheck/.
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
REPO="$(bloodos_resolve_workspace "${BLOODOS_WORKSPACE_ROOT:-$_bloodos_default}" "$BLOODOS_CHECKOUT_ROOT")"
for _d in "$REPO/.bloodos" "$REPO/.bloodos/tmp" "$REPO/.bloodos/cache" "$REPO/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "verification/introspection recheck: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$REPO/.bloodos/tmp"
CACHE_BASE="$REPO/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "verification/introspection recheck: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "verification/introspection recheck: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$REPO/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
export TMPDIR="$TMP_BASE" TMP="$TMP_BASE" TEMP="$TMP_BASE"
EVID="$HERE/evidence-recheck"
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
SCRATCH_PARENT="$TMP_BASE/bloodos-introspection-recheck-$$"
WORK="$SCRATCH_PARENT/run"
CACHE="$CACHE_BASE/bloodos-introspection-recheck-$$/cache"
PKGCACHE="$CACHE_BASE/bloodos-introspection-recheck-$$/pkgcache"
case "$WORK" in "$TMP_BASE"/*) ;; *) echo "verification/introspection recheck: scratch escaped checkout tmp" >&2; exit 2;; esac
[ ! -L "$WORK" ] && [ ! -L "$CACHE" ] && [ ! -L "$PKGCACHE" ] || { echo "verification/introspection recheck: refusing symlinked scratch/cache" >&2; exit 2; }
COMP_INTRO="$REPO/components/introspection"
COMP_SESS="$REPO/components/sessions"

if [ ! -x "$BLOOD" ]; then
    echo "verification/introspection recheck: missing Blood compiler at $BLOOD" >&2
    exit 2
fi

cleanup() {
    rm -rf -- "$WORK" "$SCRATCH_PARENT" "$CACHE" "$PKGCACHE"
}
trap cleanup EXIT

rm -rf -- "$WORK" "$SCRATCH_PARENT" "$CACHE" "$PKGCACHE"
mkdir -p "$EVID" "$WORK/tmp" "$WORK/stages" "$CACHE" "$PKGCACHE"
chmod 700 "$WORK" "$WORK/tmp" "$SCRATCH_PARENT" "$CACHE" "$PKGCACHE"
chmod go-w "$CACHE" "$PKGCACHE"
[ "$(CDPATH= cd -- "$WORK" && pwd -P)" = "$WORK" ] || { echo "verification/introspection recheck: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$WORK/tmp" TMP="$WORK/tmp" TEMP="$WORK/tmp"
export BLOOD_CACHE_DIR="$CACHE"
export BLOOD_PKG_CACHE="$PKGCACHE"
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
bash "$HERE/historical_preserved_check.sh" \
    "$REPO" \
    "$HERE/evidence-recheck/historical-preserved.sha256" \
    "$HERE/privacy-redaction-transitions.json" \
    > "$EVID/historical-preserved-unchanged.log"
echo "recheck scope: host Blood VM/native policy model only; not I5/I2/G3/G6 conformance"
