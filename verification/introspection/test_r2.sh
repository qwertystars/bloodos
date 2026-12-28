#!/usr/bin/env bash
# Verdict recheck harness for updated components/introspection/ (R1–R4 fixes and F1–F3).
#
# Run only inside an already-verified heavy-job scope; this lane no longer
# invokes Python/coordination gate code directly. Logs go under
# verification/introspection/evidence-r2/ and historical files are untouched.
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
    [ ! -L "$_d" ] || { echo "verification/introspection r2: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$REPO/.bloodos/tmp"
CACHE_BASE="$REPO/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "verification/introspection r2: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "verification/introspection r2: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$REPO/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
export TMPDIR="$TMP_BASE" TMP="$TMP_BASE" TEMP="$TMP_BASE"
EVID="$HERE/evidence-r2"
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
SCRATCH_PARENT="$TMP_BASE/bloodos-introspection-r2-$$"
WORK="$SCRATCH_PARENT/run"
CACHE="$CACHE_BASE/bloodos-introspection-r2-$$/cache"
PKGCACHE="$CACHE_BASE/bloodos-introspection-r2-$$/pkgcache"
case "$WORK" in "$TMP_BASE"/*) ;; *) echo "verification/introspection r2: scratch escaped checkout tmp" >&2; exit 2;; esac
[ ! -L "$WORK" ] && [ ! -L "$CACHE" ] && [ ! -L "$PKGCACHE" ] || { echo "verification/introspection r2: refusing symlinked scratch/cache" >&2; exit 2; }
COMP_INTRO="$REPO/components/introspection"
COMP_SESS="$REPO/components/sessions"

if [ ! -x "$BLOOD" ]; then
    echo "verification/introspection r2: missing Blood compiler at $BLOOD" >&2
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
[ "$(CDPATH= cd -- "$WORK" && pwd -P)" = "$WORK" ] || { echo "verification/introspection r2: scratch symlink escape" >&2; exit 2; }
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
bash "$HERE/historical_preserved_check.sh" \
    "$REPO" \
    "$HERE/evidence-r2/historical-preserved.sha256" \
    "$HERE/privacy-redaction-transitions.json" \
    > "$EVID/historical-preserved-unchanged.log"

echo "r2 scope: host Blood VM/native policy model only; not I5/I2/G3/G6 conformance"
