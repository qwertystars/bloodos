#!/bin/bash
# Rerun the independent conformance probes from verification/introspection/probes/ against
# the current component in a private scratch workspace on both VM and native engines.
# Read-only on verification/; stages unmodified component, sessions, and probe sources.
#
# The retired Python coordination heavy-job gate and its marker acceptance were removed
# with the public Python tree. No reviewed Blood-native gate replacement exists yet, so
# this entry point fails closed unconditionally with exit 77 before any scratch write or
# external tool invocation. There is no environment-variable or marker bypass; the
# underlying conformance probe suite below is preserved unchanged for a future reviewed gate.
set -euo pipefail

printf '%s\n' 'conformance-probes: heavy gate retired; no reviewed Blood-native replacement; refusing to run (exit 77)' >&2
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

ROOT="$(CDPATH= cd -- "$(dirname "$0")" && pwd -P)"
_bloodos_default="$(CDPATH= cd -- "$ROOT/../.." && pwd -P)"
REPO="$(bloodos_resolve_workspace "${BLOODOS_WORKSPACE_ROOT:-$_bloodos_default}" "$BLOODOS_CHECKOUT_ROOT")"
for _d in "$REPO/.bloodos" "$REPO/.bloodos/tmp" "$REPO/.bloodos/cache" "$REPO/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "conformance-probes: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$REPO/.bloodos/tmp"
CACHE_BASE="$REPO/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "conformance-probes: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "conformance-probes: cache path escaped checkout" >&2; exit 2; }
TOOL="$(bloodos_resolve_override BLOODOS_TOOLCHAIN "${BLOODOS_TOOLCHAIN:-$REPO/.bloodos/toolchains/bloodos-toolchain}" "$BLOODOS_CHECKOUT_ROOT")"
export TMPDIR="$TMP_BASE" TMP="$TMP_BASE" TEMP="$TMP_BASE"
VERIFY="$REPO/verification/introspection/probes"
BLOOD="${BLOOD:-$TOOL/v0.0.23/blood}"
WORK="$(bloodos_resolve_override BLOODOS_INTROSPECTION_PROBES_WORK "${BLOODOS_INTROSPECTION_PROBES_WORK:-$TMP_BASE/bloodos-introspection-probes-$$}" "$BLOODOS_CHECKOUT_ROOT")"
CACHE="$(bloodos_resolve_override BLOODOS_INTROSPECTION_PROBES_CACHE "${BLOODOS_INTROSPECTION_PROBES_CACHE:-$CACHE_BASE/bloodos-introspection-probes-$$/cache}" "$BLOODOS_CHECKOUT_ROOT")"
PKGCACHE="$(bloodos_resolve_override BLOODOS_INTROSPECTION_PROBES_PKGCACHE "${BLOODOS_INTROSPECTION_PROBES_PKGCACHE:-$CACHE_BASE/bloodos-introspection-probes-$$/pkgcache}" "$BLOODOS_CHECKOUT_ROOT")"
STAGES="$WORK/stages"

if [ ! -x "$BLOOD" ]; then
    echo "conformance-probes: missing pinned Blood compiler at $BLOOD" >&2
    exit 2
fi
if [ ! -d "$VERIFY" ]; then
    echo "conformance-probes: missing verification probes at $VERIFY" >&2
    exit 2
fi

rm -rf "$WORK" "$CACHE" "$PKGCACHE"
mkdir -p "$CACHE" "$PKGCACHE" "$STAGES" "$WORK/tmp"
chmod 700 "$WORK" "$WORK/tmp" "$CACHE" "$PKGCACHE"
[ "$(CDPATH= cd -- "$WORK" && pwd -P)" = "$WORK" ] || { echo "conformance-probes: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$WORK/tmp" TMP="$WORK/tmp" TEMP="$WORK/tmp"
cleanup() { rm -rf "$WORK" "$CACHE" "$PKGCACHE"; }
trap cleanup EXIT
export BLOOD_CACHE_DIR="$CACHE"
export BLOOD_PKG_CACHE="$PKGCACHE"
if [ -d "$TOOL/temp-deps/root/usr/lib/llvm-21/bin" ]; then
    export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
fi

stage_probe() {
    local probe="$1"
    local stage="$STAGES/$probe"
    local ws="$stage/ws"
    mkdir -p "$ws/introspection" "$ws/sessions" "$ws/verify" "$stage/db"
    cp "$ROOT"/*.blood "$ROOT/blood-lint.json" "$ws/introspection/"
    cp "$REPO/components/sessions"/*.blood "$REPO/components/sessions/blood-lint.json" "$ws/sessions/"
    printf 'Workspace { members: ["introspection", "sessions", "verify"] }\n' > "$ws/workspace.blood"
    printf 'Package { name: "verify", src: ".", caps: [], deps: [Dep { name: "introspection" }, Dep { name: "sessions" }] }\n' > "$ws/verify/package.blood"
    cp "$VERIFY/$probe.blood" "$ws/verify/"
    # Scratch-only API adaptation for the trusted-issuance contract: the immutable historical
    # probes call Service.new directly; rewrite each call to Service.new_with_key with a unique
    # explicit key per service instance, leaving the verification source untouched.
    PROBE="$ws/verify/$probe.blood" python3 - <<'PYADAPT'
import os, pathlib
path = pathlib.Path(os.environ["PROBE"])
text = path.read_text()
needle = "introspection.Service.new("
out = []
pos = 0
key = 7001
while True:
    i = text.find(needle, pos)
    if i < 0:
        out.append(text[pos:])
        break
    out.append(text[pos:i])
    j = i + len(needle)
    depth = 1
    k = j
    while k < len(text) and depth > 0:
        ch = text[k]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                break
        k += 1
    if depth != 0:
        raise SystemExit("unbalanced Service.new call")
    args = text[j:k]
    out.append("introspection.Service.new_with_key(" + args + ", " + str(key) + "u64)")
    key += 1
    pos = k + 1
path.write_text("".join(out))
PYADAPT
    echo "$ws"
}

echo "== pinned compiler =="
"$BLOOD" --version
echo "== note: historical probes staged for scratch-only Service.new -> Service.new_with_key adaptation =="
echo "== input hashes =="
( cd "$REPO" && sha256sum \
    components/introspection/introspection.blood \
    components/introspection/demo.blood \
    components/sessions/sessions.blood \
    verification/introspection/probes/cross_service_caller_conformance.blood \
    verification/introspection/probes/capability_existence_metadata_conformance.blood \
    verification/introspection/probes/hidden_display_oracle_conformance.blood \
    verification/introspection/probes/private_caller_construct_probe.blood \
    verification/introspection/probes/private_caller_field_probe.blood )

for probe in \
    cross_service_caller_conformance \
    capability_existence_metadata_conformance \
    hidden_display_oracle_conformance; do
    WS="$(stage_probe "$probe")"
    DB="$STAGES/$probe/db"
    echo "== conformance probe $probe: check =="
    ( cd "$WS/verify" && "$BLOOD" --db "$DB" check . )
    echo "== conformance probe $probe: VM =="
    ( cd "$WS/verify" && "$BLOOD" --db "$DB" test --engine vm . )
    echo "== conformance probe $probe: native =="
    ( cd "$WS/verify" && "$BLOOD" --db "$DB" test --engine native . )
done

for probe in private_caller_construct_probe private_caller_field_probe; do
    WS="$(stage_probe "$probe")"
    DB="$STAGES/$probe/db"
    echo "== negative compile probe $probe: expected rejection =="
    set +e
    out="$(cd "$WS/verify" && "$BLOOD" --db "$DB" check . 2>&1)"
    rc=$?
    set -e
    printf '%s\n' "$out"
    if [ "$rc" -eq 0 ]; then
        echo "FAIL: $probe unexpectedly compiled"
        exit 1
    fi
    if [ "$probe" = "private_caller_construct_probe" ]; then
        printf '%s\n' "$out" | grep -q "privacy_violation" || {
            echo "FAIL: expected privacy_violation"; exit 1;
        }
    else
        printf '%s\n' "$out" | grep -q "sealed_field_read" || {
            echo "FAIL: expected sealed_field_read"; exit 1;
        }
    fi
    echo "PASS: $probe rejected (rc=$rc)"
done

echo "== scope =="
echo "independent conformance probes passed native+VM in isolated scratch workspace; not I5/G3/G6 conformance"
rm -rf "$WORK" "$CACHE" "$PKGCACHE"
trap - EXIT
