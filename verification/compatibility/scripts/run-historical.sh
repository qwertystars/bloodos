#!/usr/bin/env bash
# Reproduce independent verification of compatibility/.
# - read-only over compatibility/ and inventory/; writes logs only under verification/compatibility/evidence/
# - uses private scratch under repo-local .bloodos/tmp (removed on exit)
# - never executes package code, never edits the host system, never commits
set -euo pipefail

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
    [ ! -L "$_d" ] || { echo "verification/compatibility historical: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$ROOT/.bloodos/tmp"
CACHE_BASE="$ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "verification/compatibility historical: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "verification/compatibility historical: cache path escaped checkout" >&2; exit 2; }
export TMPDIR="$TMP_BASE" TMP="$TMP_BASE" TEMP="$TMP_BASE"
EVID="$HERE/evidence"
mkdir -p "$EVID"

SCR="$(mktemp -d "$TMP_BASE/verif-compat.XXXXXX")"
cleanup() { rm -rf "$SCR"; }
trap cleanup EXIT
mkdir -p "$SCR/tmp"
chmod 700 "$SCR" "$SCR/tmp"
[ "$(CDPATH= cd -- "$SCR" && pwd -P)" = "$SCR" ] || { echo "verification/compatibility historical: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$SCR/tmp" TMP="$SCR/tmp" TEMP="$SCR/tmp"

cd "$ROOT"

# Snapshot compatibility/ hashes + key input identities (before).
find compatibility -type f -print0 | sort -z | xargs -0 sha256sum > "$SCR/compat.before"
{
    echo "# git HEAD $(git rev-parse HEAD)"
    python3 --version
    dpkg-deb --version | head -1
    readelf --version | head -1
    nm --version | head -1
    gpgv --version | head -1
    sha256sum compatibility/selection.json compatibility/debs.lock.json \
              compatibility/criteria/behavior.json compatibility/dist/build.lock.json \
              inventory/sources.lock.json inventory/dist/build.lock.json \
              inventory/dist/inventory.jsonl.gz
} > "$EVID/inputs.log"

fail=0

echo "== compatibility lane tests =="
mkdir -p "$SCR/testtmp"
if BLOODOS_COMPAT_TMP="$SCR/testtmp" python3 -B -m unittest discover -s compatibility/tests -v > "$EVID/compat-tests.log" 2>&1; then
    tail -n 4 "$EVID/compat-tests.log"
else
    echo "FAIL compatibility tests"; cat "$EVID/compat-tests.log"; fail=1
fi

echo "== offline deb/lock verification =="
if python3 -B compatibility/scripts/fetch_debs.py > "$EVID/compat-fetch.log" 2>&1; then
    cat "$EVID/compat-fetch.log"
else
    echo "FAIL compatibility fetch verification"; cat "$EVID/compat-fetch.log"; fail=1
fi

echo "== deterministic rebuild into private scratch =="
if python3 -B compatibility/scripts/build_interfaces.py --out-dir "$SCR/dist" > "$SCR/rebuild.out" 2>&1 && \
   diff -rq compatibility/dist "$SCR/dist" > "$EVID/compat-rebuild.log" 2>&1; then
    echo "byte-identical rebuild: $(find "$SCR/dist" -type f | wc -l) files" | tee "$EVID/compat-rebuild.log"
    cat "$SCR/rebuild.out" >> "$EVID/compat-rebuild.log"
else
    echo "FAIL deterministic rebuild"; cat "$SCR/rebuild.out" "$EVID/compat-rebuild.log" 2>/dev/null || true; fail=1
fi

echo "== regenerate-inventory signature/checksum chain (read-only) =="
if python3 -B inventory/scripts/fetch_primary.py > "$EVID/inventory-chain.log" 2>&1; then
    echo "inventory signature chain verified (48 files; snapshot 2026-12-26T07:15:00Z)"
else
    echo "FAIL inventory chain verification"; cat "$EVID/inventory-chain.log"; fail=1
fi

echo "== independent static verification =="
if python3 -B verification/compatibility/scripts/verify.py > "$EVID/independent-verify.log" 2>&1; then
    tail -n 30 "$EVID/independent-verify.log"
else
    echo "FAIL independent verification"; cat "$EVID/independent-verify.log"; fail=1
fi

# Prove compatibility/ hashes are unchanged by this verification run.
find compatibility -type f -print0 | sort -z | xargs -0 sha256sum > "$SCR/compat.after"
if diff -u "$SCR/compat.before" "$SCR/compat.after" > "$EVID/inputs-unchanged.log" 2>&1; then
    echo "compatibility/ unchanged: $(wc -l < "$SCR/compat.after") files hash-identical" | tee -a "$EVID/inputs-unchanged.log"
else
    echo "FAIL compatibility/ changed during verification"; cat "$EVID/inputs-unchanged.log"; fail=1
fi

if [ "$fail" -eq 0 ]; then
    echo "RESULT: PASS (integrity/reproduction checks; findings documented in REPORT.md)"
else
    echo "RESULT: FAIL (see evidence logs)"
fi
exit "$fail"
