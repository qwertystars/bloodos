#!/usr/bin/env bash
# Reproduce current independent recheck of compatibility/ (schema-aware).
# Historical REPORT.md/evidence/scripts/verify.py are preserved untouched; the original
# harness is kept as scripts/run-historical.sh. New logs go to recheck-evidence/.
# - read-only over compatibility/ and inventory/; writes only verification/compatibility/recheck-evidence/
# - private scratch under repo-local .bloodos/tmp (removed on exit), no package code execution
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
    [ ! -L "$_d" ] || { echo "verification/compatibility: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$ROOT/.bloodos/tmp"
CACHE_BASE="$ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "verification/compatibility: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "verification/compatibility: cache path escaped checkout" >&2; exit 2; }
export TMPDIR="$TMP_BASE" TMP="$TMP_BASE" TEMP="$TMP_BASE"
EVID="$HERE/recheck-evidence"
mkdir -p "$EVID"

SCR="$(mktemp -d "$TMP_BASE/verif-compat.XXXXXX")"
cleanup() { rm -rf "$SCR"; }
trap cleanup EXIT
mkdir -p "$SCR/tmp"
chmod 700 "$SCR" "$SCR/tmp"
[ "$(CDPATH= cd -- "$SCR" && pwd -P)" = "$SCR" ] || { echo "verification/compatibility: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$SCR/tmp" TMP="$SCR/tmp" TEMP="$SCR/tmp"

cd "$ROOT"

# Record tool/source identity without requiring git (orchestration copies omit .git).
REV="unavailable (isolated copy without .git; use inputs.log hashes)"
if [ -n "${BLOODOS_SOURCE_REV:-}" ]; then
    REV="$BLOODOS_SOURCE_REV"
elif command -v git >/dev/null 2>&1 && git -C "$ROOT" rev-parse HEAD >/dev/null 2>&1; then
    REV="$(git -C "$ROOT" rev-parse HEAD)"
fi
{
    echo "# source revision: $REV"
    python3 --version
    dpkg-deb --version | head -1
    readelf --version | head -1
    nm --version | head -1
    gpgv --version | head -1
    sha256sum compatibility/selection.json compatibility/debs.lock.json \
              compatibility/criteria/behavior.json compatibility/dist/build.lock.json \
              inventory/sources.lock.json inventory/dist/build.lock.json \
              inventory/dist/inventory.jsonl.gz \
              verification/compatibility/recheck-evidence/historical-hashes.sha256
} > "$EVID/inputs.log"

snapshot_sources() {
    (
        find compatibility inventory -type f -print0 | sort -z | xargs -0 sha256sum
        find verification/compatibility -path 'verification/compatibility/recheck-evidence' -prune -o -type f -print \
            | sort | xargs sha256sum
    )
}
snapshot_sources > "$SCR/sources.before"

fail=0
run_step() {
    local name="$1"; shift
    echo "== $name =="
    local rc=0
    "$@" > "$EVID/$name.log" 2>&1 || rc=$?
    if [ "$rc" -eq 0 ]; then
        tail -n 6 "$EVID/$name.log" || true
    else
        echo "FAIL $name"; cat "$EVID/$name.log"; fail=1
    fi
}

mkdir -p "$SCR/testtmp"
BLOODOS_COMPAT_TMP="$SCR/testtmp" PYTHONDONTWRITEBYTECODE=1 \
    run_step compat-tests python3 -B -m unittest discover -s compatibility/tests -v

run_step compat-fetch python3 -B compatibility/scripts/fetch_debs.py

echo "== deterministic rebuild into private scratch =="
if python3 -B compatibility/scripts/build_interfaces.py --out-dir "$SCR/dist" > "$SCR/rebuild.out" 2>&1 && \
   diff -rq compatibility/dist "$SCR/dist" > "$EVID/compat-rebuild.log" 2>&1; then
    echo "byte-identical rebuild: $(find "$SCR/dist" -type f | wc -l) files" | tee -a "$EVID/compat-rebuild.log"
    cat "$SCR/rebuild.out" >> "$EVID/compat-rebuild.log"
    tail -n 2 "$EVID/compat-rebuild.log"
else
    echo "FAIL deterministic rebuild"
    cat "$SCR/rebuild.out" "$EVID/compat-rebuild.log" 2>/dev/null || true
    fail=1
fi

run_step inventory-chain python3 -B inventory/scripts/fetch_primary.py
run_step recheck-independent python3 -B verification/compatibility/scripts/recheck.py
run_step recheck-tests python3 -B -m unittest discover -s verification/compatibility/tests -v

echo "== historical evidence preservation =="
if python3 -B "$HERE/privacy_redaction_check.py" \
        --root "$ROOT" \
        --manifest "$HERE/recheck-evidence/historical-hashes.sha256" \
        > "$EVID/historical-preserved.log" 2>&1; then
    echo "historical REPORT/evidence/original verifier hashes match" | tee -a "$EVID/historical-preserved.log"
    tail -n 2 "$EVID/historical-preserved.log"
else
    echo "FAIL historical evidence changed"; cat "$EVID/historical-preserved.log"; fail=1
fi

snapshot_sources > "$SCR/sources.after"
if diff -u "$SCR/sources.before" "$SCR/sources.after" > "$EVID/inputs-unchanged.log" 2>&1; then
    echo "compatibility/, inventory/, and verification/compatibility/ sources unchanged: $(wc -l < "$SCR/sources.after") files hash-identical" | tee -a "$EVID/inputs-unchanged.log"
else
    echo "FAIL source inputs changed during verification"; cat "$EVID/inputs-unchanged.log"; fail=1
fi

if [ "$fail" -eq 0 ]; then
    echo "RESULT: PASS (recheck integrity; residual limitations documented in RECHECK.md)"
else
    echo "RESULT: FAIL (see recheck-evidence logs)"
fi
exit "$fail"
