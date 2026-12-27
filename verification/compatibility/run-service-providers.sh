#!/usr/bin/env bash
# Shell-only pin/evidence check for compatibility/service-providers/ after
# Python retirement. Historical Python verifier/tests/rebuild logs under
# service-providers-evidence/ are frozen evidence and are not overwritten.
# Full provider payload extraction/static recheck coverage is reduced until
# Blood-native replacements exist.
# - read-only over compatibility/ and inventory/
# - private scratch under repo-local .bloodos/tmp (removed on exit)
# - never executes package code, never edits host system, never commits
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

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
_bloodos_default="$(CDPATH= cd -- "$HERE/../.." && pwd -P)"
ROOT="$(bloodos_resolve_workspace "${BLOODOS_WORKSPACE_ROOT:-$_bloodos_default}" "$BLOODOS_CHECKOUT_ROOT")"
for _d in "$ROOT/.bloodos" "$ROOT/.bloodos/tmp" "$ROOT/.bloodos/cache" "$ROOT/.bloodos/toolchains"; do
    [ ! -L "$_d" ] || { echo "verification/compatibility service-providers: refusing symlinked private path $_d" >&2; exit 2; }
done
TMP_BASE="$ROOT/.bloodos/tmp"
CACHE_BASE="$ROOT/.bloodos/cache"
mkdir -p -m 0700 "$TMP_BASE" "$CACHE_BASE"
[ "$(CDPATH= cd -- "$TMP_BASE" && pwd -P)" = "$TMP_BASE" ] || { echo "verification/compatibility service-providers: tmp path escaped checkout" >&2; exit 2; }
[ "$(CDPATH= cd -- "$CACHE_BASE" && pwd -P)" = "$CACHE_BASE" ] || { echo "verification/compatibility service-providers: cache path escaped checkout" >&2; exit 2; }
export TMPDIR="$TMP_BASE" TMP="$TMP_BASE" TEMP="$TMP_BASE"

SCR="$(mktemp -d "$TMP_BASE/verif-sp.XXXXXX")"
cleanup() { rm -rf "$SCR"; }
trap cleanup EXIT
mkdir -p "$SCR/tmp"
chmod 700 "$SCR" "$SCR/tmp"
[ "$(CDPATH= cd -- "$SCR" && pwd -P)" = "$SCR" ] || { echo "verification/compatibility service-providers: scratch symlink escape" >&2; exit 2; }
export TMPDIR="$SCR/tmp" TMP="$SCR/tmp" TEMP="$SCR/tmp"
cd "$ROOT"

fail=0
note() { echo "$*"; }
mark_fail() { echo "FAIL: $*"; fail=1; }

snapshot_sources() {
    find compatibility inventory -type f -print0 | sort -z | xargs -0 sha256sum
}
snapshot_sources > "$SCR/sources.before"

for tool in bash jq sha256sum find xargs sort diff dpkg-deb readelf; do
    command -v "$tool" >/dev/null 2>&1 || mark_fail "missing required shell tool $tool"
done

note "== shell-only provider input pin check =="
SP="compatibility/service-providers"
for f in \
    "$SP/selection.json" "$SP/debs.lock.json" "$SP/targets.json" \
    "$SP/dist/build.lock.json" "$SP/dist/summary.json" "$SP/dist/coverage.json" \
    "$SP/dist/resolutions.json"; do
    [ -f "$f" ] || { mark_fail "missing $f"; continue; }
    jq empty "$f" >/dev/null 2>&1 || mark_fail "invalid JSON: $f"
done

deb_count=0
while IFS=$'\t' read -r rel expected_sha expected_size; do
    [ -n "$rel" ] || continue
    p="$SP/$rel"
    if [ ! -f "$p" ] || [ -L "$p" ]; then
        mark_fail "missing/symlink pinned provider deb: $p"; continue
    fi
    actual_sha="$(sha256sum "$p" | awk '{print $1}')"
    actual_size="$(stat -c '%s' -- "$p")"
    if [ "$actual_sha" != "$expected_sha" ] || [ "$actual_size" != "$expected_size" ]; then
        mark_fail "provider deb pin mismatch: $p"
    fi
    deb_count=$((deb_count + 1))
done < <(jq -r '.packages[] | [.deb_path, .inventory_sha256, (.inventory_size_bytes|tostring)] | @tsv' "$SP/debs.lock.json")
declared_count="$(jq -r '.package_count' "$SP/debs.lock.json")"
[ "$deb_count" -eq "$declared_count" ] || mark_fail "verified $deb_count provider debs, lock declares $declared_count"
[ "$deb_count" -gt 0 ] || mark_fail "no pinned provider debs verified"
note "PASS provider deb/lock hashes + sizes ($deb_count packages)"

note "== frozen historical evidence presence =="
EVID="$HERE/service-providers-evidence"
for f in \
    "$HERE/REPORT.md" "$HERE/RECHECK.md" "$HERE/SERVICE-PROVIDERS.md" \
    "$HERE/privacy-redaction-transitions.json" \
    "$EVID/fetch.log" "$EVID/independent-verify.log" "$EVID/inputs.log" \
    "$EVID/inputs-unchanged.log" "$EVID/provider-tests.log" \
    "$EVID/rebuild.log" "$EVID/recheck-tests.log" \
    "$EVID/prior-evidence-preserved.log" "$EVID/prior-verification-hashes.sha256"; do
    [ -f "$f" ] && [ ! -L "$f" ] || mark_fail "missing frozen evidence: $f"
done
if find "$HERE" -type f -name '*.py' -print -quit | grep -q .; then
    mark_fail "active Python file remains under verification/compatibility/"
fi
note "PASS frozen evidence present and no active verification/compatibility Python files"

note "== historical source preservation =="
snapshot_sources > "$SCR/sources.after"
if diff -u "$SCR/sources.before" "$SCR/sources.after" > "$SCR/inputs-unchanged.log" 2>&1; then
    note "PASS compatibility/ and inventory/ source hashes unchanged ($(wc -l < "$SCR/sources.after") files)"
else
    mark_fail "source inputs changed during shell check"
    cat "$SCR/inputs-unchanged.log"
fi

if [ "$fail" -eq 0 ]; then
    note "RESULT: PASS (shell-only provider pins/evidence/immutability; REDUCED COVERAGE: historical Python payload/provider tests, rebuild and static verifier are retired and preserved only as frozen evidence logs; Blood-native replacement deferred)"
else
    note "RESULT: FAIL"
fi
exit "$fail"
