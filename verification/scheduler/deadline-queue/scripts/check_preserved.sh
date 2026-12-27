#!/usr/bin/env bash
# Shell-only preservation and portable-guard checks for
# verification/scheduler/deadline-queue/ after Python retirement.
# Frozen evidence/manifests remain untouched; former Python prototype, verifier,
# importer, and unittest owners are retired/removed. Full model/binding
# verification is reduced coverage until Blood-native replacements exist.
# No compiler, preflight, heavy scope, QEMU, network, host config, or Git write.
set -euo pipefail

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
PKG="$(CDPATH= cd -- "$HERE/.." && pwd -P)"
REPO="$(CDPATH= cd -- "$PKG/../../.." && pwd -P)"

for tool in bash jq sha256sum awk find xargs stat id grep mktemp mkdir chmod rm; do
    command -v "$tool" >/dev/null 2>&1 || { echo "FAIL: missing required shell tool $tool" >&2; exit 1; }
done

TMP_BASE="$REPO/.bloodos/tmp"
[ ! -L "$TMP_BASE" ] || { echo "FAIL: refusing symlinked tmp base $TMP_BASE" >&2; exit 2; }
mkdir -p -m 0700 "$TMP_BASE"
SCR="$(mktemp -d "$TMP_BASE/scheduler-deadline-check.XXXXXX")"
cleanup() { rm -rf -- "$SCR"; }
trap cleanup EXIT
chmod 700 "$SCR"

fail=0
note() { echo "$*"; }
mark_fail() { echo "FAIL: $*"; fail=1; }

note "== no active Python files =="
if find "$PKG" -type f -name '*.py' -print -quit | grep -q .; then
    mark_fail "active Python file remains under deadline-queue/"
else
    note "PASS no active Python files under deadline-queue/"
fi

note "== frozen snapshot manifest (non-retired entries) =="
if [ ! -f "$PKG/snapshot/MANIFEST.sha256" ]; then
    mark_fail "missing frozen snapshot manifest"
else
    if (cd "$PKG" && awk '$2 !~ /\.py$/ {print}' snapshot/MANIFEST.sha256 | sha256sum -c -) > "$SCR/manifest.log" 2>&1; then
        checked="$(awk '$2 !~ /\.py$/ {n++} END {print n+0}' "$PKG/snapshot/MANIFEST.sha256")"
        retired="$(awk '$2 ~ /\.py$/ {n++} END {print n+0}' "$PKG/snapshot/MANIFEST.sha256")"
        note "PASS frozen snapshot manifest existing non-Python entries ($checked verified; $retired retired .py entries remain in frozen manifest)"
    else
        mark_fail "frozen snapshot manifest non-Python entry mismatch"
        cat "$SCR/manifest.log"
    fi
fi

note "== frozen JSON evidence readability =="
for f in pins.json evidence/results.json evidence/integration.json evidence/runtime-binding.json; do
    if [ -f "$PKG/$f" ] && jq empty "$PKG/$f" >/dev/null 2>&1; then
        :
    else
        mark_fail "missing/invalid frozen JSON: $f"
    fi
done
note "PASS frozen JSON evidence parse checks"

note "== portable shell guard smoke checks =="
LANE="$SCR/lane"
mkdir -p -m 0700 "$LANE"
mkdir -p -m 0755 "$SCR/m755" "$SCR/m775"
mkdir -p -m 0700 "$SCR/m700"
chmod 0755 "$SCR/m755"
chmod 0775 "$SCR/m775"
chmod 0700 "$SCR/m700"
ln -s "$SCR/m755" "$SCR/link"

# shellcheck disable=SC1091
. "$PKG/scripts/cache_guard.sh"

if ( cache_guard_compiler_cache_dir "$SCR/m755" test >/dev/null 2>&1 ); then
    note "PASS compiler cache guard accepts 0755 owned directory"
else
    mark_fail "compiler cache guard rejected 0755 owned directory"
fi
if ( cache_guard_compiler_cache_dir "$SCR/m775" test >/dev/null 2>&1 ); then
    mark_fail "compiler cache guard accepted group-writable 0775 directory"
else
    note "PASS compiler cache guard rejects 0775 group-writable directory"
fi
if ( cache_guard_compiler_cache_dir "$SCR/link" test >/dev/null 2>&1 ); then
    mark_fail "compiler cache guard accepted symlink"
else
    note "PASS compiler cache guard rejects symlink"
fi
if ( cache_guard_private_dir "$SCR/m700" test >/dev/null 2>&1 ); then
    note "PASS private-dir guard accepts 0700 owned directory"
else
    mark_fail "private-dir guard rejected 0700 owned directory"
fi
if ( cache_guard_private_dir "$SCR/m755" test >/dev/null 2>&1 ); then
    mark_fail "private-dir guard accepted 0755 directory"
else
    note "PASS private-dir guard rejects 0755 directory"
fi

MOCK_MARKER="$SCR/mock-marker"
if BLOOD_CACHE_DIR="$SCR/m755" MOCK_INVOCATION_MARKER="$MOCK_MARKER" \
    bash "$PKG/scripts/mock_blood.sh" > "$SCR/mock-ok.log" 2>&1 && \
   grep -q 'mock accepted cache' "$SCR/mock-ok.log"; then
    note "PASS inert mock accepts 0755 compiler cache directory"
else
    mark_fail "inert mock did not accept 0755 compiler cache directory"
fi
if BLOOD_CACHE_DIR="$SCR/m775" MOCK_INVOCATION_MARKER="$MOCK_MARKER" \
    bash "$PKG/scripts/mock_blood.sh" > "$SCR/mock-fallback.log" 2>&1 && \
   grep -q 'writable by group or others' "$SCR/mock-fallback.log" && \
   grep -q 'using "<mock-external-cache-not-touched>"' "$SCR/mock-fallback.log"; then
    note "PASS inert mock reproduces 0775 rejection and fallback warning"
else
    mark_fail "inert mock did not reproduce 0775 rejection/fallback"
fi

if ( umask 002; bash "$PKG/scripts/prepare_scratch.sh" "$LANE/.gated-scratch" "$LANE" ) > "$SCR/prepare.log" 2>&1 && \
   ( cache_guard_scratch_tree "$LANE/.gated-scratch" "$LANE" ) >/dev/null 2>&1; then
    note "PASS prepare_scratch creates validated private 0700 tree under umask 002"
else
    mark_fail "prepare_scratch/private tree validation failed"
    cat "$SCR/prepare.log" 2>/dev/null || true
fi

printf 'clean log\n' > "$SCR/clean.log"
if ( cache_guard_log_no_fallback "$SCR/clean.log" >/dev/null 2>&1 ); then
    note "PASS fallback detector accepts clean log"
else
    mark_fail "fallback detector rejected clean log"
fi
printf 'blood: ignoring BLOOD_CACHE_DIR; using fake\n' > "$SCR/fallback.log"
if ( cache_guard_log_no_fallback "$SCR/fallback.log" >/dev/null 2>&1 ); then
    mark_fail "fallback detector accepted fallback warning log"
else
    note "PASS fallback detector rejects fallback warning log"
fi

if [ "$fail" -eq 0 ]; then
    note "RESULT: PASS (shell-only snapshot subset/JSON/guard smoke checks; REDUCED COVERAGE: retired Python model/differential/snapshot/full runtime-binding/integration/unittest checks are preserved only as frozen evidence logs; Blood-native replacements deferred)"
else
    note "RESULT: FAIL"
fi
exit "$fail"
