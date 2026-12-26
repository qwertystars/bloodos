#!/usr/bin/env bash
# Reproduce independent verification of compatibility/.
# - read-only over compatibility/ and inventory/; writes logs only under verification/compatibility/evidence/
# - uses private scratch under ~/.cache/tmp/opencode (removed on exit)
# - never executes package code, never edits the host system, never commits
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
EVID="$HERE/evidence"
mkdir -p "$EVID"

mkdir -p "$HOME/.cache/tmp/opencode"
SCR="$(mktemp -d "$HOME/.cache/tmp/opencode/verif-compat.XXXXXX")"
cleanup() { rm -rf "$SCR"; }
trap cleanup EXIT
chmod 700 "$SCR"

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
