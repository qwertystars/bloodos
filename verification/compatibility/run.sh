#!/usr/bin/env bash
# Reproduce current independent recheck of compatibility/ (schema-aware).
# Historical REPORT.md/evidence/scripts/verify.py are preserved untouched; the original
# harness is kept as scripts/run-historical.sh. New logs go to recheck-evidence/.
# - read-only over compatibility/ and inventory/; writes only verification/compatibility/recheck-evidence/
# - private scratch under ~/.cache/tmp/opencode (removed on exit), no package code execution
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
EVID="$HERE/recheck-evidence"
mkdir -p "$EVID"

mkdir -p "$HOME/.cache/tmp/opencode"
SCR="$(mktemp -d "$HOME/.cache/tmp/opencode/verif-compat.XXXXXX")"
cleanup() { rm -rf "$SCR"; }
trap cleanup EXIT
chmod 700 "$SCR"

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
