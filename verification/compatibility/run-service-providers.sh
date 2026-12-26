#!/usr/bin/env bash
# Independent verification runner for compatibility/service-providers/.
# Writes only under verification/compatibility/service-providers-evidence/; uses
# private scratch under ~/.cache/tmp/opencode (removed on exit); never executes
# package code or touches Git.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
EVID="$HERE/service-providers-evidence"
mkdir -p "$EVID" "$HOME/.cache/tmp/opencode"

SCR="$(mktemp -d "$HOME/.cache/tmp/opencode/verif-sp.XXXXXX")"
cleanup() { rm -rf "$SCR"; }
trap cleanup EXIT
chmod 700 "$SCR"
cd "$ROOT"

REV="unavailable (isolated copy or no git use; use inputs.log hashes)"
if [ -n "${BLOODOS_SOURCE_REV:-}" ]; then
    REV="$BLOODOS_SOURCE_REV"
fi
{
    echo "# source revision: $REV"
    python3 --version
    dpkg-deb --version | head -1
    readelf --version | head -1
    sha256sum compatibility/service-providers/dist/build.lock.json \
              compatibility/service-providers/debs.lock.json \
              compatibility/service-providers/selection.json \
              compatibility/service-providers/targets.json \
              compatibility/dist/build.lock.json compatibility/debs.lock.json \
              inventory/sources.lock.json inventory/dist/inventory.jsonl.gz \
              verification/compatibility/service-providers-evidence/prior-verification-hashes.sha256
} > "$EVID/inputs.log"

snapshot_sources() {
    find compatibility inventory -type f -print0 | sort -z | xargs -0 sha256sum
    find verification/compatibility -path 'verification/compatibility/service-providers-evidence' -prune \
        -o -type f -print | sort | xargs sha256sum
}
snapshot_sources > "$SCR/sources.before"

fail=0
run_step() {
    local name="$1"; shift
    echo "== $name =="
    local rc=0
    "$@" > "$EVID/$name.log" 2>&1 || rc=$?
    if [ "$rc" -eq 0 ]; then
        tail -n 5 "$EVID/$name.log" || true
    else
        echo "FAIL $name"; cat "$EVID/$name.log"; fail=1
    fi
}

mkdir -p "$SCR/provider-tmp"
BLOODOS_PROVIDERS_TMP="$SCR/provider-tmp" PYTHONDONTWRITEBYTECODE=1 \
    run_step provider-tests python3 -B -m unittest discover -s compatibility/service-providers/tests -v

run_step fetch python3 -B compatibility/service-providers/scripts/fetch_providers.py

echo "== deterministic provider rebuild into private scratch =="
if python3 -B compatibility/service-providers/scripts/build_providers.py --out-dir "$SCR/dist" > "$SCR/build.out" 2>&1 && \
   diff -rq compatibility/service-providers/dist "$SCR/dist" > "$EVID/rebuild.log" 2>&1; then
    echo "byte-identical provider rebuild: $(find "$SCR/dist" -type f | wc -l) files" | tee -a "$EVID/rebuild.log"
    cat "$SCR/build.out" >> "$EVID/rebuild.log"
    tail -n 2 "$EVID/rebuild.log"
else
    echo "FAIL provider rebuild"
    cat "$SCR/build.out" "$EVID/rebuild.log" 2>/dev/null || true
    fail=1
fi

run_step independent-verify python3 -B verification/compatibility/scripts/verify_service_providers.py
run_step recheck-tests python3 -B -m unittest discover -s verification/compatibility/tests -v

echo "== prior verification evidence preservation =="
if python3 -B "$HERE/privacy_redaction_check.py" \
        --root "$ROOT" \
        --manifest "$HERE/service-providers-evidence/prior-verification-hashes.sha256" \
        > "$EVID/prior-evidence-preserved.log" 2>&1; then
    echo "prior verification evidence hashes match ($(wc -l < "$EVID/prior-evidence-preserved.log") files)" | tee -a "$EVID/prior-evidence-preserved.log"
    tail -n 2 "$EVID/prior-evidence-preserved.log"
else
    echo "FAIL prior verification evidence changed"; cat "$EVID/prior-evidence-preserved.log"; fail=1
fi

snapshot_sources > "$SCR/sources.after"
if diff -u "$SCR/sources.before" "$SCR/sources.after" > "$EVID/inputs-unchanged.log" 2>&1; then
    echo "compatibility/, inventory/, and verification/compatibility/ sources unchanged: $(wc -l < "$SCR/sources.after") files hash-identical" | tee -a "$EVID/inputs-unchanged.log"
else
    echo "FAIL source inputs changed during verification"; cat "$EVID/inputs-unchanged.log"; fail=1
fi

if [ "$fail" -eq 0 ]; then
    echo "RESULT: PASS (service-provider recheck; reconciliation and limitations in SERVICE-PROVIDERS.md)"
else
    echo "RESULT: FAIL (see service-providers-evidence logs)"
fi
exit "$fail"
