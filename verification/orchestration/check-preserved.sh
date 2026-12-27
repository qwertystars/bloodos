#!/usr/bin/env bash
# Shell-only preservation check for verification/orchestration/ after Python retirement.
# Frozen evidence logs/manifests are preserved unchanged; former Python reproduce
# scripts are retired and removed. Full fixture/orchestration reproduction is reduced
# coverage until Blood-native replacements exist. No Python, compiler, preflight,
# scope, QEMU, host-config, network, or Git write is performed.
set -euo pipefail

HERE="$(CDPATH= cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(CDPATH= cd -- "$HERE/../.." && pwd -P)"
cd "$ROOT"

fail=0
note() { echo "$*"; }
mark_fail() { echo "FAIL: $*"; fail=1; }

for tool in bash jq find sort xargs; do
    command -v "$tool" >/dev/null 2>&1 || mark_fail "missing required shell tool $tool"
done

note "== frozen orchestration evidence presence =="
for f in \
    verification/orchestration/REPORT.md \
    verification/orchestration/RECHECK.md \
    verification/orchestration/HEAVY-JOB-REVIEW.md \
    verification/orchestration/HEAVY-JOB-RECHECK.md \
    verification/orchestration/HEAVY-JOB-EVIDENCE-EXCLUSIONS.md \
    verification/orchestration/HEAVY-JOB-PSI-CHECK.md \
    verification/orchestration/HEAVY-JOB-PSI-PIDFD-CHECK.md \
    verification/orchestration/evidence/stable/stable-subset.json \
    verification/orchestration/evidence/self-test/fault-injection.json \
    verification/orchestration/evidence/verify-boot.json \
    verification/orchestration/recheck-evidence/summary.json \
    verification/orchestration/recheck-evidence/fixtures/checks.json \
    verification/orchestration/heavy-job-evidence/checks.json \
    verification/orchestration/heavy-job-recheck-evidence/checks.json \
    verification/orchestration/psi-verify-evidence/live-synthetic-stop.json \
    verification/orchestration/psi-pidfd-verify-evidence-20261226/results.json; do
    [ -f "$f" ] && [ ! -L "$f" ] || mark_fail "missing frozen evidence: $f"
done
note "PASS frozen evidence files present"

note "== frozen JSON evidence readability =="
json_count=0
while IFS= read -r -d '' f; do
    jq empty "$f" >/dev/null 2>&1 || mark_fail "invalid frozen JSON: $f"
    json_count=$((json_count + 1))
done < <(find verification/orchestration -type f -name '*.json' -print0)
note "PASS frozen JSON parse check ($json_count files)"

if find "$HERE" -type f -name '*.py' -print -quit | grep -q .; then
    mark_fail "active Python file remains under verification/orchestration/"
fi
note "PASS no active Python files under verification/orchestration/"

if [ "$fail" -eq 0 ]; then
    note "RESULT: PASS (shell-only frozen evidence/JSON presence; REDUCED COVERAGE: former Python orchestration fixture/heavy-job reproducers are retired and removed; fresh orchestration/preflight/scope execution is deferred to Blood-native replacements)"
else
    note "RESULT: FAIL"
fi
exit "$fail"
