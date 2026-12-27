#!/bin/bash
# Lightweight-only package verification. No compiler, build, QEMU, scope, or external scratch.
set -euo pipefail
exec 2>&1
LANE="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")/.." && pwd -P)"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONUNBUFFERED=1
mkdir -p "$LANE/evidence"
{
    echo "== portable package pins =="
    python3 -B "$LANE/scripts/make_pins.py" --check
    echo "== deterministic inert fixtures =="
    python3 -B "$LANE/scripts/gen_fixtures.py" --check
    echo "== clean deterministic regeneration =="
    python3 -B "$LANE/scripts/regenerate.py"
    echo "== derived parser rules from actual parser =="
    python3 -B "$LANE/scripts/parser_rules.py"
    echo "== differential verification =="
    python3 -B "$LANE/scripts/differential.py" | tee "$LANE/evidence/differential-run.txt"
    echo "== three findings reproduction =="
    python3 -B "$LANE/scripts/reproduce_findings.py"
    echo "== native Blood test discovery =="
    python3 -B "$LANE/scripts/native_test_discovery.py"
    echo "== portable isolated stage =="
    python3 -B "$LANE/scripts/stage.py" --check
    echo "== public-package verification and negative privacy controls =="
    python3 -B "$LANE/scripts/verify_ready.py"
    echo "== static contract check (no compiler) =="
    python3 -B "$LANE/scripts/static_check.py"
    echo "== model/source/stage unit tests =="
    python3 -B -m unittest discover -s "$LANE/tests" -v
    echo "PASS lightweight init-vfs public candidate checks"
} 2>&1 | tee "$LANE/evidence/lightweight.txt"
