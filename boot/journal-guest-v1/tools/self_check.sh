#!/bin/bash
# Lightweight, non-build checks for the standalone journal/recovery guest overlay.
# No compiler, QEMU, heavy job, scope, network, Git write, or external scratch.
set -euo pipefail
BASE="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)"
export PYTHONDONTWRITEBYTECODE=1
python3 -B "$BASE/tools/gen_frames.py" --check
python3 -B "$BASE/tools/stage.py" --check
python3 -B "$BASE/tools/analyze_guest.py" --check
python3 -B "$BASE/tools/check_bounds.py" --check
bash -n "$BASE/tools/run_gated.sh"
bash -n "$BASE/staging/run.sh"
python3 -B - "$BASE/tools/overlay_common.py" "$BASE/tools/gen_frames.py" \
  "$BASE/tools/stage.py" "$BASE/tools/analyze_guest.py" "$BASE/tools/check_bounds.py" \
  "$BASE/tools/record_inputs.py" "$BASE/tools/check_evidence.py" \
  "$BASE/tools/check_warm_cache.py" "$BASE/tools/record_failed_attempt.py" <<'PY'
import sys
from pathlib import Path
for name in sys.argv[1:]:
    path = Path(name)
    compile(path.read_text(), path.name, "exec")
print("python_syntax: ok")
PY
python3 -B -m unittest discover -s "$BASE/tests" -v
python3 -B "$BASE/review/static_review.py"
