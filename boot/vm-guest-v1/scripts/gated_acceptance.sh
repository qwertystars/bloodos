#!/bin/bash
# Reproducible gated acceptance control for the tracked boot/vm-guest-v1 overlay.
# NOT run in the lightweight pass. Run only through the mandatory gate from checkout root:
#   python3 -B coordination/scripts/heavy_job.py preflight
#   python3 -B coordination/scripts/heavy_job.py run -- ./boot/vm-guest-v1/scripts/gated_acceptance.sh
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
OVERLAY="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/../../.." && pwd -P)"
[ "$SCRIPT_DIR" = "$ROOT/boot/vm-guest-v1/scripts" ] || {
    echo "vm-guest-v1: unexpected script location" >&2; exit 2; }
[ "${BLOODOS_HEAVY_SERIAL:-}" = "1" ] && [ "${BLOODOS_BUILD_JOBS:-}" = "1" ] || {
    echo "vm-guest-v1: must run under heavy_job.py serial scope" >&2; exit 2; }

SCRATCH="$ROOT/.bloodos/work/team-vm-evidence-fix"
for d in "$ROOT/.bloodos" "$ROOT/.bloodos/work" "$SCRATCH"; do
    [ ! -L "$d" ] || { echo "vm-guest-v1: refusing symlinked scratch path $d" >&2; exit 2; }
done
mkdir -p -m 0700 "$SCRATCH"
[ "$(CDPATH= cd -- "$SCRATCH" && pwd -P)" = "$SCRATCH" ] || {
    echo "vm-guest-v1: scratch path escaped containment" >&2; exit 2; }

echo "vm-guest-v1: lightweight checks first"
python3 -B "$OVERLAY/scripts/run_all.py" --out "$SCRATCH/gated-lightweight.txt" \
    > "$SCRATCH/gated-lightweight.log" 2>&1
echo "vm-guest-v1: gated heavy runtime run"
bash "$OVERLAY/run.sh" > "$SCRATCH/gated-heavy.log" 2>&1
python3 -B "$OVERLAY/scripts/verify_heavy_evidence.py" --run-dir run \
    > "$SCRATCH/gated-verify.log" 2>&1
echo "gated_acceptance=PASS"
