#!/bin/bash
# Check only the allowed prefix; never run the code following a removed guard.
set -euo pipefail
cd -- "$(git rev-parse --show-toplevel)"
targets=(
    components/introspection/conformance-probes.sh
    verification/{introspection,ipc,journal,recovery,scheduler,serial,vfs}/test.sh
    verification/boot/v3/{run_gated_runtime,runtime_check}.sh
    verification/elf/{run,run_placement,run_recheck}.sh
    verification/introspection/{test_r2,test_recheck}.sh
    verification/{memory,memory/recheck,sessions,vm}/run.sh
    verification/sessions/run_recheck.sh
)
for script in "${targets[@]}"; do
    bash -n "$script"
    prefix=$(awk '!/^[[:space:]]*(#|$)/ {print; if (++n==3) exit}' "$script")
    if [[ $script == verification/vfs/test.sh ]]; then
        # Only this verifier admits a shell-only audit.
        prefix=$(awk '!/^[[:space:]]*(#|$)/ {print; if (++n==5) exit}' "$script")
        [[ $(sed -n '2p' <<<"$prefix") == 'if [ "${BLOODOS_VFS_VERIFY_STATIC_ONLY:-0}" != "1" ]; then' ]]
        [[ $(tail -1 <<<"$prefix") == fi ]]
        prefix=$(sed '2d;5d;s/^    //' <<<"$prefix")
    fi
    [[ $(head -1 <<<"$prefix") =~ ^set\ -e?uo\ pipefail$ ]] || { echo "unexpected setup: $script" >&2; exit 1; }
    [[ $(tail -1 <<<"$prefix") == 'exit 77' && $prefix == *'heavy gate retired'* ]] ||
        { echo "missing refusal: $script" >&2; exit 1; }
done
echo 'PASS: verification entry-point guard locations (static inspection only)'
