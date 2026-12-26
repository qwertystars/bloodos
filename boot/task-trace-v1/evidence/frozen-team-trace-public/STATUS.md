# STATUS — team-trace-public

Self-contained source-only overlay staged from published `boot/task-guest-v1` and
`toolchain/guest-decoder-v1` bases plus published components/toolchain support, with the
lane delta for 50 state-derived trace events, real-allocator fixture, and both handoff
reserved scratch `[0x2008000,0x200c000)` + trace `[0x200c000,0x200e000)` entries checked
before first use. Clean staging, warm-only missing-input refusal, artifact substitution,
stale trace rejection, and GDB capture sequencing are independently tested; static stack
remains **UNKNOWN** (`full_stack_safety_pass=false`) with no runtime claim.

Exact deferred gated command (not executed here):

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- \
  ./.bloodos/work/team-trace-public/runner/gated_run.sh <label>
```

Evidence: `evidence/lightweight.txt`. No compiler, build, heavy scope, QEMU, GDB, external
scratch, delegation, Git write, or wait occurred.
