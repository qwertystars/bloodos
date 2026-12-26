# Isolated `elf-model` harness drift diagnosis

Source snapshot: [`coordination/evidence/orchestration/opt-in-diagnostics.json`](../../../coordination/evidence/orchestration/opt-in-diagnostics.json)
(2026-12-26T09:26:53Z, orchestrator 1.1.0), suite `elf-model`.

## Reported failure

- Prerequisites (`bash`, `python3`, Blood compiler, `file`, `readelf`, `ldd`, `strings`,
  `timeout`, `grep`) were all available; optional `llvm-bin` was not required.
- Isolated `bash ./test.sh` passed fixture verification, extractor tests, `blood check`,
  `blood lint`, and all 10 VM tests, then failed at step
  `Standalone direct-x64 build without Clang on PATH` with
  `native link failed ... could not start clang`.
- Not a missing dependency for the VM/fixture tests: the standalone direct-x64 mode
  requires no Clang when the reachable program has no runtime helper fallback.

## Lane-local root cause and fix

The standalone `demo.blood` passed an empty reservation slice literal (`[]`) into
`elf.placement.Placement.place`. Under the pinned Blood v0.0.23 direct-x64 standalone
lowering this reached a runtime helper (`BLOOD_DEV_STRICT=1` reported `standalone x64:
requires provider symbol __blood_buf_empty`), so the compiler fell back to the native
Clang link path, which is unavailable under stripped `PATH`. This was a lane-local
demo/harness issue, not a missing host dependency.

The demo now passes a nonempty valid out-of-window reservation slice and remains free of
runtime helper dependencies. The standalone build is again a static stripped ELF exited
`0` with `PATH=/usr/bin:/bin` and a fresh private cache. The isolated orchestrator
suite was rerun in private scratch after the fix:

```sh
python3 -B coordination/scripts/orchestrate.py run --suite elf-model \
  --out "$SCR/elf-model.json" --log "$SCR/elf-model.log"
```

Observed result: `overall_status=pass`, `summary.pass=1`, `summary.failure=0`,
`elf-model` status `pass`, reason `all_steps_passed`, `component-test-sh` exit `0`,
`source_unchanged=true`, `source_tree_preserved=true`, `scratch_removed=true`
(orchestrator 1.2.0, private scratch under `~/.cache/tmp/opencode/` removed). No
repository writes or package execution were performed by the rerun.

Other residual failures in the historical opt-in snapshot (`evaluation-tests` and
`boot-milestone-current` current boot-source drift against the pinned compiler;
`verification-compatibility`/`inventory-tests` concurrent protected-source mutation)
belong to other lanes and were not edited; no missing ELF-lane dependency remains.
