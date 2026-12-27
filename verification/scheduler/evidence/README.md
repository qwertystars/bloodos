# verification/scheduler/ evidence

`test-run.log` is the frozen sanitized owning-command log captured under the
historical serialized heavy-job gate slot on 2026-12-26. That historical launch
used a Python coordinator script outside this lane; the command is retired from
active docs under the Python-retirement requirement and preserved only as
historical provenance in the frozen log itself.

Result: heavy-job exit 0; pinned compiler `blood 0.0.23 (#304e45c1, store
vintage #ce5d0f30)`; `blood check` ok; `blood test --list` listed 5; `blood test
--engine vm` passed 5/5 (failed 0, skipped 0, refused 0). No counterexamples
were observed in this historical run. The log records relative
source/conformance hashes, the static boundary scan, test names, and scope line;
private scratch is removed on exit. The active lane harness is
[`../test.sh`](../test.sh), which is shell + Blood-native and invokes no Python.

Scope is deterministic host Blood VM logical-clock model tests over the
scheduler public API only — not kernel scheduling/preemption, context switching,
latency, QEMU/guest boot, or hardware evidence.
