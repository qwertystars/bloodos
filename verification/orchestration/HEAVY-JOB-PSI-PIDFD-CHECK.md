# Heavy-job PSI/pidfd/abstract-lock independent check

Date: 2026-12-26. Material: `coordination/scripts/heavy_job.py` SHA-256
`f432219308953619e48fa03799675fccce5c3613030841ff59373c1bb9f672e7`.

Verdict: **pass for requested lightweight checks**. No blocker found.

- PSI: real `/proc/pressure/memory`, caller/user-service/user-slice, and pinned
  job-cgroup `memory.pressure` are sampled; absolute averages plus caller-chain
  sum and fast-stall deltas can stop. Initial unsafe PSI refuses admission.
- Stop: live benign sleep child under unique scope with mocked host PSI
  (`some avg10=12`) stopped after 3 samples, exit 79, pidfd SIGTERM only,
  no `systemctl kill`; scope inactive, lock free. Missing/mismatched pin and
  later unit-path inode replacement are refused.
- Lock/isolation: UID abstract socket defaults; inherited fd blocks an exec
  child and releases on exit; explicit locks confined to checkout
  `.bloodos/tmp` with external/symlink escapes rejected; hostile `HOME`/`TMPDIR`
  untouched.
- `test_heavy_job`: 20/20 passed; default scope/lock unchanged.

Evidence: `psi-pidfd-verify-evidence-20261226/results.json`.

## Post-evidence workspace-migration caveat

The live evidence above was captured against `coordination/scripts/heavy_job.py`
SHA-256 `f432219308953619e48fa03799675fccce5c3613030841ff59373c1bb9f672e7`
and `coordination/tests/test_heavy_job.py` SHA-256
`4257bc76918415e397b89b3a62540f0adfd0b56c159f39706fcca120d6c4b277`.
Subsequent checkout-local `.bloodos` workspace/default migration changed those
files (after capture) to `12e3e17f7ede0911fa9383b73b9646cc19874f1a7bf116f1f19fc42e0cc97f9a`
and `dccbd82d97ece86a7651c5362658c2927b0c9d70fbe940e865471a17c57604b2`
respectively. Under the no-heavy/no-live-scope publication constraint the live
run was not repeated; the captured results remain historical pre-migration
evidence and do not pin the post-migration hashes. A fresh gated rerun is
deferred.
