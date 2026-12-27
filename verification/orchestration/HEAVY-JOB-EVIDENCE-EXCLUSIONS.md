# Heavy-job review and recheck evidence exclusions

Historical context: `HEAVY-JOB-REVIEW.md` independently reviewed the pre-fix
`coordination/scripts/heavy_job.py` (SHA-256
`2a2bdc96b8c70f8af7bc1f78b1c96aac6a2ab53b0fd94962683a8569aad688ca`) and recorded
the F1 environment-dependent lock and F2 parent-lifetime lock defects.
`HEAVY-JOB-RECHECK.md` independently rechecked the fixed gate
(`coordination/scripts/heavy_job.py` SHA-256
`bfb701bdb14592090d11e0f9decf3e216173b1eb7fcc670b50128ce56a349ab8`, `AGENTS.md`
SHA-256 `c087b030b15d18779b6957bf462f0b2aad6486c1991ad7d50f18aef4ec4803d8`,
matching `heavy-job-recheck-evidence/targets.sha256`) and found both defects
fixed. Both report findings and frozen evidence remain published together so the
historical defect/fix sequence remains explicit; their former Python reproducer
scripts were removed from the public tree under the Python-retirement requirement
and are not active commands. The shell-only preservation check is
[`check-preserved.sh`](check-preserved.sh).

The active-boot exclusion record
(`heavy-job-recheck-evidence/exclusions.txt`) and the one-line coordination
validator logs are retained. Mocked checks, isolated-scope outputs, and
preservation manifests are retained except for the files below, which are
ignored via `.gitignore` and preserved only in local working trees:

- `heavy-job-evidence/live-coordination-tests.log` — unrelated live
  coordination suite output from concurrent coordination 1.2 work, including
  host-local stack traces and unrelated in-progress failures; not part of the
  heavy-job review evidence.
- `heavy-job-evidence/preflight-live.json` and
  `heavy-job-recheck-evidence/preflight-live.json` — live host preflight
  snapshots containing a terminal-session-scoped cgroup identifier, live
  memory usage, and PID-count metadata. The live preflight results are
  summarized in the reports, and mocked preflight assertions remain in each
  `checks.json`.
- `heavy-job-evidence/scope-exec-outside.stderr.log` and
  `heavy-job-recheck-evidence/scope-exec-outside.stderr.log` — fail-closed
  diagnostics that echo the same live terminal-session cgroup identifier. The
  corresponding `.rc`, empty `.stdout.log`, mocked check assertions, and
  report verdicts remain published.

Historical preservation manifests (`prior-orchestration-files.sha256`) retain
hashes for the omitted local files, previously excluded local downloads/listings,
and now-retired Python reproducer paths; a direct `sha256sum -c` on those frozen
manifests in a fresh clone will report omitted/retired entries as missing. The
active shell-only preservation check does not depend on the omitted files.
