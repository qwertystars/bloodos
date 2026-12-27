# coordination/ working rules

**Read first:** [`../PROJECT.md`](../PROJECT.md), [`../AGENTS.md`](../AGENTS.md),
[`README.md`](README.md), [`../evaluation/AGENTS.md`](../evaluation/AGENTS.md),
and [`anomalyco-guidance.md`](anomalyco-guidance.md). The original mandate in
`PROJECT.md` and the source evidence in root causes stay authoritative even
while coordination migrates.

## Ownership and concurrent work

- `coordination/` is the one-writer central index. Own the machine-readable
  registers, validation tests, orchestration scripts/evidence, and this guide;
  do not overwrite concurrent in-progress heavy-job/PSI, orchestration, privacy,
  or redaction migration work. Inspect the current worktree diff and latest
  handoff before editing; never reset or clean another writer's files.
- Update the relevant register/status/root-cause/gate instead of copying live
  metrics into prose. Preserve historical evidence and frozen snapshots; add
  dated corrections or new evidence rather than rewriting the record.
- Keep actual, proposed, prototype, research, host-only, and booted scopes
  distinct. Every claim must point to authoritative evidence (path plus
  heading, JSON pointer, test symbol, or log) and its verification/closure test.
- Top-level `coordination/*.json` artifacts must be indexed in
  [`manifest.json`](manifest.json); Markdown guides are link-checked by the
  validator. Do not edit root-owned `PROJECT.md`, `AGENTS.md`, or `README.md`
  from this lane.

## Scratch, resources, and mandatory heavy gate

- Use only `.bloodos/{tmp,work,cache,private,toolchains/bloodos-toolchain}`.
  `BLOODOS_WORKSPACE_ROOT` names the checkout or isolated-copy root containing
  `.bloodos/`. Set `--scratch-root .bloodos/work/coordination-orch`,
  `BLOODOS_TOOLCHAIN`, and lane `BLOODOS_*_WORK`/`BLOOD_CACHE_DIR`/`TMPDIR`
  overrides only inside that `.bloodos` tree; never `.bloodos/private` or an
  external path. Validate overrides rather than trusting legacy defaults;
  current containment/default-temp gaps in other lanes are owner defects to
  report, not permission to escape. `.bloodos` is never committed or published.
- Host runtime gate: heavy work requires Linux cgroup v2 memory/PSI controls,
  `/proc/meminfo`, `/proc/pressure/memory`, an observable caller `.scope` under
  real systemd `user.slice/user-<uid>.slice/user@<uid>.service/...` layout, a
  user systemd manager (`systemctl --user`, `systemd-run --user --scope
  --collect`), and QEMU 10.2.1 for boot acceptance.
  [`scripts/heavy_job.py`](scripts/heavy_job.py) uses a UID-wide abstract Unix
  socket lock and fixed per-user transient `bloodos-heavy-<uid>.scope` with a
  4 GiB single-scope budget (`MemoryHigh=3G`, `MemoryMax=4G`,
  `MemorySwapMax=0`, `TasksMax=256`), a 5 GiB reserve (at least 9 GiB
  admission), serial child env, and continuous PSI/cgroup/swap monitoring;
  outside-job aggregate growth uses the caller UID slice minus conservatively
  sampled pinned job memory, while broader session/slice/ancestor headroom and
  host checks remain. New sibling cgroups are observed, but escape is
  attributed only from proven job-linked PIDs/ancestry with starttime/PID-reuse
  checks; it may stop only the owned scope (exit 79). Missing prerequisites or
  unobservable/inconsistent accounting fail closed: defer and report heavy
  work, never bypass, nest, wrap the agent session, or change host config.
  The runner pins child `HOME`/`TMPDIR`/`TMP`/`TEMP`/`XDG_CACHE_HOME` defaults to
  checkout `.bloodos/{work,tmp,cache}/heavy-job`, strips best-effort
  `DBUS_*`/`SYSTEMD_*` hints, and gives the child a private mode-0700
  `.bloodos/work/heavy-job/run` `XDG_RUNTIME_DIR`; the parent preserves the
  caller's systemd runtime connection variables for `systemd-run --user`.
  A bounded readiness handshake holds the scope child before `execvp` until
  parent pinning, pinned limit checks, and monitoring attach succeed; canonical
  cgroup paths are enforced with malformed-path refusal, failure or parent loss
  before release leaves the payload unexecuted, safe early child exit status is
  preserved, and unverified PIDs are never signaled. Stop refuses unverifiable
  or zero-validated PID scans rather than reporting cleanup success. Monitor
  teardown tolerates only verified normal owned-cgroup disappearance after
  confirmed process completion (retaining exact exit status/prior unsafe
  events); replacement, permission/counter/unrelated failures, and still-active
  or ambiguous states remain fail-closed. Traversal, owned PID scans, counters, and diagnostics are bounded; symlinked cgroup scan roots are rejected, the 4 GiB cap is not an
  aggregate user/process-tree cap, and unbounded ancestor limits are recorded
  as explicit warnings rather than hidden hard caps. Orchestration pins
  isolated values and lane scripts set `.bloodos` TMPDIR/cache. Exact
  thresholds live in the runner and tests; summary behavior is in
  [`README.md`](README.md).
- Work serially and bound output, time, and memory; avoid loading whole
  inventories/corpora; checkpoint evidence before long work. The workflow is
  serial and DeepSeek-only unless the user explicitly authorizes otherwise.

## Practical commands from checkout root

```sh
python3 -B coordination/scripts/validate.py
mkdir -p .bloodos/tmp
TMPDIR="$PWD/.bloodos/tmp" python3 -B -m unittest discover -s coordination/tests -v
python3 -B coordination/scripts/fast_preflight.py --self-test
python3 -B coordination/scripts/fast_preflight.py \
  --check --component sessions --component pipe
python3 -B coordination/scripts/orchestrate.py list --json
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- \
  python3 -B coordination/scripts/orchestrate.py run \
  --scratch-root .bloodos/work/coordination-orch \
  --out coordination/evidence/orchestration/stable-subset.json \
  --log coordination/evidence/orchestration/stable-subset.log
```

Run lightweight validation/tests locally; route any build, QEMU, orchestration
suite, or memory-heavy test through the heavy gate. Record the exact evidence
path and any deferred heavy check in the handoff. Generated orchestration
evidence comes from its owning command, not hand editing.
