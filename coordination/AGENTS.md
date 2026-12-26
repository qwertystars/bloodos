# coordination/ working rules

**Read first:** [`../PROJECT.md`](../PROJECT.md), [`../AGENTS.md`](../AGENTS.md),
[`README.md`](README.md), and [`anomalyco-guidance.md`](anomalyco-guidance.md).
The original mandate in `PROJECT.md` and the source evidence in root causes stay
authoritative even while coordination migrates.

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
  Set supported overrides such as `--scratch-root .bloodos/work/coordination-orch`,
  `BLOODOS_TOOLCHAIN`, and lane `BLOODOS_*_WORK`/`BLOOD_CACHE_DIR` variables to
  those paths. Existing external-cache defaults are legacy migration debt; do
  not add new external scratch roots. `.bloodos/private` and `.bloodos` are
  never committed or published. Script/cache migration to `.bloodos` is still
  in progress; until code migrations are published, use supported checkout-local
  overrides rather than assuming every legacy script default already migrated.
- Run at most one memory-heavy job across all agents. Heavy builds/tests must
  use [`scripts/heavy_job.py`](scripts/heavy_job.py); never bypass, nest, wrap
  the agent session, or change host cgroup/systemd settings. Failing
  lock/memory/pressure/scope/limit checks fail closed: defer and report heavy
  work instead of weakening the gate. Detailed thresholds and behavior belong
  to [`README.md`](README.md) and the runner/tests, not duplicated prose.
- Work serially and bound output, time, and memory; avoid loading whole
  inventories/corpora; checkpoint evidence before long work. The workflow is
  serial and DeepSeek-only unless the user explicitly authorizes otherwise.

## Practical commands from checkout root

```sh
python3 -B coordination/scripts/validate.py
python3 -B -m unittest discover -s coordination/tests -v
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
