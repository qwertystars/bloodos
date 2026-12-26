# bloodos

**Mandatory first read:** [`PROJECT.md`](PROJECT.md) is the durable project
mandate and requirements digest. Agents must also read [`AGENTS.md`](AGENTS.md),
[`coordination/AGENTS.md`](coordination/AGENTS.md), and their owning lane guide
([`evaluation/AGENTS.md`](evaluation/AGENTS.md) for evaluation work) before
acting.

BloodOS is the project to build a complete, independent, self-hosted, all-Blood
Ubuntu 26.04.1 LTS equivalent OS ecosystem for desktop, server, headless, and
agent use. Architecture selection, implementation status, root causes, and
blockers are evidence-driven and tracked in coordination; they do not narrow the
mandate in [`PROJECT.md`](PROJECT.md).

The project is not yet a complete or bootable BloodOS desktop, server, or agent
OS, and it does not yet demonstrate Ubuntu equivalence, independence, or
all-Blood coverage. Actual artifacts, prototypes, research, and proposed work
are labeled separately in [`coordination/status.json`](coordination/status.json)
and [`coordination/repositories.json`](coordination/repositories.json).

## Coordination and project map

Start with [`coordination/README.md`](coordination/README.md) and
[`coordination/AGENTS.md`](coordination/AGENTS.md). Coordination is the
one-writer machine-readable index for:

- [root causes and blockers](coordination/root-causes.json);
- [dependency graph](coordination/dependency-graph.json);
- [actual versus proposed repositories](coordination/repositories.json);
- [implementation and compatibility status](coordination/status.json);
- [temporary dependency removal](coordination/temporary-dependencies.json);
- [release criteria](coordination/release-criteria.json); and
- [validation](coordination/scripts/validate.py) and
  [tests](coordination/tests/test_coordination.py).

Live counts and measured values are not duplicated here or in coordination.
Root-cause entries point to authoritative evidence and closure tests. The
regenerated inventory baseline is independently rechecked in
[`verification/inventory/RECHECK.md`](verification/inventory/RECHECK.md), with
residual trust-anchor and architectural gaps tracked in coordination.

| Path | Role and evidence boundary |
|---|---|
| [`PROJECT.md`](PROJECT.md) | Durable requirements digest of the original mandate; authoritative scope |
| [`AGENTS.md`](AGENTS.md) | Working router for ownership, resources, evidence, and checks |
| [`inventory/`](inventory/README.md) | Pinned Ubuntu 26.04.1 amd64 metadata baseline; not installed-state closure |
| [`verification/inventory/`](verification/inventory/RECHECK.md) | Independent re-verification and preserved historical findings |
| [`research/blood/`](research/blood/REPORT.md) | Blood compiler/runtime/language research and pins |
| [`research/t3os/`](research/t3os/REPORT.md) | Pinned T3OS modification and independent evaluation research |
| [`research/systems/`](research/systems/README.md) | Ubuntu, Omarchy, NixOS, and OS-history research inputs |
| [`architecture/`](architecture/README.md) | Provisional architecture synthesis and gates; not a selected architecture or implementation |
| [`components/`](components/sessions/README.md) | Host-process/static Blood component models, including published [IPC](components/ipc/README.md), [journal](components/journal/README.md), and [VM mapping plan](components/vm/README.md) prototypes at `e66dbc2`; scope, evidence, dependencies, and open integration/independent-testing gaps are indexed in coordination; not booted/enforced OS, durability, mapping, or independent verification |
| [`boot/`](boot/README.md) and [`toolchain/`](toolchain/README.md) | Freestanding boot milestone, emitter, and pinned temporary toolchain |
| [`compatibility/`](compatibility/README.md) | Package selection and static compatibility groundwork; no runtime/ABI claim yet |
| [`evaluation/`](evaluation/README.md) ([agent guide](evaluation/AGENTS.md)) | Controlled evaluation framework, plans, and preserved evidence |
| [`verification/`](verification/inventory/RECHECK.md) | Independent verification reports and preserved evidence across lanes |

## Working rules and scratch

Root rules in [`AGENTS.md`](AGENTS.md) cover the serial DeepSeek-only workflow,
canonical ownership, immutable evidence and privacy, generated files, untrusted
inputs, task resumption, and the mandatory heavy-job gate. Coordinate shared
edits through [`coordination/AGENTS.md`](coordination/AGENTS.md).

Local scratch, caches, work, private backups, and toolchains belong only under
`.bloodos/{tmp,work,cache,private,toolchains/bloodos-toolchain}`. `.bloodos/` is
ignored and must never be committed, published, or exposed as public evidence.
`BLOODOS_WORKSPACE_ROOT` names the checkout or isolated-copy root containing
`.bloodos/`; keep `BLOODOS_TOOLCHAIN`, per-job work/cache/temp, and script
overrides inside that tree (never `.bloodos/private` or outside). Validate
overrides rather than trusting legacy defaults and report migration debt.
Direct `blood` commands must source
`.bloodos/toolchains/bloodos-toolchain/env.sh` or set `BLOODOS_TOOLCHAIN`,
`BLOOD_CACHE_DIR`, and `TMPDIR` under `.bloodos`. Evaluation scope and evidence
rules are in [`evaluation/AGENTS.md`](evaluation/AGENTS.md) and
[`evaluation/README.md`](evaluation/README.md).

## Verify locally

From the checkout root:

```sh
python3 -B coordination/scripts/validate.py
mkdir -p .bloodos/tmp
TMPDIR="$PWD/.bloodos/tmp" python3 -B -m unittest discover -s coordination/tests -v
```

The validator is stdlib-only, offline, and read-only. Heavy builds/tests must
use the mandatory gate:

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- <heavy command> [args...]
# Example heavy component suite (all component/orchestration suites use the gate):
python3 -B coordination/scripts/heavy_job.py run -- ./components/memory/test.sh
# Boot acceptance is heavy and self-gates through heavy_job.py:
./boot/test.sh
```

The heavy gate requires Linux cgroup v2 with memory/PSI controls, an observable
caller `.scope`/slice, and a working user systemd manager (`systemctl --user`,
`systemd-run --user --scope --collect`); boot acceptance also needs pinned QEMU
10.2.1. It locks via a UID-wide abstract Unix socket, wraps only the child in
`bloodos-heavy-<uid>.scope` with a 4 GiB budget (`MemoryHigh=3G`, `MemoryMax=4G`,
`MemorySwapMax=0`, `TasksMax=256`), requires a 5 GiB reserve (at least 9 GiB
admission), enforces serial child limits/env, monitors PSI/swap/growth and may
stop only the owned scope (exit 79). Missing prerequisites fail closed: defer
and report, never bypass or change host settings. The runner inherits
`HOME`/`TMPDIR` for arbitrary commands; use lane/orchestration scripts that pin
`.bloodos` env. See [`coordination/AGENTS.md`](coordination/AGENTS.md) for
orchestration, full limits, and lane checks. Downloaded third-party Ubuntu
`.deb` packages and host-local cache listings are preserved locally but excluded
pending redistribution/license review; see [`RETRIEVAL.md`](RETRIEVAL.md).
