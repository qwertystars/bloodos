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
- [release criteria](coordination/release-criteria.json).

The former host Python validation/orchestration scripts and tests were retired from
the public tree on 2026-12-27 under the all-Blood requirement; no tracked `.py`
files remain. These registers are retained as data/evidence, and Blood-native
validation/orchestration replacement remains required before API parity resumes.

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
| [`components/`](components/sessions/README.md) | Host-process/static Blood component models, including published [scheduler](components/scheduler/README.md), [VFS](components/vfs/README.md), [serial PC16550D driver logic](components/serial/README.md), [IPC](components/ipc/README.md), [journal](components/journal/README.md), and [VM mapping plan](components/vm/README.md) prototypes; independent host-model verification for IPC/journal/VM/scheduler/VFS and open integration/enforcement gaps are indexed in coordination; serial lane evidence is model-only with published independent `verification/serial` verification at `8ab3163`, and only cold work is excluded from the frozen publication; not booted/enforced OS, durability, mapping, or release verification |
| [`boot/`](boot/README.md) and [`toolchain/`](toolchain/README.md) | Preserved v2 archive/pins/source snapshot and historical v1 evidence, plus current local v3 candidate at `boot/out/v3/` with independent static/warm-runtime review ([report](verification/boot/v3/REPORT.md), [handoff](boot/V3-INTEGRATION-HANDOFF.md)); warm-only with fixed synthetic/offline fixtures, guest early-map rejection/cold work excluded; not a general OS/hardware/serial claim |
| [`compatibility/`](compatibility/README.md) | Package selection and static compatibility groundwork; no runtime/ABI claim yet |
| [`evaluation/`](evaluation/README.md) ([agent guide](evaluation/AGENTS.md)) | Controlled evaluation framework, plans, and preserved evidence |
| [`verification/`](verification/inventory/RECHECK.md) | Independent verification reports and preserved evidence across lanes, including [IPC](verification/ipc/README.md), [journal](verification/journal/README.md), [VM](verification/vm/REPORT.md), [scheduler](verification/scheduler/README.md), [VFS](verification/vfs/README.md), published `verification/serial` at `8ab3163`, and boot v3 static/warm-runtime ([REPORT](verification/boot/v3/REPORT.md)) checks, plus preserved v2 boot review ([V2-STATIC-REVIEW](verification/boot/V2-STATIC-REVIEW.md)); cold work excluded |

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

See [engineering health and open findings](coordination/HEALTH.md) before
interpreting historical test results. From a full clone, reproduce the
[static CI checks](.github/workflows/static-verification.yml) with Bash,
Git, jq, xxd and standard Linux utilities. Use a reviewed checkout:

```sh
bash coordination/tests/health.sh
bash coordination/tests/verification_refusals.sh
bash coordination/tests/retired_gate.sh
bash boot/hardening-fixtures/validate_fixtures.sh
bash boot/tests/hardening/boot_identity_test.sh
```

`bash coordination/scripts/health.sh HEAD` lists evidence gaps for the
committed revision. A green static check does not establish a current build,
guest execution, compiler trust or release readiness.

The public-tree host Python validator, orchestration runner, and heavy-job gate
were retired on 2026-12-27 so the repository contains **zero Python files**.
Historical evidence and instructions remain below; heavy execution and full
central validation are blocked until Blood-native replacements land. Do not
reintroduce a Python wrapper to bypass this gap, and preserve the historical
evidence/non-claims while implementing the Blood replacements.

The retired heavy gate required Linux cgroup v2 with memory/PSI controls, an observable
caller `.scope` under real systemd
`user.slice/user-<uid>.slice/user@<uid>.service/...` layout matching the current
UID, and a working user systemd manager (`systemctl --user`,
`systemd-run --user --scope --collect`); boot acceptance also needs pinned QEMU
10.2.1. It locks via a UID-wide abstract Unix socket, wraps only the child in
`bloodos-heavy-<uid>.scope` with a 4 GiB single-scope budget (`MemoryHigh=3G`,
`MemoryMax=4G`, `MemorySwapMax=0`, `TasksMax=256`), requires a 5 GiB reserve (at
least 9 GiB admission), enforces serial child limits/env, monitors PSI/swap/
growth plus caller-UID-slice outside-job aggregate accounting, observes new
sibling cgroups, and attributes escape only to proven job-linked PIDs/ancestry;
it may stop only the owned scope (exit 79). A bounded parent/child readiness
handshake keeps the scope child waiting without executing the payload until
pinning, limit verification, and monitoring attach succeed; readiness/release
cgroup paths are strictly canonicalized with malformed-path refusal; parent loss
or failure before release closes the channel and leaves the payload unexecuted,
without signaling unverified PIDs, while safe early child exit status is
preserved. Stop refuses unverifiable/zero-validated PID scans rather than
claiming cleanup success. Monitor teardown tolerates only verified normal owned
cgroup disappearance after confirmed process completion, preserving the exact
process exit status and prior unsafe events; replacement, permission/counter/
unrelated observability failures, and still-active or ambiguous process states
remain fail-closed exit 79. Missing prerequisites or unobservable/
inconsistent accounting fail closed: defer and report, never bypass or change
host settings. The runner pins child `HOME`/`TMPDIR`/`TMP`/`TEMP`/
`XDG_CACHE_HOME` to checkout `.bloodos/{work,tmp,cache}/heavy-job`, strips
best-effort `DBUS_*`/`SYSTEMD_*` hints, and gives the child a private mode-0700
`.bloodos/work/heavy-job/run` `XDG_RUNTIME_DIR` while the parent keeps caller
runtime variables for `systemd-run --user`; this is defense-in-depth, not a hard
aggregate cap or same-UID isolation boundary. Traversal and owned PID scans are
bounded; see [`coordination/AGENTS.md`](coordination/AGENTS.md) for
orchestration, full limits, lane checks, and synthetic regression evidence.
Downloaded third-party Ubuntu `.deb` packages and host-local cache listings are
preserved locally but excluded pending redistribution/license review; see
[`RETRIEVAL.md`](RETRIEVAL.md).
