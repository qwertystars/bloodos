# BloodOS central coordination

This directory is the single machine-readable coordination layer for the
BloodOS effort: an independent, all-Blood, Ubuntu 26.04.1 LTS equivalent OS for
desktop, server, and headless-agent use, with native Blood compiler/runtime
self-hosting, Blood drivers and applications, no foreign wrappers, measured
usability, and independent security verification.

It records **root causes, evidence references, tests, dependencies, actual
versus proposed repositories, implementation/compatibility status, temporary
dependency removal, and release criteria**. It does not choose an architecture
(that is owned by a separate lane), does not claim the target exists, and does
not copy live inventory counts.

## Memory-safe heavy jobs

Heavy builds/tests must run one at a time across agents through the opt-in
[`scripts/heavy_job.py`](scripts/heavy_job.py) gate. It uses a stable UID-based
user-wide nonblocking exclusive lock (OS abstract UID Unix socket by default, no
external lock-file writes; explicit test lock files only under checkout
`.bloodos/tmp`) independent of `HOME`/`XDG_RUNTIME_DIR`/`TMPDIR`, requires at
least **5 GiB remaining after the 4 GiB job budget** (`>= 9 GiB`
host `MemAvailable` and finite cgroup-v2 ancestor headroom at admission), fails
closed on invalid `memory.current`/missing non-root cgroup controls, and runs
only the child command in a fixed per-user transient
`systemd-run --user --scope --collect` unit (`bloodos-heavy-<uid>.scope`) with
`MemoryHigh=3G`, `MemoryMax=4G`, `MemorySwapMax=0`, and `TasksMax=256`. The
verified scope child holds the lock across exec/descendants so parent death
cannot release exclusion while the child/scope lives. A bounded parent/child
readiness handshake holds the scope child before workload `execvp` until the
parent pins the owned cgroup, verifies pinned limits/identity, and attaches
monitoring; canonical cgroup paths are enforced with malformed-path refusal,
and failure, timeout, stale readiness, or parent loss before release closes
the channel and leaves the payload unexecuted without signaling unverified
PIDs, preserving safe early child exit status. Stop refuses unverifiable or
zero-validated PID scans rather than reporting cleanup success. Monitor
teardown tolerates only verified normal owned-cgroup disappearance with
confirmed process completion, retaining exact exit status and prior unsafe
events; replacement, permission/counter/unrelated observability failures, and
still-active or ambiguous states fail closed exit 79. During jobs it continuously
monitors the original caller scope, real systemd
`user.slice/user-<uid>.slice/user@<uid>.service/...` layout matching the current
UID, user slices, and owned job cgroup `memory.pressure`, plus host
`/proc/pressure/memory`, `MemAvailable`, swap, growth, and cgroup headroom.
Outside-job aggregate growth
is measured on the caller UID slice minus pinned job memory sampled
conservatively before/after the caller-chain read; inconsistent top `<` job
accounting fails closed, and broader session/slice/ancestor plus host
safeguards remain active. New sibling cgroups are observed as
`new_sibling_cgroups`; escape is attributed only from a pinned job PID with
matching starttime or proven ancestry currently in the owned job cgroup, with
PID-reuse checks. Admission refuses unsafe initial pressure or missing
PSI/cgroup/host observability; conservative PSI limits (well below
systemd-oomd 50%/20s) include fast stall deltas. Stop uses the pinned owned
cgroup directory fd and validated pidfds (never name-only kill, `killpg`, or
session targeting), refuses changed/reused identity or unverifiable owned PID
scans, and emits bounded stderr diagnostics (`EXIT_MONITOR_STOPPED=79`)
retaining a separate `first_unsafe` record and bounded traversal/counter
metadata; symlinked cgroup scan roots and escaping components are refused.
Heavy child `HOME`/`TMPDIR`/`TMP`/`TEMP`/`XDG_CACHE_HOME` defaults are pinned to checkout
`.bloodos/{work,tmp,cache}/heavy-job`; best-effort `DBUS_*`/`SYSTEMD_*` hints
are stripped for the child and it receives a private mode-0700
`.bloodos/work/heavy-job/run` `XDG_RUNTIME_DIR`, while the parent keeps the
caller's `XDG_RUNTIME_DIR`/DBus connection variables for `systemd-run --user`.
The 4 GiB cap is an owned-scope budget, not an aggregate cap; outside-scope
protection and unbounded ancestor limits are explicitly distinguished in
metadata/diagnostics. Independent lightweight PSI/pidfd/abstract-lock
verification is recorded in
[`verification/orchestration/HEAVY-JOB-PSI-PIDFD-CHECK.md`](../verification/orchestration/HEAVY-JOB-PSI-PIDFD-CHECK.md),
and focused synthetic aggregate regressions live in
[`tests/test_heavy_job_aggregate.py`](tests/test_heavy_job_aggregate.py)
(no live pressure/scope claim). See root [`AGENTS.md`](../AGENTS.md) for
thresholds, invocation, and deferred-validation guidance; monitoring only
reads host/cgroup state, and no host configuration or session state is changed.

## Start here


| Artifact | What it answers | Schema/type |
|---|---|---|
| [`manifest.json`](manifest.json) | What coordination artifacts exist and where authoritative evidence lives | `coordination_manifest` |
| [`root-causes.json`](root-causes.json) | What is broken or blocking, what evidence proves it, which tests cover it or are required, and what closure means | `root_cause_register` |
| [`dependency-graph.json`](dependency-graph.json) | Which workstreams/gates depend on which, and the current path to release readiness | `dependency_graph` |
| [`repositories.json`](repositories.json) | Which repositories/directories are actual (with paths/pins) versus proposed (no code yet) | `repository_registry` |
| [`status.json`](status.json) | Current implementation maturity, compatibility contract questions, and non-claims | `implementation_and_compatibility_status` |
| [`temporary-dependencies.json`](temporary-dependencies.json) | Temporary/bootstrap/host dependencies and their exact removal and verification criteria | `temporary_dependency_removal` |
| [`release-criteria.json`](release-criteria.json) | Machine-readable gates for Ubuntu equivalence, all-Blood scope, independence, toolchain, usability, security, and evidence | `release_criteria` |

## Validate

The public-tree Python validator and coordination tests were retired on
2026-12-27 under the all-Blood requirement; the commands and code are preserved
in Git history and the ignored retirement archive. The following describes the
retired validator contract that a Blood-native replacement must preserve:

- JSON schema/type fields, IDs, required properties, and cross-references;
- every evidence path, Markdown heading, JSON pointer/contains selector, and test
  symbol/selector referenced by the registers;
- that every coverage gap ID published in
  [`inventory/dist/coverage.json`](../inventory/dist/coverage.json) is indexed
  by the root cause register;
- that independently closed inventory findings are marked closed while the
  residual trust-anchor caveat (`G-TRUST-01` / `RC-INV-08`) and remaining gaps
  stay open;
- that the dependency graph is acyclic and all edge/node references resolve;
- that repository registry `actual_local` paths exist, `actual_external` entries
  have pins and evidence, and `proposed` entries carry no claimed path or
  implementation;
- that each temporary dependency has removal triggers, criteria, verification,
  and evidence;
- that component model entries in `status.json` declare source path, implemented
  scope, verification scope, remaining verification gaps, evidence/tests, and
  root causes;
- that every required release dimension is covered by a gate and gate
  dependencies resolve;
- that relative Markdown links in owned documentation resolve to existing files
  or directories;
- that no snapshot count/observed-value blocks are duplicated into coordination
  JSON files.

## Early fast preflight

Cheap, read-only checks over canonical component owners use
[`scripts/fast_preflight.py`](scripts/fast_preflight.py); validators stay
owner-local and the public-HEAD clean subset (`sessions`/`pipe`/`vfs`) covers
tracked `boot/vfs-guest-v1` at `0494820+` without assuming the unpublished
introspection overlay or its receipts. Historical `public-head-*` evidence
files remain pre-`0494820` snapshots where VFS was absent. Introspection
requires exact owner-supplied receipts at its documented handoff path and
fails closed when missing; no receipt fixtures are bundled. See
[`evidence/early-preflight/README.md`](evidence/early-preflight/README.md) and
[`evidence/early-preflight/HANDOFF.md`](evidence/early-preflight/HANDOFF.md).

```sh
python3 -B coordination/scripts/fast_preflight.py --self-test
python3 -B coordination/scripts/fast_preflight.py --list-components
python3 -B coordination/scripts/fast_preflight.py \
  --check --component sessions --component pipe --component vfs
python3 -B coordination/scripts/fast_preflight.py \
  --check --component vfs
python3 -B coordination/scripts/fast_preflight.py \
  --check --component introspection
TMPDIR="$PWD/.bloodos/tmp" python3 -B -m unittest discover \
  -s coordination/tests -p 'test_fast_preflight.py' -v
```

## Known baseline state

- The inventory is a reproducible **metadata** baseline. Historical findings are
  recorded in
  [`verification/inventory/REPORT.md`](../verification/inventory/REPORT.md) and
  independent re-verification in
  [`verification/inventory/RECHECK.md`](../verification/inventory/RECHECK.md)
  confirms findings `RC-INV-01` through `RC-INV-07` closed on the regenerated
  baseline (including independent payload recomputation and `recheck-test-run.log`).
  The residual trust-anchor caveat remains open: `G-TRUST-01` / `RC-INV-08`
  (explicit offline external-anchor verification command/tests now exist using
  host `ubuntu-keyring`/dpkg provenance, but that is not a cryptographically
  signed offline root, the default fetch/build flow still uses repo-local
  keyring/lock with the `external_trust_source_verified_in_suite=false` sentinel,
  removed-key/expiry refresh is limited to packaged files, and manifest/list
  side files remain unsigned/lock-only), alongside published architectural gaps.
  The register references live metrics through evidence pointers; do not paste
  new counts into this directory. Regression tests cover current selectors
  without weakening pointer checks.
- Actual component models:
  [`components/sessions/`](../components/sessions/README.md) is a runnable
  native Blood session ownership/delegation/capability policy model (not
  enforcement or a booted OS),
  [`components/recovery/`](../components/recovery/README.md) is a runnable pure
  Blood deterministic 104-byte transactional recovery record model (not durable
  storage, guest recovery, or G4 evidence),
  [`components/memory/`](../components/memory/README.md) is a pure Blood no-heap
  physical-frame allocator model (host VM/native tests and standalone x64 probe
  only; not a booted guest allocator),
  [`components/elf/`](../components/elf/README.md) is a pure Blood bounded static
  ELF64/amd64 load-plan metadata validator (hash-pinned Ubuntu metadata-prefix
  fixtures, VM/extractor tests, and host standalone demo only; no mapping,
  execution, dynamic linking, symbol resolution, syscalls, isolation, loader
  conformance, or independent loader verification report yet),
  [`components/ipc/`](../components/ipc/README.md) is a pure Blood no-heap
  capability-mediated endpoint/message-queue mechanism policy model (host VM
  tests, standalone direct-x64 demo, and independent 7/7 host-model conformance
  verification; no kernel/syscall/wire ABI, scheduler, real concurrency, or
  enforcement),
  [`components/journal/`](../components/journal/README.md) is a pure Blood
  sequence-ownership policy layer over actual `components/recovery` frames
  staged unchanged by its harness (host byte-model/torn-write tests plus
  independent 5/5 host-model conformance over recovery slots; no durable
  storage/filesystem/fsync/power-cut/real concurrency/guest),
  [`components/scheduler/`](../components/scheduler/README.md) is a bounded
  no-heap single-runqueue fair-scheduler policy model (host logical-clock VM/
  standalone tests plus independent 5/5 host-model conformance; no kernel
  runqueue, timer/preemption/context-switch, SMP/cgroups/RT, or live latency),
  [`components/vfs/`](../components/vfs/README.md) is a bounded in-memory
  directory-traversal/object-handle core (host VM/standalone tests plus
  independent static review and 8/8 host-model conformance; no kernel VFS,
  persistence, locking/races, DAC, procfs, or guest enforcement),
  [`components/serial/`](../components/serial/README.md) is a bounded no-heap
  PC16550D serial driver-logic/test-transport model published at `cec1ce7`
  (lane 10/10 host VM and standalone evidence; published independent host-model
  verification at `8ab3163` covers model scope only; standalone
  [`boot/serial-guest-v1/`](../boot/serial-guest-v1/README.md) overlay carries
  self-run warm-QEMU guest serial acceptance with preserved v3/v2 pins, not
  independent review/hardware/cold; its independent static recheck
  ([`verification/boot/serial-guest-v1/REPORT.md`](../verification/boot/serial-guest-v1/REPORT.md),
  126/0) verifies published bytes/evidence/source parity only, not a rebuild or
  QEMU rerun; no model port I/O, IRQ/DMA, UART/baud, or hardware qualification;
  slow-UART timeout and guest invalid-port fatal are static-only), the additive
  opt-in
  [`toolchain/guest-decoder-v1/`](../toolchain/guest-decoder-v1/README.md)
  package (not applied; tracked v3/v2/legacy pins/artifacts unchanged) provides
  static/host-only package verification of the instruction-aware decoder, boot
  purity check, evaluation scanner, legacy-prefix GOT guard, 82 frozen fixtures
  and deterministic patch/fixture regeneration with exact source parity to
  prior scratch attempt4 gated runtime sources; its independent static recheck
  ([`verification/toolchain/guest-decoder-v1/REPORT.md`](../verification/toolchain/guest-decoder-v1/REPORT.md),
  57/0) verifies clean-source pins, patch/fixture regeneration, source parity,
  privacy, preserved historical attempt4 logs and explicit static limits only,
  not gated rerun/build/QEMU or independent review of the gated evidence; its
  deferred `gated_repro.sh` runner, independent review, tracked integration and
  decoder scope gaps (dynamic C3/CFG return targets, unsupported ISA surface,
  fixed boot-bridge boundary, pinned compiler-patch raw-loop test) remain open
  under `RC-BOOT-DECODER-01`, and
  [`components/vm/`](../components/vm/README.md) is a pure Blood no-heap user
  mapping-plan model consuming real `components/elf` validator/placement
  fixtures and `components/memory` allocator interfaces without mirrored sources
  (static audit, host VM tests, standalone direct-x64 demo, and independent 46/46
  host-model verification plus 6/6 baseline tests; no page tables, actual
  mapping, payload execution, isolation, or loader/booted-guest), and
  [`components/pipe/`](../components/pipe/README.md) is a pure Blood no-heap
  bounded byte pipe prototype over published IPC concepts (FIFO/partial reads,
  atomic small writes/backpressure, drain-then-EOF close, broken-pipe and
  lineage/tombstone semantics; carried warm-only original plus separate
  independent reproduction evidence with check/lint/16 VM tests/standalone
  static ELF hash match and preserved historical failed provenance; independent
  review pending; no cold/kernel/blocking/concurrency/QEMU/booted-OS claim),
  and [`components/fdtable/`](../components/fdtable/README.md) is a pure Blood
  no-heap bounded process descriptor/open-file-description table model over
  published VFS handles (generation-qualified fd/OFD tokens, shared
  OFD refcounts/offsets, per-descriptor `FD_CLOEXEC`, dup/dup2/dup3/F_DUPFD,
  fcntl flags, close/exec teardown ordering, backing preflight/revocation
  audit; carried warm-only original plus separate independent reproduction
  evidence with matching standalone ELF/rebuild hash, preserved historical
  runtime/failed-tested provenance, and a clean read-only public verifier;
  independent review pending; missing pipe integration, kernel enforcement,
  and syscall ABI are distinct gaps and no cold/QEMU/guest or booted-OS claim
  is made; outside configured preserve paths with no orchestration suite).
  The IPC, journal, VM, scheduler, VFS, serial, pipe, and fdtable components
  and their evidence or explicit gaps are indexed with implementation scope,
  lane evidence, dependencies, and open integration/enforcement gaps in
  [`status.json`](status.json) `component_models`,
  [`repositories.json`](repositories.json), [`dependency-graph.json`](dependency-graph.json),
  and `RC-COMP-IPC-01` / `RC-COMP-JOURNAL-01` / `RC-COMP-VM-01` /
  `RC-COMP-SCHED-01` / `RC-COMP-VFS-01` / `RC-COMP-SERIAL-01` /
  `RC-COMP-PIPE-01` / `RC-COMP-FDTABLE-01`.
  Their implemented scope, test evidence, and remaining verification/integration
  gaps are indexed in [`status.json`](status.json) `component_models`,
  `repositories.json`, `dependency-graph.json`, and `RC-COMP-SESS-01` /
  `RC-COMP-REC-01` / `RC-COMP-MEM-01` / `RC-COMP-ELF-01`.
  Independent verification of sessions is under
  [`verification/sessions/REPORT.md`](../verification/sessions/REPORT.md), and
  [`verification/sessions/RECHECK.md`](../verification/sessions/RECHECK.md)
  confirms its two policy-model findings fixed/closed at verified policy-model
  scope (`RC-COMP-SESS-02` closed — failed display start capability/audit leak;
  `RC-COMP-SESS-03` closed — typed clock/expiry overflow without mutation) while
  the original report/evidence remain preserved and enforcement/OS gaps remain
  open under `RC-COMP-SESS-01`. The opt-in
  [`verification/sessions/bounded-storage/`](../verification/sessions/bounded-storage/README.md)
  package compares the tracked sessions baseline with isolated `ready` and
  `quota_release` variants using static/model, snapshot/staging, oracle,
  refusal, mocked-command, and **attempt 3 warm host-process** Blood 0.0.23
  `check`/`lint`/VM/native PASS evidence (published_host 30/30, ready 37/37,
  quota_release 44/44) preserved under versioned
  `evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/` with tested
  snapshot identity kept intact. Earlier attempt-1 lint-fail and attempt-2
  quota-vm-fail archives remain immutable historical **FAIL** records; live
  `evidence/gated/` is absent. Warm host-process evidence is not QEMU/guest
  boot, cold-toolchain, booted-OS, enforcement, security, performance,
  durability, or release evidence. Published
  [`verification/ipc/waitset-timed/`](../verification/ipc/waitset-timed/README.md)
  carries an imported warm-only run2 check/lint/8 VM/standalone candidate for
  the timed waitset adapter over published waitset@905bbda and corrected
  scheduler/clock inputs (no independent reproduction claim; separate
  independent review pending; single non-blocking `clock.MonotonicClock`
  `unmarked_copy` advisory; model-only terminal exhaustion boundary; no
  kernel/scheduler/concurrency/QEMU/release claim) under `RC-COMP-IPC-02`.
  Published [`verification/vfs/init-archive/`](../verification/vfs/init-archive/README.md)
  carries the portable newc-to-isolated-VFS staging adapter candidate with
  bundled corrected parser/VFS snapshots, carried warm-only host run2 evidence
  only, UNKNOWN embedded-review authorship, post-publication semantic
  binding-correction regressions, and deferred gated checks under
  `RC-COMP-VFS-02` (no kernel/initramfs loader, persistence, DAC, extraction,
  device, independent-runtime, or release claim).
  Published [`verification/scheduler/clock-samples/`](../verification/scheduler/clock-samples/README.md)
  carries a lean pure-Blood conversion-to-scheduler adapter candidate with a
  single corrected warm-only host VM/standalone direct-x64 result and an
  earlier failed standalone-build receipt preserved separately (earlier
  receipts omit `lightweight.log`; only the corrected-run directory carries
  it). No independent reproduction/rerun or bundled verifier/model exists;
  `RC-COMP-SCHED-02` remains open for independent review, fresh/independent
  verification, and kernel/clock-source/timer-IRQ/preemption/scheduler
  enforcement; no QEMU/physical/cold/booted-OS, hardware, security,
  compatibility, performance, or release claim is made. It is covered by the
  existing `verification/scheduler` preserve path and adds no orchestration
  suite; the `verification-scheduler` suite does not execute its stage
  commands, and the canonical profile refresh changes only the existing
  `verification/scheduler` content/mode hashes plus orchestrator metadata and
  combined hashes without widening preserve paths.
  Independent recovery verification
  [`verification/recovery/REPORT.md`](../verification/recovery/REPORT.md),
  [`RECHECK.md`](../verification/recovery/RECHECK.md), and
  [`D2-RECHECK.md`](../verification/recovery/D2-RECHECK.md) confirm
  `RC-COMP-REC-02` (D1 equal-sequence replay ambiguity) and
  `RC-COMP-REC-03` (D2 explicit recovery marker gating) closed at verified
  deterministic model scope with historical reports/probes preserved.
  `D2-RECHECK.md` recorded journal sequence ownership /
  superseded-transaction ordering unmodeled at that historical point; the
  separate `components/journal/` model now addresses that ownership layer over
  actual recovery frames at host byte-model scope with independent 5/5 host-model
  verification recorded while durability/guest/G4/kernel enforcement gaps remain
  under `RC-COMP-JOURNAL-01` / `RC-COMP-REC-01`. Independent memory verification
  [`verification/memory/REPORT.md`](../verification/memory/REPORT.md) found no
  functional defect in the tested allocator API but records handoff risks under
  `RC-COMP-MEM-01` (bitmap workspace/stack mismatch, slice-length side effects,
  absent guest multiboot bridge, fail-closed/reservation cautions), pending
  fix/recheck. Recovery and memory evidence remain host Blood VM/native/standalone
  model evidence, not durability, power-cut, booted-guest, or G4 evidence.
- Research lanes are input evidence, not implementations:
  [`research/blood/`](../research/blood/REPORT.md),
  [`research/t3os/`](../research/t3os/REPORT.md), and
  [`research/systems/`](../research/systems/README.md).
- [`architecture/`](../architecture/README.md) is owned by a separate lane and currently
  contains a provisional synthesis/gates/ADRs, not a final selected architecture or
  implementation claim.
- [`components/`](../components/sessions/sessions.blood) contains pure Blood
  prototype component models (sessions, recovery, memory, ELF static
  validation/placement, introspection, IPC, journal, scheduler, VFS, serial
  PC16550D driver logic, VM mapping plan, bounded byte pipe, and process
  descriptor/OFD table); independent verification in these
  lanes is host-model evidence only and does not make them booted/integrated OS
  enforcement, durability, mapping, serial/hardware support, or release
  acceptance. Published independent model verification at `8ab3163`
  ([`verification/serial/`](../verification/serial/README.md)) covers host-model
  scope only; the standalone `boot/serial-guest-v1/` overlay records self-run
  QEMU-emulator serial readiness only (slow/stuck 100000-poll UART timeout and
  guest invalid-port fatal remain static-only/source-bounded), while cold
  provisioning remains excluded from this frozen publication.
- [`boot/`](../boot/test.sh) and [`toolchain/boot_emit/`](../toolchain/boot_emit/main.blood)
  preserve historical-v1 artifacts/evidence and the **v2 archive** (top-level
  `boot/out/` files, `boot/expected-sha256sums`, frozen v2 source at
  [`boot/evidence/v2-source/`](../boot/evidence/v2-source/README.md)) unchanged
  for evaluation. Independent static review
  ([`V2-STATIC-REVIEW.md`](../verification/boot/V2-STATIC-REVIEW.md)), the
  static-hardening pass, and the independent warm heavy rerun
  ([`V2-HEAVY-RERUN.md`](../verification/boot/V2-HEAVY-RERUN.md)) verify the v2
  scope: `boot/test.sh` 53/53, rebuilt v2 pins, QEMU controls, and GDB handoff/
  bitmap/trap checks. Current tracked source and additive artifacts are the
  **local v3 candidate** at `boot/out/v3/` with `boot/expected-sha256sums.v3`;
  independent [`verification/boot/v3/REPORT.md`](../verification/boot/v3/REPORT.md)
  records static 95/0 and gated warm-runtime review (warm toolchain only,
  `boot/test.sh` 88/0, independent runtime 81/81 plus GDB stack/trap checks,
  30 fixed synthetic QEMU probes and 15/15 offline synthetic early-map reference
  cases, no boot defect). Earlier [`boot/evidence/v3-acceptance/SUMMARY.md`](../boot/evidence/v3-acceptance/SUMMARY.md)
  self-run checks remain preserved own-check evidence. Owner spec-04 doc
  correction, guest early-map rejection fixtures and general hardware/serial/OS
  claims remain open under `RC-BOOT-V2-01` / `RC-BOOT-V3-01`; ongoing cold work
  is excluded from this frozen publication. Historical findings `RC-BOOT-01`
  through `RC-BOOT-04` remain tracked; no general kernel/userland desktop,
  hardware, or hardware serial-readiness claim is made. The separate additive
  [`boot/serial-guest-v1/`](../boot/serial-guest-v1/README.md) overlay records
  self-run warm-toolchain QEMU-emulator guest serial readiness (strict 91/0
  namespace run, 21/21 controls, exact 146-byte COM1 capture, preserved v3/v2
  pins; not independent review, hardware, cold-rebuild, or booted-OS evidence;
  slow-UART timeout and guest invalid-port fatal static-only). Its independent
  static recheck
  ([`verification/boot/serial-guest-v1/REPORT.md`](../verification/boot/serial-guest-v1/REPORT.md))
  records 126 checks/0 failures over published bytes and preserved warm-runtime
  evidence, source parity, COM1 bytes, mailbox arms, exit/RPC bounds and the
  namespace guard; static-only, without rebuild, QEMU rerun, hardware or cold
  scope, and preserving the original unexecuted limits. The additive
  opt-in [`toolchain/guest-decoder-v1/`](../toolchain/guest-decoder-v1/README.md)
  overlay (not applied; tracked v3/v2/legacy pins/artifacts/docs unchanged)
  records lightweight static/host-only package checks and exact source parity
  with prior scratch runtime attempt4 staged sources, not a rerun,
  independent review, compiler build, boot, or release claim; its independent
  static recheck
  ([`verification/toolchain/guest-decoder-v1/REPORT.md`](../verification/toolchain/guest-decoder-v1/REPORT.md))
  records 57 checks/0 failures from a clean public `git archive HEAD` export,
  covering package/patch/fixture pins, deterministic 83-fixture regeneration,
  source parity, privacy, preserved historical attempt4 logs, and explicit
  unsupported-ISA/dynamic-return (C3/CFG) static limits; static-only, not a
  gated rerun, compiler/Blood/QEMU run, independent review of gated evidence,
  or release claim, and its deferred gated runner and open decoder scope limits
  remain under `RC-BOOT-DECODER-01`.
  The additive opt-in
  [`toolchain/contract-provider-candidate/`](../toolchain/contract-provider-candidate/README.md)
  package (uncompiled; not applied; active compiler patch, production
  provisioner, and warm compiler/std-store pins unchanged) provides a portable
  three-file delta for the freestanding standalone `__blood_blame` provider,
  deterministic owner generator/verifier, manifest, privacy/no-duplication
  checks, and 56 tamper/provenance/refusal/privacy regressions (including synthetic/symlink HOME alias controls and preserved real-path/account-name refusals); acceptance is
  explicitly blocked with null measured hashes and `gated_validation=not_run`,
  and synthetic receipt mechanics stay confined to disposable copies. Owner
  activation, cold measurement, gated contract/journal/compiler validation,
  independent review, and any build/QEMU/boot/runtime/release claim remain
  open under `RC-TOOLCHAIN-CONTRACT-01`. Its standalone static verification
  package
  [`verification/toolchain/contract-provider-candidate/`](../verification/toolchain/contract-provider-candidate/README.md)
  records a fail-closed acceptance harness, owning fixture generator/checker,
  22/22 synthetic failure tests, 22/22 independent controls, deterministic
  fixture identity, clean-snapshot portability, privacy checks, and real
  current-candidate refusal (rc=1, null measured hashes,
  `gated_validation=not_run`, no scratch/PASS token). This is static
  Python/unittest and synthetic fixture/result work only; the candidate remains
  uncompiled, inactive, and blocked with no compiler activation, cold build,
  QEMU, runtime, or release claim.
  The additive opt-in [`boot/task-guest-v1/`](../boot/task-guest-v1/README.md)
  overlay (not auto-applied; preserved v3/v2/legacy pins/artifacts unchanged)
  records lightweight host-static scheduler/IPC staging/parity/tamper checks,
  exact six-file parity with the published guest-decoder strict sources, and
  reconciled frozen self-run team-task-runtime QEMU evidence: exit:179 x3 guest
  status 89 bucket 12800 B bounds 12289..12800 B, guard exit:135, empty stderr,
  strict runtime emitter `765879c1…` distinct from recorded-only relaxed
  `b8b3663b…`; the 50-event/78-assertion oracle is host-static model output,
  not a QEMU event trace, and conservative static stack remains `UNKNOWN`
  (`full_stack_safety_pass=false`). Fresh gated rerun, independent review,
  boot/kernel integration and remaining decoder/stack limits stay open under
  `RC-BOOT-TASK-01` without booted-OS, enforcement, security, stack-safety,
  hardware, or release claim. Its independent lightweight static/public-package
  recheck
  ([`verification/boot/task-guest-v1/HANDOFF.md`](../verification/boot/task-guest-v1/HANDOFF.md))
  verifies the public lane, provenance/privacy/reproducibility, explicit
  unreserved 16 KiB scratch window and reservation gap, static stack `UNKNOWN`,
  and host-static oracle/QEMU-observable limits; it is static-only, not a fresh
  gated rerun, independent review of frozen runtime evidence, or release claim,
  and private rerun scratch dependencies remain labeled non-public.
  The additive opt-in [`boot/vm-guest-v1/`](../boot/vm-guest-v1/README.md)
  pure mapping-plan overlay (not auto-applied; preserved v3/v2/legacy
  pins/artifacts unchanged; no `vm-guest-v1` artifact namespace/pin published)
  carries independent warm-toolchain gated rerun evidence
  ([`verification/boot/vm-guest-v1/REPORT.md`](../verification/boot/vm-guest-v1/REPORT.md)):
  fresh isolated acceptance (clean byte-identical 11-entry staging, provenance
  20 files, fixtures/model/oracle 6/7/6, mutation 7+2+3 rejections, negative
  evidence 9/8, `blood check`, genuine host VM tests 6/0, guest/emitter builds,
  W^X static check, zero decoded/raw syscalls, QEMU 10.2.1 exit:201 x3) plus a
  second serial gated direct-QEMU/exec-trace verification (7705 guest IPs
  covering 19 entry points and all 9 helpers) and provenance/stage/input
  binding. Historical stack-bound caveat remains explicit in that report and
  is reconciled by its dated 2026-12-27 correction: preserved rerun logs and
  `verify_rerun.py` keep the original 12048 B subset frame-sum estimate and
  4336 B slack unchanged, usable pre-entry capacity is 16360 B, and the
  non-public read-only reconciliation reports 15392 B static reachable-call-path
  and 15304 B trace-observed bounds (no dynamic maximum or static stack-safety
  claim), records the non-public debug `#PF` as `e=0002` P=0 W/R=1
  not-present write with unretained/unbound debug-payload caveat, and publishes
  7 portable regressions at `verification/boot/vm-guest-v1/tests/`. Independent
  source/integration review, boot/kernel integration, overlay publication
  metadata, and artifact namespace/pin remain open under `RC-BOOT-VM-01`;
  mapping-plan-model warm emulator evidence only, not loader/enforcement/
  hardware/cold/booted-OS/security/performance/release evidence.
  The tracked additive opt-in
  [`boot/vfs-guest-v1/`](../boot/vfs-guest-v1/README.md) in-place VFS guest
  overlay (published `0494820`, tested snapshot `90de2ea4…`) carries attempt-4
  own self-run gated PASS (`check_evidence=PASS`, QEMU 10.2.1 four runs raw
  `exit:161` -> guest status 80, strict emitter raw-`0f05` scan, W^X,
  disassembly and inspection PASS) plus integrated byte-identical independent
  rerun evidence (32 runtime files, sanitized provenance) under
  `evidence/attempt4/`; preserved attempt-20 prior evidence is not transferred,
  publication-profile docs/PROVENANCE historical fields are explicitly
  superseded by the top note and attempt-4 evidence, and 39 lightweight tests
  pass. Own self-run emulator/model evidence only: independent review,
  kernel/allocator metadata-tail/workspace reservation, future strict-emitter
  raw-`0f05`/R3 trap-alias decisions, cold/hardware/security/performance
  limits remain open under `RC-BOOT-VFS-01`; no booted-OS, kernel VFS
  enforcement, persistence, DAC, security, performance, hardware, or release
  claim and no artifact namespace/pin is published.
  The published source-only stack-analysis 1.3.4 lane
  [`verification/boot/stack-analysis/`](../verification/boot/stack-analysis/README.md)
  (commit `96a4191`) provides host-static/offline stack analysis over pinned
  public payloads with pinned layout/artifact inputs, deterministic owner
  fixture generator/manifest, verifier, and regression tests. Its exact
  evidence/UNKNOWN/gap expectations, scratch-only fixture binary exclusion, and
  reused independent full-suite/synthetic results are linked under
  `RC-BOOT-STACK-01` without copying counts; binary fixture shipping
  eligibility, residual unmodeled x86 transfers, red-zone across calls,
  callee-saved ABI assumptions, independent publication/adoption review, and
  boot-lane integration remain open with no compiler/build, QEMU, heavy rerun,
  booted-OS, kernel enforcement, security, performance, hardware, or release
  claim. `verification/boot/stack-analysis/` adds no orchestration suite and
  remains outside configured preserve paths, so orchestration profiles do not
  include it and need no refresh.
  Temporary Blood
  seed/host toolchain remains tracked in
  [`temporary-dependencies.json`](temporary-dependencies.json).
- [`evaluation/`](../evaluation/README.md) is a validated host-process
  framework with a bounded QEMU boot-fixture adapter, preserved historical
  legacy-v1 artifact-only smoke mode, and frozen distinct fail-closed warm
  archived-v2 and tracked-v3 evaluation checks. Historical warm
  `current_source_v2_pass` evidence
  ([`blood-current-source-v2-check`](../evaluation/results/blood-current-source-v2-check/evidence.json))
  is preserved separately. New frozen
  [`blood-current-source-v2-archived-check`](../evaluation/results/blood-current-source-v2-archived-check/evidence.json)
  records `current_source_v2_pass` (53/53; restored pinned v2 archive only, one-line
  isolated-scratch checkout-cache compatibility shim preserving archived bytes/pin,
  rebuilt v2 pins, exact QEMU outcomes). Frozen
  [`blood-current-source-v3-check`](../evaluation/results/blood-current-source-v3-check/evidence.json)
  records `current_source_v3_pass` (88/88 tracked-v3 controls, signal-safe
  38 sandboxed QEMU outcomes incl. 30 fixed synthetic probes, offline early-map
  cases, rebuilt v3 pins, no v2/legacy substitution). Both are warm-toolchain
  integration checks only; ongoing cold work is excluded and no booted
  BloodOS/T3OS/Ubuntu OS-image or hardware claim exists.
  Frozen `evaluation/results/` is publication-sanitized and hash-pinned under
  [`PUBLICATION_SANITIZATION.md`](../evaluation/results/PUBLICATION_SANITIZATION.md)
  and `FROZEN_MANIFEST.json`. `verification/` evidence was likewise host-path
  sanitized under
  [`PRIVACY-REDACTIONS.md`](../verification/PRIVACY-REDACTIONS.md); the
  verification owner completed the compatibility/introspection consumer edits
  and pinned transition manifests, which the coordination profiles cover as
  final trees, without claiming verification suites were newly rerun here.
- [`compatibility/`](../compatibility/selection.json) currently contains initial
  package selection and static parser/fetch scripts; it does not yet prove any
  Ubuntu package/ABI/runtime compatibility.
- Architecture selection is pending a separate lane; proposed repositories in
  [`repositories.json`](repositories.json) are placeholders and must not be cited
  as existing code.

## Bound build/test orchestration

```sh
# List configured suites/bounds/prerequisites (lightweight/read-only)
python3 -B coordination/scripts/orchestrate.py list --json

# Stable component/validation subset in isolated private scratch copies/caches.
# Run heavy suites through the single heavy-job gate (one scope; never nest).
python3 -B coordination/scripts/heavy_job.py run -- \
  python3 -B coordination/scripts/orchestrate.py run \
    --scratch-root .bloodos/work/coordination-orch \
    --out coordination/evidence/orchestration/stable-subset.json \
    --log coordination/evidence/orchestration/stable-subset.log

# Opt-in self-gating suites (boot-milestone-current / evaluation-v2-current-source)
# already enter the gate/verified scope; invoke those directly, never inside an
# outer heavy_job.py run scope.

# Fault-injected status/isolation/timeout/boot-mismatch self-test
python3 -B coordination/scripts/orchestrate.py self-test \
  --out coordination/evidence/orchestration/fault-injection.json \
  --log coordination/evidence/orchestration/fault-injection.log

# Fail-closed pinned boot artifact verification (lightweight/read-only)
python3 -B coordination/scripts/orchestrate.py verify-boot --json
```

[`orchestration.json`](orchestration.json) is the versioned suite/prerequisite/
bounds config (current `config_version=3`, `orchestrator_version=1.2.0`). Every
suite runs on checkout-relative private copies under `.bloodos/work` with
isolated cache/db/pkgcache/tmp/HOME, propagated `BLOODOS_WORKSPACE_ROOT`
(isolated copy root with fresh `.bloodos` subdirs) and `BLOODOS_TOOLCHAIN`,
realpath containment with symlink-escape/recursive-private-copy rejection, a
single cumulative run/suite deadline, live bounded output
capture, bounded diagnostic excerpts, source/input hash checks, and verified
scratch cleanup. The shared default toolchain is
`.bloodos/toolchains/bloodos-toolchain`; test scratch is `.bloodos/tmp`.
Preexisting scratch roots are preserved unchanged (never chmodded/deleted).
Statuses distinguish `pass`, `failure`, `blocked` (required prerequisite
missing), and `skipped` (optional prerequisite missing). History is precise:
`boot-artifacts` verifies exact pinned artifacts and role separation: preserved
v2 top-level files/pin (`boot-image.elf` 809ddf3f..., `kernel-payload.elf`
fa6144fd..., `SHA256SUMS`/`boot/expected-sha256sums` 101e3b3b...), current local
v3 candidate under `boot/out/v3/`/`boot/expected-sha256sums.v3` (bd5be4d7...,
67550f54..., manifest/pin 321f39c9...), and historical v1 `legacy-v1` archive
(7d0b9297..., 56c97a2e..., manifest 256035da...). Cross-role manifest/artifact/
expected-pin collisions and substitutions fail closed, as do missing/symlink/
extra/unlisted entries recursively. Opt-in `boot-milestone-current` runs the
current v3 self-gated boot check plus required mirror/gate copies; independent
v3 review is recorded separately at verification/boot/v3/REPORT.md (warm scope).
Opt-in `evaluation-v2-current-source` runs the archived-v2 check with isolated
shim; opt-in `evaluation-v3-current-source` uses the distinct
`--v3-current-source-check` interface/output path and warm-only scope. Opt-in
`serial-model`, `scheduler-model`, `vfs-model`, `verification-ipc`,
`verification-journal`, `verification-vm`, `verification-scheduler`, and
`verification-vfs` suites preserve their scoped inputs and are not
default-enabled; published `verification/serial` model evidence at `8ab3163` is
outside orchestration preserve profiles and cold work is excluded. The
standalone `boot/serial-guest-v1/` overlay adds no orchestration suite, and its
independent static recheck under `verification/boot/serial-guest-v1/` is
likewise outside orchestration/profile coverage. The additive
`toolchain/guest-decoder-v1/` static overlay also adds no orchestration suite;
its deferred `gated_repro.sh` runner remains outside orchestration and heavy
execution stays deferred, and its independent static recheck under
`verification/toolchain/guest-decoder-v1/` likewise adds no suite and remains
outside profile coverage. The additive `boot/task-guest-v1/` lightweight
scheduler/IPC overlay adds no orchestration suite; it is covered only via the
existing `boot` preserve-path hash with no heavy run, its independent static
recheck under `verification/boot/task-guest-v1/` likewise adds no suite and
remains outside profile coverage, and its fresh gated rerun remains outside this
publication under `RC-BOOT-TASK-01`. The additive `boot/vm-guest-v1/`
mapping-plan overlay adds no orchestration suite; it is covered only via the
existing `boot` preserve-path hash with no added heavy run, its independent
warm gated rerun under `verification/boot/vm-guest-v1/` adds no suite and
remains outside profile coverage, and its dated stack-bound reconciliation plus
portable regressions are published while integration, independent review, and
publication metadata remain open under `RC-BOOT-VM-01`.
Structured introspection F1-F3/R1-R4
implementation and scope rechecks are independently verified closed at host
policy-model scope under `RC-COMP-INTRO-01`, while historical probes/reports
remain preserved and superseded expectations are not claimed green. Evidence,
public/hydrated profiles, opt-in residuals, and temporary host tooling removal
are documented in
[`evidence/orchestration/README.md`](evidence/orchestration/README.md) and
[`temporary-dependencies.json`](temporary-dependencies.json) (`TD-11`).
Public/hydrated profiles are generated by
[`scripts/generate_profiles.py`](scripts/generate_profiles.py) for the live
hydrated checkout and clean public candidate excluding ignored `.bloodos` and
debs; final profiles now cover all configured preserve paths for the frozen
evaluation and published lanes, while keeping published `verification/serial`
and cold work outside profile coverage. Staged Git parity remains with the Git owner; do not hand-edit
generated evidence or frozen historical results. The standalone journal/recovery guest experiment at
`boot/journal-guest-v1/` is published explicitly as a blocked RAM experiment
(volatile guest RAM only, not disk) with lightweight static/oracle/staging/layout
evidence only: its two bounded 104-byte slots live in the fixed non-stack v3
scratch window with no disk/block/fsync/persistence/durability/data-recovery
claim, and guest runtime is pending and blocked before emit/W^X/QEMU by the
pinned standalone freestanding x64 toolchain missing provider symbol
`__blood_blame` for dev `Requires/Ensures` reached from `components/recovery`
`frame_checksum` (`guest_runtime_verified=false`). Sanitized failure evidence
(`evidence/failed-attempt.txt`, honest provenance, canonical 21-key input
hashes, explicit absent later-step logs, no invented runtime evidence) is
published; no QEMU success, no recovery, no runtime, no booted-OS, no hardware,
no security, no performance, and no release claim is made. Guest build/emit, W^X, QEMU exit 181,
runtime checker, and compiled stack headroom remain deferred/pending. Exact
post-attempt source provenance (main `ff298415...`), the failed final scratch
build attempt status, and lane-local isolation negative tests (workspace
containment, missing `PROJECT.md`, stale hash, failed build status
propagation, warm-cache/missing-input fail-closed with no parent writes,
parent path/provision-stderr sanitization) are preserved. The gated runner
verifies pinned inputs and the warm freestanding cache read-only before
staging and refuses cold parent-toolchain provisioning. Its `journal-guest-v1`
orchestration suite is opt-in and heavy-gated with exact closure (including
`PROJECT.md`), isolated scratch containment, warm-cache-only refusal, and
explicit nested-gate refusal, and was not run in this lightweight pass.
Profiles were regenerated by `generate_profiles.py` from a clean isolated
public snapshot at published head `2a77870` (`Separate current gate pin from
archived map-guest evidence`) plus pinned hydrated debs (real hydrated matrix;
deb-free public candidate), containing the published decoder/vm/task/serial/
journal lanes, the contract-provider-candidate package, the bounded-storage
package under `verification/sessions/`, the published
`verification/scheduler/clock-samples/` package under the existing
`verification/scheduler` preserve path, and the map-guest gate-pin separation
under `boot/map-guest-v1` (no preserve-path widening), excluding unrelated
concurrent untracked overlays (including the then-untracked stack-analysis
lane), generated `__pycache__/`, and runner logs. The refresh changes only the
`boot` and `boot/map-guest-v1` content hashes, combined input hashes, and
published head/subject; `verification/scheduler`/clock-samples, all other
per-path inputs, and all mode hashes remain unchanged.
Later-published `verification/boot/stack-analysis/` and `components/fdtable/`
are outside all configured preserve paths, so they are absent from both
profiles and require no profile regeneration. The additive early-map overlay at
`boot/map-guest-v1/` carries archived sanitized own-check gated warm
QEMU/emulator evidence plus independent static/runtime artifact review (one
offline-only case, no `boot/out/map-guest-v1/` namespace or pin file). Its
dated 2026-12-27 gate-pin separation records the current
`coordination/scripts/heavy_job.py` SHA-256
`239ddf593ab035801ef5a55b38eaa0dc67d8bd9315127b19cadaee1565f78ecc`
separately from the archived tested hash
`12e3e17f7ede0911fa9383b73b9646cc19874f1a7bf116f1f19fc42e0cc97f9a`
preserved unchanged in `evidence/runtime/input-sha256.txt` and results; no QEMU
or runtime rerun is claimed for this pin correction. Its `map-guest-v1`
orchestration suite is explicit opt-in
(`default_enabled: false`), copies exact minimal inputs including
`PROJECT.md` (never broad `boot`/`toolchain` or other guest overlays), reuses
the read-only warm freestanding cache with nested-gate refusal, and was not run
in this lightweight pass; safe profile refresh is documented with the suite.
The published
IPC/journal/VM, scheduler/VFS, serial, and bounded byte pipe component lanes
have opt-in configuration where applicable and host-model/warm-evidence only;
the `pipe-model` suite copies and preserves the exact `PROJECT.md`,
`components/ipc/ipc.blood`, and `components/pipe` closure (overlapping
preserve paths across suites are supported), and future heavy checks must route
through the mandatory gate (none were run for this update).

## Publication instructions

1. Re-run `python3 -B coordination/scripts/generate_profiles.py --check`,
   `python3 -B coordination/scripts/generate_profiles.py --validate-public-snapshot --git-tree <published_head>`,
   `python3 -B coordination/scripts/validate.py`, and the lightweight
   coordination test suite before staging; no heavy/live evaluation or serial
   verification is part of this frozen publication. Snapshot validation is
   read-only and distinct from live profile freshness checks.
2. Stage `coordination/` plus the root router docs (`README.md`, `AGENTS.md`)
   and the referenced frozen evidence (boot v2/v3 pins+review, serial component
   lane, standalone `boot/serial-guest-v1/` overlay, independent
   `verification/boot/serial-guest-v1/` static recheck, additive
   `toolchain/guest-decoder-v1/` static overlay, independent
   `verification/toolchain/guest-decoder-v1/` static recheck, additive portable
   `boot/task-guest-v1/` task overlay, independent
   `verification/boot/task-guest-v1/` static recheck, additive mapping-plan
   `boot/vm-guest-v1/` overlay, independent warm gated rerun
   `verification/boot/vm-guest-v1/`, tracked opt-in in-place VFS guest overlay
   `boot/vfs-guest-v1/` with attempt-4 own self-run/integrated independent
   rerun evidence (independent review pending; no artifact namespace/pin),
   published source-only `verification/boot/stack-analysis/` lane with
   pinned layout/artifacts, owner fixture generator/manifest, verifier/tests,
   and reused full-suite/synthetic evidence (no shipped fixture binaries;
   independent review/adoption pending), detached blocked RAM experiment
   `boot/journal-guest-v1/` plus its sanitized `evidence/failed-attempt.txt`
   and static/self-check evidence, additive opt-in early-map overlay
   `boot/map-guest-v1/` (archived gated own-check evidence with dated gate-pin
   separation; no artifact namespace yet), additive
   `toolchain/contract-provider-candidate/`
   static candidate package and evidence, standalone static
   `verification/toolchain/contract-provider-candidate/` verification package
   and evidence, opt-in bounded-storage session package with static/model,
   mocked-command, and attempt-3 warm host-process PASS versioned evidence
   (immutable attempt-1/attempt-2 FAIL archives; live `evidence/gated/` absent),
   published `components/pipe`, `components/fdtable`,
   `verification/ipc/waitset-timed/`,
   `verification/vfs/init-archive/`, and
   `verification/scheduler/clock-samples/` packages with their documented
   pending-review/carried-evidence boundaries, frozen evaluation
   results/V2+V3 handoffs/schema, and manifests). Do not stage `.bloodos/`,
   unrelated concurrent untracked overlays (including concurrent guest
   overlays and generated `__pycache__/`), ongoing cold-provisioning work, or
   superseded failed evaluation attempt directories; published
   `verification/serial`, `verification/boot/stack-analysis/`, and
   `components/fdtable/` remain outside the orchestration preserve/profile set.
3. Preserve historical frozen `evaluation/results/` and version archives
   byte-for-byte; do not rewrite files to force new provenance. If the Git owner
   requires `published_git_head` to equal the publication commit, regenerate
   profiles in a separate follow-up metadata commit after review.

## Maintenance rules

1. One central writer edits `coordination/` at a time and runs the validator and
   tests after changes.
2. Evidence entries use repository-relative paths plus one of: `heading` for
   Markdown headings, `json_pointer` (optionally with `json_contains`), `contains`
   for text substrings, or path-only for binaries/logs.
3. Test entries use `state: "present"` for existing test symbols/strings and
   `state: "required"` for tests that must be added. If a required test later
   appears, update its state in the register; the validator flags stale entries.
4. When an evidence lane changes, update the affected register/status/graph and
   rerun validation. Do not delete evidence references without replacing them
   with the new authoritative artifact.
5. If a root cause closes, change its status and closure evidence rather than
   deleting the history; add the closure test reference and update release gates
   and the dependency graph.
6. Never copy generated inventory totals or other measured metrics into this
   directory. Link to the artifact and selector so counts cannot go stale here.
