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
cannot release exclusion while the child/scope lives. During jobs it continuously
monitors the original caller scope, `user@<uid>.service`, user slice, and owned
job cgroup `memory.pressure`, plus host `/proc/pressure/memory`, `MemAvailable`,
swap, growth, and cgroup headroom. Admission refuses unsafe initial pressure or
missing PSI/cgroup/host observability; conservative PSI limits (well below
systemd-oomd 50%/20s) include fast stall deltas. Stop uses the pinned owned
cgroup directory fd and validated pidfds (never name-only kill, `killpg`, or
session targeting), refuses changed/reused identity, and emits bounded stderr
diagnostics (`EXIT_MONITOR_STOPPED=79`). Heavy child `HOME`/`TMPDIR`/`TMP`/
`TEMP`/`XDG_CACHE_HOME` defaults are pinned to checkout
`.bloodos/{work,tmp,cache}/heavy-job` while preserving the caller's
`XDG_RUNTIME_DIR`/DBus systemd connection variables. Independent lightweight
PSI/pidfd/abstract-lock verification is recorded in
[`verification/orchestration/HEAVY-JOB-PSI-PIDFD-CHECK.md`](../verification/orchestration/HEAVY-JOB-PSI-PIDFD-CHECK.md).
See root [`AGENTS.md`](../AGENTS.md) for thresholds, invocation, and
deferred-validation guidance; monitoring only reads host/cgroup state, and no
host configuration or session state is changed.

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

```sh
python3 -B coordination/scripts/validate.py
python3 -B -m unittest discover -s coordination/tests -v
```

The validator is stdlib-only, offline, and read-only. It checks:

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
  conformance, or independent verification report yet),
  [`components/ipc/`](../components/ipc/README.md) is a pure Blood no-heap
  capability-mediated endpoint/message-queue mechanism policy model (host VM
  tests and standalone direct-x64 demo only; no kernel/syscall/wire ABI,
  scheduler, real concurrency, enforcement, or independent verification yet),
  [`components/journal/`](../components/journal/README.md) is a pure Blood
  sequence-ownership policy layer over actual `components/recovery` frames
  staged unchanged by its harness (host byte-model/torn-write tests only; no
  durable storage/filesystem/fsync/power-cut/real concurrency/guest or
  independent verification yet), and
  [`components/vm/`](../components/vm/README.md) is a pure Blood no-heap user
  mapping-plan model consuming real `components/elf` validator/placement
  fixtures and `components/memory` allocator interfaces without mirrored sources
  (static audit, host VM tests, and standalone direct-x64 demo only; no page
  tables, actual mapping, payload execution, isolation, loader/booted-guest, or
  independent verification yet). The IPC, journal, and VM components published
  at `e66dbc2` are indexed with their implementation scope, lane evidence,
  dependencies, open integration gaps, and independent-testing needs in
  [`status.json`](status.json) `component_models`,
  [`repositories.json`](repositories.json), [`dependency-graph.json`](dependency-graph.json),
  and `RC-COMP-IPC-01` / `RC-COMP-JOURNAL-01` / `RC-COMP-VM-01`.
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
  open under `RC-COMP-SESS-01`. Independent recovery verification
  [`verification/recovery/REPORT.md`](../verification/recovery/REPORT.md),
  [`RECHECK.md`](../verification/recovery/RECHECK.md), and
  [`D2-RECHECK.md`](../verification/recovery/D2-RECHECK.md) confirm
  `RC-COMP-REC-02` (D1 equal-sequence replay ambiguity) and
  `RC-COMP-REC-03` (D2 explicit recovery marker gating) closed at verified
  deterministic model scope with historical reports/probes preserved.
  `D2-RECHECK.md` recorded journal sequence ownership /
  superseded-transaction ordering unmodeled at that historical point; the
  separate `components/journal/` model now addresses that ownership layer over
  actual recovery frames at host byte-model scope with independent verification
  pending (`RC-COMP-JOURNAL-01`), while durability/guest/G4 gaps remain under
  `RC-COMP-REC-01`. Independent memory verification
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
  validation/placement, introspection, IPC, journal, and VM mapping plan); they
  are not booted/integrated OS enforcement, durability, mapping, or independent
  verification evidence.
- [`boot/`](../boot/test.sh) and [`toolchain/boot_emit/`](../toolchain/boot_emit/main.blood)
  contain the completed **v2 freestanding** boot milestone with separately
  preserved historical-v1 artifacts and reports. Independent static review
  ([`V2-STATIC-REVIEW.md`](../verification/boot/V2-STATIC-REVIEW.md)), the
  static-hardening pass, and the independent warm heavy rerun
  ([`V2-HEAVY-RERUN.md`](../verification/boot/V2-HEAVY-RERUN.md)) verify the
  documented static scope, `boot/test.sh` 53/53 under a verified heavy-job
  scope, rebuilt v2 artifact pins, QEMU controls, and GDB handoff/bitmap/trap
  checks. Cold provisioning/build reproducibility and remaining hardening/
  runtime limits in [`boot/V2-RUNTIME-FOLLOWUP.md`](../boot/V2-RUNTIME-FOLLOWUP.md)
  stay open under `RC-BOOT-V2-01`; historical findings `RC-BOOT-01` through
  `RC-BOOT-04` remain tracked for `boot-next-iteration`. This is not a general
  kernel/userland desktop, hardware, or serial-readiness claim, and it relies on
  the temporary Blood seed/host toolchain tracked in
  [`temporary-dependencies.json`](temporary-dependencies.json).
- [`evaluation/`](../evaluation/README.md) is a validated host-process
  framework with a bounded QEMU boot-fixture adapter, preserved historical
  legacy-v1 artifact-only smoke mode, and an explicit fail-closed warm v2
  current-source evaluation. The recorded `current_source_v2_pass`
  ([`evidence.json`](../evaluation/results/blood-current-source-v2-check/evidence.json))
  verifies warm toolchain/source closure, 53/53 boot checks, exact QEMU outcomes,
  and rebuilt v2 pins under a verified heavy gate; cold provisioning remains
  pending and no booted BloodOS/T3OS/Ubuntu OS-image comparison exists yet.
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
`boot-artifacts` verifies exact pinned artifacts separately: top-level v2 pins
(`boot-image.elf` 809ddf3f..., `kernel-payload.elf` fa6144fd..., `SHA256SUMS`
101e3b3b...) and the historical v1 `legacy-v1` archive (7d0b9297..., 56c97a2e...,
manifest 256035da...), rejecting substitution either way and extra/unlisted
entries recursively. Opt-in `boot-milestone-current` copies the v2
boot/toolchain source rebuild plus the self-gating `heavy_job.py` and required
`components/memory` mirror; static-hardening, independent warm heavy rerun, and
remaining cold/hardening limits are tracked under `RC-BOOT-V2-01` and do not
turn lane evidence into an OS claim. Opt-in
`evaluation-v2-current-source` copies `evaluation`, `boot`, `toolchain`,
`components/memory`, and `heavy_job.py`, then runs the fail-closed warm
current-source evaluation under the verified heavy gate without nested scopes;
cold provisioning remains out of scope. Structured introspection F1-F3/R1-R4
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
debs, and hash the current sanitized `evaluation/` and final `verification/`
preserved trees, including the compatibility/introspection privacy checkers and
updated transition manifests; verification suites are still not claimed newly
rerun here. Staged Git parity remains with the Git owner, and evaluation-lane
follow-up changes are noted for a final minor profile refresh once settled.
Out-of-lane architecture consumer pins remain their owner's responsibility.
No orchestration suite or mutable profile entry is added yet for the published
`e66dbc2` IPC/journal/VM model lanes; their lane evidence remains model scope and
any future heavy check must route through the mandatory gate.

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
