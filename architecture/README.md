# BloodOS architecture proposal (provisional)

**Status:** provisional architecture synthesis for experiments and review. It is **not** a
selected final architecture, a compatibility promise, or a claim that BloodOS is Ubuntu-equivalent.
**Scope owned by this workstream:** `architecture/` only. No commits, system changes, or delegation
were performed. This proposal resumes no earlier `architecture/` work because none existed at the
time of writing; it synthesizes the existing `research/`, `inventory/`, `verification/`, `evaluation/`,
`boot/`, `toolchain/`, `compatibility/`, and `components/` artifacts as interpreted through the
independent verification reports and rechecks; current dispositions for mutable defects/root causes
are maintained in [coordination/status.json](../coordination/status.json) and
[coordination/root-causes.json](../coordination/root-causes.json), and historical reports remain
preserved. The central `coordination/` index remains owned by its lane and authoritative for release
status; this proposal does not edit it or pass any of its release gates.

**Python retirement note (2026-12-27):** `architecture/check_references.py` was removed from the
tracked tree (copy archived under `.bloodos/work/python-retired/trust-research/`). Historical
checker results, hashes, JSON metadata, and evidence reports/logs are preserved unchanged. No
active command in this lane invokes Python; fresh link/hash/invariant checking is reduced and
currently unavailable from the repository until replaced by Blood or another non-Python
implementation.

**Decision posture:** the evidence does not justify choosing a final kernel, ABI, package format, or
performance target. It does justify a **provisional direction** and an ordered set of experiments
and gates that can falsify each part before commitments harden. Every decision below is reopenable
until its named gates pass. See [GATES.md](GATES.md), [EXPERIMENTS.md](EXPERIMENTS.md), and the
[ADRs](adr/README.md).

## Proposal in one page

1. **System shape — capability-mediated service OS with hardware isolation.** A small Blood
   privilege core supplies mechanisms (address spaces/domains, threads and scheduling, endpoint
   IPC, capability handles, event/interrupt delivery, resource accounting, DMA/IOMMU mediation).
   Drivers and OS services run as isolated user-space Blood components. Language safety is
   defense-in-depth, not the primary isolation assumption, because Blood's ownership checker,
   unsafe/FFI boundary, and crypto are not yet sufficient to carry that weight.
2. **Authority — no ambient root for humans or agents.** Every operation is mediated by
   attenuable, revocable capability handles. Humans and agents are both first-class principals;
   they use the same operations, state visibility, authority model, recovery paths, and generated
   schemas. Differences are presentation and policy templates, not a second-class or root-by-default
   execution model. Human UI and agent API share one backend.
3. **State — immutable generations plus versioned mutable state.** System artifacts are
   content-addressed immutable generations with normal and recovery boot slots. Boot selection is
   atomic; activation is readiness-gated and journaled. User/app/system state is partitioned and
   schema-versioned with migration receipts that check observed invariants. Recovery does not assume
   that rolling back the system rolled back `/home` or running sessions.
4. **Structured state is an OS primitive.** Every service exposes schema-versioned queries, watches,
   diagnostics, action manifests, and preview/apply/verify/undo results for **actual observed
   state**, not just declared configuration. Running sessions carry generation/schema identity so
   staleness is detectable by both humans and agents. Documentation/indexes are pinned to a
   generation.
5. **Compatibility — native first, POSIX source surface, optional confined Linux domain.**
   Native Blood contracts are primary; a Blood-implemented POSIX/source personality covers shell,
   filesystem, utility, and service conventions needed for Ubuntu-equivalent source workloads. An
   optional Linux binary compatibility domain may be added only behind explicit portal/capability
   boundaries, with no root or hardware authority over the Blood core, clearly labelled non-Blood.
   No Linux kernel or distro runtime is part of the base OS or its trust claim.
6. **Boot and platform — a Blood path, with the current v3 QEMU candidate only a seed.** Current
   tracked source/artifacts are a local v3 candidate (`boot/out/v3/`, `boot/expected-sha256sums.v3`;
   W^X page permissions, TSS/IST safe-fault handlers, handoff v2). Initial isolated self-run
   acceptance (87/0 `boot/test.sh` plus 53/0 checks) was own checks only; independent
   [verification/boot/v3/REPORT.md](../verification/boot/v3/REPORT.md) now records **95/0 static**
   and **gated warm runtime verification** (`boot/test.sh` **88 PASS/0 FAIL**, independent
   `runtime_check.py` **81/81**, QEMU/GDB handler/IST/stack/W^X/fault checks) using the warm toolchain,
   with no cold provisioning. Offline early-map fixtures remain **15/15 offline reference only**,
   not a booted-guest early-map rejection harness. Cold provisioning, guest early-map harness,
   kernel/init/user-mode/scheduler/hardware boot remain absent. Preserved v2 archival
   artifacts/pins stay at `boot/out/`, `boot/expected-sha256sums`, and
   `boot/evidence/v2-source/SHA256SUMS` for evaluation/reproduction; historical v1 remains
   separate. Neither probe is the production boot architecture. Production bring-up targets a
   Blood UEFI path, OVMF tests, then reference hardware. Firmware, microcode, and the initial
   compiler seed are declared external boundaries, measured and audited rather than ignored.
7. **All-Blood boundary — base components are Blood, foreign code is explicit.** Base kernel,
   services, drivers, libraries, apps, and toolchain must be Blood. Temporary compiler tooling
   (seed compiler, LLVM/Clang on the host) is a bootstrap/tooling dependency to eliminate from the
   guest and production path. Any foreign compatibility or driver component is isolated, declared,
   and excluded from base equivalence and trust claims until a separate exception is accepted.
8. **Evidence before claims.** No performance, Ubuntu-equivalence, all-Blood, hardware, or agent
   superiority claim is made from current artifacts. Current evidence is: preserved v2 archival
   freestanding QEMU probes (independent static review + warm rerun 53/53; cold provisioning
   pending) and a current local v3 candidate at `boot/out/v3/` with initial own checks (87/0+53/0),
   independent static review **95/0** and independent gated warm runtime review **88/0 + 81/81**
   (warm toolchain; cold provisioning and guest early-map rejection harness pending; offline
   15/15 early-map model distinct); historical v1 preserved separately; a re-verified metadata-only Ubuntu
   inventory with a residual trust-anchor caveat; a static compatibility/service-provider slice
   with independent static rechecks and documented static-only residuals but no behavior/ABI/
   runtime evidence; host-process-only model verifications for memory allocator/storage/fixtures,
   recovery record/selection, sessions policy, introspection query/snapshot policy, plus recently
   verified host IPC, journal sequence-ownership, VM mapping-plan, scheduler, and VFS models
   (latest rechecks/verdicts and scope limits; current dispositions linked from coordination
   status/root causes); a host-process evaluation baseline with mock agents; and research
   evidence that no tested alternative is Ubuntu-equivalent. Guest integration, hardware,
   full recovery/durability, runtime compatibility, human, and real-model evidence are missing
   and gated.
9. **No frozen ABI.** The five shared interfaces in [INTERFACES.md](INTERFACES.md) are logical,
   versioned contracts with negotiated capabilities and explicit error behavior. Their wire format,
   syscall mechanism, and binary layout remain experimental until named experiments and gates pass;
   freezing any ABI requires a later, separate decision with compatibility evidence.
10. **Six-rule discipline.** Work is dependency-ordered; guards attach to root causes; decisions are
    re-checked for contradictions at each gate; existing evidence and artifacts are reused; time,
    process, and fault boundaries are replaceable (virtual clock, deterministic simulation, fault
    injection); and verification stops at the cheapest first failure. See [EXPERIMENTS.md](EXPERIMENTS.md).

## Evidence snapshot and what it actually establishes

| Area | Verified at this snapshot | Does **not** establish |
|---|---|---|
| Boot milestone: preserved v2 archive (`boot/out/` `809ddf3f…`/`fa6144fd…`, `boot/expected-sha256sums`, `boot/evidence/v2-source/SHA256SUMS` `bc5ec93e…`, `verification/boot/V2-STATIC-REVIEW.md`, `V2-HEAVY-RERUN.md`) vs current local v3 candidate (`boot/out/v3/` `bd5be4d7…`/`67550f54…`, `boot/expected-sha256sums.v3` `321f39c9…`, `boot/V3-INTEGRATION-HANDOFF.md`, `verification/boot/v3/REPORT.md`, `boot/evidence/v3-acceptance/SUMMARY.md`) | Histories stay separated: legacy v1 artifacts/evidence remain separate; v2 archival pins/source snapshot remain for evaluation and unchanged-path reproduction, with v2 warm rerun **53 PASS/0 FAIL** and bound W^X/NX claims. Current tracked source/artifacts are v3 candidate: supervisor-only pages, effective no-W+X W^X specification (GDT/TSS/table RW+NX, IDT R+NX, guards/holes absent), TSS/IST #UD/#GP/#NP/#PF/#DF handlers, and 30 fixed W^X/fault probe controls. Initial self-run own checks record 87/0 `boot/test.sh` + 53/0 checks. Independent [verification/boot/v3/REPORT.md](../verification/boot/v3/REPORT.md) records **static 95/0** plus **gated warm runtime**: **88/0 `boot/test.sh`** and **81/81 independent runtime checks**, GDB IST/CR2/error-code/stack checks, using warm toolchain only. Offline early-map fixtures (15/15) remain offline reference only, not a booted early-map guest harness. Cold provisioning, guest early-map rejection harness, kernel/init/user mode/privilege separation, hardware/UEFI boot remain absent. | A kernel, init, user mode/privilege separation, scheduler, drivers, filesystem, serial console, hardware/UEFI boot, cold source-provisioning reproducibility, booted early-map rejection harness, fully hardened bridge, or all-Blood production toolchain. |
| Memory allocator/storage prototype (`components/memory/`, historical `verification/memory/REPORT.md`, `RECHECK.md`, `RECHECK-UPDATE.md`, v2/v3 boot evidence) | Host Blood VM/native baseline, independent oracle/adversarial suites, and storage-contract rechecks pass at model scope; corrected `StorageOverflow`/`BadStorage` boundary; dedicated 2-page bitmap backing/full-backing reservation/validation-before-write verified; legacy-v1 and provisional v2 source-derived fixture oracles pass; preserved v2 static/warm rerun confirms byte-identical mirror, handoff magic/count 7, bitmap samples, probe success. Independent v3 static/warm review confirms handoff v2/reserved count 8, bitmap words 8/16/128 after probe, TSS/IST and guard/hole fault controls, effective no-W+X over 1 GiB; 15/15 early-map tests remain offline model only, not guest rejection harness. | Full kernel/booted-guest memory management, kernel/SMP/interrupt-safe allocator, physical mapping/alias enforcement, or security; cold provisioning remains pending, bitmap samples bracket probe calls, offline early-map model is not a booted-guest early-map rejection harness, and `BitmapStorage` is metadata-only: boot caller must validate writable mapping/aliasing, dynamic/partial reservation coverage remains flagged, empty-map/loader trust and unhandled guard faults remain boot-owner obligations. |
| Recovery/journal model prototypes (`components/recovery/`, `components/journal/`, historical `verification/recovery/REPORT.md`, later `RECHECK.md`, current `D2-RECHECK.md`, `verification/journal/README.md`) | Recovery report/recheck chain preserves historical progression and unchanged probe hashes; privacy-redacted recovery logs are public-hash pinned via the manifest with historical old-hash claims preserved; model-scope recheck covers frame/selection/rollback/torn-write/replay and explicit-recovery gating. Independent journal verification records **5/5** host Blood VM byte-model tests for exact sequence ownership over actual recovery frames, stale conflict, sequence exhaustion, rollback, bounded two-slot history eviction, and every-byte tear checks. | Full I3 contract: journal durable storage/device/filesystem/fsync/atomic-sector/real concurrency/guest boot/power-cut proof; migration receipts, checkpoints, schema data migration/invariant checks, service handoff, structured recovery reports, most I3 operations, journal cryptographic tamper evidence and unbounded identity-reuse protection are absent/unmodeled. FNV-1a is non-cryptographic; not G4/G3/G6 or guest evidence. |
| Sessions policy model prototype (`components/sessions/`, historical `verification/sessions/REPORT.md`, current `RECHECK.md`) | Historical report/evidence preserved; adapted model-scope recheck verifies fixed failed-start capability invalidation/deep descendants, stale display reuse, unrelated-grant preservation, typed overflow without mutation, and green/randomized model suites in host runs; current disposition is also tracked in coordination status/root causes. | OS enforcement or I2 conformance: model only (caller-supplied/forgeable IDs, display rights only, no authentication/filesystem/network/secrets/portals/untrusted labels/real threads/in-flight cancellation/durable audit log/persistence). Audit remains a structural invariant checker; residual non-enforcement limits remain; not G3/G6 or booted guest evidence. |
| Introspection model prototype (`components/introspection/`, historical `verification/introspection/REPORT.md`/`RECHECK.md`, current `VERDICT.md`) | Independent host policy-model verification confirms R1–R4 fixes and F1–F3 regressions preserved: unbound `Service.new` fails closed and strict isolation requires host-supplied explicit `Service.new_with_key` keys (reuse is a host trust obligation); uniform non-disclosing denials preserve own authority state; caller-scoped audit `id`/`sequence` projections avoid cross-caller gaps; `Depth.Summary` reports degraded diagnostic counts while Full retains details. Model covers scoped queries/snapshots/diagnostics/docs/evidence/pagination/audit over the real sessions model; historical evidence preserved. | OS enforcement, authentication, unforgeable handles, secret broker, durable/tamper-evident audit, booted guest, or full I5/I2/G3/G6 conformance. Missing actions (`list/preview/apply/verify`), watch/events, explain, schema/state registry/persistence, partial-scope providers, real concurrency, UI/guest transport, and real secret/consent handling; key/auth assumptions remain host-level. |
| Recently verified host-model components (`components/{ipc,journal,vm,scheduler,vfs}/`, `verification/ipc/README.md` **7/7**, `verification/journal/README.md` **5/5**, `verification/vm/REPORT.md` **46/46**, `verification/scheduler/README.md` **5/5**, `verification/vfs/README.md` **8/8**) | Independent gated host Blood VM suites cover bounded IPC endpoint/handle/message/wait/revocation/cancellation/teardown-fault policy; journal sequence ownership over actual recovery slots; VM mapping-plan preparation/allocation over real ELF/placement/memory contracts; bounded logical-clock scheduler fairness/starvation/credit/generation handling; in-memory VFS confinement/symlink/mount/trailing-slash/handle-staleness/denial-atomicity policy. Scope is host-process model evidence only with explicit observations/counterlimits recorded; open integration/enforcement gaps remain tracked in coordination. | Kernel/syscall/wire ABI, real concurrency/IPC preemption/serialization, kernel page-table installation/mapping/copy/TLB/execution, kernel VFS or host filesystem/DAC/device/network, durable block/journal/fsync/atomic-sector/power-cut, booted guest integration, security proof, or G3/G4/I2/I3/I5/G6 claims. |
| Ubuntu inventory (`inventory/`, historical `verification/inventory/REPORT.md`, current `RECHECK.md`) | Historical independent recheck recorded current structural invariants (zero self-loops, positive-only dependency edges/separate relation edges, snap channel/revision separation, unique field maps, active/inactive separation), archive/build locks, and historical-report preservation. Historical explicit offline verification was provided by now-retired `inventory/scripts/verify_external_trust.py` and preserved `inventory/trust/external-anchor.json` (regression tests retired), checking repo keyring/signatures against the host OS-provisioned `ubuntu-keyring`/dpkg metadata; current mutable disposition is linked from coordination status/root causes. Python scripts/tests were retired on 2026-12-27; preserved JSON/locks/outputs/evidence remain historical artifacts and fresh rebuild/recheck commands are unavailable in-repo. | Residual trust-anchor caveat remains tracked (`G-TRUST-01`/`RC-INV-08`): historical explicit offline verification relied on host dpkg/package provenance and trusted host `gpg`/`gpgv` (not a cryptographically signed offline root), removed-key check was limited to packaged removed keys, and the historical default fetch/build flow used repo-local keyring/lock with manifest/list side files unsigned/lock-only. Architectural gaps remain (no Contents index, source/build graph, licenses per closure, solver/install state, snap contents, other architectures, runtime behavior); metadata is not installed-state or Ubuntu equivalence. |
| Compatibility static slice (`compatibility/`, historical `verification/compatibility/REPORT.md`, `RECHECK.md`, `SERVICE-PROVIDERS.md`) | Historical independent recheck confirms metadata/docs findings closed at static-schema scope and preserves evidence: ELF PIE flags/classification, copy-relocation VERNEED versions/library, udev logical/physical counts, service/config records, summary labels, freeform copyright metadata all static-verified; service-provider slice (7 additional debs, 6 target paths/13 Exec refs + admin-created `/etc/rc.local`, site-local `/etc/modules`) was statically verified and reproducible with now-retired tooling; package code was never executed. Preserved `dist/` outputs/locks/evidence remain unchanged; no active rebuild/test command remains after Python retirement. | Finding 7/RC-COMPAT-07 behavioral criteria remain static specs/unexecuted; no Contents index/archive-wide absence proof, no solved provider closure (`libgjs.so.0` absent), wrapper shell-script/runtime behavior untested, no ABI/type-layout/behavior/VM/install-rootfs compatibility, no legal SPDX review; auth relied on inventory pipeline (also retired); residual trust caveat remains. |
| Evaluation (`evaluation/`) | Framework validation only: host-process workload baseline with a mock scripted harness, explicit non-OS/non-comparison labels and cleanup ledger; boot/VM/SSH targets are deferred adapter contracts. See the run report and `evaluation/config/targets.json`. (Owning lane retired its Python tooling; see its docs for reduced coverage.) | Any booted BloodOS/T3OS/Ubuntu run, boot timing/readiness, OS comparison, real-model/human task result, reboot/power-loss recovery, or architecture ranking. |
| T3OS and systems research (`research/t3os/`, `research/systems/`) | Mechanism-level evidence, many failure modes, and Ubuntu/T3OS over Ubuntu observations. T3OS published performance claims lack reproducible artifacts; historical independent checks cover mechanisms only, and their Python scripts were retired with logs preserved. | A BloodOS architecture, that T3OS-like ambient root is acceptable, or that any tested OS bundle is Ubuntu-equivalent. |

Independent verification reports are inputs owned by their own lanes; the architecture lane
historically used `architecture/check_references.py` to check their presence, preserved historical
claims, current artifact invariants, and stable links to coordination statuses without rerunning
their full test suites. That Python checker was retired on 2026-12-27 (copy archived under
`.bloodos/work/python-retired/trust-research/`); its recorded results remain in
[REFERENCES.md](REFERENCES.md), but no active in-repo command now repeats them. Exact paths, hashes,
and corrected claims are in [REFERENCES.md](REFERENCES.md). Before retirement, the checker strictly
pinned the public SHA-256 hashes from
[verification/VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json](../verification/VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json)
for the exact 200 privacy-redacted verification evidence files (including recovery, boot,
introspection, compatibility, memory, sessions, and inventory logs), accepted historical old-hash
claims only for those exact manifest entries, and rejected public-file size/hash tamper. Authorized
path-migration edits were validated separately through pinned lane-local
`privacy-redaction-transitions.json` manifests with exact old/new hashes and sizes cross-checked
against the global manifest for overlapping evidence paths. The compatibility manifest
(`74d92205…30dc5`) explicitly enumerated five scripts (`run.sh`, `tests/test_recheck.py`,
`scripts/verify.py`, `scripts/run-historical.sh`, `scripts/recheck.py`); the introspection manifest
(`97433541…1101b4`) explicitly enumerated three scripts (`test_recheck.sh`, `test_r2.sh`,
`test.sh`) plus exact docs `components/introspection/README.md` and `AGENTS.md`. No directory
prefix bypass was accepted; missing, reverted, unenumerated, or tampered transitions failed. The
checker separately verified preserved v2 archival artifacts and `boot/evidence/v2-source/SHA256SUMS`,
current v3 candidate `boot/expected-sha256sums.v3`/`boot/out/v3/`, W^X spec, independent v3 static
and warm report/evidence pins (`verification/boot/v3/evidence/{static-checks,gated-runtime}.log`),
offline early-map distinction, and recent host-model evidence.

Historical checker usage and public-clone behavior: the retired checker supported
`--mode auto|public-metadata-only|hydrated` and `--lightweight`. In a public clone without ignored
`.deb` payloads, `auto` entered explicit `public-metadata-only` mode, reported `BLOCKED` payload
byte/size/SHA-256 checks, and printed retrieval commands from [RETRIEVAL.md](../RETRIEVAL.md)
referring to the compatibility/service-provider scripts now also retired in this lane.
`--mode hydrated` strictly validated all pinned baseline + provider payloads and failed on missing
or mismatched files. `--lightweight` deferred full inventory graph/build-lock output scans and
corpus-wide selection resolution. A historical public metadata-only lightweight invocation
recorded exit 0; no active command is provided after Python retirement.

## Document map

- [PROPOSAL.md](PROPOSAL.md) — system decomposition, trust model, human/agent parity, state,
  compatibility, hardware, bootstrap, dependency map, risks, and what would change the proposal.
- [INTERFACES.md](INTERFACES.md) — minimal shared logical contracts for boot,
  authorization/session, recovery, Linux compatibility, and structured state; versioning rules and
  conformance tests.
- [GATES.md](GATES.md) — evidence ladder, explicit gates for missing guest evidence, activation
  criteria, stop rules, and what may be claimed at each stage.
- [EXPERIMENTS.md](EXPERIMENTS.md) — dependency-ordered implementation experiments with falsifiers,
  cheapest-first checks, and replaceable time/fault boundaries.
- [REFERENCES.md](REFERENCES.md) — verified local references, hashes/counts checked, reconciled
  contradictions, upstream pins, and reference-check procedure.
- [adr/README.md](adr/README.md) — ADR index and format; seven ADRs with alternatives, decisions,
  falsifiable tests, gates, and reopen triggers.

## Non-claims

- This is not a final architecture selection; the systems research explicitly deferred selection.
- Nothing here claims performance parity, superior security, verified memory safety, verified kernel
  correctness, atomic live activation, broad hardware support, Linux application compatibility,
  booted-guest execution, full I2/I3/I5 conformance, live OS enforcement of model policy, or a
  kernel/OS production boot architecture. Historical reports and later rechecks/verdicts are kept
  distinct from current dispositions in [REFERENCES.md](REFERENCES.md) and coordination status/root
  causes.
- Ubuntu-equivalence is treated as an acceptance surface to be demonstrated across install, boot,
  recovery, hardware, desktop/accessibility, multi-user security, apps/development, agent support,
  and operations — not inferred from package counts or a boot marker.
- The repository has no project license declaration, and the inventory's package metadata carries no
  license fields. Licensing/provenance is an open gate, not assumed.
