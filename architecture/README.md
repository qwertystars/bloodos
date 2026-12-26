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
6. **Boot and platform — a Blood path, with the current QEMU milestone only a seed.** The existing
   Blood-emitted multiboot1 QEMU image and 42-exit milestone are preserved as a fast development
   fixture, not as the target boot architecture. Production bring-up targets a Blood UEFI path,
   OVMF tests, then reference hardware. Firmware, microcode, and the initial compiler seed are
   declared external boundaries, measured and audited rather than ignored.
7. **All-Blood boundary — base components are Blood, foreign code is explicit.** Base kernel,
   services, drivers, libraries, apps, and toolchain must be Blood. Temporary compiler tooling
   (seed compiler, LLVM/Clang on the host) is a bootstrap/tooling dependency to eliminate from the
   guest and production path. Any foreign compatibility or driver component is isolated, declared,
   and excluded from base equivalence and trust claims until a separate exception is accepted.
8. **Evidence before claims.** No performance, Ubuntu-equivalence, all-Blood, hardware, or agent
   superiority claim is made from current artifacts. Current evidence is: a narrow Blood-on-QEMU
   boot milestone with independent reproducibility/mechanism verification; a re-verified
   metadata-only Ubuntu inventory with a residual trust-anchor caveat; a static compatibility
   interface slice with independent static verification and documented metadata/coverage defects
   but no behavior/ABI/runtime evidence; host-process-only model verifications for memory allocator
   core/handoff, recovery record/selection subset, and sessions policy subset (with latest
   rechecks and preserved historical reports; current dispositions linked from coordination
   status/root causes); a host-process evaluation baseline with mock agents; and research evidence
   that no tested alternative is Ubuntu-equivalent. Guest, hardware, recovery, compatibility,
   human, and real-model evidence are missing and gated.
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
| Boot milestone (`boot/out/`, `boot/test.sh`, `toolchain/boot_emit/`, `verification/boot/REPORT.md`) | Independently verified as a reproducible narrow QEMU smoke fixture: clean-cache rebuilds match checked-in hashes, QEMU enters the Blood-emitted multiboot wrapper, switches to long mode, calls compiled `main`, and exits via `isa-debug-exit`; emitter negative controls and host dependency traces exist. The 64-bit guest setup/GDT/page tables/trampoline are hand-encoded machine-code bytes in the Blood emitter; only payload `main`/helpers are compiler-generated Blood logic. The compiled payload contains compiler trap-helper Linux `write`/`exit_group` syscall instructions that are **reachable on checked-overflow/trap paths** but **unexecuted on the successful traced path** (no guest syscall interface: `EFER.SCE` off/no IDT; boot trampoline bypasses the host startup-stub `exit_group`); maps memory RWX without `CR0.WP`/NX or guard page; ignores multiboot `EAX`/`EBX`/mmap; host emitter build still uses host LLVM/LLD/libc (payload build trace has no Clang/LLD/libLLVM load). | A kernel, init, PID 1, user mode/privilege separation, exception handling, interrupts/syscalls, drivers, filesystem, serial console, UEFI/real-hardware boot, hardened emitter, or all-Blood build path. |
| Memory allocator/handoff prototype (`components/memory/`, `verification/memory/REPORT.md`) | Allocator core matches an independent Python oracle/adversarial suites in host Blood VM/native runs; baseline checks/standalone demo reproduce; observed QEMU multiboot metadata and boot layout are internally consistent. | Booted-guest/EBX-mmap consumption, kernel memory management, SMP/interrupt-safe allocator, or security. Unresolved handoff defects: documented 128 MiB window needs 2 bitmap pages while fixture reserves 1; README's local `[u64; 1024]` exceeds the current 4080-byte stack and would overwrite page tables; successful init zeroes the entire supplied slice beyond managed words; empty map returns `Ok` with no free frames and must be refused by boot owner. |
| Recovery model prototype (`components/recovery/`, historical `verification/recovery/REPORT.md`, later `RECHECK.md` and current `D2-RECHECK.md`) | Report/recheck chain preserves the historical progression and unchanged probe hashes; latest model-scope recheck covers frame/selection/rollback/torn-write/replay behavior including explicit-recovery gating on host VM/native runs; current disposition is also tracked in coordination status/root causes. | Full I3 contract: journal/durable storage/fsync/atomic-sector/guest boot/power-cut proof; migration receipts, checkpoints, schema data migration/invariant checks, service handoff, structured recovery reports, most I3 operations, journal sequence ownership/superseded-transaction ordering are absent/unmodeled. Frame checksum is non-cryptographic FNV-1a; not G4/G3/G6 or guest evidence. |
| Sessions policy model prototype (`components/sessions/`, historical `verification/sessions/REPORT.md`, current `RECHECK.md`) | Historical report/evidence preserved; adapted model-scope recheck verifies fixed failed-start capability invalidation/deep descendants, stale display reuse, unrelated-grant preservation, typed overflow without mutation, and green/randomized model suites in host runs; current disposition is also tracked in coordination status/root causes. | OS enforcement or I2 conformance: model only (caller-supplied/forgeable IDs, display rights only, no authentication/filesystem/network/secrets/portals/untrusted labels/real threads/in-flight cancellation/durable audit log/persistence). Audit remains a structural invariant checker; residual non-enforcement limits remain; not G3/G6 or booted guest evidence. |
| Ubuntu inventory (`inventory/`, historical `verification/inventory/REPORT.md`, current `RECHECK.md`) | Regenerated baseline is independently rechecked; script verifies current structural invariants (zero self-loops, positive-only dependency edges/separate relation edges, snap channel/revision separation, unique field maps, active/inactive separation), archive/build locks, and historical-report preservation. Explicit offline verification also exists via `inventory/scripts/verify_external_trust.py` and `inventory/trust/external-anchor.json` (with regression tests), checking repo keyring/signatures against the host OS-provisioned `ubuntu-keyring`/dpkg metadata; current mutable disposition is linked from coordination status/root causes. | Residual trust-anchor caveat remains tracked (`G-TRUST-01`/`RC-INV-08`): explicit offline verification relies on host dpkg/package provenance and trusted host `gpg`/`gpgv` (not a cryptographically signed offline root), removed-key check is limited to packaged removed keys, and the default fetch/build flow still uses repo-local keyring/lock with manifest/list side files unsigned/lock-only. Architectural gaps remain (no Contents index, source/build graph, licenses per closure, solver/install state, snap contents, other architectures, runtime behavior); metadata is not installed-state or Ubuntu equivalence. |
| Compatibility static slice (`compatibility/`, independent `verification/compatibility/REPORT.md`) | Static verification confirms locale tests/rebuild/pinning/integrity/no-code-execution and payload/ELF/header/license consistency; input/output hashes verify in the architecture checker; current fix/recheck disposition is tracked in coordination status/root causes. | Independent report records concrete static extraction defects/omissions: missing `DF_1_PIE` flags, defined copy-relocation symbols losing VERNEED versions/library, udev rule-count overcount, omitted service/config descriptors (unit aliases/masks, polkit rules, D-Bus main policies, GSettings overrides, symlink), misleading PIE/REL summary metric, freeform copyright wording/count gaps, unresolved service Exec paths/scope. Static-only: no package code execution, Contents index, full closure/install solver, ABI/type-layout verdict, header declarations, behavioral/runtime/guest compatibility, or legal SPDX review; auth relies on inventory pipeline. |
| Evaluation (`evaluation/`) | Framework validation only: host-process workload baseline with a mock scripted harness, explicit non-OS/non-comparison labels and cleanup ledger; boot/VM/SSH targets are deferred adapter contracts. See the run report and `evaluation/config/targets.json`. | Any booted BloodOS/T3OS/Ubuntu run, boot timing/readiness, OS comparison, real-model/human task result, reboot/power-loss recovery, or architecture ranking. |
| T3OS and systems research (`research/t3os/`, `research/systems/`) | Mechanism-level evidence, many failure modes, and Ubuntu/T3OS over Ubuntu observations. T3OS published performance claims lack reproducible artifacts; independent checks cover mechanisms only. | A BloodOS architecture, that T3OS-like ambient root is acceptable, or that any tested OS bundle is Ubuntu-equivalent. |

Independent verification reports are inputs owned by their own lanes; `architecture/check_references.py`
checks their presence, preserved historical hashes, current artifact invariants, and stable links
to coordination statuses without rerunning their full test suites. Exact paths, hashes, and
corrected claims are in [REFERENCES.md](REFERENCES.md). Local reference and hash checks can be
rerun with `python3 -B architecture/check_references.py`.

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
  booted-guest execution, full I2/I3 conformance, live OS enforcement of model policy, or resolved
  memory-handoff/boot architecture. Historical reports and later rechecks are kept distinct from
  current dispositions in [REFERENCES.md](REFERENCES.md) and coordination status/root causes.
- Ubuntu-equivalence is treated as an acceptance surface to be demonstrated across install, boot,
  recovery, hardware, desktop/accessibility, multi-user security, apps/development, agent support,
  and operations — not inferred from package counts or a boot marker.
- The repository has no project license declaration, and the inventory's package metadata carries no
  license fields. Licensing/provenance is an open gate, not assumed.
