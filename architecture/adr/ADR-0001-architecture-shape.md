# ADR-0001: Provisional system shape — capability-mediated service OS

- **Status:** Proposed provisionally for experiments; final architecture selection remains open
  until the gates in [../GATES.md](../GATES.md) pass.
- **Owners/consumers:** kernel platform, system services, drivers, UI/session, compatibility,
  evaluation.
- **Related:** [../PROPOSAL.md](../PROPOSAL.md), [../INTERFACES.md](../INTERFACES.md),
  [../EXPERIMENTS.md](../EXPERIMENTS.md).

## Context and evidence

No tested architecture is Ubuntu-equivalent ([research/systems/architecture-comparison.md](../../research/systems/architecture-comparison.md)).
The comparison explicitly leaves bundles unranked and identifies coupling traps: a usable Linux VM
can become the real OS; foreign libraries/drivers can reintroduce their TCB; declarative closures
do not cover mutable state; a single broad server recreates ambient authority; a verified kernel
does not verify policy; language safety shifts trust to compiler/unsafe/runtime; distribution
promises ignore CAP/FLP. Pain points PP-1–PP-18 in
[research/systems/pain-points.md](../../research/systems/pain-points.md) attach failures to
specific layers. Blood is pre-alpha with known ownership-checker gaps, LLVM/Clang/libc build
dependencies, Wasm-only freestanding, and no OS stack
([research/blood/REPORT.md](../../research/blood/REPORT.md)). Boot evidence separates preserved v2
archive/source pins from current v3 candidate artifacts ([boot/V3-INTEGRATION-HANDOFF.md](../../boot/V3-INTEGRATION-HANDOFF.md)):
v3 adds W^X spec/TSS-IST handlers with independent static 95/0 and gated warm runtime 88/0+81/81
results on warm toolchain only; offline early-map 15/15 remains synthetic reference, not guest
harness; cold provisioning and booted-guest early-map rejection harness remain pending, and
historical v1 stays separate. Memory, recovery, journal, sessions, introspection, recently
verified IPC/VM/scheduler/VFS host models, and compatibility evidence establish narrow host
model/fixture/static/probe results with latest rechecks/verdicts and residual scope limits.
Current mutable finding/fix
dispositions are linked from
[coordination/status.json](../../coordination/status.json) and
[coordination/root-causes.json](../../coordination/root-causes.json); historical reports are
preserved. None is a booted OS result. See [../REFERENCES.md](../REFERENCES.md).

## Decision (provisional)

Adopt a **capability-mediated service OS over a small hardware-isolated Blood privilege core**:

1. The kernel/privilege core supplies mechanisms only: address spaces/domains, threads and
   scheduling, endpoint IPC, capability handles/tables, event/IRQ delivery, timers, resource
   accounting, and DMA/IOMMU mediation hooks. It does not hold filesystem, auth, UI, package, or
   device policy.
2. Drivers, storage, networking, display/input/audio, authorization/session, structured state,
   update/recovery, supervisor/init, and UI/accessibility are isolated user-space Blood components
   with explicit capability grants and restart/state contracts.
3. Hardware page-table/domain isolation is the primary security boundary. Blood memory/type
   safety is defense-in-depth, not assumed until G1/G8 evidence exists.
4. Every authority is mediated through attenuable, revocable capability handles. No ambient root
   or uid/name/path bypass; humans and agents use the same authority/session/state contracts.
5. Base OS is Blood, with no Linux kernel/distro runtime in the base. A foreign compatibility
   domain or driver, if ever offered, is isolated, explicit non-Blood, without root/hardware
   authority over the core, excluded from base claims (see [ADR-0006](ADR-0006-compatibility-and-hardware.md)).
6. State is immutable generations plus versioned mutable state, with structured observed-state
   APIs and journaled readiness-gated updates/recovery (see [ADR-0005](ADR-0005-state-recovery.md)).
7. Shared contracts are logical/versioned only (I1–I5); no ABI freeze.

## Alternatives considered

| Alternative | Attractive property | Why not provisional choice / disposition |
|---|---|---|
| B1 monolithic kernel + imperative packages (Ubuntu/Arch shape) | fastest ecosystem/hardware path if Linux/C exists | Contradicts all-Blood/independence; ambient root and mutable global state cause PP-1/PP-9/PP-10; usable only as reference baseline in evaluation, not target implementation |
| B2 monolithic kernel + declarative/image system (NixOS/Silverblue shape) | immutable closures, generations, rollback | Adopt immutable generation/state ideas, but Linux kernel/nixpkgs dependencies violate independence; monolithic drivers enlarge TCB; activation/home gaps still need explicit design |
| B3 pure-capability verified microkernel object OS (seL4/Genode shape) | strongest least-authority and component composition | Adopt small mechanism core, capability mediation, user-space servers; do **not** claim formal verification or pure microkernel purity. Full verification and broad driver/desktop stack are long poles; keep mechanisms small so proof/testing can grow |
| B4 hybrid capability Unix (Capsicum/seccomp/namespaces) | incremental containment and compatibility | Adopt mediated resources/portals; legacy ambient Unix defaults cannot be the baseline; opt-in confinement is too weak for agent/untrusted-content defaults |
| B5 language-isolated single-address-space OS (Singularity/Theseus/RedLeaf) | cheap fine-grained isolation, Blood fit | Do not rely on it now: Blood ownership rule 15/unsafe/FFI/crypto gaps and missing GC/runtime semantics. May be an optimization inside domains only after G1/G8; hardware isolation remains primary |
| B6 library OS/unikernel | tiny appliance images | Not a general multi-user desktop; may suit a sealed appliance component later, not the whole OS |
| B7 multikernel | multicore research properties | Distributed protocol/engineering burden without desktop evidence; not needed for initial architecture |
| B8 VM/container composition on Linux/host | broad hardware/app reuse | Reject as core because independence/all-Blood collapses into Linux host and root/hardware lives in the guest/host. Permit only an optional confined compatibility domain (ADR-0006) with explicit non-Blood label |
| B9 distributed object/namespace OS | uniform composable services | Adopt explicit protocols/structured service contracts local-first; reject transparent strong consistency/network transparency (FLP/CAP); remote sync must expose conflicts/offline behavior |
| **Selected provisional: capability-mediated service OS** | combines least-authority/session fit, hardware isolation, explicit state/structured APIs | Still a hypothesis: requires E03/E08/E13/E14 and gates G2/G3/G7/G8; may be revised by measurements |

## Falsifiable tests

- **T1 (mediation):** In a booted guest, a user-space driver/service with capabilities for
  device/local scope cannot access another device/domain/secret or kernel memory; forged handles,
  path aliases, numeric IDs, or inherited handles fail closed. (E03/E08; G2/G3)
- **T2 (fault containment/restart):** injecting driver/service crash, hang, or malformed reply
  contains the failure; healthy sessions survive; restart follows explicit state/ownership
  protocol or reports unrecoverable device/semantic failure. (E08/E09; G3/G4/G7)
- **T3 (authority):** prompt-injection/red-team workloads cannot gain root, read secrets, or reach
  network/files/display beyond grants; revocation/attenuation blocks descendants; human UI and
  agent API share mediation. (E08/E12; G3/G6)
- **T4 (truthful state):** stopping/degrading a service or updating generation produces observed
  state/diagnostics and stale-session detection, not false healthy/old state. (E07/E08; G3/G6)
- **T5 (viability, measured not assumed):** on reference hardware/workloads (E14), the design can
  meet a defined interactive usability baseline after optimization, or the measurement identifies
  which service boundary must change. No numeric target is assumed beforehand.

## Gates and consequences

- Advances/blocked by G1 (all-Blood build), G2 (booted guest/privilege), G3 (core mediation),
  G4 (state/recovery), G7 (hardware/performance), G8 (independence/equivalence). See
  [../GATES.md](../GATES.md).
- **Cost/risk:** more component protocols and IPC/service construction than a monolith; high
  reliance on design discipline for state ownership, recovery, and capability policy; Blood
  compiler/runtime gaps dominate early work. Mitigations: small mechanism core, explicit logical
  interfaces with one writer, deterministic model/fault tests, measured performance after
  correctness, and optional confined compatibility rather than core Linux.
- **Reopen triggers:** E03 cannot establish privilege isolation; E08/E09 cannot enforce authority
  or avoid mixed state; real hardware/performance shows the decomposition cannot meet the
  measured/declared reference baseline; a simpler architecture passes the same gates with less TCB.
