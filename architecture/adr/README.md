# Architecture Decision Records

These ADRs are **proposed/provisional** for the architecture workstream. They record a direction,
the alternatives considered, falsifiable tests, and gates after which the decision must be revisited.
They do not freeze an ABI or select a final implementation without evidence.

| ADR | Decision | Primary gates |
|---|---|---|
| [ADR-0001](ADR-0001-architecture-shape.md) | Capability-mediated service OS with a small hardware-isolated privilege core | G2, G3, G7, G8 |
| [ADR-0002](ADR-0002-boot-and-platform.md) | Boot contract independent of loader; QEMU multiboot seed then Blood UEFI path | G1, G2, G4, G7 |
| [ADR-0003](ADR-0003-compiler-runtime-bootstrap.md) | Native freestanding Blood target/runtime/backend; explicit audited bootstrap boundary | G1, G8 |
| [ADR-0004](ADR-0004-authorization-sessions.md) | Unified capability-mediated principals and sessions for humans and agents; no ambient root | G3, G6 |
| [ADR-0005](ADR-0005-state-recovery.md) | Immutable generations + versioned state/journal + structured observed-state API | G3, G4, G6 |
| [ADR-0006](ADR-0006-compatibility-and-hardware.md) | Native first, Blood POSIX source personality, optional confined Linux domain; Blood user-space drivers | G5, G7, G8 |
| [ADR-0007](ADR-0007-evidence-and-change-control.md) | Gate-driven claims, no performance assumptions, no ABI freeze, contradiction tracking | All gates |

Gate definitions are in [../GATES.md](../GATES.md); experiments in
[../EXPERIMENTS.md](../EXPERIMENTS.md); interface contracts in [../INTERFACES.md](../INTERFACES.md).
