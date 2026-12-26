# BloodOS project mandate

This is the durable requirements digest of the original 16-section BloodOS
mandate. It is intentionally concise, not verbatim, and cannot narrow the
original intent. If an implementation summary, architecture proposal, or local
convenience conflicts with this mandate, this file and the original mandate win.
Current status, evidence, root causes, and blockers live in
[`coordination/README.md`](coordination/README.md); they do not redefine the goal.

## Target and scope

- Build a complete, independent, self-hosted, all-Blood Ubuntu 26.04.1 LTS
  equivalent OS ecosystem for desktop, server, headless, and agent use:
  kernel, boot path, drivers, services, runtime, compiler/stdlib, shell,
  desktop, applications, installation, recovery, security, and tooling.
- The full Ubuntu target inventory defines required scope; it is not a toy
  subset. Do not drop difficult surfaces, quietly narrow compatibility, or
  convert missing features into accepted permanent gaps. Report blockers and
  scope erosion explicitly instead.
- Native human control, agent least privilege, and offline neutrality are
  product requirements: humans retain meaningful approval/control; agents are
  bounded by least privilege; core desktop/server/agent operation must not
  require cloud accounts, vendor services, or network dependence.
- Linux binary/ABI compatibility is an explicit boundary: measure and document
  the supported Ubuntu binary/ABI surface, and state clearly where compatibility
  stops and Blood-native replacement is required.
- No foreign implementation wrappers. The delivered base is Blood except
  explicitly declared, narrow boundaries. Account for all firmware, microcode,
  bootstrap seed, host test tools, generated machine code, and foreign code;
  silent or hidden foreign components are not all-Blood progress.
- License compliance, attribution, provenance, and removal of temporary
  dependencies are part of the product, not cleanup after the fact.

## Research, root causes, and T3OS

- Inspect primary implementations continuously: Blood, Ubuntu, T3OS, Omarchy,
  NixOS, and operating-system history. Pin sources and distinguish published
  claims from independently reproduced findings.
- T3OS requires exhaustive modification and evaluation analysis: inventory
  every base-vs-modification mechanism in the pinned source, assess proposed
  adaptations or modifications, and evaluate them with independent tests and
  failure analysis rather than copying upstream assertions.
- Investigate beyond the first plausible explanation. Reconstruct causal chains,
  test competing explanations, preserve original root causes, and record
  evidence, status, closure tests, and remaining gaps in coordination registers.

For every problem or design decision, answer these ten root questions:

1. What is the problem?
2. Who is affected?
3. Under what conditions or contexts does it occur?
4. Why does it occur?
5. What architecture or contributing mechanisms cause it?
6. What were the original assumptions?
7. Are those assumptions still valid?
8. Can the problem be eliminated, or must it be managed?
9. What is the lowest appropriate layer for the fix?
10. What evidence or test proves the result?

## Evidence, architecture, and implementation

- No claims without evidence and tests. Bind every status, root cause, gate, and
  closure claim to authoritative evidence and verification in coordination;
  distinguish actual, prototype, host-only, research, proposed, and booted
  target results.
- No architecture is preselected. Compare alternatives after research,
  experiments, and evaluation; justify choices with measured tradeoffs and
  explicitly preserve rejected options and assumptions.
- Improve Blood itself—compiler, language, stdlib, runtime, and tooling—when
  it is the right owner. Do not hide missing Blood capability behind foreign
  wrappers, host shortcuts, or duplicated local workarounds.
- Progress through integrated QEMU/guest milestones, then qualify real
  hardware. QEMU or host-process success never substitutes for physical
  hardware, firmware, recovery, or performance evidence.
- Maintain a multi-repository registry with explicit ownership, pins, and
  separation between actual and proposed repositories/components.
- Keep blockers visible; resolve the root cause at its owner or report it.

## Temporary dependencies, verification, and completion

- Every temporary bootstrap, host, build, or compatibility dependency must have
  an owner, removal trigger, removal criteria, verification, and evidence.
- Independent verification covers security, failure/recovery behavior, and
  release claims; include adversarial tests, fault injection, and recovery
  exercises rather than self-certification.
- Measure usability and agent support through controlled comparisons against
  Ubuntu and T3OS references on matched hardware, profiles, tasks, and repeats.
  Include real humans, real external agent harnesses, and multiple models where
  required; final selection uses sealed holdouts and raw records. Mocks,
  scripted agents, and host-process runs never count as real human, model, or
  booted-OS measurements.
- Completion requires all release criteria, the full inventory surface,
  justified boundaries, verified licenses/provenance, independent security and
  recovery evidence, real-hardware qualification, and removal criteria met.
  A failed gate blocks the claim; it never erases or narrows the mandate.
