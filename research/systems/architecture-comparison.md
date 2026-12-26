# Architecture alternatives compared—without selecting one

**Decision status: deferred.** This document compares candidate architectures on the requested criteria and records conditions under which each assessment would change. It does not recommend a winner.

## 1. Why a single "architecture" label is misleading

The source material mixes independent choices:

1. **Kernel structure:** monolithic, microkernel, multikernel, exokernel, unikernel, or VM-hosted host.
2. **Isolation/authority mechanism:** hardware page tables, pure capabilities, language safety, VM/container boundaries, or hybrids.
3. **System composition:** Unix file tree + packages, declarative closures, capability component tree, library OS, or VM/service appliances.
4. **State/update model:** imperative mutation, atomic image deployments, declarative generations with mutable home, or replicated/distributed state.
5. **Language/TCB strategy:** existing C/Rust/POSIX ecosystem vs. single safe language across layers.

A design can combine choices (e.g., verified microkernel + capability servers + declarative image + Linux compatibility VM + Blood components). Therefore the comparisons below are **bundles** chosen because real projects exemplify them. They are not mutually exclusive ideal points, and ratings are conditional, not additive.

## 2. Ratings and criteria

**Ratings:** `++` strong structural advantage *if stated conditions hold*; `+` advantage; `±` mixed/conditional; `-` disadvantage; `--` severe limitation; `?` evidence insufficient. Confidence is L/M/H. A `+` for security does not mean "secure"; it means the architecture removes a class of failure relative to the named alternative under the same requirements.

**Criteria** (the eighth point is split to avoid hiding a conflict):

- **Correctness:** ability to specify, implement, and verify semantic/functional behavior; state predictability.
- **Security:** least authority, TCB size/surface, isolation, delegation/revocation, supply-chain integrity.
- **Reliability:** fault containment, recovery, data integrity, updates/rollback.
- **Speed:** local runtime/I/O/graphics latency and throughput, plus build/update latency where it affects users.
- **Maintainability:** change surface, component boundaries, driver/upstream churn, testability, required expertise.
- **Hardware:** breadth of CPU/GPU/NPU/peripherals/firmware/power support and driver reuse.
- **Human usability:** learnability, discoverability, accessibility, localization, error recovery, app compatibility.
- **Agent usability:** structured introspection/control, current-state observability, scoped authority, sandboxing, deterministic actions, audit/undo, GUI accessibility.
- **Extensibility:** composing new services, apps, plugins, drivers, and third-party components without forking the system.

### Ubuntu-equivalent acceptance surface (candidate checklist)

Any selected architecture must be tested against all of these; failing a hard item is not compensated by a `++` elsewhere.

- **Install/boot/recovery:** offline and online install; encrypted disk; dual boot; boot menu; rollback; rescue image; factory reset; power-loss safety.
- **Hardware:** x86_64 and at least one other architecture only if required; CPU/GPU acceleration; Wi-Fi/Bluetooth/Ethernet; audio; camera; USB/Thunderbolt/docks; printing/scanning; suspend/resume; power/thermal; firmware and microcode updates; Secure Boot/TPM if claimed.
- **Desktop/UX:** compositor/window management; shell/launcher/settings; file manager/terminal/editor/browser/office/media; display scaling/contrast; keyboard layouts/IME/locales; screen reader/magnifier/accessibility APIs; notifications, clipboard, drag/drop, portals.
- **Multi-user/security:** accounts/auth; least-privilege services; app sandboxing; firewall; disk encryption; updates with provenance; secrets/agent credentials; audit/recovery.
- **Apps/development:** language runtimes/toolchains; containers/VMs if offered; package ecosystem or compatibility contract; document/media formats; backup/sync; printing/enterprise auth/VPN.
- **Agent use:** discoverable machine-readable state/diagnostics; scoped capabilities; untrusted-content handling; sandbox; session/staleness detection; preview/apply/verify/undo; accessible GUI automation.
- **Operations:** update cadence; release testing; crash/telemetry privacy; support/handoff; independent rebuild/verification.

## 3. Comparison matrix

| Criterion | B1 Monolith + imperative packages (Ubuntu/Arch shape) | B2 Monolith + declarative/image system (NixOS/Guix/Silverblue) | B3 Pure-capability microkernel multi-server (seL4/Genode/EROS) | B4 Hybrid capability Unix (Capsicum/namespaces/seccomp) | B5 Language-isolated OS (Singularity/Theseus/RedLeaf) | B6 Library OS / unikernel (Exokernel/MirageOS) | B7 Multikernel (Barrelfish) | B8 VM/container composition | B9 Distributed object/namespace OS (Amoeba/Sprite/Plan9/Inferno) |
|---|---|---|---|---|---|---|---|---|---|
| **Correctness** | ± M | + M | + to ++ (kernel) / ± system M | ± M | + if sound / ± system M | + appliance / -- desktop M | - to ± L | ± to + M | ± M |
| **Security** | ± M | + / ± runtime H | ++ potential / ± deployed H | + H | + potential / ± TCB H | + single-purpose / -- multi-app M | ± L | + to ++ isolation / ± compat TCB H | + if capabilities / ± auth M |
| **Reliability** | ± H | + M | + M | ±/+ M | ± M | ± appliance M | ± L | + to ++ M | ±/- M |
| **Speed** | ++ H | Runtime ++ / build ± H | ± to + M | ++ H | ± to + M | ++ appliance / -- general M | ±/+ M | ±/+ H | ± M |
| **Maintainability** | ± H | + composition / ± upstream H | ± M | + M | ± M | ± appliance / -- general M | - L | + M | ±/- M |
| **Hardware** | ++ H | ++ M | - to ± M | ++ H | - to ± M | -- (depends on host) M | - to ± L | + to ++ H | ± (orthogonal, drivers separate) L |
| **Human usability** | + H | ± (reproducible, steep config) H | - to ± M | + H | ± M | -- L | ? | + / ± seams M | ± L |
| **Agent usability** | ± M | ± / + (structured state, stale/errors) M | + potential / ? implemented L | + / ± (can scope) M | + potential / ? L | ± simple appliance / ? M | ? | + (VM scoping) M | + protocol potential / ? L |
| **Extensibility** | ++ H | + H | ++ potential M | ++ H | ± (same language, weak FFI) M | - to ± M | ± L | ++ H | ++ protocol M |

**Reading the matrix:** B1/B4/B8/B2 score on ecosystem and hardware because they inherit or wrap a mature Linux/Unix ecosystem; B3/B5/B9 score on authority/composability potential but require building the desktop, drivers, apps, and UX; B6/B7 are specialized research architectures whose strengths do not translate to a general personal desktop. No row dominates. Several high ratings are conditional on mechanisms that no project has demonstrated together at desktop scale.

## 4. Alternative-by-alternative assessment

### B1 — Monolithic kernel + imperative package-managed distribution (Ubuntu/Arch shape)

Exemplars: Ubuntu, Arch/Omarchy. [P39, S6, S7, S17 for contrast]

- **Correctness ± (confidence H).** Mature code and enormous testing, but no whole-system specification; mutable global state and install scripts make behavior history-dependent; distribution QA catches many but not all interactions.
- **Security ±.** Monolithic kernel plus drivers and ambient root create a large TCB; LSM/seccomp/user namespaces/Flatpak mitigate but need per-app adoption and still share a kernel. omarchy's `SigLevel=Never`/AUR examples show supply-chain variance. [S6, P2, P11]
- **Reliability ±.** Rolling updates break occasionally; snapshots approximate rollback but root/home/migration drift remains; package scripts can fail mid-way. [S6–S8]
- **Speed ++.** Best-qualified drivers, graphics, hardware-accelerated stacks, minimal architecture overhead, huge optimization effort.
- **Maintainability ±.** Many maintainers and stable ABI ease apps; package-manager coupling, file ownership conflicts, driver/ABI churn, and downstream patching create ongoing work. [S6]
- **Hardware ++.** Unmatched breadth and vendor cooperation; the baseline that "Ubuntu-equivalent" implicitly targets.
- **Human usability +.** Mature settings/apps/accessibility/localization; Omarchy's defaults show how much usability depends on the desktop layer, not the kernel. [S19]
- **Agent usability ±.** Shell and docs are universal, and agents can install tools directly, but state drifts, errors are text, authority is ambient, and self-updaters/package managers can conflict. [S1, S7]
- **Extensibility ++.** Largest app/package/driver ecosystem; stable userspace convention.

**All-Blood condition:** would require writing a kernel, drivers, libc, desktop, and app ecosystem in Blood; the architecture's ecosystem advantage mostly disappears unless Linux ABI/VM compatibility is included (which is B8 or a compatibility layer, and weakens independence). **What would change the rating:** a proven way to preserve binary/source compatibility without importing C/Linux TCB.

### B2 — Immutable/declarative system on a monolithic kernel (NixOS/Guix/Silverblue shape)

Exemplars: NixOS, Guix System, Fedora Silverblue/rpm-ostree. [P25–P28, S6, S12, S17, S18]

- **Correctness + (M).** Declarative static artifacts, content-addressed closures, reproducible builds, and generation selection make static composition predictable; activation and mutable state remain outside the proof. [P26, S18]
- **Security +/± (H).** Isolation of package paths, provenance, reproducible builds, signed substitutes improve integrity; runtime is still monolithic; Nix `trusted-users` is root-equivalent and the build sandbox is not a security boundary. [S12, P28, P40]
- **Reliability + (M).** Immutable previous generations and boot-menu rollback are real; activation failures, home/config format drift, migration markers, and app self-updaters remain. [S1, S6–S8, S18]
- **Speed runtime ++, build/update ±.** Runtime inherits Linux performance; Nix evaluation/build graph, cache misses, duplicate closures (1.7 GiB example), and locally compiling Hyprland cost time and storage. [S2, S9]
- **Maintainability +/±.** Module system/overlays/flakes aid composition; upstream Linux/nixpkgs is huge, flakes remain experimental, downstream desktop ports still require large patch surfaces. [S1–S3, S12]
- **Hardware ++ (M).** Inherits Linux driver ecosystem, but out-of-tree modules/quirks/packaging and per-architecture CI require work; the Omarchy ports being x86-only is partly project choice, not inherent.
- **Human usability ±.** Reproducibility/rollback story strong; learning curve and error UX poor (4% understand every error), fluent Nix users like it; desktop layer can hide Nix (nixarchy experiments) but adds another abstraction. [S1, S9]
- **Agent usability ±.** Excellent potential: declared files, generation diffs, machine-readable option indexes, rollback. Actual pain: lazy untyped eval, stale session env, docs drift, runtime escape (profiles/plugins/themes), weak structured errors. [S1, S3]
- **Extensibility +.** Huge package set/module system/overlays; flake composability/versioning issues and multiple package-manager seams add friction. [S12, S17]

**All-Blood condition:** would need a Blood-written kernel/userland plus a Blood evaluator/build daemon; an independent build farm/cache/bootstrap; and a solution for activation and mutable state. **What would change it:** typed/structured configuration UX, proven activation transactions/state schema rollback, and independence from nixpkgs/string-based eval.

### B3 — Pure-capability microkernel, multi-server system

Exemplars: seL4, Genode/Sculpt, EROS lineage, Amoeba-like capability objects. [P9, P10, P14, S13, S14]

- **Correctness +/++ for kernel, ± for system (M).** seL4 has machine-checked kernel correctness under explicit assumptions; capability delegation has clean semantics; whole-system behavior still depends on unverified servers/drivers/config and interface composition. [P9, S13]
- **Security ++ potential / ± deployed (H).** Minimum TCB, object-capability least privilege, resource budgets, revocation by delegation; residual risks are DMA/MMIO, configuration, bugs in servers/drivers, side channels, resource exhaustion, and policy mistakes. [S13, S14, P12]
- **Reliability + (M).** Component faults can be contained and restarted (Genode USB host driver; MINIX 3 analogue); recovery fails for semantic faults, leaked/lost state, hangs, or driver-reset limits. [S14, P32, P37]
- **Speed ± to + (M).** seL4 IPC is hundreds of cycles on tested boards, MINIX 3 ~5–10% typical overhead, EROS mixed microbench; cross-component copying/marshalling, many servers, GPU/display/audio stacks, and desktop workloads are different from IPC microbenchmarks. [S10, P9, P37, S13]
- **Maintainability ± (M).** Small kernel and explicit components are easier to reason about; many protocols/servers/drivers, scarce expertise, system wiring/config complexity, and framework dependency (Genode) add cost. [S14]
- **Hardware - to ±.** Can reuse Linux driver components (Genode runs Linux 6.18 components; Hurd uses NetBSD rump), but userland driver integration/performance/qualification remains large; Redox/Hurd show breadth gap. [S14–S16]
- **Human usability - to ±.** Genode/Sculpt is used by developers, but app/desktop/accessibility ecosystem is thin compared with Ubuntu; hosting Linux apps needs compatibility components/VMs, adding complexity. [S14]
- **Agent usability + potential / ? implemented (L).** Capabilities, explicit component wiring and resource budgets map well to scoped agent authority and revocation; needs an ergonomic structured API and policy UX that no exemplar has demonstrated for agents. [S14, P12]
- **Extensibility ++ potential (M).** Component-tree composition with delegated budgets is structurally extensible; interface stability, tooling, and porting third-party apps remain.

**All-Blood condition:** Blood must express capability-safe IPC, component manifests, async protocols, and driver/DMA interfaces; a verified or rigorously tested Blood kernel+runtime is a long pole. **What would improve it:** demonstrated broad driver reuse without leaving privileged C code in TCB, a mature desktop/app/a11y stack, and measured desktop performance/recovery.

### B4 — Hybrid capability Unix (Capsicum, namespaces, seccomp, portals)

Exemplars: FreeBSD Capsicum, Linux namespaces/seccomp/Flatpak/Android-style app sandboxes. [P11, S17]

- **Correctness ± (M).** Reuses mature kernel/semantics; isolation is policy-driven and app-specific; no whole-system guarantee.
- **Security + (H).** Proven incremental containment (tcpdump/Chromium) and practical sandboxes; unmodified apps retain ambient authority; kernel remains large TCB; misconfigured policies can be porous. [P11]
- **Reliability ±/+ (M).** Mature host reliability; crash containment/app restart possible; not a general recovery architecture.
- **Speed ++ (H).** Near-native, small syscall overhead, no full message-passing rewrite. [P11]
- **Maintainability + (M).** Reuses ecosystem and evolves incrementally; per-app policies and kernel security surface still need upkeep.
- **Hardware ++.** Inherits host driver support.
- **Human usability +.** Native apps and desktop integration; permission UX for files/network/devices still hard and inconsistent across apps.
- **Agent usability +/± (M).** Can scope a tool/agent via namespaces, fd capabilities, seccomp, VM/container; but existing tool interfaces and portals assume ambient filesystem/display/network, and policy/readability remain hard. Structured capability APIs are rare.
- **Extensibility ++.** Existing app ecosystem plus incremental capability adoption; legacy APIs/plugins remain opt-in.

**All-Blood condition:** if the underlying kernel and app platform must be Blood, this becomes "incremental capability design inside a new Blood kernel/Unix-compatible layer"—still needs a Blood kernel and ABI/ecosystem, but offers a migration path if Linux/BSD compatibility is allowed. **What would change it:** ubiquitous capability-aware apps/portals and a small-compatible kernel, or proof that ambient legacy apps can be confined automatically without breaking them.

### B5 — Language-isolated OS (software-isolated processes / safe-language single address space)

Exemplars: Singularity, Theseus, RedLeaf, with Tock for embedded Rust; conceptually an all-Blood OS. [P29–P35, P50, S10]

- **Correctness + if sound / ± system (M).** Eliminates classes of memory/type bugs and supports fine-grained typed contracts; relies on compiler/runtime/verifier/unsafe/FFI; system semantics, liveness, availability, and side channels remain; Blood's checker has gaps. [S10, P29, P34, P35]
- **Security + potential / ± TCB (H).** Low-cost intra-process boundaries, sealed code, capability-style object references; compiler/unsafe/FFI/DMA and ambient APIs remain trusted; Omniglot shows foreign ABI can break soundness; object-capability authority must still be designed. [P30, P33–P35]
- **Reliability ± (M).** Fault containment can be fast; Theseus recovered 69% of manifested faults and missed async unwinding/cleanup; runtime must manage cancellation, panics/faults, GC/allocation, and resource cleanup. [P32, P35]
- **Speed ± to + (M).** Singularity ~4.7% checks and cheap SIP switches; RedLeaf high-performance drivers; message marshalling, GC pauses, type-checking costs, and lack of in-process dynamic code/JIT can hurt; no desktop-scale evidence. [P31, P33]
- **Maintainability ± (M).** One language/runtime reduces duplicate mechanisms and enables whole-program analysis; compiler/runtime/OS co-evolution, language immaturity, FFI/marshalling complexity, and scarce skills raise cost; Sing# dual type system experience is a warning. [P31]
- **Hardware - to ±.** Kernel/drivers still need unsafe/assembly/MMIO/DMA; Tock shows embedded feasibility, Redox shows decade-scale desktop gap; runtime support for interrupts/hotplug/GPU is hard. [P50, S15]
- **Human usability ±.** A coherent Blood UI/toolkit could be elegant; sealed/no dynamic loading and small app ecosystem make compatibility and plugins hard; Blood UI is early. [S10, P30]
- **Agent usability + potential / ?.** Typed effects/services (`needs`) and compiler-resolved services are promising foundations for scoped authority, simulation, and structured introspection; Blood's current effects/ownership maturity and missing live system/agent API mean it is a hypothesis, not a demonstrated result. [S10]
- **Extensibility ±.** Excellent within Blood if interfaces/types compose; cross-language/legacy extension and JIT are poor unless out-of-process, as Singularity notes. [P30, P31]

**All-Blood condition:** most natural fit, but simultaneously the largest language risk: compiler soundness, backend portability, runtime, FFI/unsafe policy, crypto audit, bootstrapping, drivers, and desktop libraries all depend on a pre-alpha language. **What would improve it:** formal/sound ownership/effect semantics, an audited compiler backend/bootstrap, a verified unsafe/FFI boundary, and demonstrated drivers/filesystem/desktop performance with real hardware.

### B6 — Library OS / unikernel

Exemplars: Exokernel/ExOS, MirageOS. [P7, P36]

- **Correctness + appliance / -- desktop (M).** Small, specialized stack is easier to reason about; app owns its full OS logic; no general multi-user semantics.
- **Security + single-purpose.** Tiny attack surface, compile-time specialization, hypervisor sealing; no intra-app isolation; depends on hypervisor/dom0 and host drivers, and preallocated/sealed memory limits dynamic behavior. [P36]
- **Reliability ±.** Whole VM can be restarted; in-app bug/cooperative-thread deadlock can take down the appliance; no component recovery unless composed. [P36]
- **Speed ++ appliance.** Near-native network/storage, tiny images; VM boot/management and lack of multicore in the original system limit generality. [P36]
- **Maintainability ± appliance / -- general.** Simple per-app, but reimplementing legacy filesystems/crypto/protocols/app stacks is costly and fragments the codebase. [P36]
- **Hardware --.** Depends on hypervisor/host drivers; not a bare-metal desktop strategy.
- **Human usability --.** Not a general personal/multi-user desktop with familiar apps, accessibility, and settings.
- **Agent usability ±/?. A deterministic single-purpose image is easy to constrain/observe; it lacks desktop state and multi-app composition.
- **Extensibility - to ±.** Compile-time library composition is clean; dynamic apps/plugins and general third-party software are structurally awkward.

**All-Blood condition:** plausible as an initial appliance/server target or component sandbox, not as the whole Ubuntu-equivalent desktop. **What would change it:** a complete desktop/app suite deliberately rebuilt as library OSes, plus hypervisor/device independence that contradicts current reliance on host Linux/Xen.

### B7 — Multikernel

Exemplar: Barrelfish. [P24]

- **Correctness - to ± (L).** Replicated state and message protocols inside one machine create distributed-systems complexity; no whole-system proof; models add consistency choices.
- **Security ±.** Per-core monitors/per-core state can isolate some faults; inter-core messages/agreements and hardware-specific optimizations enlarge reasoning burden.
- **Reliability ± (L).** Replication can aid availability, but consistency/failure handling is immature and hardware-specific.
- **Speed ±/+.** Excellent scalability on selected microbenchmarks/TLB shootdown and ordinary compute; macro results explicitly inconclusive; throughput/latency depends on topology and agreement. [P24]
- **Maintainability -.** Distributed protocol expertise, hardware knowledge base, heterogeneous cores; research code hasn't supported a desktop stack.
- **Hardware - to ±.** Needs hardware discovery/knowledge base and drivers; limited ecosystem.
- **Human usability ? / --.** Not tested as a desktop; architecture mostly invisible if complete, but no complete userland/a11y/apps.
- **Agent usability ?. Potential structured per-core state not demonstrated; no useful evidence.
- **Extensibility ±.** Hardware-specialized monitors scale well in principle; application/service ecosystem absent.

**All-Blood condition:** research project requiring distributed protocol verification and a complete OS above it; no evidence for desktop equivalence. **What would change it:** verified high-level protocols plus a full app/driver stack and demonstrable responsiveness on client hardware.

### B8 — VM/container composition on a small host (or compatibility layer)

Exemplars: microkernel/hypervisor + guest VMs, Qubes-like compartmentalization, ChromeOS/Android-style app isolation, nixarchy's MicroVM sandboxes for agents, seL4 VMMs. [S14, S1, P5, P9]

- **Correctness ±/+ (M).** Clear boundaries and reuse of verified/tested guests; system correctness is composition of host, hypervisor, guest OSes; shared-kernel containers do not give VM-strength isolation.
- **Security + to ++ isolation / ± TCB (H).** Hardware virtualization/IOMMU gives strong coarse compartments, supports untrusted legacy code, enables per-agent VMs; host/hypervisor and passthrough devices remain TCB; side channels and management plane are risks. seL4 can reduce host kernel TCB but guest OSes are large. [P9, S13]
- **Reliability + to ++ (M).** Guest restart/snapshot/rollback; device passthrough/hardware faults, storage consistency, and inter-VM state remain; a bug in GPU/USB passthrough can cross.
- **Speed ±/+ (H).** Containers near-native; VMs add memory/I/O/startup costs, GPU acceleration/passthrough complexity; desktop graphics and input latency need measurement. Agent sandboxes can be disposable.
- **Maintainability + (M).** Reuses Linux/BSD app ecosystems and drivers; must patch multiple guest images, manage VM lifecycle/storage/network, and keep host small; integration seams (clipboard, filesystem, display) need protocols.
- **Hardware + to ++.** Linux guest/container can access broad hardware via host, but host still needs drivers for devices not passed through; passthrough needs IOMMU.
- **Human usability +/±.** Near-native Linux apps and desktop inside a VM/container; seams for display scaling, clipboard, USB, printing, accessibility, notifications; trusting "which VM am I in" adds cognitive load.
- **Agent usability + (M).** Strong fit for scoped agent execution: disposable VM with read-only project share/limited network, audit/rollback; needs structured control API and low overhead. nixarchy already uses MicroVMs for agent workloads and plugin analysis. [S1]
- **Extensibility ++.** Reuse of existing guest ecosystems and new compartment types (per-domain VMs/containers); coarse boundaries may be too heavy for every tiny plugin.

**All-Blood condition:** if "all-Blood" forbids Linux guest code, the compatibility advantage disappears; if allowed only as a compatibility VM, the core Blood OS still needs its own drivers/desktop. Without Linux guests, hardware becomes the bottleneck. **What would change it:** a Blood host with low-overhead GPU/USB passthrough and a complete Blood guest desktop, or an accepted compatibility contract that contains non-Blood code in bounded VMs.

### B9 — Distributed object/namespace OS

Exemplars: Amoeba, Sprite, V, Plan 9, Inferno. [P13–P23]

- **Correctness ± (M).** Clean object/service/namespace abstractions help local modularity; distributed consistency, failure, and session semantics complicate whole-system reasoning.
- **Security + if capabilities/non-rebindable / ± (M).** Capability tokens (Amoeba) and restricted namespaces (Plan 9) can scope authority; hostowner/ambient local control, network authentication, revocation, and name-service trust remain hard. [P18, P22]
- **Reliability ±/- (M).** Partial failure/partition is inherent; replication/consensus helps only with explicit tradeoffs; local-first can hide nothing unless conflicts are surfaced. [P14, P15, P19, P20]
- **Speed ±.** Local-first IPC/file access can be fast; network-transparent operations pay coordination/RPC latency; Amoeba 1.4 ms RPC was excellent for 1980s Ethernet but remote != local; Plan 9 9P adds protocol overhead vs native syscalls.
- **Maintainability ±/-.** A uniform protocol (9P/Styx) simplifies service composition; distributed debugging/versioning/partial failure, global naming, and cross-node state are harder than local OS. [P20, P21, P23]
- **Hardware ±.** Orthogonal to kernel/drivers; distributed services still need local hardware support and hotplug.
- **Human usability ±.** Plan 9 namespaces are composable; UX for offline/conflict/sync and app assumptions about local files is weak; niche adoption and tiny desktop/app ecosystem. [P21, P23]
- **Agent usability +/?. Typed/uniform service protocols, private namespaces, and explicit delegation are promising for agent access and remote agents; auth/revocation and partial failure must be exposed. No empirical agent evidence.
- **Extensibility ++ protocol-level.** Uniform file/object protocol enabled diverse services and hosted/standalone Inferno; cost is protocol discipline and performance.

**All-Blood condition:** could use Blood-typed service interfaces over a protocol (9P-like) and local-first; needs drivers, desktop, apps, distribution honesty, and security non-rebindability. **What would change it:** demonstrated typed protocol/security model plus a desktop app ecosystem and acceptable remote consistency UX.

## 5. Cross-architecture findings by criterion

### Correctness
- **Best verifiable kernel layer:** B3 (seL4 proof) and B5/B6 smaller trusted kernels, conditional on assumptions. [P9, S13]
- **Best static-system composition:** B2 (immutable closures/declarative spec) though activation/home are outside it. [P25–P27]
- **Best tested legacy behavior:** B1/B4/B8 (mature OS/app stacks) but high TCB and state drift.
- **No bundle has a whole-system correctness proof or even a full composition argument.** B3's kernel proof + B2's static config + B5's language safety do not combine automatically (PP-13).

### Security
- **Structural least privilege:** B3 and B5 potential, if every authority is capability-mediated and unsafe/FFI/compiler/DMA/config assumptions are addressed. [P12, P29, P34, S13, S14]
- **Practical containment now:** B4/B8 can isolate untrusted apps/agents incrementally without rewriting the world; B1's ambient model and B2's runtime daemon/trusted-users are weaker. [P11, S12, S1]
- **No architecture solves supply chain/bootstrap or human misuse.** B2/B8 reduce some integrity/isolation risks; B3/B5 can shrink TCB; all still need provenance and usable authority (PP-9, PP-16).

### Reliability
- **Best rollback evidence:** B2 (generations/boot menu) and B8 (VM snapshots/restart), conditional on state schema and hardware. B3/B5 add fault containment, but recovery semantics must be built/tested (Theseus 69%). B1 snapshots are incomplete across home/migrations. [S6–S8, S18, P32]
- **Long-term availability under failures:** local-first/partition-explicit B9 designs or replicated services require explicit consistency models; no transparent free lunch (PP-15).

### Speed
- **Desktop runtime now:** B1/B4/B8 with Linux-class drivers/graphics; B2 same runtime plus build/eval/cache cost.
- **Isolated microbenchmark wins:** B6 (unikernel images/network), B3 (IPC), B5 (language isolation/drivers) do not yet establish desktop smoothness, GPU, suspend, or app startup. [P9, P31, P36, P37]
- **Build/update latency is an architectural UX criterion** for a Nix-like system; local cache/dedup matters. [S2, S9]

### Maintainability
- **Ecosystem leverage:** B1/B4/B8 and B2 (nixpkgs) have more maintainers/tools but large integration/test surface; B3/B5 reduce duplicated mechanisms but require scarce kernel/language/driver expertise and more custom protocols. B6/B7 are specialized and under-resourced.
- **Upstream contract is decisive:** Omarchy's four ports and abandoned projects show that without a stable integration contract, any userland layer becomes expensive. [S1–S6]

### Hardware
- **Near-term broad hardware:** B1/B4/B8 with Linux drivers; B2 inherits Linux but adds packaging/out-of-tree work.
- **Clean-slate hardware:** B3/B5/B7/B6 much weaker; driver reuse via userland Linux components/VM (B3+B8 or B8) improves coverage but imports TCB or a guest OS and affects independence. Redox/Hurd evidence shows the multi-year gap. [S15, S16, S14]

### Human usability
- **Immediate:** B1/B4/B8 (and B2 with a polished desktop layer) provide settings, apps, accessibility, localization. Omarchy shows that a polished theme/default layer can still fail scale/contrast/layout/settings tests, so these criteria need explicit design and assessment, not just "has desktop". [S19, P41–P45]
- **Clean-slate B3/B5/B6** need to build an accessibility/settings/app ecosystem from zero; Genode/Sculpt is technically coherent but not Ubuntu-usable for most people. [S14]
- **Tiling/keyboard-first defaults are unproven general usability:** no controlled evidence supports universality; KLM/direct manipulation/PGP studies predict learnability, motor, mental-model, and error costs. [P41–P43, P45]

### Agent usability
- **All are immature.** B2 has the strongest existing declarative state/diffs/index and rollback but poor error UX, stale sessions, runtime escapes; B3/B5 have the best authority-model potential but no demonstrated OS agent API; B4/B8 can sandbox agents now but integration seams and coarse boundaries; B6 simple appliances; B9 typed protocols potential but no evidence. [S1, P12, P34, P46–P49]
- **Requirements are cross-cutting:** machine-readable current state, version-matched docs/index, scoped/revocable capabilities, untrusted-input containment, preview/apply/verify, accessible GUI, and deterministic simulation/rollback.

### Extensibility
- **Broad ecosystem:** B1/B4/B8/B2.
- **Structural component/protocol composition:** B3/B9 (capability components/namespaces), with interface and ecosystem costs.
- **Within single language:** B5 good if all extensions are Blood and out-of-process; poor for JIT/FFI/plugins. B6 compile-time only; B7 hardware specialization only.

## 6. Coupling traps to check in any hybrid design

1. **"Microkernel + Linux VM" independence trap.** If the usable desktop/hardware is a Linux VM, Ubuntu-equivalence may be achieved while the independent all-Blood system is only a launcher. The architecture must state what runs on Blood vs guest and where root/hardware authority lives.
2. **"Blood everywhere" ecosystem trap.** Using existing C libraries/drivers via FFI reimports their TCB; Omniglot/RedLeaf/Singularity show FFI and driver crates can undo language safety. Every foreign component needs a boundary and verification story. [P33–P35]
3. **"Declarative OS + mutable home" rollback trap.** Image/closure correctness does not cover user-state schemas, runtime plugins, self-updaters, or session env. [S1–S3, S7, S8]
4. **"Pure capability + monolithic service" least-privilege trap.** One service given broad capabilities (display server, network, file manager, agent) recreates ambient authority in a new form; interfaces must let authority be attenuated/revoked.
5. **"Verified kernel + unverified policy" proof trap.** seL4's theorem requires correct system initialization/configuration and excludes DMA/timing channels; a verified kernel running a permissive policy is not a proof of security. [S13]
6. **"One safe language" verifier/GC trap.** Runtime/GC/compiler/unsafe/DMA and FFI become TCB; recovery/cancellation semantics are not automatic. [P29, P32, P34, P35]
7. **"Distributed sync" CAP trap.** Any sync/remote home/cross-device agent state must name its consistency/availability choice under partition and give users conflict/offline behavior. [P14, P15]
8. **"Usability via more warnings" psychological trap.** Confirmation prompts and auto-approve toggles shift risk to users; designs need scoped authority and correct defaults. [P2, P43, P48]

## 7. What would change the comparisons (evidence to demand)

- **For B1/B2/B4/B8:** independent measurements of update/rollback success, real-hardware qualification, accessibility/usability studies, and a demonstration that runtime state/provenance can be made trustworthy without losing app compatibility. For B2, activation atomicity and home-state migrations need a concrete working design.
- **For B3/B5:** a working desktop stack (compositor, settings, accessibility, browser, office, printing) on real hardware; measured desktop latency/power; proof or rigorous verification of Blood/compiler/unsafe boundaries; driver reuse without privileged foreign code; recovery rate under fault injection; non-rebindable revocation/authority tests.
- **For B6/B7/B9:** a path from specialized/server/service prototypes to general multi-user desktop and broad hardware; for B9 explicit offline/conflict semantics and secure delegation; for B7 verified consistency and macro performance on client workloads.
- **For every bundle:** a full-suite test against the Ubuntu-equivalent checklist, a bootstrap/independence audit (including hardware/firmware and non-Blood code), and human/agent usability studies. A single kernel benchmark or VM pass is not evidence of equivalence.

No selection is made here. The next decision should combine this evidence with the other lanes' constraints and explicitly choose the compatibility contract, trust model, hardware tier, bootstrap boundary, and agent authority assumptions before narrowing candidates.
