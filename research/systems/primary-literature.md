# Annotated primary literature

The purpose is not to summarize every paper, but to extract the claims that should constrain an all-Blood OS and to state each paper's limit. Citation IDs refer to `sources.md`. Full historical implementation details are in `historical-os.md`.

## 1. Operating-system structure and security

### P1 — Dijkstra, "The Structure of the 'THE'-Multiprogramming System" (1968)

Classic argument for designing a system in verified layers and for distinguishing system structure from implementation. It is a design methodology, not a formal proof of a general-purpose OS. **Relevance:** layering is useful only if each layer's interface and assumptions are explicit and testable; a pile of isolated security components without a composition argument is not automatically secure.

### P2 — Saltzer and Schroeder, "The Protection of Information in Computer Systems" (1975)

Establishes eight protection design principles: economy of mechanism, fail-safe defaults, complete mediation, open design, separation of privilege, least privilege, least common mechanism, and **psychological acceptability**. The last is especially important for OS/agent design: the human interface must make correct protection routine, and if users must translate their mental model into a radically different specification language, they will make errors. **Does not establish** that any of these principles is sufficient; the authors say no method exists for constructing flaw-free large systems and call the principles warnings. **Relevance:** security UX, policy language, and authority models are part of the security architecture, not a documentation layer.

### P3 — Saltzer, Reed, and Clark, "End-to-End Arguments in System Design" (1984)

Functions can rarely be made complete in low-level shared mechanisms; correctness/security properties often must be implemented at endpoints, with lower layers providing useful primitives. A lower layer may optimize or assist but cannot know all endpoint semantics. **Relevance:** a kernel/network/agent guard cannot substitute for application-level confinement and authorization rules; if an agent can call arbitrary APIs, a shell command filter at one boundary is not end-to-end protection.

### P4 — Thompson, "Reflection on Trusting Trust" (1984)

Demonstrates a compiler backdoor that reproduces itself without appearing in source, showing that trusting a self-hosted compiler requires trusting provenance that source review alone cannot establish. **Does not solve** the problem; it defines it. **Relevance:** a self-hosted Blood compiler and OS bootstrap need an explicit audited seed, diverse double compilation or equivalent, and a plan for compiler backdoors. Reproducible builds alone cannot detect a malicious compiler that reproduces the same malicious output.

### P5 — Popek and Goldberg, "Formal Requirements for Virtualizable Third Generation Architectures" (1974)

Defines necessary/sufficient conditions for efficient classical virtualization (trap, resource-control, equivalence properties). Modern hardware extensions change the implementation; the decomposition of privileged state remains useful. **Relevance:** if BloodOS uses VMs or hybrid isolation, hardware/ISA details are part of the security proof, and trapping/IOMMU/DMA semantics must be verified rather than assumed.

### P6 — Liedtke, "On Microkernel Construction" (1995); P8 — Anderson et al., scheduler activations (1992)

Liedtke argues a microkernel should minimize mechanisms, keep policy outside the kernel, and optimize the kernel-user address-space bottleneck without becoming a policy engine. Scheduler activations (P8) are the analogous user-level policy split for thread scheduling: the kernel supplies processors/events, user-level runtimes choose scheduling policy and report resource needs. Together they establish that mechanism/policy separation is implementable, while also showing that IPC, upcalls, and address-space switching become first-order performance and correctness surfaces. Liedtke also argues that *the microkernel itself is inherently processor-specific/non-portable*, while making the rest of the OS more portable—a direct warning for a from-scratch portable Blood kernel. **Relevance:** a microkernel is not automatically modular, portable, or low-overhead, and user-level policy must be included in verification, scheduling, and fault-recovery design.

### P7 — Engler, Kaashoek, and O'Toole, "Exokernel" (1995)

Securely exports low-level resources to untrusted library OSes; Aegis/ExOS prototype had huge microbenchmark speedups over Ultrix, but lacked swap and broad compatibility and left resource abuse partly to social mechanisms. **Relevance:** maximum app-level extensibility can be achieved, but a general desktop still needs accounting, fairness, compatibility, and a stable libOS ecosystem.

### P9 — Klein et al., "seL4: Formal Verification of an OS Kernel" (2009); current seL4 documentation [S13]

Shows machine-checked functional correctness of a real microkernel implementation for validated configurations, plus integrity/confidentiality/isolation proofs in subsets, with fast IPC in cycles. Its assumptions are the main transferable result: assembly, boot code, hardware/cache/TLB, DMA, and timing side channels are outside or only partially inside the proof; not all properties hold on all configs (e.g., current AArch64 security proofs listed as integrity only with confidentiality in progress). **Relevance:** verification is a compositional obligation. The system must prove or otherwise handle drivers, boot, DMA, configuration policy, side channels, and application behavior.

### P10 — Shapiro, Smith, and Farber, "EROS: A Fast Capability System" (1999)

Capability OS with transparent single-level-store persistence; periodic consistency-checked snapshots; microbenchmarks comparable to Linux on 6/7 tests (some faster, trivial syscall slower). Explicitly lacked ported apps and networking at evaluation time. **Relevance:** capability/persistence performance objections are not decisive on microbenchmarks, but microbenchmarks do not prove end-user viability; recovery semantics and object dependency graphs are hard (EROS snapshots whole-machine state; user data journaling must respect causal order).

### P11 — Watson et al., "Capsicum: Practical Capabilities for UNIX" (2010)

Extends UNIX rather than replacing it: capability mode and file-descriptor capabilities sandbox `tcpdump` in ~10 lines and Chromium in ~100, with small syscall overhead, ~2.4 ms gzip startup cost, and `cap_enter` faster than chroot+setuid. Requires application modification to benefit. **Relevance:** incremental capability adoption can deliver real containment inside a large OS; "we have capabilities" only matters where all authority flows through them.

### P12 — Miller, "Robust Composition" (2006)

The object-capability thesis: authority should be explicitly held and delegated, with no ambient ability to bypass it, and composition should preserve confinement. **Relevance:** an agent that inherits a Unix user ID plus root prompt has ambient authority no matter how its text policy is worded. Least privilege needs a design where authority is granted, attenuable, and revocable per component/action.

### P30, P31 — Hunt/Larus and the Singularity System (2007, 2010)

Sealed processes + SIPs rely on language safety/channel contracts instead of hardware address spaces; sealing prohibits dynamic loading/self-modifying code/shared writable memory. Performance was competitive in some benchmarks; restrictions require out-of-process extensions and message contracts, and GC in kernel, dual type systems, and incomplete C# remained rough spots. **Relevance:** language-based isolation gives fast fine-grained composition but conflicts with mutable extension/JIT/shared-state models and shifts assurance to verification/compiler.

### P29, P32–P35 — Rust/language isolation evidence

- **RustBelt (P29):** formal safety results depend on safe/unsafe encapsulation and a specified core; safe abstractions can be unsound if `unsafe` invariants are wrong.
- **Theseus (P32):** cell-based Rust OS; fault injection 800,000 faults -> 0.083% observable failures; recovered 69% of manifested failures, with 31% largely due to missing asynchronous unwinding/cleanup, hangs, and loader/unwinder faults.
- **RedLeaf (P33):** Rust domains, 10 Gbps ixgbe/NVMe drivers matching DPDK/SPDK; trusts compiler, core/unsafe crates, IDL compiler, and trusted build environment.
- **Omniglot (P34):** even memory-isolated foreign libraries can violate Rust's soundness through ABI/aliasing/layout mismatches; strong isolation + concurrency restrictions are required for sound FFI.
- **Isolation in Rust (P35):** type safety alone does not provide fault isolation or clean termination; shared semantically rich state defeats failure containment.

**Relevance:** all-Blood must enumerate unsafe/FFI/DMA/compiler/runtime assumptions and design cancellation, cleanup, and state ownership for recovery. A single safe language does not eliminate those obligations. Fault injection on Theseus also shows recovery rates must be measured separately from isolation rates.

### P36 — Madhavapeddy et al., "Unikernels" (2013)

MirageOS compiles OCaml into sealed single-address-space appliances; small images (~183.5 kB DNS vs 462 MB Linux VM) and comparable network performance in tested cases; depends on Xen/dom0, preallocates memory, single-core in the paper, and requires reimplementation of legacy stacks. **Relevance:** strong for appliances and reducing TCB; not a template for a multi-user desktop with dynamic apps and broad hardware.

## 2. Distributed systems

### P13–P16 — Ordering, impossibility, and consensus

- **Lamport clocks (P13):** without a global clock, event order is partial; logical clocks provide causal ordering, not wall-clock simultaneity.
- **FLP (P14):** deterministic consensus with one crash cannot guarantee both safety and termination in a fully asynchronous message system.
- **CAP (P15):** under a network partition one must trade consistency and availability (the precise definitions matter; "pick two" is shorthand).
- **Raft (P16):** an understandable replicated-log consensus design for leader-based state machines; assumes reliable failure detection/terms and a majority quorum.

**Relevance:** distributed OS features (sync, remote home, shared identity, replicated package databases, agent state across machines) cannot promise local-looking synchronous semantics across partitions. Any guarantee must be stated with its failure model and quorum assumptions.

### P17–P20 — Distributed OS designs

- **Tanenbaum/van Renesse (P17):** frames distributed OS design space and the difficulty of transparency.
- **Amoeba (P18):** capability-protected objects and service RPC over a processor pool; performance was strong for its hardware but architecture assumed a pool of machines/specialized servers.
- **Sprite (P19):** coherent client caches, versioning, process migration; local-like semantics require server coordination on open/close and explicit state transfer; consistency is not application synchronization.
- **V (P20):** distributed kernel and protocol-centric naming/IPC; optimized request-response remotely; invalid name vs unreachable manager ambiguity needed extra mechanisms.

**Relevance:** distributed transparency is a policy choice with runtime and failure costs. A desktop can be local-first, but remote features must expose uncertainty and support partial failure.

### P21–P23 — Plan 9 and Inferno

Plan 9 composes per-process namespaces from file-like resources via 9P; no conventional superuser, hostowner controls local resources, factotum holds authentication secrets; namespaces can be restricted but are not automatically confinement boundaries. Inferno extends this with a portable type-safe Limbo VM/garbage collector and Styx/9P across hosted/standalone environments, including tiny machines. **Relevance:** uniform protocols and private namespaces are excellent extensibility/composability tools; revocation and non-rebindability are prerequisites for using them as security boundaries. Inferno also shows a language VM OS can be portable, but never proved a broad desktop ecosystem.

### P24 — Baumann et al., "The Multikernel" (2009)

Treats multicore as a distributed system: per-core monitors, explicit messages, replicated OS state, hardware knowledge base. Demonstrates scalable microbenchmark protocols and ordinary compute performance, but authors explicitly avoid quantitative macro conclusions and did not test complex apps or storage; consistency protocols/developer burden rise. **Relevance:** a multikernel is a serious research architecture, not a shortcut to a simple verified desktop.

## 3. Packaging, reproducibility, and supply chain

### P25 — Dolstra et al., "Nix" (2004)

Content-addressed isolated store, closures, atomic upgrades/downgrades, multi-version coexistence, safe GC, policy-free mechanisms. **Relevance:** the formal separation of build-time composition from runtime activation is reusable regardless of package manager.

### P26 — Dolstra, Löh, Pierron, "NixOS" (2008/2010)

Builds static system parts declaratively from a pure functional spec; generation selection atomic, boot menu rollback; explicitly admits activation is an imperative sequence where old/new mixed state can be observed and a crash leads to either old or new generation only at boot. **Relevance:** state this limitation in any OS claiming atomic updates. "Atomic upgrade" must specify selection, activation, and boot separately.

### P27, P28 — Empirical reproducibility

- ICSE-NIER 2024 (P27): across historic nixpkgs revisions, ~99.99% identical output paths and 99.94% rebuild success in one sample, with failures from sandbox leakage, flaky tests, and stale assumptions.
- EMSE 2026 (P28): ~1.321 million builds; near-universal rebuildability, bitwise reproducibility rising to 93% in 2024 from 35% in earlier years; dates and flaky tests are major causes.

**Relevance:** functional deployment greatly improves rebuildability, but bitwise reproduction is an empirical property requiring work and ongoing tests; 100% reproducibility is not automatic. Build sandboxes are for dependency correctness first, not a proven security boundary (see Lix/Nix docs S12).

### P40 — Courtès, "Building a Secure Software Supply Chain with GNU Guix" (2022)

Functional deployment + signed substitutes + hermetic builds aid verification, but trusting built binaries still bottoms out in a bootstrap seed; GNU Mes/Guix reduced opaque binary seeds from ~250 MB toward a tiny hex0 seed, possible because of years of bootstrapping work. Still excludes kernel/hardware/firmware trust. **Relevance:** Blood must design a bootstrap story; a compiler written in itself plus LLVM/Clang repeats the traditional opaque-seed problem unless a diverse/verifiable build path is specified.

## 4. HCI and human/agent interaction

### P41, P42 — Performance and interaction paradigms

- **Card/Moran/Newell KLM (P41):** predicts expert task time from keystroke/mouse/mental preparation operations. It models skilled, procedural tasks, not learning or disruption.
- **Shneiderman direct manipulation (P42):** visible objects, rapid incremental reversible actions, direct manipulation of interest lead to usability advantages over command syntax for many tasks.

**Relevance:** keyboard-first/tiling interfaces can be fast for trained users, but KLM does not justify defaults for novices, motor-impaired users, non-US keyboard layouts, low-vision users, or errors; direct manipulation is a competing interaction model with empirical advantages and costs. There is no controlled literature here showing a tiling compositor is better for the general population.

### P43 — Whitten and Tygar, "Why Johnny Can't Encrypt" (1999)

12 educated email users, 90 minutes, PGP 5.0: only about one third correctly signed/encrypted; a quarter sent the secret unencrypted thinking it was protected; failure tied to mental-model mismatch and interface design, not lack of intelligence. **Relevance:** security controls whose model cannot be understood (capabilities, mount namespaces, agent permission screens) will fail in routine use. Usable security requires matching user intent and safe defaults, not more warnings.

### P44 — Adams and Sasse, "Users Are Not the Enemy" (1999)

Password compliance improves when security fits user goals and organizational context; treating users as adversaries who ignore rules misses why controls fail. **Relevance:** agent/OS permission prompts and security policy must align with tasks or they cause workarounds, sharing, and habituation.

### P45 — Ko et al., "The State of the Art in End-User Software Engineering" (2011)

Configuring an OS is end-user programming: users face requirements, reuse, integration, testing, and debugging with weak oracles and overconfidence; debugging is hypothesis-driven and often "quick and dirty", which introduces more errors; tools like Whyline (execution-history explanations) reduce debugging time. **Relevance:** declarative OS config and agent-edited configuration need explanations of *why* a value/state resulted, incremental verification, and small reversible changes—not just a text diff.

### P46 — Amershi et al., "Guidelines for Human-AI Interaction" (2019)

18 validated guidelines: make clear what the system can do and how well; support invocation/dismissal/correction; scope services when uncertain; explain why; learn cautiously; convey consequences; provide global controls; notify about changes. Validated with 49 design practitioners on 20 AI products; not an effectiveness trial on an OS agent. **Relevance:** agent OS features should expose capability/confidence, accept correction, allow global kill/control, and announce changes. A shell with auto-approve violates several guidelines by default.

### P47 — Horvitz, "Principles of Mixed-Initiative User Interfaces" (1999)

Agent initiative should depend on uncertainty, expected utility, user attention, and costs of wrong action; support efficient invocation/termination, graceful degradation, and collaborative refinement. **Relevance:** an OS agent should do less when uncertain and make correction/undo cheap. Approvals presented at the wrong time are a cost, not a safety guarantee.

### P48 — Lee and See, "Trust in Automation: Designing for Appropriate Reliance" (2004)

Trust guides reliance under complexity/uncertainty; overtrust causes misuse, undertrust causes disuse. Calibration, resolution, and specificity of trust matter; highly reliable automation can reduce vigilance. **Relevance:** adding agent capabilities and auto-confirm modes creates overtrust risk; reliability displays, scope limits, and forced checkpoints matter, and more automation can reduce the human's detection of failures.

### P49 — Greshake et al., "Indirect Prompt Injection" (2023)

LLM-integrated apps blur data and instructions; adversarial text in retrieved web pages, code comments, or documents can cause data theft, worming, persistent memory poisoning, and control of API calls/actions. Demonstrated on Bing Chat sidebar and synthetic apps; evaluation limitations noted (not quantitative in-the-wild rates). **Relevance:** any OS agent that reads email/web/code/crash logs and can call tools or shell is exposed. Filtering the direct chat interface does not fix indirect injection. The authority boundary must limit what injected instructions can do even if the model is fully persuaded.

## What the literature collectively says—and does not say

**Supported:**
- Complex OS security must be designed, mediated, least-privilege, and psychologically usable; add-ons to an existing ambient-authority model rarely provide the same assurance. [P2, P11, P38]
- Isolation works, but recovery, composition, and end-to-end properties require explicit mechanisms and assumptions. [P9, P32–P35]
- Reproducible deployment is a proven engineering advantage, bounded by mutable state, activation, and bootstrap trust. [P25–P28, P40]
- Human and agent performance/trust depends on interaction model and error/recovery design, not just raw feature availability. [P41–P49]

**Not established by these sources:**
- That any particular kernel architecture, capability system, packaging model, language, or interaction default is best for an Ubuntu-equivalent desktop.
- That the measured results generalize across hardware generations, application suites, or non-server workloads.
- That a safe language, verified kernel, atomic image, or approval dialog alone suffices for security or usability.
- That formal methods can prove a whole general-purpose OS's correctness or that a bug-free specification would satisfy users' real goals.

Those gaps are why the next two files separate architectural comparison from a decision.
