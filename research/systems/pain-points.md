# Pain points, root causes, and elimination layers

This table records what is actually broken or costly, for whom, why, and what would have to be true to remove or contain it. "Eliminate" is used strictly: many items can only be **contained**, **relocated**, or **made explicit**, with residual risk.

## Layer key

- **L0** silicon, microcode, firmware, physical device
- **L1** boot chain, root of trust, verified/measured boot
- **L2** kernel/hypervisor and privilege boundary
- **L3** device drivers, DMA/IOMMU, resource mediation
- **L4** OS services: IPC, filesystems, namespaces, process/session model, auth
- **L5** language, compiler, runtime, FFI, verification
- **L6** applications, per-app state/sandbox, plugin runtimes
- **L7** deployment, build, updates, supply chain, configuration
- **L8** UI, interaction design, settings, accessibility, agent UX/permissions
- **L9** governance, upstream contract, funding, maintenance process

## Summary

The recurring pattern is **boundary leakage**: a guarantee is claimed at one layer (Nix closure, kernel proof, language safety, agent approval, atomic generation) while authority, state, or failure modes cross into another layer that does not uphold it. Most pain cannot be eliminated at the layer where the symptom appears.

| ID | Pain | Primary elimination/containment layers | Evidence grade |
|---|---|---|---|
| PP-1 | Imperative package/file conflicts and non-atomic updates | L7 + L4/L6 state boundary | E2–E3 |
| PP-2 | Declarative configuration UX and diagnostics | L5 + L8 | E2 |
| PP-3 | Atomic selection is not atomic activation/rollback | L4 + L7 | E1–E2 |
| PP-4 | Mutable home/schema state outlives rollback | L6 + L7 | E2–E3 |
| PP-5 | Downstream vendor/reimplementation churn | L9 + L7 contract | E2–E3 |
| PP-6 | Runtime state escapes declarative closure | L6 + L7 | E2–E3 |
| PP-7 | Hardware/firmware/driver qualification gap | L2/L3 + qualification process | E1–E2 |
| PP-8 | Human defaults, accessibility, localization | L8 + L4 services | E3 + E1(HCI) |
| PP-9 | Security UX, approval fatigue, ambient authority | L4/L6 + L8 | E1(HCI) |
| PP-10 | Agent authority and indirect prompt injection | L4/L6 + L8 | E2 |
| PP-11 | Agent observability, stale state, docs drift | L4/L8 API + L7 | E2–E3 |
| PP-12 | Safe language/compiler/unsafe/FFI assumptions | L5 + L3/L4 + L1/L7 | E2–E3 |
| PP-13 | Verification scope and composition | L5/L2 + verification architecture | E1 |
| PP-14 | Driver isolation vs. recovery/compatibility | L2/L3 + protocols | E1–E3 |
| PP-15 | Distributed consistency and partial failure | L4/L7 protocols | E1 |
| PP-16 | Supply chain, bootstrap, and trust roots | L7 + L5/L1 | E2 |
| PP-17 | Build/closure/performance cost | L7 + L2/L3 | E2–E3 |
| PP-18 | Governance and maintenance capacity | L9 | E3 |

---

## PP-1 — Imperative package/file conflicts and non-atomic updates

**Observation/evidence.** Omarchy's own withdrawn plan lists pacman conflict quarantine (~150 lines), `/etc` overrides copied by scriptlets, an ALPM hook to stop direct upgrades, external keyring bootstrap, non-atomic updates patched with Snapper/Limine snapshots, and a 2,389-line v3→v4 upgrade script. It also notes unsigned AUR build scripts and one hardware repo with `SigLevel = Never`. [S6] The manual states `/home` is not restored and that config/migration records remain. [S7] Issue #5916 shows configs broken after root rollback; #9828 shows migrations silently skipped after rollback because their completion markers live in `/home`. [S8]

**Affected users/conditions.** All Omarchy users; worst under mixed pacman/AUR/snapshots, power loss or interruption mid-upgrade, T2 hardware, and rollback across feature releases.

**Root cause.** A shared mutable file tree and package database are mutated by imperative scripts and package hooks; several independent stores of state (root, `/home`, `/etc`, bootloader, package cache, migrations) have no single transaction or invariant check. Rollback restores one store without reconciling another.

**Architectural assumption exposed.** "Coordination tooling on top of an imperative package manager can make system updates coherent." It cannot make cross-store activation atomic; package ownership conflicts are structural.

**Validity.** The plan is Omarchy's self-analysis (E3); the manual and reproducible issue reports confirm specific failures (E3). Nix removes file conflicts/closure mutation (E1 evidence for those properties in P25–P27) but does not solve activation or home state (see PP-3, PP-4). No controlled comparison of update failure rates exists.

**Elimination layer.** L7 for immutable/atomic content and ownership; L4/L6 for state schema and migration receipts. Cannot eliminate mutable user/app state; contain it in declared, versioned state.

**Verification.** Fault-inject power loss at each install/update/activation step; verify boot into either old or fully activated new state; test rollback across a config-format migration and a subsequent update; file-conflict/ownership and unowned-file tests; offline/allowlisted mirror tests; ensure migration receipts check actual invariants, not just existence.

## PP-2 — Declarative configuration UX and diagnostics

**Observation/evidence.** 2025 Nix survey (3,399 self-selected responses): only **4.0%** claim to understand every error message; **47.6%** want error messages improved; **50.3%** flakes (experimental) and **31.2%** language usability are top improvement areas; **82.5%** have under four years of experience. [S9] Flakes remain formally experimental and can change. [S12] nixarchy's troubleshooting docs explain common Nix errors such as an untracked file being absent from a flake's Git tree, `infinite recursion` showing where evaluation stopped rather than where the loop closed, option typos vs wrong module set, and conflicting definitions; the project built `nixarchy explain` and a local option/package index partly because agents and humans misremember option names. [S1]

**Affected users/conditions.** Newcomers, infrequent users, people customizing desktop/hardware, maintainers, agents composing config from imperfect memory; worst when changes fail before activation.

**Root cause.** A lazy, untyped functional language with multi-stage evaluation (eval vs build vs activation), open module composition and overrides, and errors distant from the user's intent. The conceptual model is declarative while users know desired system behavior; error text is not a stable machine-readable diagnostic.

**Architectural assumption exposed.** "A declarative specification is self-explanatory and errors are exceptional." For most users, configuration/debugging *is* the primary interface; the specification language is part of OS UX.

**Validity.** Strong aggregate evidence of perceived difficulty (E2), but self-selected respondents, no Arch control group, and no direct task success measure. nixarchy's examples are source-grounded E3, not broad prevalence.

**Elimination layer.** L5 config language/evaluator (typed schemas, constrained editors, stable diagnostic codes, explanations tied to source and current value) and L8 UI (task-oriented pickers, preview, undo). L4 only supplies state queries.

**Verification.** Task-based studies across novices and experienced users: time-to-first-change, comprehension of 10 canonical errors, recovery rate, frequency of "successful command that did nothing"; stable diagnostic codes; automated tests that every doc/example option exists for the pinned system.

## PP-3 — Atomic selection is not atomic activation or rollback

**Observation/evidence.** NixOS's foundational paper states that build/profile selection is atomic but activation is imperative and can expose mixed old/new services; boot is atomic only with respect to the chosen generation. [P26] Current `switch-to-configuration` runs stop units → activation script → daemon-reload → reload/restart/start; failures can leave units failed with the new generation already selected. [S18] The Omarchy Nix plan explicitly corrected "atomic" to "atomic selection, not activation" and proposed reboot staging. [S6] nixarchy documents that after a rebuild, the already-running session keeps the old `PATH`/`OMARCHY_PATH`; checking the new command at its full path passes while the keybinding invokes the old one. [S1]

**Affected users/conditions.** Users doing live system changes, long-lived sessions/terminals/agents, stateful services, kernel/initramfs/graphics/driver updates.

**Root cause.** Immutable files are not the only system state. Running processes, service supervisors, sessions, sockets, migrations, and boot defaults are mutable and interdependent; there is no general transactional boundary across them.

**Architectural assumption exposed.** "An immutable generation/snapshot makes the running system switch atomically." Atomic selection and boot-from-scratch are real but narrower properties.

**Validity.** Directly stated in NixOS's own paper and documentation (E1/E2 for the mechanism); session staleness is project-documented (E3); failure prevalence across users is not measured.

**Elimination layer.** L4 (session/process model, supervision, service handoff) + L7 (staged activation, reboot-on-risk changes, health checks, boot transaction). Cannot eliminate the sequential nature of handing over independent live services.

**Verification.** Fault injection at every activation step; health-check failure forces bounded rollback or boot-menu fallback; verify old/new session environments; service socket/handoff continuity test; rollback test with stateful service and external clients; prove boot default only advances after verification.

## PP-4 — Mutable home and schema state outlive rollback

**Observation/evidence.** Omarchy snapshots restore root, not `/home` or `~/.config`; its manual warns that older releases may not read newer config formats and that migration records in `/home` stay marked done even when root changes were rolled back. [S7] #5916 documents Lua configs left behind after rollback from 3.8.0; #9828 documents the general migration-marker flaw and notes migrations may also change `/home` state, producing a mixed state. [S8] In NixOS ports, user profiles installed by OmniXY live outside the flake; nixarchy allows runtime theme/plugin git installs; zicochaos documents an app writing a user desktop entry that shadows packaged state. [S1–S3]

**Affected users/conditions.** Anyone rolling back across a feature/config-format change; shared-home dual-boot; users who installed apps via profiles/Flatpak/self-updaters; agents that assume rollback reverted a change.

**Root cause.** Data and schema are not partitioned by owning version; forward-only migrations and sticky completion markers make rollback non-invertible by construction. User data must survive rollback (backups cannot be the system rollback), but app *schema/state compatibility* is a separate problem that no root snapshot solves.

**Architectural assumption exposed.** "Restoring the OS root restores a usable system." Only if all state touched by the version transition is versioned/checkpointed or migrated compatibly.

**Validity.** Direct manual statements and an independently verified issue (E2–E3). Generalizes strongly to any OS with separate user state; prevalence is not quantified.

**Elimination layer.** L6/L7 versioned state formats, migration receipts checking invariants, state checkpoints/transactions, per-generation home profiles or compatibility layers. Cannot eliminate need for user data; can eliminate silent mixed states.

**Verification.** Install v1, create user data, upgrade to v2 with schema migration, roll back to v1, verify apps/data; upgrade again and verify migrations reapply; snapshot `/home` before cutover and test restore while preserving post-cutover writes; fuzz interrupted migrations; verify markers match actual filesystem/service invariants.

## PP-5 — Downstream vendor/reimplementation churn

**Observation/evidence.** nixarchy carries a 2,587-line Omarchy derivation with 139 `substituteInPlace`, 41 patch calls, 26 patches, and visible count drift inside its README; it tracks upstream releases with anchor checks and an automated bump/decision workflow. [S1] zicochaos had 46 checks but only x86_64, with physical GPU verification pending on its snapshot. [S2] The native reimplementation `henrysipp/omarchy-nix` explicitly gave up full parity and became inactive; `atqamz/omanixy` was archived; upstream's Nix plan was withdrawn after three days. [S4–S6]

**Affected users/conditions.** Downstream maintainers, users on new upstream releases, non-x86 architectures, users whose config or menu item is unmapped, agents following stale upstream skills.

**Root cause.** No stable interface between desktop, distro, package manager, session and apps. Upstream is fast-moving and controls UX decisions; downstream either patches many assumptions (vendor) or duplicates features (reimplement) and falls behind. Maintainer capacity is small relative to breadth.

**Architectural assumption exposed.** "A downstream can cheaply track a large opinionated desktop by vendoring or rewriting it." The difference between nice defaults and an OS is an integration contract.

**Validity.** Multiple independent projects and commit evidence make the maintenance-cost claim strong (E2–E3). Stars/abandonment have confounders (funding, author priorities); doesn't prove every integration model fails.

**Elimination layer.** L9 governance/stable upstream contract + L7 packaging/adapters with explicit compatibility surface. Cannot eliminate upstream change; can make the contract testable and the cost visible.

**Verification.** Bump-time anchor/API/contract checks; unmapped-feature decisions with reasons; CI on every supported architecture; measured human/automation cost per upstream release; policy for upstream divergence and fork/escrow.

## PP-6 — Runtime state escapes the declarative closure

**Observation/evidence.** Themes/plugins in nixarchy install from git at runtime; zicochaos notes duplicate nixpkgs closures (~360 packages/1.7 GiB) if follows are omitted and an app-owned desktop entry that can shadow packaged files across GC; OmniXY installs packages into a mutable Nix profile at runtime. [S1–S3] Omarchy manual says Hermes and OpenClaw set up self-updating copies; packages update themselves otherwise; Nix's own manual warns trusted users are effectively root and its build sandbox is not a strong security boundary. [S7, S12] Fedora's layered package model warns of base-package replacement conflicts and `/opt` issues. [S17]

**Affected users/conditions.** Users mixing package managers/profiles, using vendor self-updaters, customizing plugins/themes, or relying on rollback of "the system".

**Root cause.** Application update channels, writable config/data, user-level install locations, dynamically loaded code, and per-process environment are outside the closure/manifest. Multiple package managers compose independently and may disagree about ownership.

**Architectural assumption exposed.** "If the declared closure is correct, the running system is the closure." Coverage ends at the process boundary; apps and users create new state.

**Validity.** Direct source/document evidence (E2); the problem is structural, though a system can choose explicit escape hatches. No evidence that any desktop OS fully closes this without severe compatibility loss.

**Elimination layer.** L6 sandbox/portals/update mediation and L7 manifest/provenance. Contain exceptions as explicitly typed, audited, revocable extensions—not silently.

**Verification.** Runtime drift audit comparing declared vs installed vs running; block or confine self-updaters; inventory every writable path and loader; test rollback with profile/theme/plugin changes; provenance check on runtime extensions; GC dangling-path tests.

## PP-7 — Hardware, firmware, and driver qualification gap

**Observation/evidence.** nixarchy's testing doc records that QEMU's virtualization type caused `nixos-generate-config` to omit firmware/microcode lines; installed machines shipped without firmware and Wi-Fi disappeared after reboot while CI stayed green. It also states it has no real hardware in CI and x86_64 is the fully supported platform. [S1] zicochaos requires x86_64, has physical GPU verification pending for its bump, and documents a Quickshell crash specific to VirtualBox VMSVGA. [S2] Redox is alpha with incomplete ACPI, no Wi-Fi/Bluetooth, only Intel GPU support, firmware fallback rendering, and variable USB support; it suggests virtualization to make hardware the host's problem. [S15] Hurd 2026 relies on userland rump drivers and reports ~75% of Debian archive builds, not hardware completeness. [S16] Genode uses Linux 6.18 driver components and VirtualBox to broaden hardware. [S14] MINIX 3 documents how driver recovery itself is device-dependent. [P37]

**Affected users/conditions.** Anyone on recent laptops/GPUs/docks/printers/cameras/fingerprint readers/wireless chips, suspend/resume, dual GPU, Secure Boot, or non-x86 hardware. The more "Ubuntu-equivalent" the target, the more this dominates.

**Root cause.** Hardware is heterogeneous and underdocumented; firmware/ACPI/power/thermal/GPU stacks are large; virtualization hides exactly the firmware/device details that fail; rewriting every driver is years of work and needs physical test devices.

**Architectural assumption exposed.** "A green VM/integration suite demonstrates a desktop OS." Virtualization tests software logic, not hardware enablement.

**Validity.** Very strong direct evidence from multiple OS projects (E1–E2 for the failures). Doesn't prove a clean-slate OS cannot reach broad support; it does prove that doing so is a funded multi-year qualification effort, not a consequence of kernel architecture.

**Elimination layer.** L2/L3 isolation and driver model; L1 firmware/boot. You cannot eliminate hardware diversity at the kernel layer; you can provide stable driver interfaces, userspace drivers, paravirtualized/virtualized fallback, and a real qualification process. Reusing Linux drivers via containers/VM can improve coverage but changes the independence claim and adds TCB.

**Verification.** Tiered compatibility matrix with named hardware; real-device tests for GPU acceleration, Wi-Fi/Bluetooth, audio, camera, printing, suspend/resume, hotplug, firmware/microcode; power-loss and firmware-update tests; VM tests only as prefilter; user hardware-report pipeline with sanitized logs.

## PP-8 — Human defaults, accessibility, and localization

**Observation/evidence.** One detailed user review of Omarchy reports default 4K output not scaled, a theme with measured contrast ~1.52:1 versus 4.5:1 guidance, a guessed UK keyboard layout with no first-run layout question, no settings UI for scale/layout, uncopyable error text, and an editor choice that blocked exit. [S19] This is a single user's report (E3), not a controlled study, but the issues are concrete and testable. The manual frames Omarchy as intentionally different from Windows/macOS and keyboard/terminal-heavy; first-run questions are limited. [S7] HCI evidence says direct manipulation and keyboard command interaction have different costs; KLM models expert procedural time, not novice learning or accessibility; mental-model mismatch causes security failures and end-user debugging is hypothesis-driven and error-prone. [P41–P43, P45]

**Affected users/conditions.** Low-vision/contrast-sensitive users, motor-impaired users, users needing screen readers or magnification, non-US keyboard/locale/input-method users, touch/mouse users, newcomers, people under time pressure or in error states.

**Root cause.** Defaults encode one expert's taste; theming is separate from accessibility acceptance; low-level config files substitute for discoverable settings; keyboard-first interaction assumes a particular keyboard/layout and memory; shell/QML components can lack complete accessible roles/focus/AT-SPI coverage.

**Architectural assumption exposed.** "Keyboard-first, tiling, terminal-native defaults generalize and are self-evidently better." They may be better for a trained subset; universality and accessibility are empirical and design properties, not taste.

**Validity.** The HCI principles are well-supported (E1–E2), but there is little direct controlled HCI research on Omarchy/tiling desktops. The first-impressions review is anecdotal; contrast/scale are objective if reproduced on the tested build. Avoid overgeneralizing one reviewer to all users.

**Elimination layer.** L8 (settings, onboarding, scale/contrast, keyboard/locale/input selection, discoverability) + L4 (accessibility bus/API, focus, screen reader semantics). Human diversity cannot be eliminated; defaults can be adjustable and tested across populations.

**Verification.** WCAG contrast and scaling checks on every default theme; AT-SPI/screen-reader task matrix; keyboard-only and pointer-only task tests; locale/keyboard/IME matrix; first-run keyboard/scale/locale detection; usability studies with novices and users with disabilities; error text must be selectable/copyable and explained.

## PP-9 — Security UX, approval fatigue, and ambient authority

**Observation/evidence.** PGP 5.0: only about a third of 12 educated users could correctly encrypt in 90 minutes, and a quarter exposed secrets while believing encryption occurred—despite a polished GUI. [P43] Saltzer/Schroeder state that if protection doesn't match the user's mental model, errors are inevitable. [P2] Lee/See show overtrust and undertrust under complexity; more reliable automation can reduce vigilance. [P48] Omarchy offers timed/permanent passwordless sudo specifically for agent work and warns "anything running as your user can do anything as root"; its agent shortcuts run auto-approving modes. [S7] nixarchy's plugin audit warns prompt injection can still make an agent run commands as the user. [S1]

**Affected users/conditions.** Users granting sudo/agent capabilities, relying on permission dialogs, non-experts configuring security, anyone tempted to disable warnings or choose "permanent" for convenience.

**Root cause.** Coarse ambient authority (one user ID/root) forces broad consent; repeated warnings become noise; security policy is expressed in technical primitives unrelated to the user's goal. Once an agent or script runs as the user, no per-action prompt reliably bounds the damage.

**Architectural assumption exposed.** "A confirmation prompt or warning calibrates trust and enforces intent." Prompts only mediate the exact operation shown; they do not create least privilege or prevent derived actions.

**Validity.** HCI security findings are strong within their studies (E1–E2), though not measured on Omarchy. The design conclusion (scope authority rather than rely on prompts) follows from both usability and capability principles.

**Elimination layer.** L4/L6 fine-grained capabilities, per-resource/action grants, revocation, isolation; L8 just-in-time scoped consent and transparent consequence display. Cannot eliminate user mistakes; can make the safe path automatic and narrow blast radius.

**Verification.** Task usability studies measuring dangerous errors and comprehension; number and scope of approvals per task; whether a denied action remains denied through indirect paths; revocation test; verify default path uses least authority; detect dark patterns like "permanent" defaults.

## PP-10 — Agent authority and indirect prompt injection

**Observation/evidence.** Greshake et al. show indirect prompt injection through retrieved web content, code comments, or memory can steer tool/API calls, exfiltrate data, persist across sessions, and act like arbitrary code execution in LLM-integrated apps. [P49] Omarchy gives a default agent crash dumps and skills and launches unattended auto-approving modes; passwordless sudo can be granted to let an agent do system work; account copying moves credentials over SSH. [S7] nixarchy explicitly warns that a prompt injection hidden in a plugin could make an auto-approve agent run commands while auditing untrusted code. [S1]

**Affected users/conditions.** Anyone using an OS agent that reads untrusted files/web/email/code/crash dumps and has shell, filesystem, credentials, root, or network access—especially with auto-approve or passwordless sudo.

**Root cause.** Instructions and data share the same text channel; a capable model can be persuaded by content it is asked to inspect. The agent's ambient user authority is far broader than the immediate task, and model-level filtering cannot guarantee exclusion of adversarial instructions.

**Architectural assumption exposed.** "If the user asked the agent to fix the system, any command the agent runs is authorized" and "model safety/alignment is the security boundary." Authority must be enforceable outside the model.

**Validity.** Direct demonstrations of the attack class (E2); no precise incident prevalence for desktop OS agents. The architectural conclusion is strong because it does not depend on a particular jailbreak succeeding against a particular model.

**Elimination layer.** L6 agent runtime sandbox + L4 capability enforcement + L8 scoped approval. Input filters, instruction delimiters, and model training are mitigations only. Cannot guarantee the model's judgment; contain what a persuaded agent can do.

**Verification.** Red-team with malicious repository comments, crash dumps, HTML, plugin manifests, and memory poisoning; assert no read/write beyond granted scope, no root, no secret exfiltration, no persistent infection; default-deny auto-approve; audit log and revocation; test recovery after an agent deletes/modifies user state.

## PP-11 — Agent observability, stale state, and documentation drift

**Observation/evidence.** nixarchy records that agents confidently name removed/renamed NixOS options; it added a live option index/MCP server. Upstream skill paths `/usr/share/omarchy` and `omarchy pkg add` cause agents to try `pacman` then `nix profile install`, which appears to work and disappears on rebuild. After a rebuild, an agent running the new script at its full path sees success while the keybinding still runs the old session's binary. [S1] Omarchy's own skills are called experimental and model-dependent. [S7] Nix survey shows poor error comprehension and language usability. [S9] Packaged agents sometimes have their own updaters disabled/overridden with system packages; app state can be written outside packaged files. [S2, S7]

**Affected users/conditions.** Agents performing system changes, their owners reviewing them, maintainers using agent automation, GUI agents relying on accessibility/browser APIs.

**Root cause.** No stable, versioned, machine-readable representation of current OS state, capabilities, actions, and diagnostics; observation relies on parsing human text, stale skill files, process environments, and screenshot/GUI automation.

**Architectural assumption exposed.** "A shell plus natural-language docs/skills is enough to make the OS agent-usable." A shell is an action interface without structured introspection; docs drift from the installed generation.

**Validity.** Direct engineering evidence from one comprehensive port (E3), corroborated by Nix survey and multiple project artifacts. No standardized benchmark of OS-agent success yet.

**Elimination layer.** L4/L8 structured system API: versioned state queries, current-generation session identity, structured diagnostics with codes/fixes, capability/action manifests, accessible GUI automation interfaces, deterministic preview/apply/verify. L7 pins docs/index to the same closure.

**Verification.** Agent task suite with stale sessions, renamed options, missing files, permission errors; measure silent-failure rate; require querying actual system state; test that GUI surfaces are reachable through documented accessibility APIs; compare human vs agent recovery; ensure actions are idempotent/verifiable.

## PP-12 — Safe language, compiler, unsafe code, and FFI

**Observation/evidence.** Blood's README says it is early pre-alpha, no backward compatibility before 1.0; `.github/SECURITY.md` states the ownership checker has known gaps, memory safety depends on compiler/runtime/`std`/LLVM/native code, `std.Unsafe` exists, downloaded native code is trusted and not a sandbox, contracts are runtime checks not proofs, and crypto/TLS are unaudited. [S10] The experimental Z80 port shows freestanding feasibility but also limits: unoptimized compiler failure, bump-only allocation, size explosion, external fork. [S11] Rust evidence: RustBelt requires unsafe encapsulation; Omniglot shows ABI/aliasing/FFI can violate soundness even with memory isolation; RedLeaf trusts compiler/unsafe/core crates; Theseus recovered only 69% of manifested faults. [P29, P32–P35] Thompson and Guix show bootstrap trust cannot be assumed from self-hosting alone. [P4, P40]

**Affected users/conditions.** Every BloodOS user, especially if Blood is used for kernel, drivers, cryptography, auth, package manager, agent runtime, or updater.

**Root cause.** Type/ownership safety is a property relative to compiler/runtime semantics and safe abstractions; OS code requires raw memory, MMIO/DMA, FFI/native acceleration, and low-level boot/assembly. Memory safety does not imply confidentiality, integrity, least privilege, liveness, or correctness.

**Architectural assumption exposed.** "Writing the OS in a memory-safe language makes the OS secure/correct"—or "all-Blood means no foreign TCB." Neither follows without explicit unsafe/FFI/compiler boundaries and verification.

**Validity.** Direct warnings from Blood's own docs (E1 for existence of gaps); Rust research is analogous evidence (E1 for specific formal/tool boundaries, not proof Blood shares them). No independent audit of Blood is available.

**Elimination layer.** L5 language semantics/compiler/runtime verification; L3/L4 hardware and FFI isolation; L1/L7 audited bootstrap. The residual trusted code cannot be eliminated, only minimized and specified.

**Verification.** Soundness test suite/fuzzing for ownership/effects; audit of all `std.Unsafe`/FFI/DMA sites; formal semantics or refinement for critical kernel components; translation validation or independent compiler/backend check; reproducible/diverse bootstrap builds; third-party crypto/TLS audit; capability tests on host services.

## PP-13 — Verification scope and composition

**Observation/evidence.** seL4 proves kernel functional correctness for validated configs, with binary correctness on some, but documents assumptions: assembly, ~1,200 lines of boot code, hardware/cache/TLB behavior, DMA, and timing channels; not all security properties hold across configs; AArch64 confidentiality was listed in progress. [S13] EROS's microbenchmarks did not include apps/networking. [P10] Barrelfish authors explicitly say their macro evaluation is not conclusive. [P24] Theseus fault injection exposes runtime/compiler gaps. [P32]

**Affected users/conditions.** Systems making high-assurance claims, safety-critical deployments, and anyone reasoning "verified kernel + safe language = trusted OS".

**Root cause.** Proofs are relative to a formal spec and environment; composing separately verified components needs interface/assumption proofs, correct system initialization/config, and hardware/IO mediation. Specification itself may omit desired properties (timing, availability, usability).

**Architectural assumption exposed.** "Component verification composes additively into whole-system assurance." It only does with explicit assume-guarantee contracts and coverage of boot/configuration/drivers/DMA/side channels.

**Validity.** Very strong primary evidence for limits (E1); not an argument against verification—seL4 is among the strongest kernel result available. Scope/prevalence of residual faults is unknown.

**Elimination layer.** Verification architecture across L1–L5 with per-property TCBs, verified initialization/configuration, verified drivers or IOMMU policies, side-channel analysis; cannot prove away physical-world assumptions.

**Verification.** Maintain a property-by-property assurance case; machine-check interface contracts/composition; verify boot and config generators where possible; test proof assumptions deliberately (DMA attack, config mismatch, timing channel, boot tamper); state unverified properties explicitly.

## PP-14 — Driver isolation versus recovery and compatibility

**Observation/evidence.** MINIX 3 user-space drivers deliver 5–10% overhead and automatic recovery in tested cases, but cannot recover semantic misbehavior, depends on protocol retransmission, and suffered up to 62% throughput loss under crash storms. [P37] Theseus isolates cells but only recovered 69% of manifested faults, largely due to missing async unwinding/cleanup and hangs. [P32] Genode restarts a failed USB host driver without disturbing clients when designed as a replaceable component. [S14] Redox has user-space drivers but a narrow hardware set; Singularity's sealed model forbids in-process dynamic extensions. [S15, P30]

**Affected users/conditions.** Users with buggy or malicious device firmware/drivers; devices that hang or lose state; systems requiring hotplug/restart without session loss.

**Root cause.** Drivers combine complex hardware protocols, DMA/MMIO privilege, and per-device state. Isolation prevents memory corruption but not device lockups, wrong output, or lost in-flight state; restart requires state ownership and idempotent recovery. Compatibility with existing drivers pulls in a large C/Linux TCB.

**Architectural assumption exposed.** "Moving drivers to user space/safe language makes them reliable and secure." It can localize faults; recovery and semantic correctness are separate design goals.

**Validity.** Strong prototype evidence (E1–E3) with limited driver/hardware coverage; results do not generalize automatically to GPU/network/storage stacks.

**Elimination layer.** L2/L3 isolation, IOMMU/DMA restriction, stateless/replayable protocols, supervision, verified wrappers, restartable component boundaries. Semantic/device faults and firmware remain residual.

**Verification.** Kill/fault-inject drivers during I/O; malicious DMA tests with IOMMU; measure recovery time, data integrity, throughput degradation; device hang/reset tests; state audit for leaked resources; sessions survive driver restart.

## PP-15 — Distributed consistency and partial failure

**Observation/evidence.** FLP impossibility of guaranteed async consensus with one crash; CAP consistency/availability tradeoff under partitions; Lamport partial order. [P13–P15] Sprite server coordination for file consistency, explicit distinction from application synchronization; process migration state transfer. [P19] V had ambiguous invalid name vs unreachable manager and needed extra naming/consistency mechanisms. [P20] Plan 9 per-process namespaces and 9P compile remote resources, but security needs non-rebindable restrictions. [P21, P22] Barrelfish applies replication/agreement inside a multicore OS and notes longer latencies/developer burden. [P24]

**Affected users/conditions.** Users relying on online accounts/sync, shared home across machines, remote execution, distributed package stores, cross-device agent sessions, or cloud-backed identity/storage; anyone on flaky networks.

**Root cause.** Asynchrony, independent failures, message loss/reordering, and partition prevent simultaneously guaranteeing liveness and strong consistency in the general case; local syscall semantics do not carry across.

**Architectural assumption exposed.** "Network/cloud transparency can be as reliable and consistent as local filesystem calls without exposing failure modes." Local-first works only if the boundary is explicit.

**Validity.** Formal results robust in their models (E1); engineering systems choose specific tradeoffs. Not every desktop feature requires consensus, so this is a constraint on distribution claims rather than a ban on sync.

**Elimination layer.** L4/L7 protocol semantics: explicit consistency model, local-first/CRDT/version vectors, leases, conflict UX, replication quorum; cannot eliminate FLP/CAP under partitions.

**Verification.** Deterministic simulation with virtual clock/latency/partition/crash injection (per rule 5: replaceable time/resources); protocol model checking; conflict/offline reconciliation tests; no promise of always-available strong consistency; state clearly when data may be stale.

## PP-16 — Supply chain, bootstrap, and trust roots

**Observation/evidence.** Omarchy plan documents unsigned AUR scripts, one repo with `SigLevel = Never`, external keyservers, and per-machine drift. [S6] Nix manual warns `trusted-users` is effectively root and build sandbox's primary goal is reproducibility, not security; Lix's manual explicitly calls its daemon a security non-boundary and says not to build untrusted Nix code on machines needing user isolation. [S12] Blood requires Clang 16+/glibc and emits LLVM IR; its docs recommend `curl | sh` install; crypto/TLS unaudited; a build cache folder from an untrusted repo must not be used. [S10] Thompson and Guix explain why reproducible/self-hosted builds still require trusting a seed/compiler unless bootstrapping is addressed. [P4, P40] Plugin URLs can install without audit; agent account copy transports credentials over SSH. [S1, S7]

**Affected users/conditions.** Every user receiving updates/apps/agents; especially users installing third-party plugins, AUR packages, agents, kernel modules, firmware, or building from source.

**Root cause.** Trust is transitive across package scripts, keyservers, build farms, binary caches, compilers/interpreters, bootstrap seeds, app updaters, model/tool content, and hardware/firmware. Signatures authenticate an output but do not prove source safety; reproducibility verifies mapping, not intent; a compromised compiler can preserve a backdoor.

**Architectural assumption exposed.** "Content-addressed/signed/reproducible supply chain equals trustworthy software" or "self-hosting removes foreign trust." Neither accounts for compromised build credentials/compilers/keys or bootstrap seeds.

**Validity.** Documentation and proofs are strong for specific mechanisms (E1–E2); no independent BloodOS supply-chain audit exists. Trust cannot be zero, so the target is explicit, minimized, diverse, revocable trust.

**Elimination layer.** L7 provenance/signing/hermetic builds/independent rebuilders/allowlists; L1 boot/channel; L5 bootstrappable compiler; L6 plugin/agent permissions. Cannot eliminate hardware/firmware or some seed; make it visible and replaceable.

**Verification.** Clean-room install/update with outbound restricted to first-party hosts; offline rebuild from archive; independent rebuilders compare artifacts; signature/key rotation and compromise drills; bootstrap seed size/audit and diverse double-compilation; build cache poisoning test; SBOM/provenance per artifact; default-deny runtime plugin/agent code.

## PP-17 — Build, closure, and performance cost

**Observation/evidence.** 2025 Nix survey lists performance among top improvement areas (39.2%). [S9] zicochaos reports ~360 duplicated packages/1.7 GiB without follows and local Hyprland compilation on bumps; rebuilds on nixpkgs updates; VM tests add cost. [S2] nixarchy builds a local ~137,000-row option/package index about once per nixpkgs change (~1 minute) and runs many VM tests. [S1] Nix reproducibility study finds remaining failures from dates/flaky tests; achieving 93% bitwise reproducibility took years of ecosystem work. [P27, P28] Microkernel systems show mixed overheads: MINIX 3 5–10% typical, EROS mixed microbench, Theseus/Redox/Genode repair/porting costs. [P10, P32, P37, S14]

**Affected users/conditions.** Users on slow networks, older machines, low storage, or needing urgent updates; developers and CI; agents waiting on rebuild/feedback loops; battery/power-sensitive desktop use.

**Root cause.** Lazy evaluation/derivation graphs, source builds on cache misses, duplicate dependency closures across independent pins, VM/verification costs, and per-component IPC/copying are all real work. Isolation, reproducibility, and low latency pull in different directions.

**Architectural assumption exposed.** "Correctness/isolation has negligible cost" or "binary caches make build cost disappear." Cold paths and edge configurations remain; cache infrastructure and trust are part of architecture.

**Validity.** Survey/self-reports plus specific project measurements (E2–E3); no common benchmark. Performance is workload/hardware-dependent and often improvable with engineering, not fixed by architecture.

**Elimination layer.** L7 shared build graph/cache/dedup/incremental evaluation and L2/L3 zero-copy/fast IPC/shared memory where safe. Some duplication is structurally required for independent lineages; tradeoff must be explicit.

**Verification.** Cold and warm install/update/eval/build times; closure size and cache hit rates; incremental change costs; desktop frame latency, input latency, suspend/resume/power; compile-from-source worst case; no-cache/offline behavior; cache correctness after trust changes.

## PP-18 — Governance and maintenance capacity

**Observation/evidence.** Two Omarchy ports were abandoned/discontinued and upstream withdrew its Nix plan; the most active port still relies on heavy automation and has visible doc/code count drift; Omarchy's agent skills are labeled experimental. [S1, S4–S7] Blood is pre-alpha with a fast-changing compiler and no outside pull requests per its README; its issue count at retrieval was ~2,486, and the Z80 port is a fork not upstream. [S10, S11]

**Affected users/conditions.** Contributors, downstreams, security responders, and users choosing a decade-long platform; worst when a key maintainer leaves or upstream changes direction.

**Root cause.** A full OS has enormous surface area and many fast-moving dependencies; architecture choices determine integration cost, but funding, governance authority, and reviewer capacity determine whether that cost is paid.

**Architectural assumption exposed.** "After the architecture is chosen, maintenance is an implementation detail." Architecture sets the change surface and test burden; it does not supply people.

**Validity.** Project histories strongly document cases (E3); not controlled evidence that a given architecture causes abandonment. Governance/funding are confounders and must be assessed separately.

**Elimination layer.** L9 governance/ownership/contract/scope, automation, and sustainable funding. Cannot eliminate maintenance; can reduce unnecessary surface and make handoff possible.

**Verification.** Track upstream/API count and patch surface; bus factor; time from upstream change to tested release; CI runtime/flakiness; number of unmapped exceptions; external contributors and maintainer load; documented exit/fork/contingency plan.
