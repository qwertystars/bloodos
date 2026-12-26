# Systems research: evidence for a full Ubuntu-equivalent, independent, all-Blood OS

**Status:** research input only. This directory deliberately makes **no architecture selection**. It records evidence, distinguishes observed results from extrapolation, and frames the comparisons so a later decision can use this alongside the other research lanes.

**Scope owned by this lane:** `research/systems/` only. Retrieval date for web and repository sources: **2026-12-26**. No commits, system changes, or delegations were made.

## What "the target" means in this report

The assignment uses three separate goals that should not be collapsed:

1. **Ubuntu-equivalent** — broad commodity-hardware support, a usable general-purpose desktop, multi-user security, install/upgrade/recovery, accessibility and localization, a large application ecosystem, and first-class agent use.
2. **Independent** — the OS does not depend at runtime on Linux, Ubuntu, NixOS, Arch, or another distribution's repositories/caches/package manager. Independence does not by itself settle boot firmware, microcode, or hardware documentation.
3. **All-Blood** — OS components, drivers, services, libraries, apps, and toolchain are written in Blood, subject to whatever minimum non-Blood seed is unavoidable in boot/firmware/compiler bootstrap. Blood is currently early pre-alpha; see `pain-points.md` [S10] and `primary-literature.md`.

"Full" is an acceptance surface, not a slogan. A useful minimum checklist appears in `architecture-comparison.md`. Whether Linux binary compatibility, POSIX source compatibility, or a native-only application model is required is an open decision that changes feasibility more than any single kernel choice.

## Files

- [`nixos-omarchy.md`](nixos-omarchy.md) — source-level study of actual Omarchy-on-NixOS implementations and upstream Omarchy's withdrawn Nix plan.
- [`historical-os.md`](historical-os.md) — historical and experimental systems, what shipped, what failed, and which lessons transfer.
- [`primary-literature.md`](primary-literature.md) — annotated primary literature in OS, distributed systems, security, languages, and HCI.
- [`pain-points.md`](pain-points.md) — the evidence table: affected users/conditions, root cause, exposed architectural assumption, validity, elimination layer, and verification.
- [`architecture-comparison.md`](architecture-comparison.md) — alternatives compared on the eight requested criteria, with conditions and confidence; no winner.
- [`sources.md`](sources.md) — numbered references, pins, and retrieval notes.

## Evidence standard

Every substantive claim is tied to a source and a rough evidence class. Where a claim is an inference from several sources, that is stated.

| Grade | Meaning |
|---|---|
| **E1** | Machine-checked proof, controlled user study, reproducible benchmark, or direct source-code/test artifact with a stated scope. |
| **E2** | Multiple primary artifacts, an empirical survey, or peer-reviewed evaluation; still limited to tested conditions. |
| **E3** | One primary artifact, issue report, engineering report, or prototype result; useful but narrow. |
| **E4** | Commentary, vendor claim, or expert extrapolation without independent measurement. Used only as a lead, not as a load-bearing fact. |

## Cross-cutting findings (not architecture recommendations)

1. **No tested alternative is Ubuntu-equivalent.** The closest general-purpose non-Linux systems are partial: GNU/Hurd reports roughly 75% of the Debian archive building while still being a porting effort; Redox is explicitly alpha with incomplete ACPI, Wi-Fi, Bluetooth, and GPU support; Genode/Sculpt is real and used by its developers but has a far narrower application/hardware surface; seL4 is a verified kernel, not a verified desktop. [S13, S14, S15, P9]
2. **Nix-style declarative systems solve a real class of failures, not the whole class.** They remove file conflicts, enable immutable closures and boot-menu rollback, and achieve high rebuildability. They do not make activation atomic, do not own mutable home state, and do not stop programs from updating themselves. Actual NixOS ports of Omarchy still patch dozens of scripts and replace Arch assumptions. [P24–P27, S1–S3, S6–S8]
3. **The Omarchy ecosystem shows the cost of layer mismatch directly.** Upstream Omarchy briefly proposed replacing Arch with Nix, then withdrew the plan as premature. Meanwhile five materially different NixOS/Omarchy projects appeared: three active vendor ports, one presentation-only integration that was archived, and one native reimplementation that was abandoned for lack of parity. The porting cost is not hypothetical. [S1–S6]
4. **Language safety moves the trusted computing base; it does not erase it.** Rust/Blood-style ownership and type safety remove whole vulnerability classes only under assumptions about unsafe code, FFI, compiler correctness, runtime semantics, and hardware. Singularity, RedLeaf, Theseus, and RustBelt all document this boundary; Blood itself warns of ownership-checker gaps and unaudited cryptography/TLS. [P28–P33, S10]
5. **Formal kernel verification has a precise, narrow meaning.** seL4's proofs are strong for the kernel implementation under stated assumptions, but assume boot code, assembly, hardware, DMA, and (for confidentiality) no timing channels; most configurations do not have every property. A verified kernel under an unverified browser, driver, or policy is not a verified OS. [P9, S13]
6. **"Approval" is not an authority model for agents.** Omarchy launches agents in auto-approving modes and offers passwordless root explicitly for agent work; agent skill/docs/index workarounds exist because stale paths and untyped interfaces make agents fail silently. Indirect prompt injection and usable-security research show that confirmation prompts and warnings cannot carry the whole security burden. [S1, S7, P43, P46–P49]
7. **Distributed guarantees cannot be assumed into a local-looking OS.** FLP and CAP bound consensus/consistency under failures and partitions; Sprite, Amoeba, V, and Plan 9 show both the power and cost of distributed transparency. A desktop OS can choose local-first semantics, but it cannot promise transparent strong consistency and constant availability across partitions. [P13–P21, P23]
8. **The biggest unsolved surface for an all-Blood OS is not a single kernel style; it is breadth.** Hardware bring-up, power management, GPUs, Wi-Fi/Bluetooth, printing, accessibility, offline install/recovery, and application compatibility each have long tails. Every historical attempt that chose a cleaner architecture paid for it in one of these areas. [S13–S15, P35–P37]
9. **Architecture choice and state-management choice are separable.** A microkernel can use immutable images; a monolithic kernel can use declarative deployment; a language-based OS can have mutable `/home`; an image OS can have a verified or unverified kernel. Much of the confusion in the source material comes from treating "NixOS", "microkernel", "safe language", and "capability security" as points on one axis. They are not.

## What remains open (for the selection lane)

These are decision inputs, not answers:

- **Compatibility contract:** native Blood apps only, source-port POSIX/Linux software, binary Linux ABI, or a VM/translation layer. Each changes maintainability, hardware, and security results.
- **Hardware floor:** which architectures, laptops/GPUs, firmware, Secure Boot, TPM, suspend, Wi-Fi/Bluetooth, printers, cameras, and accessibility hardware must be qualified, and at what support tier.
- **Trust model:** single-owner personal device, multi-user workstation, kiosk/appliance, or multi-tenant host. The same mechanism has very different value in each.
- **Agent authority:** what an agent can delegate, whether it can obtain root, how approvals are scoped/revoked, and what constitutes an auditable action. Human approval alone is not an architecture.
- **Non-Blood seed:** whether boot ROM/firmware, microcode, assembly, LLVM/Clang, or a minimal interpreter are permitted, and how the bootstrap chain is audited.
- **Performance baseline:** what workloads and latency/throughput targets count as equivalent; "faster IPC" and "smaller image" do not imply desktop responsiveness.
- **State boundary:** which parts of `/home`, applications, sessions, and services are declared vs. owned by the user/program; how rollback handles forward migrations.
- **Release cadence/governance:** who owns changes, how upstreams are tracked, and how a small team avoids the downstream-port trap seen in nixarchy/Omanixy.

No option should be selected from this document alone; the alternatives in `architecture-comparison.md` are intentionally left unranked overall.

## Method notes (orchestration §0)

- **Order by dependencies:** implementation/source audit first, then historical cases, literature, pain-point synthesis, and architectural comparison; one writer for this directory; no delegated agents.
- **Root-cause guards:** proposals are attached to the layer where the cause lives (see layer key in `pain-points.md`); no blanket rule such as "forbid all dynamic code" or "require verification everywhere" is inferred from a symptom.
- **Re-check decisions:** contradictory evidence was reconciled explicitly—e.g., Nix generation selection is atomic while activation is not; Omarchy's upstream plan was withdrawn and is treated as diagnosis, not adoption; source counts that drift across docs are reported as drift, not copied as truth.
- **Reuse paid-for work:** one pin per repository and one numbered source registry reused across files rather than re-fetching or duplicating claims.
- **Replaceable time/process boundaries:** distributed and recovery verification calls for virtual clocks, deterministic simulation, and targeted fault injection instead of real outages/waits (PP-3, PP-14, PP-15).
- **Cheapest-first verification:** the proposed gates run in order: static/types/anchors → build/reproducibility → deterministic unit/model checks → VM integration → driver fault injection/security red-team → real hardware → human/agent usability studies. Stop at the first failed gate; later stages do not excuse it.

