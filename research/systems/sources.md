# Sources and pins

Retrieved **2026-12-26**. Repository snapshots are pinned to the commit visible from GitHub's API at retrieval; code references in the other files refer to these snapshots. Web pages can change after the retrieval date.

## Implementations, manuals, and current artifacts

| ID | Source | Type / pin |
|---|---|---|
| **S1** | `olafkfreund/nixarchy` — README, `docs/manual/how-this-is-tested.md`, `docs/manual/ai.md`, `docs/manual/plugins.md`, `docs/manual/security.md`, `docs/manual/troubleshooting.md`, `pkgs/omarchy/default.nix`, `pkgs/omarchy/pacman-shim.sh` — https://github.com/olafkfreund/nixarchy | Primary source artifact; commit `c3d8ac4750623a46343c505a7c2c41cce07b2e68` (2026-12-25) |
| **S2** | `zicochaos/omarchy-nix` — README, `docs/UPSTREAM.md`, `docs/install.md`, `pkgs/omarchy.nix`, tests — https://github.com/zicochaos/omarchy-nix | Primary source artifact; commit `5e90563c509b40dd9a29cb023033498ba8dc275f` (2026-10-22 snapshot) |
| **S3** | `TheArctesian/omnixy` — README at commit `b057ba323a2ffea188885a505838164e853d6978` (2026-11-08) — https://github.com/TheArctesian/omnixy | Primary README artifact |
| **S4** | `henrysipp/omarchy-nix` — README at commit `308e0f85a0deb820c01cfbe1b4faee1daab4da12` (2025-11-13) — https://github.com/henrysipp/omarchy-nix | Primary README artifact; abandoned reimplementation |
| **S5** | `atqamz/omanixy` — README at commit `e26aee518d872af0faa784740fc5f4741cdf51b5` (2026-09-10, archived) — https://github.com/atqamz/omanixy | Primary README artifact; discontinued |
| **S6** | Omarchy `plans/nix.md`: added in `97a86af116b71ffd6b6dd0afc27cdefce5cacee2` ("Nix ideas", 2026-09-06), deleted in `f38eb4204137d1360ca892f244c9ca7f21f54913` ("Premature to have this included like this", 2026-09-09) — https://github.com/omacom/omarchy/commit/97a86af116b71ffd6b6dd0afc27cdefce5cacee2 and https://github.com/omacom/omarchy/commit/f38eb4204137d1360ca892f244c9ca7f21f54913 | Primary planning/commit history; deleted plan content preserved in commit diff |
| **S7** | Omarchy Manual: System snapshots — https://omarchy.org/manual/system-snapshots/ ; AI — https://omarchy.org/manual/ai/ ; Security — https://omarchy.org/manual/security/ ; Updates — https://omarchy.org/manual/updates/ ; Doctrine — https://omarchy.org/doctrine/ | Vendor/user documentation (primary for intended behavior, not an audited security evaluation) |
| **S8** | Omarchy issue #5916, "Configs broken after reverting to pre-update Snapshot" — https://github.com/omacom/omarchy/issues/5916 ; issue #9828, "Snapper rollbacks silently un-apply Omarchy migrations" — https://github.com/omacom/omarchy/issues/9828 ; #22003 duplicate — https://github.com/omacom/omarchy/issues/22003 | Primary issue reports; #9828 includes agent-authored reproduction and pushback |
| **S9** | NixOS 2025 Community Survey Results (3,399 responses) — https://nixos.org/surveys/community/2025/ | Community survey, self-selected respondents; aggregate only |
| **S10** | `anomalyco/blood` — README, `.github/SECURITY.md`, `compiler/README.md`, `docs/targets.md` — https://github.com/anomalyco/blood | Primary source artifact; commit `12e54b520e9330e8a01225f08cfe7d22caf29e13` (2026-12-26). Note: a separate unrelated project `jkindrix/blood` also exists. |
| **S11** | A.C. Jokela, "Blood on Z80: Porting a 2026 Systems Language to a 1976 Processor" (2026-12-25) — https://tinycomputers.io/posts/blood-on-z80-porting-a-systems-language-to-a-retroshield-emulator.html ; fork https://github.com/ajokela/blood-z80 | Experimental external port and author report; not upstream production support |
| **S12** | Nix Reference Manual: `sandbox`, `trusted-users`, multi-user mode — https://nix.dev/manual/nix/2.31.5/command-ref/conf-file.html ; experimental features — https://nix.dev/manual/nix/development/development/experimental-features ; Lix manual security non-boundary — https://docs.lix.systems/manual/lix/stable/installation/multi-user.html | Primary tool documentation; Lix text is a fork's security assessment of the Nix-lineage daemon, not a Nix-team statement |
| **S13** | seL4: Proofs — https://sel4.systems/Verification/proofs.html ; Assumptions — https://sel4.systems/Verification/assumptions.html ; CAVEATS — https://github.com/seL4/seL4/blob/master/CAVEATS.md ; Performance — https://sel4.systems/performance.html ; FAQ — https://sel4.systems/About/FAQ.html | Primary verification documentation and published benchmark setup |
| **S14** | Genode Foundations 26.05 (PDF) — https://www.genode.org/documentation/genode-foundations-26-05.pdf ; Sculpt OS 26.10 release notes — https://genode.org/news/sculpt-os-release-26.10 ; Sculpt 26.10 overview — https://genode.org/documentation/articles/sculpt-26-10 | Primary framework documentation and release notes |
| **S15** | Redox OS: General FAQ — https://www.redox-os.org/faq/ ; Hardware compatibility reports — https://doc.redox-os.org/book/hw-reports.html ; Security design/hardware support — https://doc.redox-os.org/book/hardware-support.html and https://doc.redox-os.org/book/our-goals.html ; Graphics/windowing — https://doc.redox-os.org/book/graphics-windowing.html ; "Virtualized Redox" (2026-11-08) — https://www.redox-os.org/news/virtualized-redox/ | Primary project documentation; status is explicitly alpha |
| **S16** | Samuel Thibault, "Updates on GNU/Hurd progress: rump drivers, 64bit, SMP, software bootstrapping", FOSDEM 2026 slides — https://archive.fosdem.org/2026/events/attachments/7FZXHF-updates_on_gnuhurd_progress_rump_drivers_64bit_smp_software_bootstrapping/slides/267668/2026-02-0_u3q2sgt.pdf | Primary project status slides |
| **S17** | Fedora Silverblue — https://fedoraproject.org/atomic-desktops/silverblue/ ; rpm-ostree administrator handbook and architecture — https://coreos.github.io/rpm-ostree/administrator-handbook/ and https://coreos.github.io/rpm-ostree/architecture-core/ | Primary distribution documentation |
| **S18** | NixOS manual/development: "What happens during a system switch?" — https://ryantm.github.io/nixpkgs/nixos/development/what-happens-during-a-system-switch/ ; rolling back — https://ryantm.github.io/nixpkgs/nixos/administration/rollback/ | Primary NixOS behavior documentation |
| **S19** | `t-a-w.blogspot.com`, "First impressions of Omarchy Linux" (2026-09-13) — http://t-a-w.blogspot.com/2026/09/first-impressions-of-omarchy-linux.html ; Brian Lovin, "Omarchy first impressions" (2026-02-06) — https://brianlovin.com/writing/omarchy-first-impressions-CEEstJk | Individual user reports (secondary, anecdotal); linked from Omarchy discussion #659 context. Not load-bearing alone. |

## Primary papers and scholarly sources

| ID | Reference |
|---|---|
| **P1** | E. W. Dijkstra, "The Structure of the 'THE'-Multiprogramming System", *Communications of the ACM* 11(5), 1968. DOI: 10.1145/363095.363143 |
| **P2** | J. H. Saltzer and M. D. Schroeder, "The Protection of Information in Computer Systems", *Proceedings of the IEEE* 63(9), 1975. DOI: 10.1109/PROC.1975.9939. https://web.mit.edu/Saltzer/www/publications/protection/ |
| **P3** | J. H. Saltzer, D. P. Reed, and D. D. Clark, "End-to-End Arguments in System Design", *ACM Transactions on Computer Systems* 2(4), 1984. DOI: 10.1145/357401.357402 |
| **P4** | K. Thompson, "Reflection on Trusting Trust", *Communications of the ACM* 27(8), 1984. DOI: 10.1145/358198.358210 |
| **P5** | G. J. Popek and R. P. Goldberg, "Formal Requirements for Virtualizable Third Generation Architectures", *Communications of the ACM* 17(7), 1974. DOI: 10.1145/361011.361073 |
| **P6** | J. Liedtke, "On Microkernel Construction", *SOSP '95*, 1995. DOI: 10.1145/224056.224075 |
| **P7** | D. R. Engler, M. F. Kaashoek, and J. O'Toole Jr., "Exokernel: An Operating System Architecture for Application-Level Resource Management", *SOSP '95*, 1995. DOI: 10.1145/224056.224076 |
| **P8** | T. E. Anderson, B. N. Bershad, E. D. Lazowska, and H. M. Levy, "Scheduler Activations: Effective Kernel Support for the User-Level Management of Parallelism", *ACM Transactions on Computer Systems* 10(1), 1992. DOI: 10.1145/146941.146944 |
| **P9** | G. Klein et al., "seL4: Formal Verification of an OS Kernel", *SOSP '09*, 2009. DOI: 10.1145/1629575.1629596 |
| **P10** | J. S. Shapiro, J. M. Smith, and D. J. Farber, "EROS: A Fast Capability System", *SOSP '99*, 1999. DOI: 10.1145/319151.319163. https://sites.cs.ucsb.edu/~chris/teaching/cs290/doc/eros-sosp99.pdf |
| **P11** | R. N. M. Watson, J. Anderson, B. Laurie, and K. Kennaway, "Capsicum: Practical Capabilities for UNIX", *USENIX Security 2010*. https://www.usenix.org/legacy/event/sec10/tech/full_papers/Watson.pdf |
| **P12** | M. S. Miller, "Robust Composition: Towards a Unified Approach to Access Control and Concurrency Control", PhD thesis, Johns Hopkins University, 2006. https://www.erights.org/talks/thesis/ |
| **P13** | L. Lamport, "Time, Clocks, and the Ordering of Events in a Distributed System", *Communications of the ACM* 21(7), 1978. DOI: 10.1145/359545.359563 |
| **P14** | M. J. Fischer, N. A. Lynch, and M. S. Paterson, "Impossibility of Distributed Consensus with One Faulty Process", *Journal of the ACM* 32(2), 1985. DOI: 10.1145/3149.214121 |
| **P15** | S. Gilbert and N. Lynch, "Brewer's Conjecture and the Feasibility of Consistent, Available, Partition-Tolerant Web Services", *ACM SIGACT News* 33(2), 2002. DOI: 10.1145/564585.564601 |
| **P16** | D. Ongaro and J. Ousterhout, "In Search of an Understandable Consensus Algorithm", *USENIX ATC 2014*. https://www.usenix.org/conference/atc14/technical-sessions/presentation/ongaro |
| **P17** | A. S. Tanenbaum and R. van Renesse, "Distributed Operating Systems", *ACM Computing Surveys* 17(4), 1985. DOI: 10.1145/6041.6042 |
| **P18** | S. J. Mullender et al., "Amoeba: A Distributed Operating System for the 1990s", *IEEE Computer* 23(5), 1990. DOI: 10.1109/2.53354 |
| **P19** | J. K. Ousterhout et al., "The Sprite Network Operating System", *IEEE Computer* 21(2), 1988. DOI: 10.1109/2.16. https://users.soe.ucsc.edu/~sbrandt/221/Papers/Dist/ousterhout-computer88.pdf |
| **P20** | D. R. Cheriton, "The V Distributed System", *Communications of the ACM* 31(3), 1988. DOI: 10.1145/42392.42400 |
| **P21** | R. Pike et al., "Plan 9 from Bell Labs", *UKUUG Summer 1990* / *Computing Systems* 8(3), 1995. https://9p.io/sys/doc/9.html |
| **P22** | R. Cox et al., "Security in Plan 9", *USENIX Security 2002*. https://www.usenix.org/legacy/publications/library/proceedings/sec02/cox/cox_html/index.html |
| **P23** | S. Dorward et al., "The Inferno Operating System", *Bell Labs Technical Journal* 2(1), 1997. https://inferno-os.org/inferno/papers/bltj.html |
| **P24** | A. Baumann et al., "The Multikernel: A New OS Architecture for Scalable Multicore Systems", *SOSP '09*, 2009. DOI: 10.1145/1629575.1629579. https://www.sigops.org/s/conferences/sosp/2009/papers/baumann-sosp09.pdf |
| **P25** | E. Dolstra, M. de Jonge, and E. Visser, "Nix: A Safe and Policy-Free System for Software Deployment", *LISA 2004*. https://www.usenix.org/legacy/publications/library/proceedings/lisa04/tech/full_papers/dolstra/dolstra.pdf |
| **P26** | E. Dolstra, A. Löh, and N. Pierron, "NixOS: A Purely Functional Linux Distribution", *ICFP 2008* / *JFP* 20(5–6), 2010. DOI: 10.1145/1411204.1411255 / 10.1017/S0956796810000195 |
| **P27** | J. Malka, S. Zacchiroli, and T. Zimmermann, "Reproducibility of Build Environments through Space and Time", *ICSE-NIER 2024*. https://upsilon.cc/~zack/research/publications/icse-nier-2024-nix.pdf |
| **P28** | J. Malka et al., "A decade of software reproducibility in the Nix package ecosystem", *Empirical Software Engineering*, 2026. DOI: 10.1007/s10664-026-10924-1 |
| **P29** | R. Jung, J. Jourdan, R. Krebbers, and D. Dreyer, "RustBelt: Securing the Foundations of the Rust Programming Language", *POPL 2018*. DOI: 10.1145/3158092 |
| **P30** | G. C. Hunt and J. R. Larus, "Sealing OS Processes to Improve Dependability and Safety", *EuroSys 2007*. DOI: 10.1145/1272996.1273032. https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/EuroSys2007_SealedProcesses.pdf |
| **P31** | G. C. Hunt et al., "The Singularity System", *Communications of the ACM* 53(8), 2010. https://cacm.acm.org/research/the-singularity-system/ |
| **P32** | K. Boos et al., "Theseus: An Experiment in Operating System Structure and State Management", *OSDI 2020*. https://www.usenix.org/conference/osdi20/presentation/boos |
| **P33** | V. Narayanan et al., "RedLeaf: Isolation and Communication in a Safe Operating System", *OSDI 2020*. https://www.usenix.org/conference/osdi20/presentation/narayanan-vikram |
| **P34** | L. Schuermann et al., "Building Bridges: Safe Interactions with Foreign Languages through Omniglot", *OSDI 2025*. https://www.usenix.org/system/files/osdi25-schuermann.pdf |
| **P35** | Authors of "Isolation in Rust: What is Missing?", *PLOS '21* / ACM, 2021. DOI: 10.1145/3477113.3487272 |
| **P36** | A. Madhavapeddy et al., "Unikernels: Library Operating Systems for the Cloud", *ASPLOS 2013*. DOI: 10.1145/2451116.2451167. https://anil.recoil.org/papers/2013-asplos-mirage.pdf |
| **P37** | J. N. Herder et al., "MINIX 3: A Highly Reliable, Self-Repairing Operating System", *ACM SIGOPS Operating Systems Review* 40(3), 2006. DOI: 10.1145/1151374.1151391 ; and "Failure Resilience for Device Drivers", *DSN 2007*, https://www.cs.vu.nl/~herbertb/papers/minix3_dsn_dccs07_preprint.pdf |
| **P38** | P. A. Karger and R. R. Schell, "Thirty Years Later: Lessons from the Multics Security Evaluation", *ACSAC 2002* / original 1974 evaluation. https://www.acsac.org/2002/papers/classic-multics.pdf and https://csrc.nist.gov/files/pubs/conference/1998/10/08/proceedings-of-the-21st-nissc-1998/final/docs/early-cs-papers/karg74.pdf |
| **P39** | D. M. Ritchie and K. Thompson, "The UNIX Time-Sharing System", *Communications of the ACM* 17(7), 1974. DOI: 10.1145/361011.361061 |
| **P40** | L. Courtès, "Building a Secure Software Supply Chain with GNU Guix", 2022. https://arxiv.org/abs/2206.14606 |
| **P41** | S. K. Card, T. P. Moran, and A. Newell, "The Keystroke-Level Model for User Performance Time with Interactive Systems", *Communications of the ACM* 23(7), 1980. DOI: 10.1145/358886.358895 |
| **P42** | B. Shneiderman, "Direct Manipulation: A Step Beyond Programming Languages", *IEEE Computer* 16(8), 1983. DOI: 10.1109/MC.1983.1654471 |
| **P43** | A. Whitten and J. D. Tygar, "Why Johnny Can't Encrypt: A Usability Evaluation of PGP 5.0", *USENIX Security 1999*. https://www.usenix.org/legacy/events/sec99/full_papers/whitten/whitten.pdf |
| **P44** | A. Adams and M. A. Sasse, "Users Are Not the Enemy", *Communications of the ACM* 42(12), 1999. DOI: 10.1145/322796.322806 |
| **P45** | A. J. Ko et al., "The State of the Art in End-User Software Engineering", *ACM Computing Surveys* 43(3), 2011. DOI: 10.1145/1922649.1922658. https://faculty.washington.edu/ajko/papers/Ko2011EndUserSoftwareEngineering.pdf |
| **P46** | S. Amershi et al., "Guidelines for Human-AI Interaction", *CHI 2019*. DOI: 10.1145/3290605.3300233 |
| **P47** | E. Horvitz, "Principles of Mixed-Initiative User Interfaces", *CHI 1999*. DOI: 10.1145/302979.303030. https://www.erichorvitz.com/chi99horvitz.pdf |
| **P48** | J. D. Lee and K. A. See, "Trust in Automation: Designing for Appropriate Reliance", *Human Factors* 46(1), 2004. DOI: 10.1518/hfes.46.1.50_30392 |
| **P49** | K. Greshake et al., "Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection", *AISec 2023*. DOI: 10.1145/3605764.3623985. https://arxiv.org/abs/2302.12173 |
| **P50** | A. Levy et al., "Multiprogramming a 64 kB Computer Safely and Efficiently", *SOSP 2017*. DOI: 10.1145/3132747.3132786 |
