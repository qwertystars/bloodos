# ADR-0006: Compatibility contract, drivers, and hardware boundary

- **Status:** Proposed provisionally for experiments; depends on G5/G7/G8.
- **Related:** [ADR-0001](ADR-0001-architecture-shape.md),
  [../INTERFACES.md](../INTERFACES.md) I4, [../GATES.md](../GATES.md),
  [../EXPERIMENTS.md](../EXPERIMENTS.md) E06/E10/E11/E13.

## Context and evidence

- The Ubuntu inventory is metadata-only for interface/runtime purposes: its regenerated baseline
  is rechecked in [verification/inventory/RECHECK.md](../../verification/inventory/RECHECK.md)
  with historical report preserved and residual trust-anchor caveat plus architectural gaps
  (signed `Contents` global ownership, build graph, solver/install closures, snap contents, other
  arches, runtime behavior) still tracked in coordination status/root causes. Historical explicit
  offline verification was provided by now-retired `inventory/scripts/verify_external_trust.py`
  with preserved `inventory/trust/external-anchor.json` and now-retired tests; it relied on host
  OS-provisioned ubuntu-keyring/dpkg provenance and trusted gpg/gpgv, not a cryptographically
  signed offline root; the historical default fetch/build flow used repo-local keyring/lock with
  unsigned/lock-only manifest/list side files. Inventory and compatibility Python scripts/tests
  were retired on 2026-12-27; preserved artifacts/locks/JSON/evidence remain historical records and
  no active in-repo rebuild/recheck/test command remains.
- The compatibility lane has hash-verified pinned baseline and service-provider `.deb` slices and
  static extraction (`debs.lock.json`, files, ELF/symbols, headers, service/config descriptors,
  licenses/copyrights, unexecuted behavior criteria) in
  [compatibility/README.md](../../compatibility/README.md),
  [compatibility/GAPS.md](../../compatibility/GAPS.md), and
  [compatibility/service-providers/README.md](../../compatibility/service-providers/README.md).
  Independent [verification/compatibility/RECHECK.md](../../verification/compatibility/RECHECK.md)
  confirms historical static-schema findings closed and leaves behavioral criteria (Finding 7/
  RC-COMPAT-07) static/unexecuted; [SERVICE-PROVIDERS.md](../../verification/compatibility/SERVICE-PROVIDERS.md)
  statically verifies provider targets/paths/Exec references (with `/etc/rc.local` conditional admin
  and `/etc/modules` site-local unresolved, and missing provider dependency library `libgjs.so.0`).
  Package code is never executed; Contents index/archive-wide absence, solved closure/install solver,
  ABI verdict/import-export/type-layout check, header declaration model, behavioral/runtime/VM
  result, guest compatibility, and reviewed SPDX normalization remain absent, and authentication
  relies on the inventory pipeline. Current disposition is tracked in
  [coordination/status.json](../../coordination/status.json) and
  [coordination/root-causes.json](../../coordination/root-causes.json). The evaluation compatibility
  family checks are basic host-process POSIX/dpkg/apt-file presence, not a full compatibility
  contract, and ran only on the host.
- Historical evidence: Hurd's userland drivers/translators still leave a multi-decade porting gap
  (~75% Debian archive build, incomplete hardware/GPU); Redox is alpha with incomplete ACPI/Wi-Fi/
  Bluetooth/GPU; Genode reuses Linux driver components/VirtualBox to broaden hardware but has a
  narrow ecosystem; seL4 is a verified kernel, not a desktop; B8's compatibility VM can become the
  real usable OS while the independent core is a launcher
  ([research/systems/historical-os.md](../../research/systems/historical-os.md),
  [research/systems/architecture-comparison.md](../../research/systems/architecture-comparison.md)).
- t3os is hacks/configuration over Ubuntu, not a new OS; its mechanisms (per-session displays,
  MCP tools, firewall) passed isolated checks, but its performance claims lack public artifacts and
  ambient-root/prompt-injection/network-chain issues remain ([research/t3os/REPORT.md](../../research/t3os/REPORT.md)).
- Pain points PP-5/PP-7/PP-14/PP-18: ecosystem/hardware breadth dominates; drivers can isolate
  memory faults but not semantic/device faults without explicit recovery protocols; upstream
  maintenance/funding is first-order.

## Decision (provisional)

1. **Compatibility tiers (declare, don't blur):**
   - **Tier 0 native Blood APIs** are primary, versioned logical contracts (I2–I5); no ABI freeze.
   - **Tier 1 POSIX/source personality in Blood** implements promised shell/coreutils/filesystem/
     process/service/launcher/source-build conventions needed for source-portable workloads. It is
     a Blood compatibility personality, not a Linux kernel; its tested scope is explicit.
   - **Tier 2 optional confined Linux binary compatibility domain** is allowed only if experiments
     show it is needed and it stays outside base/all-Blood/independence claims: explicitly labelled
     non-Blood, inside I4, with no root or hardware authority over core, all filesystem/network/
     display/input/clipboard/secrets/devices through attenuated revocable portal handles, resource
     budgets, explicit unsupported-feature errors, and isolation via hardware virtualization/IOMMU
     or a tested equivalent. It cannot own the desktop/drivers or be required for base boot/recovery.
2. **No Linux kernel/distro runtime in the base OS.** A compatibility VM/translator is an optional
   extension, not the architecture foundation. If the usable desktop/root/hardware authority lives
   in it, the independence/all-Blood claim fails and must be revised honestly.
3. **Ubuntu-equivalence is an acceptance surface** across install/boot/recovery, hardware,
   desktop/UX/accessibility/localization, multi-user security, apps/development, agent use, and
   operations (`research/systems/architecture-comparison.md` §2), not package-name counts. The
   inventory and verified static compatibility slice are coverage/interface extraction foundations
   to extend at the proper layer: signed `Contents`, complete payload/closure extraction, ELF
   SONAME/needed/exported versioned symbols, interpreter/scripts, headers/language interfaces,
   units/D-Bus/desktop/udev/config schemas, kernel-module/firmware metadata, licenses/copyright
   review, snap/channel pinned origins, edition/architecture scope, and a real solver policy
   compared to apt/dpkg. Inventory historical/recheck evidence and the residual trust/architecture
   gaps are tracked through coordination status/root causes; current mutable dispositions are not
   duplicated here. Known gaps are tracked, never silently ignored.
4. **Blood user-space drivers with explicit hardware capabilities.** Drivers are isolated
   components granted MMIO/DMA/IRQ/device handles mediated by the kernel and hardware IOMMU where
   available. Driver state ownership, restart/cancel/retry/idempotent protocols, and device reset
   limits are explicit; fault containment is not confused with semantic recovery. No foreign/Linux
   driver component in the base TCB. If reuse is ever proposed for hardware breadth, it is a
   separate, explicitly non-Blood, isolated exception with its own security/independence gate.
5. **Qualification tiers, no VM overclaim:** (V) QEMU/OVMF fixed profile prefilter; (R) named
   physical x86_64 reference hardware with real devices/firmware; (B) broader hardware matrix per
   claimed item (GPU/acceleration, Wi-Fi/Bluetooth/Ethernet, audio, camera, USB/docks, printing/
   scanning, suspend/resume, power/thermal, firmware/microcode, Secure Boot/TPM if claimed). Each
   item needs device tests/evidence; failures narrow claims.
6. **Provenance/provenance-driven ecosystem:** compatibility artifacts and apps carry signed
   hashes/provenance/SBOM/licenses and pinned origins; no unpinned vendor `curl | sh` first boot or
   self-updaters outside policy (t3os supply-chain lesson). Third-party package/ABI replacements
   must not silently change base components.
7. **No compatibility/performance assumptions.** Build hash/ELF interface extraction, compatibility
   tests, confinement red-teams and performance measurements precede any claim; an optional
   compatibility domain's overhead is measured in E14, not assumed acceptable.

## Alternatives considered

| Alternative | Why not provisional choice |
|---|---|
| Native Blood apps only, no compatibility surface | Cleanest TCB/independence but unlikely to meet Ubuntu-equivalent application/ecosystem breadth quickly; source personality is a pragmatic bridge; keep native-first |
| Source compatibility only (no binary Linux) | **Baseline for selected Tier 1**; clean and may satisfy recompiled/ported apps; unmodified Linux binary demands remain explicit gap unless Tier 2 proves needed/contained |
| Unmodified Linux apps via Linux kernel/VM as core (B8) | Rejected as core: independence/all-Blood collapses into Linux launcher/host, root/hardware/desktop live in guest; only optional confined Tier 2 possible |
| Linux kernel + Blood userland (new distro shape) | Not independent/all-Blood kernel; rejected |
| Foreign/Linux drivers in privileged core for hardware breadth | Smuggles foreign TCB and contradicts all-Blood drivers; revisit only as explicit isolated non-Blood exception if hardware gate otherwise impossible |
| Browser/VM-only appliance compatibility (WASM/remote) | May help selected apps later, not a complete Ubuntu/desktop contract; not foundation |
| **Tiered native + Blood POSIX source + optional confined Linux domain + Blood user-space drivers** | **Selected provisional**; separates ecosystem breadth from core TCB and gives testable gates; carries complexity/latent trap of compatibility domain becoming core (guard via G5/G8) |
| Universal translator/emulator from day one | Huge semantic/syscall/graphics/ABI surface and unmeasured performance/isolation; defer decision to E11 results |

## Falsifiable tests

- **Compatibility conformance (E06/E10):** extracted interface/license/solver corpus with hashes;
  solver closures agree with controlled apt/dpkg state (or defects explicitly tracked); booted
  BloodOS guest passes declared POSIX/shell/coreutils/filesystem/service source-compat workloads;
  unsupported features fail explicitly; no host baseline counted as guest result. Any false
  success/silent no-op fails.
- **Linux domain containment (E11, if offered):** escapes via symlinks/mounts/inherited FDs/ptrace/
  devices/environment fail; portal revocation and budgets work; killing/compromising domain leaves
  core session intact; unsupported syscall/API reported structurally; isolation assumptions
  (IOMMU/hardware virtualization/translator boundary) tested; independence audit shows no Linux
  kernel/repacked Ubuntu in base image and no foreign root/hardware authority. Any failure blocks
  G5/G8 compatibility claims.
- **Driver fault/isolation (E08/E13):** fault-inject driver crashes/hangs/bad replies/DMA attempts;
  IOMMU/capability mediation blocks unauthorized memory/device access; healthy sessions survive
  restart where protocol allows; unrecoverable device/semantic faults report explicit degraded
  state; no silent success/data corruption. Measure recovery/throughput only after correctness.
- **Hardware qualification (E13):** named physical reference matrix passes required install/boot/
  device/suspend/power/firmware tests; VM results never satisfy this; failures recorded and claims
  narrowed. Test checks vary conditions (firmware/device/mode), not only a single constant VM.
- **Independence/all-Blood audit (G8):** build/guest trace/source manifests show base kernel,
  drivers, services, apps, toolchain Blood except declared firmware/microcode/bootstrap seed;
  foreign compatibility domain is clearly labeled/excluded; no hidden foreign wrappers/dynamic
  code or test-only shortcuts promoted to base.
- **Performance (E14):** compatibility/driver/domain overhead measured under paired booted
  workloads on same hardware; claims only from measured artifacts with limits; no assumed IPC/
  translation performance.

## Consequences and reopen triggers

- **Costs/risks:** compatibility tiers and portals add architecture/maintenance surface; hardware
  drivers are the largest long-tail cost; optional domain risks becoming the de facto usable OS;
  upstream churn/maintenance capacity can sink the project (PP-5/PP-18). Mitigations: interface/
  behavior gates, Tier 2 explicit exclusion from base claims, hardware tiers, license/provenance
  and ownership contracts, no silent ecosystem borrowing.
- **Reopen/stop if:** base boot/desktop requires Linux/foreign core authority; POSIX source
  personality cannot cover the declared applications without unmeasured/uncontained foreign code;
  real hardware cannot be supported by Blood drivers within scope and foreign driver reuse is
  proposed (requires explicit exception/decision, not silent inclusion); optional compatibility
  domain invalidates isolation or becomes required for core claims; measured compatibility/
  performance results contradict the contract.
- **Gates:** G5, G7, G8. No compatibility/Ubuntu-equivalence/hardware/all-Blood claim before pass.
