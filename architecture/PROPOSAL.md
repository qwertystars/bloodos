# Proposed BloodOS architecture (provisional)

**Status:** provisional proposal for experimentation and review. It does not select a final
architecture, claim an implemented subsystem, or authorize a stable ABI.

**Inputs synthesized:** [research/blood/REPORT.md](../research/blood/REPORT.md),
[research/systems/README.md](../research/systems/README.md) and its comparison/pain-point files,
[inventory/README.md](../inventory/README.md) and [inventory/GAPS.md](../inventory/GAPS.md),
[verification/inventory/RECHECK.md](../verification/inventory/RECHECK.md) with historical
[verification/inventory/REPORT.md](../verification/inventory/REPORT.md),
[verification/boot/REPORT.md](../verification/boot/REPORT.md) (historical v1),
[verification/boot/V2-STATIC-REVIEW.md](../verification/boot/V2-STATIC-REVIEW.md),
[verification/boot/V2-HEAVY-RERUN.md](../verification/boot/V2-HEAVY-RERUN.md),
[boot/V3-INTEGRATION-HANDOFF.md](../boot/V3-INTEGRATION-HANDOFF.md),
[boot/evidence/v3-acceptance/SUMMARY.md](../boot/evidence/v3-acceptance/SUMMARY.md),
[verification/boot/v3/REPORT.md](../verification/boot/v3/REPORT.md),
[boot/MEMORY-HANDOFF.md](../boot/MEMORY-HANDOFF.md),
[boot/V2-RUNTIME-FOLLOWUP.md](../boot/V2-RUNTIME-FOLLOWUP.md),
[verification/memory/REPORT.md](../verification/memory/REPORT.md),
[verification/memory/RECHECK.md](../verification/memory/RECHECK.md),
[verification/memory/RECHECK-UPDATE.md](../verification/memory/RECHECK-UPDATE.md),
[verification/recovery/REPORT.md](../verification/recovery/REPORT.md),
[verification/recovery/RECHECK.md](../verification/recovery/RECHECK.md), and current
[verification/recovery/D2-RECHECK.md](../verification/recovery/D2-RECHECK.md),
[verification/sessions/REPORT.md](../verification/sessions/REPORT.md) and current
[verification/sessions/RECHECK.md](../verification/sessions/RECHECK.md),
[verification/introspection/REPORT.md](../verification/introspection/REPORT.md),
[verification/introspection/RECHECK.md](../verification/introspection/RECHECK.md),
[verification/introspection/VERDICT.md](../verification/introspection/VERDICT.md),
[verification/ipc/README.md](../verification/ipc/README.md),
[verification/journal/README.md](../verification/journal/README.md),
[verification/vm/REPORT.md](../verification/vm/REPORT.md),
[verification/scheduler/README.md](../verification/scheduler/README.md),
[verification/vfs/README.md](../verification/vfs/README.md),
[verification/compatibility/REPORT.md](../verification/compatibility/REPORT.md),
[verification/compatibility/RECHECK.md](../verification/compatibility/RECHECK.md),
[verification/compatibility/SERVICE-PROVIDERS.md](../verification/compatibility/SERVICE-PROVIDERS.md),
[RETRIEVAL.md](../RETRIEVAL.md),
[coordination/status.json](../coordination/status.json) and
[coordination/root-causes.json](../coordination/root-causes.json),
[research/t3os/REPORT.md](../research/t3os/REPORT.md), [evaluation/DESIGN.md](../evaluation/DESIGN.md),
[evaluation/ADAPTERS.md](../evaluation/ADAPTERS.md), [evaluation/README.md](../evaluation/README.md),
[compatibility/README.md](../compatibility/README.md), [compatibility/GAPS.md](../compatibility/GAPS.md),
`boot/`, `toolchain/`, and `components/`. Verified facts, historical-vs-current evidence chains,
and discrepancies are indexed in [REFERENCES.md](REFERENCES.md); mutable defect dispositions are
linked from the central coordination status/root-cause registers rather than duplicated here.

## 1. Goal, constraints, and scope

The target is an **independent, self-hosted, all-Blood OS with Ubuntu 26.04.1 LTS-equivalent
desktop, server, and headless-agent capabilities and equal human/agent support**. The architecture
must be judged against the full acceptance surface in
[research/systems/architecture-comparison.md](../research/systems/architecture-comparison.md):
install/boot/recovery, hardware, desktop/accessibility/localization, multi-user security,
apps/development, agent use, and operations.

Hard constraints from the evidence:

- Blood is early pre-alpha; there is no Blood kernel, driver stack, init/PID 1, desktop session,
  libc-equivalent, or normal native freestanding target. Normal native compilation still depends
  on LLVM/Clang and libc; the native x64 seed backend is narrow; the freestanding runtime is
  Wasm32-shaped. See [research/blood/REPORT.md](../research/blood/REPORT.md) §2–§4.
- Boot evidence separates archive from current candidate. **Preserved v2 archival** artifacts
  remain at `boot/out/` (`809ddf3f…`, `fa6144fd…`), `boot/expected-sha256sums`, and frozen source
  `boot/evidence/v2-source/SHA256SUMS` (`bc5ec93e…`); v2 static review and warm rerun
  ([V2-HEAVY-RERUN.md](../verification/boot/V2-HEAVY-RERUN.md), 53/0, handoff/bitmap/trap)
  remain valid for that archive, with cold provisioning pending. **Current tracked source and
  artifacts are a local v3 candidate** at `boot/out/v3/` (`bd5be4d7…`, `67550f54…`,
  [expected-sha256sums.v3](../boot/expected-sha256sums.v3)): supervisor-only W^X page spec
  (effective no-W+X, GDT/TSS/tables RW+NX, IDT R+NX, guards/holes absent), TSS/IST
  `#UD/#GP/#NP/#PF/#DF` handlers, handoff v2, 30 fixed W^X/fault probes, zero `0f 05` guest
  bytes. The isolated self-run acceptance
  ([v3-acceptance/SUMMARY.md](../boot/evidence/v3-acceptance/SUMMARY.md)) is own checks only
  (87/0 `boot/test.sh`, 53/0 separate checks; offline 15/15 early-map reference, not guest
  rejection fixtures) and is not independent; its 87/0 log predates the static control edits.
  Independent [verification/boot/v3/REPORT.md](../verification/boot/v3/REPORT.md) records
  **static 95/0** and **gated warm runtime** (`boot/test.sh` **88 PASS/0 FAIL**, independent
  `runtime_check.py` **81/81 PASS**, QEMU/GDB stack/IST/CR2/error-code checks; sole heavy slot,
  isolated copy, warm toolchain only, no cold provisioning). Offline early-map **15/15** remains
  offline synthetic reference only, not a booted guest early-map rejection harness. Cold
  provisioning, guest early-map rejection harness, kernel/init/user-mode/scheduler/hardware boot
  remain absent. Historical v1 stays separate. See
  [boot/V3-INTEGRATION-HANDOFF.md](../boot/V3-INTEGRATION-HANDOFF.md),
  [verification/boot/V2-STATIC-REVIEW.md](../verification/boot/V2-STATIC-REVIEW.md),
  [boot/V2-RUNTIME-FOLLOWUP.md](../boot/V2-RUNTIME-FOLLOWUP.md), historical
  [verification/boot/REPORT.md](../verification/boot/REPORT.md), and
  [ADR-0002](adr/ADR-0002-boot-and-platform.md).
- The Ubuntu inventory is an authenticated **metadata** baseline historically re-verified after
  regeneration in [verification/inventory/RECHECK.md](../verification/inventory/RECHECK.md), with
  historical report/log preserved and residual trust-anchor caveat (`G-TRUST-01`/`RC-INV-08`)
  plus architectural gaps still tracked; historical explicit offline trust verification was
  provided by now-retired `inventory/scripts/verify_external_trust.py` with preserved
  `inventory/trust/external-anchor.json` (tests also retired) but relied on host-provisioned
  `ubuntu-keyring`/dpkg provenance (not a cryptographically signed offline root), and the
  historical default fetch/build flow used repo-local keyring/lock with manifest/list side files
  unsigned/lock-only. Inventory and compatibility Python scripts/tests were retired on 2026-12-27,
  so preserved artifacts/locks/evidence remain historical records and no active in-repo
  rebuild/recheck command remains. Current defect status is linked from
  [coordination/status.json](../coordination/status.json) and
  [coordination/root-causes.json](../coordination/root-causes.json). It is still not an
  interface/behavior/license/install-closure model. The compatibility lane provides a hash-verified
  **static** baseline + service-provider interface slice with files, ELF symbols/classification,
  headers, services/licenses and unexecuted behavior criteria; independent
  [verification/compatibility/RECHECK.md](../verification/compatibility/RECHECK.md) and
  [SERVICE-PROVIDERS.md](../verification/compatibility/SERVICE-PROVIDERS.md) confirm the historical
  metadata/docs findings closed at static-schema scope and statically resolve the added provider
  targets, while behavioral criteria remain static/unexecuted and Contents/ABI/runtime/guest
  compatibility remain absent. Current compatibility disposition is tracked in coordination
  status/root causes.
- Component prototypes are narrowly verified only in host Blood VM/native model runs:
  `components/memory` has updated dedicated-storage verification
  ([verification/memory/RECHECK.md](../verification/memory/RECHECK.md),
  [RECHECK-UPDATE.md](../verification/memory/RECHECK-UPDATE.md)) covering corrected rounding
  boundary, two-page bitmap backing, storage oracle and legacy-v1/provisional-v2 source fixtures;
  published v2 static review confirms the boot mirror and layout, and the v2 warm rerun
  observes the guest memory probe (`RAX=42`/exit 85), handoff magic/count 7, and bitmap
  zero-before/expected-sampled-after words; cold provisioning remains pending. Current v3
  candidate independent static/warm review records handoff v2/count 8, bitmap words 8/16/128
  after probe, TSS/IST and guard/hole fault controls, effective no-W+X, and 81/81 runtime checks
  on warm toolchain only; offline early-map 15/15 remains synthetic reference only. Cold
  provisioning remains pending; this is still only a probe, not kernel memory management.
  `components/recovery` historical report/rechecks preserve the chain through
  [D2-RECHECK.md](../verification/recovery/D2-RECHECK.md), covering only non-durable
  record/selection/replay subset with full I3/durable evidence absent. Recently verified host
  models add independent gated Blood VM evidence: IPC 7/7
  ([verification/ipc/README.md](../verification/ipc/README.md)), journal sequence ownership 5/5
  ([verification/journal/README.md](../verification/journal/README.md)), VM mapping-plan 46/46
  ([verification/vm/REPORT.md](../verification/vm/REPORT.md)), scheduler 5/5
  ([verification/scheduler/README.md](../verification/scheduler/README.md)), and VFS 8/8
  ([verification/vfs/README.md](../verification/vfs/README.md)). All remain host-model evidence
  without kernel/syscall/wire ABI, kernel mapping/VFS/scheduler/preemption, durable storage/device/
  fsync/power-cut, real concurrency, booted guest integration, or security proof. `components/sessions`
  historical report/current [RECHECK.md](../verification/sessions/RECHECK.md) verify the
  policy-model subset fixes at model scope, while OS enforcement/I2 conformance gaps remain.
  `components/introspection` historical report/recheck and current
  [VERDICT.md](../verification/introspection/VERDICT.md) verify the query/snapshot policy-model
  subset and R1–R4/F1–F3 model scope, while full I5 actions/watch/explain/persistence/enforcement
  remain absent. See [REFERENCES.md](REFERENCES.md), verification reports, and coordination
  status/root causes for current mutable dispositions.
- The evaluation framework has only host-process/mock baseline results; no BloodOS/T3OS/Ubuntu
  guest boot has been measured and VM adapters are deferred; see
  [evaluation/results/initial-host-baseline/report.md](../evaluation/results/initial-host-baseline/report.md)
  and [evaluation/ADAPTERS.md](../evaluation/ADAPTERS.md).
- No tested architecture in the literature is Ubuntu-equivalent; hardware breadth, compatibility
  breadth, recovery semantics, security composition, and maintenance capacity are first-order
  risks. See [research/systems/architecture-comparison.md](../research/systems/architecture-comparison.md).

Scope of this proposal: the **system architecture and shared contracts** needed to structure
experiments. It does not pick a final package file format, syscall ABI, wire serialization, kernel
implementation language subset, release cadence, or performance target.

## 2. Provisional commitments vs. non-commitments

**Provisional commitments (to be tested by gates):**

1. Hardware-isolated domains are the primary isolation mechanism, with language safety as
   additional defense-in-depth (not assumed sound).
2. A small privilege core exposes mechanisms; drivers and OS services are isolated components with
   explicit capabilities.
3. All base OS components, drivers, services, libraries, apps, and production toolchain are Blood.
4. Humans and agents share one authority/session/state model; neither gets ambient root.
5. State is split into immutable system generations and versioned mutable state with explicit
   migration/rollback semantics.
6. Actual observed state is exposed through structured, versioned APIs used by both human UI and
   agent tooling.
7. Native Blood contracts come first; POSIX/source compatibility is implemented in Blood; any Linux
   binary compatibility is an optional, confined, clearly labelled non-Blood domain.
8. Production boot is a Blood UEFI path on OVMF then reference hardware; the current multiboot1
   QEMU fixture is only a development seed.
9. Build/toolchain self-hosting removes LLVM/Clang/libc from the guest and production path, with a
   declared, minimized, replaceable bootstrap seed.
10. Interfaces are logical, schema-versioned contracts with capability negotiation; **no ABI is
    frozen** by this proposal.

**Explicit non-commitments (open until evidence arrives):**

- Final kernel structure details (e.g., verified microkernel vs. non-verified small kernel with the
  same contracts); formal verification scope and properties.
- Final IPC mechanism, scheduling policy, memory allocator design, and wire serialization.
- Final package/store layout, snapshot/filesystem technology, and checkpoint implementation.
- Whether an optional Linux binary domain will be a user-mode emulator/translator, a VM, or not
  offered; and its exact compatibility level.
- Secondary CPU architecture, desktop toolkit, accessibility stack, browser/office solution, and
  release governance.
- Numeric performance, boot-time, memory, power, or image-size targets.

## 3. System shape and trust boundaries

```
+-----------------------------------------------------------------------------+
| External boundary: firmware/UEFI, microcode, hardware, initial seed compiler|
| (declared, measured, audited where possible; no claim it is Blood)         |
+-----------------------------------------------------------------------------+
                | verified/measured boot handoff per Boot Contract (I1)
+-----------------------------------------------------------------------------+
| Blood boot path: boot manager/app -> generation selection -> kernel image  |
| normal slots A/B + independent recovery slot; boot manifest/attempt state   |
+-----------------------------------------------------------------------------+
                | kernel entry + capability-root message
+--------------------------- Blood privilege core (small TCB) -----------------+
| address spaces/domains | threads/scheduling | endpoint IPC | capability    |
| table/handles | event/IRQ delivery | timers | resource accounting | DMA/IOMMU|
| mediation hooks | platform-intrinsic interface (audited, minimal)          |
+-----------------------------------------------------------------------------+
      | capability-mediated endpoint calls        | device capability grants
+-------------------------------+     +---------------------------------------+
| Core services (user space)    |     | Hardware services (user space)        |
| supervisor/init               |     | bus/device manager; storage, network, |
| identity/authz/session        |     | input, display/GPU, audio, USB, power |
| structured state/introspection|     | drivers as restartable components     |
| storage/state/checkpoint      |     | explicit DMA/MMIO/IRQ capabilities    |
| update/recovery manager       |     +---------------------------------------+
| secrets broker; policy/audit  |                 |
| registry/service directory    |                 |
+-------------------------------+-----------------+
      | capability-scoped sessions and portals
+--------------------------+  +--------------------------+  +---------------------+
| Human session shell/UI   |  | Agent session runtime    |  | Apps/services       |
| compositor, accessibility|  | same APIs, scoped grants |  | in isolated domains |
| settings, apps           |  | untrusted-content bounds |  | restartable         |
+--------------------------+  +--------------------------+  +---------------------+
      | mediated portals / compatibility contract (I4), only if enabled
+-----------------------------------------------------------------------------+
| Optional compatibility domain(s), explicitly non-Blood if foreign code used |
| no root, no hardware authority, no ambient host filesystem/network/display  |
+-----------------------------------------------------------------------------+
```

Nothing above is implemented as described today; this is the target decomposition. The only
present boot artifact occupies a tiny subset of the first two boxes and does not yet cross into a
kernel/init boundary.

### Trust-boundary inventory (per property, not a blanket claim)

| Boundary | Inside/trusted | Outside/mediated | Required evidence before any claim |
|---|---|---|---|
| Boot chain | firmware/microcode (external), Blood boot path, kernel image hash | portable media, network boot | measured/verified handoff, rollback tests, boot manifest integrity; G2/G4 |
| Privilege core | Blood kernel mechanisms + audited platform primitive layer | all user-space services/drivers | isolation tests, negative privilege tests, TCB/unsafe inventory; G2/G3/G8 |
| Drivers/DMA | IOMMU/hardware mediation where available; kernel capability checks | driver component internals, devices/firmware | fault injection, malicious DMA tests, restart/recovery measurements; G3/G7 |
| Services | each service only its granted capabilities/state | other services/apps via endpoints | capability mediation/revocation, least-privilege policy tests; G3/G6 |
| Human/agent sessions | policy/consent and audit record, session supervisor | untrusted input, agent model, apps | injection/escape red-team, revocation, stale-session, parity tests; G3/G6 |
| Compatibility domain | explicitly declared foreign runtime if used; isolated domain | core OS and host resources via portals only | isolation/independence audit, compatibility conformance; G5/G8 |
| Build/bootstrap | pinned seed and host build tooling during bootstrap | source archive, dependencies, keys | reproducible rebuild, no-LLVM/Clang guest trace, diverse bootstrap, provenance; G1/G8 |
| Supply chain | signed content, keys, build credentials, caches | repositories, mirrors, third-party upstreams | clean-room/offline install, key rotation, independent rebuild; G7/G8 |

## 4. Component responsibilities

| Component | Responsibility | Must not do |
|---|---|---|
| Boot manager | verify/select generation+recovery slot, record boot intent/attempt, hand off Boot manifest to kernel | own mutable user state, silently advance default on failed activation |
| Privilege core | enforce memory/domain isolation, mode transitions, capability-mediated IPC/handles, scheduling, IRQ/event delivery, resource accounting, DMA/IOMMU mediation hooks | contain filesystem policy, auth policy, drivers, UI, package logic, or ambient root bypasses |
| Supervisor/init | construct service graph, start/restart services, enforce restart/health policy, supply initial capabilities | grant itself or services ambient authority outside manifests |
| Device manager + drivers | enumerate devices, mediate device ownership/hotplug, run drivers in isolated components with MMIO/DMA/IRQ capabilities | let a driver escape its grants or make semantic faults automatically recoverable |
| Storage/state service | generations, versioned state stores, journals/checkpoints, quota/ACL enforcement | mix immutable system and mutable user/app schemas without receipts |
| Identity/authz/session service | principals (human/agent/service), keys/identity, grants/attenuation/revocation, session lifecycle, audit | treat uid/sudo/prompt approval as the authority boundary |
| Structured state service | collect schema-versioned observed state, diagnostics, action manifests, preview/apply/verify/undo records, generation-pinned docs/index | report declared config as actual state or hide unsupported/stale conditions |
| Update/recovery manager | stage generations, readiness checks, boot transaction, commit/rollback, state migration/checkpoint, recovery reports | promise live atomic activation across independent services |
| UI/accessibility shell | present same operations/state/diagnostics as agent API; accessibility, scale/contrast, locale/IME, discoverable settings | hold special hidden authority unavailable to structured API |
| Agent runtime | execute agent tools inside a scoped session with explicit grants, quotas, audit, preview/verify/undo | default auto-approve, privilege escalation/root authority, read secrets outside grants, read host files invisibly |
| Compatibility domain | run selected foreign/POSIX workloads behind portals and capability policy | live in base image/TCB, use host root, access hardware/display/network/filesystem outside grants |

## 5. Authority, sessions, and equal human/agent support

**Authority model.** Principals (human users, agents, services, and domain instances) hold
unforgeable capability handles to resources/operations. Grants are scoped, attenuable, expirable,
and revocable. The kernel enforces handle/domain mechanisms; services enforce operation semantics
through capabilities; the authorization service manages policy/identity/consent and audit. A name
or path is not authority; being "the user" does not grant ambient access to every file, display,
secret, or root operation. This directly addresses pain points PP-9, PP-10, PP-11, and PP-12 in
[research/systems/pain-points.md](../research/systems/pain-points.md) and the t3os/Omarchy ambient
root observations in [research/t3os/REPORT.md](../research/t3os/REPORT.md) and
[research/systems/nixos-omarchy.md](../research/systems/nixos-omarchy.md).

**Sessions.** Every interactive or autonomous workload runs in a supervised session carrying:
principal identity, role/policy profile, granted capability handles, resource budgets, environment
and generation identity, state schema versions, display/input/portal handles (if any), secret
handles (brokered, never ambient), provenance/untrusted-input labels, and audit identity. Human and
agent sessions use the same session contract and services. A human can delegate a narrow task to an
agent session and revoke it; an agent can request a capability or produce a preview for human
approval, but cannot widen its own authority or the approving human's authority through an
operation.

**Equal support is a functional requirement:**

- **Same operations and state:** both use the authoritative structured APIs; the human UI is a
  client of the same services, not a privileged bypass. Anything an agent can query/change has a
  discoverable human representation, and anything a human can configure/do has an actionable
  structured representation for agents.
- **Same authority semantics:** no passwordless root or auto-approve default; grants are explicit,
  least-privilege, auditable, revocable, and scoped to the session/action. Human consent is a UI for
  policy/authority creation, not a substitute for enforcement. Untrusted content (web, repo
  comments, crash dumps, plugin metadata, memory) cannot grant authority.
- **Same recovery and diagnostics:** both can inspect observed state, structured diagnostics with
  codes/explanations/fixes, action previews, apply results, and undo/restore options. Humans get
  copyable, accessible, localized presentations; agents get structured results, no natural-language
  parsing required.
- **Same session hygiene:** generation/schema identity detects stale environments, PATHs, docs,
  binaries, and GUI surfaces for both humans and agents. A stale session reports its mismatch and
  offers refresh/restart rather than silently running old/new mixes.
- **Measured together:** gate G6 requires human trials (protocol in `evaluation/`) and real external
  agent harnesses, not mock-only runs. Success is measured by verified task completion, recovery,
  permission failures, comprehension, accessibility, tokens/calls where available, and unsafe
  behavior — not by "zero permission errors."

This follows usable-security evidence (P2, P43, P44), mixed-initiative/trust evidence (P46–P48),
and prompt-injection containment (P49) in
[research/systems/primary-literature.md](../research/systems/primary-literature.md).

**Current prototype status (not I2 conformance).** The preserved historical
[verification/sessions/REPORT.md](../verification/sessions/REPORT.md) and current
[verification/sessions/RECHECK.md](../verification/sessions/RECHECK.md) verify
`components/sessions` only as a host-run user-space policy model subset (display rights,
delegation/attenuation, revocation cascade, quotas, stale display handles, teardown failure,
failed-start invalidation/deep descendants, typed overflow/mutation-free rejection, sequential
structural audit). The adaptation recheck records model-scope fixes while preserving original
evidence; mutable finding disposition is linked from coordination status/root causes. The model
still has caller-supplied/forgeable IDs, only display rights, no authentication/consent/secret
broker/untrusted labels/real threads/in-flight cancellation/durable security audit log/persistence,
and no OS enforcement. This supports experimentation, not I2 satisfaction or G3/G6.

## 6. State, generations, activation, recovery, and introspection

**System composition.** System content is built into immutable, content-addressed artifacts and
composed into a generation manifest pinning code, config schemas, service definitions, docs/indexes,
and compatibility metadata. A generation does not mutate in place. Package/file conflicts are
prevented by construction rather than patched with quarantine scripts (root cause in PP-1). The
inventory is used as an interface/coverage oracle and for compatibility extraction, not as a
package-manager design for BloodOS.

**Selection vs. activation.** Boot-selection of a generation is atomic; activation is explicitly
not assumed atomic. Staged activation uses a durable journal, health/readiness checks, bounded
rollback, and service handoff records. Changes that cannot safely live-migrate use reboot staging.
The boot default advances only after a successful readiness commit; sessions expose generation
identity and stale sessions are detectable (PP-3, PP-11). See [ADR-0005](adr/ADR-0005-state-recovery.md).

**Mutable state boundaries.** State is partitioned by owner and role: system generations (read-only
at runtime), machine/system mutable state (accounts, enrollment, machine config), principal/user
data (documents, files, app data), app/service state (schemas, indexes, caches), and runtime
session state. Each mutable schema declares versioning, compatible ranges, migration operations,
invariants, and checkpoints. Migration receipts record **verified observed invariants**, not just a
stamp file; rollback across a schema boundary either uses compatible code, restores a checkpoint
with an explicit conflict report, or refuses/offers compatibility — never silently mixes states
(PP-4). User data is never discarded to make a rollback succeed. Runtime extensions/themes/plugins
are classified, granted authority, and recorded as extensions rather than pretending to be part of
the immutable closure (PP-6).

**Recovery.** Recovery is a first-class boot target and contract (I3), independent of normal root
and normal authentication paths. It supports: boot fallback after failed readiness/attempt limit;
generation rollback; state inspection/checkpoint restore; schema/corruption diagnosis; service
restart policy; and rescue access with explicit identity/authority policy. Recovery does not assume
that reverting the system also reverts user state or running services. Distributed/remote sync is
local-first with explicit consistency/conflict behavior; no transparent strong consistency across
partitions is promised (PP-15, P13–P16).

**Current prototype status (not I3 conformance).** The preserved historical
[verification/recovery/REPORT.md](../verification/recovery/REPORT.md),
[verification/recovery/RECHECK.md](../verification/recovery/RECHECK.md), and current
[verification/recovery/D2-RECHECK.md](../verification/recovery/D2-RECHECK.md) verify only a bounded
record/checksum/frame, interrupted-update fallback, rollback/re-upgrade selection, torn-write, and
replay model on host Blood VM/native runs, with unchanged probes and preserved historical hashes.
The latest recheck covers explicit-recovery gating at model scope; mutable finding disposition is
linked from coordination status/root causes. Missing: durable journal/storage/fsync/atomic-sector/
guest power-cut behavior, migration receipts/checkpoints/state migration invariants,
service/session handoff, structured recovery report/actions, most I3 operations, and journal
sequence ownership/superseded-transaction ordering. Frame checksums are non-cryptographic FNV-1a.
This is model evidence only, not G4/G3/G6.

**Structured introspection.** The state service exposes declared/desired state, actual observed
state, and running/session state separately. Queries carry schema version, scope, generation,
timestamps, source, confidence, and evidence references. Diagnostics carry stable codes,
explanations, and suggested fixes. Mutating actions have versioned manifests declaring inputs,
required capabilities, preview/diff, apply, verification, idempotency, and undo/restore where
possible. Docs/option/package indexes are pinned to the generation. This is the OS mechanism
behind PP-2/PP-11 rather than relying on memory-based agent skills.

**Current introspection prototype status (not I5 conformance).** Historical
[verification/introspection/REPORT.md](../verification/introspection/REPORT.md) and
[RECHECK.md](../verification/introspection/RECHECK.md) plus current
[VERDICT.md](../verification/introspection/VERDICT.md) verify `components/introspection` only as a
host user-space structured-query policy model over the real sessions model. The latest verdict
confirms R1–R4 fixes and F1–F3 regressions preserved: unbound `Service.new` fails closed and strict
isolation requires host-supplied explicit keys (`Service.new_with_key`; key reuse is a host trust
obligation), uniform non-disclosing denials, caller-scoped dense audit projections, and degraded
`Depth.Summary` truthfulness. Missing: mutating actions/preview/verify/undo, watch/events,
explain, schema/state registry/persistence, partial-scope providers, real concurrency/UI/guest
transport, durable/tamper-evident audit, authentication, secret broker, and OS enforcement; model
only, not I5/I2/G3/G6.

## 7. Compatibility contract and Ubuntu-equivalent acceptance

**Compatibility tiers (provisional):**

- **Tier 0 — Native Blood APIs (primary).** Versioned schema contracts for services, sessions,
  state, and applications. Internal details and ABI are not frozen.
- **Tier 1 — POSIX/Linux source personality in Blood.** A Blood implementation of the useful
  shell/coreutils/POSIX process/filesystem conventions, service/launcher conventions, and
  source-build interfaces needed by recompiled Blood/ported apps. This is a compatibility
  personality, not a Linux kernel. It is tested against real workloads in a booted BloodOS guest.
- **Tier 2 — Optional confined Linux binary compatibility domain.** If needed for unmodified
  Linux binaries, it runs as an explicitly non-Blood, capability-confined domain behind mediated
  filesystem/network/display/input/clipboard/secrets portals. It has no root/hardware authority
  over the Blood core and is not required for base boot, recovery, independence, or the all-Blood
  claim. Whether it is a translator/emulator/VM is decided by experiments; a VM requires hardware
  virtualization/IOMMU isolation and declared cost. It cannot become the place where the desktop,
  drivers, or root authority live (the B8 independence trap).

**Ubuntu-equivalent is an acceptance surface, not package-name parity.** Required areas from
[research/systems/architecture-comparison.md](../research/systems/architecture-comparison.md) §2
include install/offline/online/encryption/dual-boot/boot-menu/rollback/rescue/factory-reset/power
loss; hardware and firmware/microcode; desktop/compositor/apps/accessibility/localization/IME;
multi-user security/least-privilege/sandboxing/updates; apps/development/backup/printing/enterprise
auth; agent state/authority/audit/undo/GUI access; and operations/support/independent rebuild. The
inventory baseline is re-verified with historical report preserved
([verification/inventory/RECHECK.md](../verification/inventory/RECHECK.md) and
[coordination/status.json](../coordination/status.json)); residual trust-anchor and architectural
gaps remain tracked in [coordination/root-causes.json](../coordination/root-causes.json). The
compatibility lane extracts a hash-verified static slice (files, ELF/symbols, headers, services,
copyrights/licenses, unexecuted behavioral criteria) from selected `.deb` payloads without executing
package code ([compatibility/README.md](../compatibility/README.md)), plus an additional
service-provider slice. Independent
[verification/compatibility/RECHECK.md](../verification/compatibility/RECHECK.md) closes the
historical static-schema findings and explicitly leaves behavioral criteria/Finding 7 as static
specifications; [SERVICE-PROVIDERS.md](../verification/compatibility/SERVICE-PROVIDERS.md) statically
verifies six provider target paths/13 Exec references plus admin-created `/etc/rc.local` and
site-local `/etc/modules`. Still absent: Contents index/archive-wide absence proof, solved provider
closure (`libgjs.so.0` absent), wrapper/runtime behavior, ABI/type-layout/behavior/VM/install-rootfs
compatibility, legal SPDX review, guest compatibility; authentication relies on the inventory
pipeline. Inventory/compatibility roles must be extended at their proper layers; known Ubuntu
delivery elements (snaps, image seeds, multiarch, source/build graph) must be replaced by BloodOS
equivalents or modelled with pinned origins rather than silently ignored.

## 8. Drivers, hardware, and qualification tiers

Drivers are isolated user-space Blood components with explicit capabilities for MMIO regions, DMA
windows, IRQs, and device access, mediated by the kernel and hardware IOMMU where available. They
use ownership/restart protocols so state handoff, cancellation, retry, and recovery are designed,
not assumed from language safety (PP-14; MINIX/Theseus/Genode lessons). Recovery semantics are
device-specific and must be measured: restart may recover transient faults but not semantic faults,
firmware bugs, or locked devices.

Hardware support tiers (no broad claim from VMs):

1. **Tier V — virtual reference:** QEMU/OVMF fixed hardware profile with deterministic devices;
   prefilter only.
2. **Tier R — reference physical x86_64 machine(s):** named CPU/GPU/storage/network/audio/input/
   USB/power/firmware config; real-device qualification before any equivalent claim.
3. **Tier B — broader hardware matrix:** additional laptops/desktops/graphics/Wi-Fi/Bluetooth/
   printing/camera/suspend/firmware/Secure Boot/TPM only as explicitly qualified per item.

Foreign driver reuse (e.g., Linux driver components) is **not** part of the base architecture.
If ever proposed to close a hardware gap, it must be isolated outside the Blood TCB, declared as a
non-Blood exception, use explicit device mediation, and pass its own independence/security gate; it
must not be smuggled in as "all-Blood" or allowed to hold core root/hardware authority silently.

**Current boot/memory handoff status (not a kernel memory subsystem).** The historical memory
verification ([verification/memory/REPORT.md](../verification/memory/REPORT.md)) and subsequent
rechecks ([RECHECK.md](../verification/memory/RECHECK.md),
[RECHECK-UPDATE.md](../verification/memory/RECHECK-UPDATE.md)) verify the updated dedicated storage
contract, corrected rounding boundaries, storage/fixture oracles, legacy-v1 and provisional v2
source-derived layouts, and harness fixes in host VM/native runs. Preserved v2 static review
confirms the mirror/layout and v2 warm rerun observes probe success/handoff count 7/bitmap words.
Current v3 candidate independent static/warm review records supervisor W^X spec, effective no-W+X
over 1 GiB, handoff v2/count 8, bitmap words 8/16/128 after probe, TSS/IST and guard/hole fault
controls, `boot/test.sh` 88/0, independent runtime_check 81/81 and GDB stack/IST/CR2/error checks
using warm toolchain only; offline early-map 15/15 remains synthetic reference only, not a booted
guest rejection harness. Cold provisioning remains pending; bitmap samples bracket probe calls
rather than internal allocator boundaries; `BitmapStorage` is metadata-only so boot owner must
validate writable mapping/aliasing; remaining obligations include loader pointer/RAM trust,
partial/dynamic reservation coverage, map-empty refusal, guard/exception limits, and kernel/
driver/hardware/privilege-separation integration before any kernel/driver/hardware claim.

## 9. Bootstrap, build, provenance, and licensing

The target build path is a Blood compiler/runtime producing native freestanding Blood kernel,
services, drivers, and apps without LLVM/Clang/libc at runtime or in the guest. Current reality is
the opposite in several places: the compiler is seeded by a pinned prebuilt Blood v0.0.23 release,
normal native compilation loads LLVM and invokes Clang/LLD, native std code references libc in
hundreds of files, and the native x64 backend lacks writable data/BSS, heap/type glue, runtime
imports, and kernel entry formats (see [research/blood/REPORT.md](../research/blood/REPORT.md) §2,
§4; raw evidence under `research/blood/evidence/`). Preserved v2 provenance records a Blood-only
compiler/std patch and pinned provisioning script: freestanding payload build uses patched compiler
(`5b1a8e55…`) and std-store (`d61d7221…`) with pinned source/seed/patch/Clang/LLD hashes and
cache-reuse validation; guest payload has zero `0f 05` opcodes/`ud2` stubs while host emitter/
toolchain still uses host LLVM/LLD/libc. Current v3 candidate handoff freezes the v2 source
snapshot ([boot/evidence/v2-source/SHA256SUMS](../boot/evidence/v2-source/SHA256SUMS)) and retains
unchanged memory mirror/patch/provision-script support pins plus warm-toolchain-only checks; cold
provisioning from tarball+patch remains pending. Legacy v1 preserved evidence records trap-helper
Linux `write`/`exit_group` syscalls reachable on overflow paths but unexecuted on successful trace.
[ADR-0003](adr/ADR-0003-compiler-runtime-bootstrap.md)
selects the incremental native freestanding path and requires explicit removal criteria. The local
v0.0.23 checksum manifest is unsigned, so local consistency is not an independent upstream
signature. Memory host oracle/storage/fixture tests plus v2/v3 probe observations are useful
model/probe verification, but no self-hosted production runtime or kernel/booted guest exists yet.

The bootstrap seed cannot be assumed trustworthy merely because the compiler self-hosts (P4, P40;
PP-16). The plan requires: enumerate every bootstrap/seed/host dependency; minimize it; reproducible
builds from archives; independent/diverse rebuild or equivalent trust-reduction experiment;
signing/key-rotation/compromise drills; explicit boot/firmware boundary; and no download/install
scripts that execute unpinned vendor code by default (t3os/T3OS supply-chain lesson). Temporary
host artifacts are acceptable only during development and tracked with exact removal criteria; they
must not enter a guest/base release claim. There is currently no project license file and the
archive metadata exposes no license fields; licensing/provenance harvesting and a project license
decision are required before redistributing a derived environment.

## 10. Shared interfaces

Five minimal logical contracts are specified in [INTERFACES.md](INTERFACES.md):

| ID | Contract | Primary consumers | Key invariant |
|---|---|---|---|
| I1 | Boot | boot manager, kernel, supervisor, update/recovery | verified/selected generation + bounded attempts + independent recovery; no silent successful boot |
| I2 | Authorization/session | authorization service, supervisor, UI, agent runtime, apps | every authority is a scoped capability; human and agent sessions share semantics; revocation effective |
| I3 | Recovery | boot, update, state service, migration/rollback, rescue | selection/activation/state schema transitions are journaled and observable; no silent mixed state |
| I4 | Linux compatibility | optional compat domain manager, portals, UI/session | foreign code stays confined; no root/hardware/ambient access; explicit failures, not silent no-ops |
| I5 | Structured state | every service, UI, agent, diagnostics/control | declared vs observed vs running separated; schema-versioned; actual state authoritative |

These are **logical** contracts. They define operation semantics, data fields, error kinds, and
invariants — not fixed byte layouts, syscall numbers, or serialization. Major/minor schema versions
and capability negotiation are required; unknown optional fields/extensions follow an explicit
policy; a future ABI freeze requires a new ADR with compatibility evidence (G5).

## 11. Dependency map

Nodes are work packages/decisions; arrows are real dependencies only. Independent nodes can run in
parallel when they do not share a mutable artifact (one writer per shared interface).

```
D1 Reference/evidence hygiene (repair inventory defects; verified references)
 |\
 | +--> D2 Native freestanding target & 64-bit Blood runtime (needs D1 baseline pins)
 |        |
 |        +--> D4 Unprivileged kernel platform primitives & boot handoff
 |        |        |
 |        |        +--> D6 Core services: supervisor, storage, authz/session, structured state
 |        |        |        |\
 |        |        |        | +--> D8 Human/agent desktop + accessibility + agent runtime
 |        |        |        | +--> D9 Compatibility personality/domain + portal contracts
 |        |        |        +--> D10 Recovery/update/state migration + fault injection
 |        |        +--> D7 Driver/service model + IOMMU/DMA mediation + device qualification
 |        +--> D3 Blood-native backend/self-host/bootstrap closure (feeds D4, D2)
 |
 +--> D5 Boot contract/Boot manifest simulator + UEFI/OVMF boot path (uses D2/D3; feeds D10)
 +--> D11 Interface extraction/inventory lineage (Contents/.deb/ELF/service/license/solver)
 |        |
 |        +--> D9 Compatibility tests/Ubuntu coverage oracle
 |
 +--> D12 Evaluation adapters + campaign (VM/SSH, same plan, sealed holdout, human/real models,
      hardware profiles, fault-injection harness) -- depends on D5/D6 for BloodOS target,
      but adapter/simulator scaffolding can begin earlier with synthetic targets.
```

Key dependency edges (must not be reversed):

- `D2 -> D4`: a real kernel/runtime requires a native freestanding target and 64-bit runtime; the
  Wasm-only freestanding path is not a native substitute.
- `D3 -> D2/D4`: general kernel/system code needs writable data/BSS, type glue, runtime/allocator,
  relocations, and platform primitives; compiler self-host closure removes LLVM/Clang/libc from the
  guest.
- `D4 -> D6`: authority/session and recovery cannot be claimed on a prototype that has no enforced
  address-space/privilege boundary.
- `D5, D6 -> D10`: boot transactions/recovery need boot slots/handoff and persistent state
  service; deterministic model tests can precede full implementation.
- `D6, D7 -> D8`: desktop/agent sessions need services and drivers; UI/agent APIs share the same
  backed state/authority.
- `D6, D9 -> D12`: booted target-OS evaluation needs a booted guest with init/session services;
  host-process results cannot fill this edge.
- `D1, D11 -> final coverage`: inventory corrections and interface extraction feed compatibility
  and acceptance coverage; current metadata is insufficient.
- `D7, D8, D9, D10, D12 -> G7/G8`: Ubuntu equivalence/all-Blood claims wait on real hardware,
  compatibility, and paired evidence.

## 12. Implementation waves (provisional, dependency-ordered)

- **Wave 0 — make evidence trustworthy and cheap checks run.** Verify reference links, hashes,
  latest report/recheck artifacts, and stable coordination status links; preserve historical
  reports/evidence; keep host baseline labelled as framework only; point at authoritative registers
  rather than copying mutable verdicts or counts. No architecture claim.
- **Wave 1 — make Blood able to describe and build a freestanding native target.** Native target
  profile, 64-bit freestanding runtime/allocator, no-libc runtime mode, x64 backend data/BSS/type
  glue/runtime imports, platform-intrinsic boundary, clean build trace without LLVM/Clang. Reuse
  the independently tested memory storage/allocator model while addressing boot-owner mapping/
  reservation/alias validation and hardening items from v2 review/followup.
- **Wave 2 — prove kernel mechanisms and handoff.** Boot contract/manifest model, privilege-mode
  and address-space isolation, full IDT/exception handling, guarded stack/memory-map consumption,
  trap/syscall/event entry, kernel-to-init handoff, QEMU/OVMF tests, recovery/negative controls.
  Treat preserved v2 archive and current v3 candidate probes as seeds only; v2 has independent
  static/warm rerun evidence (53/0) while cold provisioning remains pending; current v3 candidate
  has supervisor W^X spec, TSS/IST handler/fault controls, independent static 95/0 and gated warm
  runtime 88/0+81/81/checks on warm toolchain only; offline early-map 15/15 remains synthetic
  reference, not guest harness. Complete cold provisioning/booted-guest early-map rejection
  harness and fix remaining limitations; do not mistake freestanding probe behavior for kernel/OS
  privilege separation.
- **Wave 3 — core OS services and state.** Supervisor/init, capability/IPC services, persistent
  storage/state/journal/checkpoint, authorization/session, structured state/diagnostics/actions,
  update/recovery transactions. Retain model-scope regressions and close enforcement gaps
  (sessions I2; introspection full I5 actions/watch/explain/persistence; recovery full I3
  durable/state-migration/journal/ordering; current mutable disposition via coordination status/
  root causes) and run guest red-team/fault injection before claiming "core."
- **Wave 4 — human/agent environment and compatibility.** Desktop/accessibility/settings, shell
  and source personality, agent runtime/session tooling, structured UI automation, optional
  compatibility domain behind portals; inventory interface extraction and coverage tests.
- **Wave 5 — qualification.** Real hardware tiers, broad compatibility, human/agent controlled
  campaigns with sealed holdout and real models, performance baselines measured on paired booted
  images, supply-chain/bootstrap audit, and Ubuntu-equivalence review. Any step may falsify and
  reopen earlier ADRs.

Exact experiments, exit criteria, and ordering are in [EXPERIMENTS.md](EXPERIMENTS.md). Gates and
allowed claims are in [GATES.md](GATES.md).

## 13. Risks, contradictions, and how they are handled

1. **Language safety is not yet a security property.** Blood ownership rule 15 is unimplemented,
   unsafe/FFI/native dependencies exist, crypto/TLS are unaudited, and FFI can violate safety
   (PP-12, P29/P34). Guard attached at the exact layer: hardware isolation + audited unsafe/
   platform boundary + compiler test/verification gates; do not market Blood as memory-safe until
   audited. Revisit contracts if the compiler cannot meet them after experiments.
2. **Microkernel/service architecture can fail performance or breadth.** Evidence is mixed:
   IPC/microbenchmarks do not establish desktop performance; hardware breadth is the recurring
   long pole (historical-os lessons; PP-7, PP-14, PP-17). Guard: no performance target assumed;
   measure paired workloads after functional gates; keep service boundaries behind interfaces so
   deployment can move (same-process/domain options) without authority regressions, and park
   heavy/foreign compatibility outside the core.
3. **"All-Blood" can quietly become Linux-with-Blood-skin.** Root cause is allowing a compatibility
   VM/foreign driver to hold root/hardware/desktop authority (B8 trap). Guard: explicit base
   TCB/independence audit; optional domain excluded from base claims, no root/hardware authority;
   a separate exception ADR is required if foreign drivers are ever used.
4. **Declarative state can repeat rollback/home mistakes.** Guard: versioned schema + invariants +
   checkpoints + explicit incompatibility, not marker files; boot activation journaled and
   readiness-gated; user data preserved; tests across versions and interrupted migrations.
5. **Capabilities can be top-heavy or unusable.** Capsicum shows opt-in adoption limits; PGP and
   usability research show unusable controls fail. Guard: shared human UI/agent API, scoped
   consent, safe defaults, task-based usability/accessibility tests, global revoke/stop, not
   warning prompts as enforcement.
6. **Boot/compiler seed trust remains.** Self-hosting does not remove trusting-trust (P4, P40).
   Guard: declare seed/boundary, reproducible/diverse rebuild, small auditable seed, signed
   provenance, explicit removal gates; do not claim "independent" from a bare seed.
7. **Inventory/docs overclaim (historical vs current).** The preserved historical verification
   report documented defects on the prior build; subsequent
   `verification/inventory/RECHECK.md` re-verified the regenerated baseline while preserving the
   historical report/log, and current disposition is linked from coordination status/root causes.
   The residual trust-anchor caveat (`G-TRUST-01`/`RC-INV-08`) remains tracked: historical explicit
   offline verification (`inventory/scripts/verify_external_trust.py` now retired,
   `inventory/trust/external-anchor.json` preserved, regression tests retired) checked repo
   keyring/signatures against the host OS-provisioned ubuntu-keyring package/dpkg metadata, but
   relied on host dpkg/package provenance and trusted host gpg/gpgv (not a cryptographically signed
   offline root), limited removed-key checks to packaged removed keys, and left the historical
   default fetch/build flow on repo-local keyring/lock with unsigned/lock-only manifest/list side
   files. Inventory/compatibility Python tooling was retired on 2026-12-27; no active in-repo
   rebuild/recheck command remains. Architectural gaps (Contents/ABI/behavior/solver/licenses/snap
   contents/etc.) also remain; they are tracked in coordination root causes. Historical regression
   tests (retired) and authoritative pointers—not duplicated mutable verdicts/counts—must preserve
   this distinction; central coordination status is separately maintained and must not be treated
   as a substitute for architecture evidence.
8. **Evaluation selection bias/misreading.** Host baseline and mock harness validate mechanics, not
   OS quality; unsealed holdout is procedural; no guest results exist. Guard: labels enforced;
   compare refuses mixed scopes; final decisions require sealed holdout, paired booted runs,
   matched hardware profiles, real models/humans, and reported gaps/limitations.
9. **Prototype/boot/compatibility verification is narrow, with historical and current dispositions
   distinct.** Independent verification confirms narrow model/fixture/static behaviors while
   recording scope limits; latest rechecks/verdicts preserve historical evidence, and current
   mutable finding/fix dispositions live in coordination status/root causes. Remaining
   architecture-level gaps: preserved v2 archive has static review/warm rerun while cold
   provisioning remains pending; current v3 candidate has supervisor W^X spec, TSS/IST fault
   handling, independent static review 95/0 and gated warm runtime 88/0 boot/test + 81/81
   independent checks/GDB observations on warm toolchain only, with offline early-map 15/15
   remaining synthetic reference (not booted guest rejection harness); cold provisioning and
   guest early-map rejection harness remain pending (legacy-v1 historical trap syscalls remain
   separate preserved evidence); memory storage/fixture host tests pass and
   v2/v3 probes observe handoff/bitmap/fault samples, but cold provisioning and kernel/booted-guest
   memory management remain absent; recovery model remains non-durable and independent journal
   model (5/5) is host byte-model only without device/fsync/power-cut/guest integration; sessions
   and introspection remain non-enforcement host policy models; recent IPC (7/7), VM mapping-plan
   (46/46), scheduler (5/5), and VFS (8/8) host models are independently verified at model scope
   without kernel/syscall/wire ABI, real concurrency/preemption, kernel mapping/VFS, durable
   persistence, guest integration, or security proof; compatibility/service-provider static
   rechecks close metadata/static-schema findings but behavior/runtime/ABI/guest evidence and
   Contents/closure remain absent. Guard each at its exact experiment/gate (E02/E03/E05/E06/E07/
   E08/E09, G1–G8) and never promote model/host/fixture/static/own-check evidence to guest/OS or
   independent runtime evidence.

## 14. What would change this proposal (falsifiers)

- If a Blood-native freestanding target and backend cannot express the required kernel/runtime
  within audited platform intrinsics and safe guarantees (or needs a large foreign runtime/TCB),
  revise ADR-0003 and possibly the all-Blood boundary/architecture.
- If hardware-isolated capability mediation cannot meet the measured interactive/throughput/power
  requirements on the reference workload after reasonable optimization, revise component
  decomposition/performance choices or driver placement (with measurements, not assumptions).
- If unified authority/sessions prevent normal human or agent tasks, are unusable, or cannot be
  enforced end-to-end (especially under prompt injection or compatibility), revise ADR-0004/0006
  interfaces before freezing anything.
- If generation/state/recovery cannot avoid silent mixed states across power loss, migration,
  stale sessions, and service handoff, revise ADR-0005 and the state model.
- If POSIX/source compatibility plus optional confined Linux domain cannot reach the required
  Ubuntu application surface without moving foreign authority into the core, revise the
  compatibility contract or scope the equivalence claim honestly.
- If real-hardware bring-up shows the chosen boot/driver path cannot reach required devices, revise
  ADR-0002/ADR-0006; VM success does not veto a hardware failure.
- If v2 boot/memory handoff fixes require a different stack/bitmap/page-table/multiboot contract, or
  if recovery/session/introspection/compatibility model or static-extraction findings expose
  contract ambiguity, revise the relevant interface/ADR and experiments rather than loosening the
  invariant; model/static/static review checks do not substitute for guest/runtime tests. Current
  mutable dispositions are linked from coordination status/root causes.
- If guest/evaluation evidence contradicts a non-claim or exposes a cheaper/simpler architecture
  meeting the same gates, change the provisional proposal and record the contradiction resolution
  in the ADR and gates.
