# BloodOS architecture proposal (provisional)

**Status:** provisional architecture synthesis for experiments and review. It is **not** a
selected final architecture, a compatibility promise, or a claim that BloodOS is Ubuntu-equivalent.
**Scope owned by this workstream:** `architecture/` only. No commits, system changes, or delegation
were performed. This proposal resumes no earlier `architecture/` work because none existed at the
time of writing; it synthesizes the existing `research/`, `inventory/`, `verification/`, `evaluation/`,
`boot/`, `toolchain/`, `compatibility/`, and `components/` artifacts as interpreted through the
independent verification reports and rechecks; current dispositions for mutable defects/root causes
are maintained in [coordination/status.json](../coordination/status.json) and
[coordination/root-causes.json](../coordination/root-causes.json), and historical reports remain
preserved. The central `coordination/` index remains owned by its lane and authoritative for release
status; this proposal does not edit it or pass any of its release gates.

**Decision posture:** the evidence does not justify choosing a final kernel, ABI, package format, or
performance target. It does justify a **provisional direction** and an ordered set of experiments
and gates that can falsify each part before commitments harden. Every decision below is reopenable
until its named gates pass. See [GATES.md](GATES.md), [EXPERIMENTS.md](EXPERIMENTS.md), and the
[ADRs](adr/README.md).

## Proposal in one page

1. **System shape — capability-mediated service OS with hardware isolation.** A small Blood
   privilege core supplies mechanisms (address spaces/domains, threads and scheduling, endpoint
   IPC, capability handles, event/interrupt delivery, resource accounting, DMA/IOMMU mediation).
   Drivers and OS services run as isolated user-space Blood components. Language safety is
   defense-in-depth, not the primary isolation assumption, because Blood's ownership checker,
   unsafe/FFI boundary, and crypto are not yet sufficient to carry that weight.
2. **Authority — no ambient root for humans or agents.** Every operation is mediated by
   attenuable, revocable capability handles. Humans and agents are both first-class principals;
   they use the same operations, state visibility, authority model, recovery paths, and generated
   schemas. Differences are presentation and policy templates, not a second-class or root-by-default
   execution model. Human UI and agent API share one backend.
3. **State — immutable generations plus versioned mutable state.** System artifacts are
   content-addressed immutable generations with normal and recovery boot slots. Boot selection is
   atomic; activation is readiness-gated and journaled. User/app/system state is partitioned and
   schema-versioned with migration receipts that check observed invariants. Recovery does not assume
   that rolling back the system rolled back `/home` or running sessions.
4. **Structured state is an OS primitive.** Every service exposes schema-versioned queries, watches,
   diagnostics, action manifests, and preview/apply/verify/undo results for **actual observed
   state**, not just declared configuration. Running sessions carry generation/schema identity so
   staleness is detectable by both humans and agents. Documentation/indexes are pinned to a
   generation.
5. **Compatibility — native first, POSIX source surface, optional confined Linux domain.**
   Native Blood contracts are primary; a Blood-implemented POSIX/source personality covers shell,
   filesystem, utility, and service conventions needed for Ubuntu-equivalent source workloads. An
   optional Linux binary compatibility domain may be added only behind explicit portal/capability
   boundaries, with no root or hardware authority over the Blood core, clearly labelled non-Blood.
   No Linux kernel or distro runtime is part of the base OS or its trust claim.
6. **Boot and platform — a Blood path, with the current QEMU milestone only a seed.** The current
   freestanding v2 multiboot1 QEMU probe (syscall-clean guest payloads, `#UD` trap path,
   multiboot/memory handoff) and preserved historical v1 fixture are development seeds, not the
   target boot architecture. Production bring-up targets a Blood UEFI path, OVMF tests, then
   reference hardware. Firmware, microcode, and the initial compiler seed are declared external
   boundaries, measured and audited rather than ignored.
7. **All-Blood boundary — base components are Blood, foreign code is explicit.** Base kernel,
   services, drivers, libraries, apps, and toolchain must be Blood. Temporary compiler tooling
   (seed compiler, LLVM/Clang on the host) is a bootstrap/tooling dependency to eliminate from the
   guest and production path. Any foreign compatibility or driver component is isolated, declared,
   and excluded from base equivalence and trust claims until a separate exception is accepted.
8. **Evidence before claims.** No performance, Ubuntu-equivalence, all-Blood, hardware, or agent
   superiority claim is made from current artifacts. Current evidence is: a v2 Blood-on-QEMU
   freestanding probe with published static review and independent warm heavy rerun (53/53 checks,
   independent QEMU/GDB observations; cold provisioning from source/patch remains pending), with
   historical v1 preserved separately; a re-verified metadata-only Ubuntu inventory with a
   residual trust-anchor caveat; a static compatibility/service-provider slice with independent
   static rechecks and documented static-only residuals but no behavior/ABI/runtime evidence;
   host-process-only model verifications for memory allocator/storage/fixtures, recovery
   record/selection, sessions policy, and introspection query/snapshot policy (with latest
   rechecks/verdicts and preserved historical reports; current dispositions linked from
   coordination status/root causes); a host-process evaluation baseline with mock agents; and
   research evidence that no tested alternative is Ubuntu-equivalent. Guest, hardware, recovery,
   runtime compatibility, human, and real-model evidence are missing and gated.
9. **No frozen ABI.** The five shared interfaces in [INTERFACES.md](INTERFACES.md) are logical,
   versioned contracts with negotiated capabilities and explicit error behavior. Their wire format,
   syscall mechanism, and binary layout remain experimental until named experiments and gates pass;
   freezing any ABI requires a later, separate decision with compatibility evidence.
10. **Six-rule discipline.** Work is dependency-ordered; guards attach to root causes; decisions are
    re-checked for contradictions at each gate; existing evidence and artifacts are reused; time,
    process, and fault boundaries are replaceable (virtual clock, deterministic simulation, fault
    injection); and verification stops at the cheapest first failure. See [EXPERIMENTS.md](EXPERIMENTS.md).

## Evidence snapshot and what it actually establishes

| Area | Verified at this snapshot | Does **not** establish |
|---|---|---|
| Boot milestone (`boot/out/`, `boot/test.sh`, `toolchain/`, historical v1 `verification/boot/REPORT.md`, v2 `verification/boot/V2-STATIC-REVIEW.md`, `verification/boot/V2-HEAVY-RERUN.md`, `boot/V2-RUNTIME-FOLLOWUP.md`) | Current v2 artifacts match `boot/expected-sha256sums` (`809ddf3f…`, `fa6144fd…`), contain zero literal `0f 05` syscall bytes, use freestanding `ud2`/IDT `#UD` trap handling, preserve multiboot `EAX`/`EBX`, consume the memory-map handoff through a byte-identical memory mirror, and implement page-table W^X/NX claims for payload/page-table/stack/handoff/bitmap pages. Legacy v1 artifacts/evidence are preserved separately; historical v1 trap-helper Linux syscalls were reachable on overflow paths and unexecuted on the successful trace (`0f05` tails remain only in legacy-v1). Published static review confirms artifact/hash/structure/provenance claims; the independent clean-wrapper warm rerun (isolated scratch under `heavy_job.py`, warm validated toolchain only) confirms `boot/test.sh` **53 PASS / 0 FAIL**, pinned artifact byte equality, QEMU exits (64/96/128 MiB=85; negative=83; overflow trap=3; skip-call=1; hang timeout=124; raw ELF64=1+PVH diagnostic), runtime handoff magic/count 7, bitmap before/after samples, and `#UD` trap state; warm toolchain hashes/mtimes unchanged. Cold provisioning from source/patch remains pending. Remaining issues: boot/IDT page RWX under `PD[0]`, absent guard page is unhandled `#PF`, guest trusts multiboot pointer/loader validation, partial reserved-range page checks, emitter/provisioning details, host build still needs temporary Clang/LLD/libLLVM. | A kernel, init, user mode/privilege separation, scheduler, interrupts/syscalls beyond the `#UD` trap, drivers, filesystem, serial console, hardware/UEFI boot, cold source-provisioning reproducibility, fully hardened bridge, or all-Blood production toolchain. |
| Memory allocator/storage prototype (`components/memory/`, historical `verification/memory/REPORT.md`, `RECHECK.md`, `RECHECK-UPDATE.md`, v2 recheck evidence, `verification/boot/V2-HEAVY-RERUN.md`) | Host Blood VM/native baseline, independent oracle/adversarial suites, and storage-contract rechecks pass at model scope; corrected `StorageOverflow`/`BadStorage` boundary; dedicated 2-page bitmap backing, full-backing reservation, and validation-before-write behavior verified; legacy-v1 and provisional v2 source-derived fixture oracles pass; published v2 static review confirms byte-identical boot mirror and layout; the independent warm rerun confirms the guest memory probe (`RAX=42`/QEMU exit 85 at 64/96/128 MiB), runtime handoff magic/reserved count 7, bitmap zero-before and expected sampled words after the probe, and `#UD` trap delivery. | Full kernel/booted-guest memory management, kernel/SMP/interrupt-safe allocator, physical mapping/alias enforcement, or security; cold provisioning remains pending, bitmap samples bracket the probe call rather than internal allocator boundaries, and `BitmapStorage` is metadata-only: boot caller must validate writable mapping/aliasing, dynamic/partial reservation coverage remains flagged, empty-map/loader trust and unhandled guard faults remain boot-owner obligations. |
| Recovery model prototype (`components/recovery/`, historical `verification/recovery/REPORT.md`, later `RECHECK.md` and current `D2-RECHECK.md`, privacy-redaction manifest) | Report/recheck chain preserves the historical progression and unchanged probe hashes; privacy-redacted recovery logs are public-hash pinned via the manifest with historical old-hash claims preserved; latest model-scope recheck covers frame/selection/rollback/torn-write/replay behavior including explicit-recovery gating on host VM/native runs; current disposition is also tracked in coordination status/root causes. | Full I3 contract: journal/durable storage/fsync/atomic-sector/guest boot/power-cut proof; migration receipts, checkpoints, schema data migration/invariant checks, service handoff, structured recovery reports, most I3 operations, journal sequence ownership/superseded-transaction ordering are absent/unmodeled. Frame checksum is non-cryptographic FNV-1a; not G4/G3/G6 or guest evidence. |
| Sessions policy model prototype (`components/sessions/`, historical `verification/sessions/REPORT.md`, current `RECHECK.md`) | Historical report/evidence preserved; adapted model-scope recheck verifies fixed failed-start capability invalidation/deep descendants, stale display reuse, unrelated-grant preservation, typed overflow without mutation, and green/randomized model suites in host runs; current disposition is also tracked in coordination status/root causes. | OS enforcement or I2 conformance: model only (caller-supplied/forgeable IDs, display rights only, no authentication/filesystem/network/secrets/portals/untrusted labels/real threads/in-flight cancellation/durable audit log/persistence). Audit remains a structural invariant checker; residual non-enforcement limits remain; not G3/G6 or booted guest evidence. |
| Introspection model prototype (`components/introspection/`, historical `verification/introspection/REPORT.md`/`RECHECK.md`, current `VERDICT.md`) | Independent host policy-model verification confirms R1–R4 fixes and F1–F3 regressions preserved: unbound `Service.new` fails closed and strict isolation requires host-supplied explicit `Service.new_with_key` keys (reuse is a host trust obligation); uniform non-disclosing denials preserve own authority state; caller-scoped audit `id`/`sequence` projections avoid cross-caller gaps; `Depth.Summary` reports degraded diagnostic counts while Full retains details. Model covers scoped queries/snapshots/diagnostics/docs/evidence/pagination/audit over the real sessions model; historical evidence preserved. | OS enforcement, authentication, unforgeable handles, secret broker, durable/tamper-evident audit, booted guest, or full I5/I2/G3/G6 conformance. Missing actions (`list/preview/apply/verify`), watch/events, explain, schema/state registry/persistence, partial-scope providers, real concurrency, UI/guest transport, and real secret/consent handling; key/auth assumptions remain host-level. |
| Ubuntu inventory (`inventory/`, historical `verification/inventory/REPORT.md`, current `RECHECK.md`) | Regenerated baseline is independently rechecked; script verifies current structural invariants (zero self-loops, positive-only dependency edges/separate relation edges, snap channel/revision separation, unique field maps, active/inactive separation), archive/build locks, and historical-report preservation. Explicit offline verification also exists via `inventory/scripts/verify_external_trust.py` and `inventory/trust/external-anchor.json` (with regression tests), checking repo keyring/signatures against the host OS-provisioned `ubuntu-keyring`/dpkg metadata; current mutable disposition is linked from coordination status/root causes. | Residual trust-anchor caveat remains tracked (`G-TRUST-01`/`RC-INV-08`): explicit offline verification relies on host dpkg/package provenance and trusted host `gpg`/`gpgv` (not a cryptographically signed offline root), removed-key check is limited to packaged removed keys, and the default fetch/build flow still uses repo-local keyring/lock with manifest/list side files unsigned/lock-only. Architectural gaps remain (no Contents index, source/build graph, licenses per closure, solver/install state, snap contents, other architectures, runtime behavior); metadata is not installed-state or Ubuntu equivalence. |
| Compatibility static slice (`compatibility/`, historical `verification/compatibility/REPORT.md`, `RECHECK.md`, `SERVICE-PROVIDERS.md`) | Independent recheck confirms historical metadata/docs findings closed at static-schema scope and preserves historical evidence: ELF PIE flags/classification, copy-relocation VERNEED versions/library, udev logical/physical counts, service/config records, summary labels, freeform copyright metadata all static-verified; service-provider slice (7 additional debs, 6 target paths/13 Exec refs + admin-created `/etc/rc.local`, site-local `/etc/modules`) statically verified and reproducible; package code never executed. | Finding 7/RC-COMPAT-07 behavioral criteria remain static specs/unexecuted; no Contents index/archive-wide absence proof, no solved provider closure (`libgjs.so.0` absent), wrapper shell-script/runtime behavior untested, no ABI/type-layout/behavior/VM/install-rootfs compatibility, no legal SPDX review; auth relies on inventory pipeline; residual trust caveat remains. |
| Evaluation (`evaluation/`) | Framework validation only: host-process workload baseline with a mock scripted harness, explicit non-OS/non-comparison labels and cleanup ledger; boot/VM/SSH targets are deferred adapter contracts. See the run report and `evaluation/config/targets.json`. | Any booted BloodOS/T3OS/Ubuntu run, boot timing/readiness, OS comparison, real-model/human task result, reboot/power-loss recovery, or architecture ranking. |
| T3OS and systems research (`research/t3os/`, `research/systems/`) | Mechanism-level evidence, many failure modes, and Ubuntu/T3OS over Ubuntu observations. T3OS published performance claims lack reproducible artifacts; independent checks cover mechanisms only. | A BloodOS architecture, that T3OS-like ambient root is acceptable, or that any tested OS bundle is Ubuntu-equivalent. |

Independent verification reports are inputs owned by their own lanes; `architecture/check_references.py`
checks their presence, preserved historical claims, current artifact invariants, and stable links
to coordination statuses without rerunning their full test suites. Exact paths, hashes, and
corrected claims are in [REFERENCES.md](REFERENCES.md). The checker also strictly pins the public
SHA-256 hashes from
[verification/VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json](../verification/VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json)
for the exact 200 privacy-redacted verification evidence files (including recovery, boot,
introspection, compatibility, memory, sessions, and inventory logs), accepts historical old-hash
claims only for those exact manifest entries, and rejects public-file size/hash tamper. Authorized
path-migration edits are validated separately through pinned lane-local
`privacy-redaction-transitions.json` manifests with exact old/new hashes and sizes cross-checked
against the global manifest for overlapping evidence paths. The compatibility manifest
(`74d92205…30dc5`) explicitly enumerates five scripts (`run.sh`, `tests/test_recheck.py`,
`scripts/verify.py`, `scripts/run-historical.sh`, `scripts/recheck.py`); the introspection manifest
(`97433541…1101b4`) explicitly enumerates three scripts (`test_recheck.sh`, `test_r2.sh`,
`test.sh`) plus exact docs `components/introspection/README.md` and `AGENTS.md`. No directory
prefix bypass is accepted; missing, reverted, unenumerated, or tampered transitions fail.

Checker usage and public-clone behavior: the checker supports
`--mode auto|public-metadata-only|hydrated` and `--lightweight`. In a public clone without ignored
`.deb` payloads, `auto` enters explicit `public-metadata-only` mode, reports `BLOCKED` payload
byte/size/SHA-256 checks, and prints retrieval commands from [RETRIEVAL.md](../RETRIEVAL.md)
(`compatibility/scripts/fetch_debs.py --download` and
`compatibility/service-providers/scripts/fetch_providers.py --download`). `--mode hydrated`
retains strict validation of all pinned baseline + provider payloads and fails on missing or
mismatched files. `--lightweight` defers full inventory graph/build-lock output scans and
corpus-wide selection resolution; fresh public metadata-only lightweight invocation:

```sh
python3 -B architecture/check_references.py --mode public-metadata-only --lightweight
```

## Document map

- [PROPOSAL.md](PROPOSAL.md) — system decomposition, trust model, human/agent parity, state,
  compatibility, hardware, bootstrap, dependency map, risks, and what would change the proposal.
- [INTERFACES.md](INTERFACES.md) — minimal shared logical contracts for boot,
  authorization/session, recovery, Linux compatibility, and structured state; versioning rules and
  conformance tests.
- [GATES.md](GATES.md) — evidence ladder, explicit gates for missing guest evidence, activation
  criteria, stop rules, and what may be claimed at each stage.
- [EXPERIMENTS.md](EXPERIMENTS.md) — dependency-ordered implementation experiments with falsifiers,
  cheapest-first checks, and replaceable time/fault boundaries.
- [REFERENCES.md](REFERENCES.md) — verified local references, hashes/counts checked, reconciled
  contradictions, upstream pins, and reference-check procedure.
- [adr/README.md](adr/README.md) — ADR index and format; seven ADRs with alternatives, decisions,
  falsifiable tests, gates, and reopen triggers.

## Non-claims

- This is not a final architecture selection; the systems research explicitly deferred selection.
- Nothing here claims performance parity, superior security, verified memory safety, verified kernel
  correctness, atomic live activation, broad hardware support, Linux application compatibility,
  booted-guest execution, full I2/I3/I5 conformance, live OS enforcement of model policy, or a
  kernel/OS production boot architecture. Historical reports and later rechecks/verdicts are kept
  distinct from current dispositions in [REFERENCES.md](REFERENCES.md) and coordination status/root
  causes.
- Ubuntu-equivalence is treated as an acceptance surface to be demonstrated across install, boot,
  recovery, hardware, desktop/accessibility, multi-user security, apps/development, agent support,
  and operations — not inferred from package counts or a boot marker.
- The repository has no project license declaration, and the inventory's package metadata carries no
  license fields. Licensing/provenance is an open gate, not assumed.
