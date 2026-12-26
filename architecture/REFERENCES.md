# Verified references, historical evidence, and reconciliation log

This file records what the architecture lane checked in local artifacts, which claims it relies on,
and how it distinguishes **historical evidence**, **latest verification/recheck results**, and
**unresolved scope limits**. It is a provisional proposal input, not implemented BloodOS behavior
or release evidence. Upstream web sources are pinned in research reports; the architecture lane
did not re-fetch them or modify other lanes.

Run `python3 -B architecture/check_references.py` to repeat local checks (read-only; prints current
values instead of freezing live metrics in prose).

## Stable status anchors and historical sequence

Mutable finding/fix/root-cause dispositions are maintained by the owning central lane in
[coordination/status.json](../coordination/status.json) and
[coordination/root-causes.json](../coordination/root-causes.json); release gates live in
[coordination/release-criteria.json](../coordination/release-criteria.json). Architecture docs link
these rather than duplicating current open/closed verdicts. Preserved verification reports and
later rechecks remain as historical evidence:

- **Inventory:** [verification/inventory/REPORT.md](../verification/inventory/REPORT.md) and
  [test-run.log](../verification/inventory/test-run.log) are historical; current recheck is
  [verification/inventory/RECHECK.md](../verification/inventory/RECHECK.md) with evidence JSON/logs.
  Do not describe inventory as pending regeneration.
- **Recovery:** [verification/recovery/REPORT.md](../verification/recovery/REPORT.md) is the
  initial report, [RECHECK.md](../verification/recovery/RECHECK.md) is the intermediate recheck,
  and current [D2-RECHECK.md](../verification/recovery/D2-RECHECK.md) is the latest model-scope
  recheck; all earlier artifacts/probes/hashes are preserved. See current disposition in
  coordination status/root causes rather than treating an intermediate report as current.
- **Sessions:** [verification/sessions/REPORT.md](../verification/sessions/REPORT.md) is the
  preserved historical report/evidence; current model-scope recheck is
  [verification/sessions/RECHECK.md](../verification/sessions/RECHECK.md) with evidence under
  `verification/sessions/evidence-recheck/`. Residual non-enforcement limits remain; current
  finding disposition is in coordination status/root causes.
- **Compatibility:** independent [verification/compatibility/REPORT.md](../verification/compatibility/REPORT.md)
  records current static verification results plus concrete metadata/coverage defects; current
  fix/recheck disposition is linked from coordination status/root causes.
- **Boot/memory:** [verification/boot/REPORT.md](../verification/boot/REPORT.md) and
  [verification/memory/REPORT.md](../verification/memory/REPORT.md) are current independent scoped
  reports; boot wording below distinguishes overflow-reachable trap syscalls from unexecuted
  successful-path code.

## 1. Local checks performed

| Check | Result at snapshot | Evidence pointer |
|---|---|---|
| Architecture Markdown relative links resolve to existing files/directories | Checked by `architecture/check_references.py` | This directory + sibling lanes |
| Boot artifact hashes match published checksums | `boot-image.elf` and `kernel-payload.elf` hashes match `boot/out/SHA256SUMS` | [boot/out/SHA256SUMS](../boot/out/SHA256SUMS); script verifies |
| Boot image properties | `boot-image.elf` is a static ELF32 i386 executable with no dynamic section, no `libc.so`/`ld-linux`/`glibc` strings, and embeds a static ELF64 payload; script checks header/segments/strings | [boot/out/boot-image.elf](../boot/out/boot-image.elf), [boot/out/kernel-payload.elf](../boot/out/kernel-payload.elf), [boot/test.sh](../boot/test.sh), [toolchain/boot_emit/main.blood](../toolchain/boot_emit/main.blood) |
| Independent boot verification | Report/evidence confirm two clean-cache rebuilds with byte-identical artifacts/hashes, 15/15 test.sh, QEMU/GDB/in_asm execution path, 24 adversarial emitter negatives, host trace showing payload build without LLVM/Clang loads but host emitter using LLVM/LLD/libc; report discloses hand-encoded setup/trampoline, trap-helper Linux syscall code reachable on overflow paths but unexecuted on successful traced path, RWX/no-IDT/no-guard stack/map, ignored multiboot info, emitter/test gaps, and proves only a narrow QEMU smoke fixture | [verification/boot/REPORT.md](../verification/boot/REPORT.md), [verification/boot/evidence/](../verification/boot/evidence/) |
| Inventory input/build locks | `inventory/sources.lock.json` hash matches `inventory/dist/summary.json` and `inventory/dist/build.lock.json`; every output listed in `build.lock.json` matches its recorded SHA-256/bytes; script verifies live | [inventory/sources.lock.json](../inventory/sources.lock.json), [inventory/dist/summary.json](../inventory/dist/summary.json), [inventory/dist/build.lock.json](../inventory/dist/build.lock.json) |
| Inventory historical verification vs current recheck | Historical `REPORT.md`/test log preserved; current `RECHECK.md` records independent recheck evidence and current baseline structures pass script checks (zero self-loop edges, positive-only `dependency_edges` count/summary match, `relation_edges` separate conflict group/count match, relation matches complete, active/inactive relation separation, snap channel/revision preserved with `version: null`, deb fields preserved, unique field maps/unit present); current mutable disposition is linked from coordination status/root causes | [verification/inventory/RECHECK.md](../verification/inventory/RECHECK.md), [verification/inventory/REPORT.md](../verification/inventory/REPORT.md), [verification/inventory/recheck-independent.json](../verification/inventory/recheck-independent.json), [inventory/dist/coverage.json](../inventory/dist/coverage.json), [inventory/dist/summary.json](../inventory/dist/summary.json) |
| Inventory residual trust caveat | `G-TRUST-01` remains tracked in inventory coverage/root causes: default fetch/build flow trusts repo-local keyring/lock + hardcoded fingerprints; manifests/list side files unsigned/lock-only; keyring lock URL empty; explicit offline verification now exists via `inventory/scripts/verify_external_trust.py`, `inventory/trust/external-anchor.json`, and tests, but relies on host OS-provisioned ubuntu-keyring/dpkg provenance + trusted gpg/gpgv (not a cryptographically signed offline root), removed-key check limited to packaged removed keys, and external command is separate from default flow | [inventory/dist/coverage.json](../inventory/dist/coverage.json) `gaps[id=G-TRUST-01]`, [inventory/scripts/verify_external_trust.py](../inventory/scripts/verify_external_trust.py), [inventory/trust/external-anchor.json](../inventory/trust/external-anchor.json), [inventory/PROVENANCE.md](../inventory/PROVENANCE.md), [verification/inventory/RECHECK.md](../verification/inventory/RECHECK.md), [coordination/root-causes.json](../coordination/root-causes.json) |
| Compatibility static slice + independent verification | Selection IDs resolve in pinned inventory; `debs.lock.json` package IDs match selection and pinned `.deb` hashes/sizes verify; `dist/build.lock.json` input hashes match current files and all 52 outputs match recorded hashes/sizes; no package code executed. Independent [verification/compatibility/REPORT.md](../verification/compatibility/REPORT.md)/evidence confirms pinning/determinism/integrity/static extraction consistency and documents concrete metadata/coverage defects and static-only limits; current fix/recheck disposition is linked from coordination status/root causes | [compatibility/selection.json](../compatibility/selection.json), [compatibility/debs.lock.json](../compatibility/debs.lock.json), [compatibility/dist/build.lock.json](../compatibility/dist/build.lock.json), [compatibility/dist/coverage.json](../compatibility/dist/coverage.json), [verification/compatibility/REPORT.md](../verification/compatibility/REPORT.md), [verification/compatibility/evidence/](../verification/compatibility/evidence/) |
| Memory verification | Host Blood VM/native baseline plus independent oracle/adversarial suites pass for allocator core; handoff review confirms observed QEMU metadata/layout consistency and discloses unresolved bitmap-workspace/stack/whole-slice/EBX-map/empty-map issues; not booted guest/kernel evidence | [verification/memory/REPORT.md](../verification/memory/REPORT.md), [verification/memory/evidence/](../verification/memory/evidence/) |
| Recovery historical chain vs latest recheck | Preserved historical hashes from D2-RECHECK verify: REPORT, intermediate RECHECK, test-run, recheck-test-run, D1 probe, D2 probe; current D2-RECHECK/evidence present and records latest model-scope verification; unchanged probes and adversarial model suite exercised; full I3/durability/migration/checkpoint/guest evidence absent; FNV non-crypto; current mutable disposition linked from coordination status/root causes | [verification/recovery/REPORT.md](../verification/recovery/REPORT.md), [verification/recovery/RECHECK.md](../verification/recovery/RECHECK.md), [verification/recovery/D2-RECHECK.md](../verification/recovery/D2-RECHECK.md), [verification/recovery/evidence/d2-recheck-test-run.log](../verification/recovery/evidence/d2-recheck-test-run.log) |
| Sessions model verification | Historical REPORT/evidence preserved byte-for-byte; current [RECHECK.md](../verification/sessions/RECHECK.md) and `evidence-recheck/` record adapted model-scope verification (failed-start/deep-descendant invalidation, stale display reuse, unrelated-grant preservation, typed overflow/mutation-free rejection, green/randomized suites); original evidence unchanged log present; model is not enforcement/I2; current mutable disposition linked from coordination status/root causes | [verification/sessions/REPORT.md](../verification/sessions/REPORT.md), [verification/sessions/RECHECK.md](../verification/sessions/RECHECK.md), [verification/sessions/evidence-recheck/](../verification/sessions/evidence-recheck/) |
| Evaluation labels and targets | Stored baseline report labels evidence scope `host-process-baseline`, OS boot measured `false`, host-baseline-only `true`, comparative OS claim false; comparison smoke verdict is `DESCRIPTIVE_PAIRED_HOST_BASELINE_COMPARISON_NOT_OS_CLAIM`; VM/SSH targets deferred with activation requirements; mock harness scripted/mock, human/external disabled/not run, default holdout unsealed | [evaluation/README.md](../evaluation/README.md), [evaluation/ADAPTERS.md](../evaluation/ADAPTERS.md), [evaluation/config/targets.json](../evaluation/config/targets.json), [evaluation/config/harnesses.json](../evaluation/config/harnesses.json), [evaluation/config/profiles.json](../evaluation/config/profiles.json), [evaluation/results/initial-host-baseline/report.md](../evaluation/results/initial-host-baseline/report.md), [evaluation/results/compare-smoke/comparison.md](../evaluation/results/compare-smoke/comparison.md) |
| Blood research evidence exists | Report and raw probe logs/probes present under `research/blood/`; pins/limits summarized below | [research/blood/REPORT.md](../research/blood/REPORT.md), [research/blood/evidence/pins.txt](../research/blood/evidence/pins.txt), [research/blood/evidence/](../research/blood/evidence/) |
| T3OS and systems research references exist | Reports, catalogs, source indexes, and independent mechanism logs/scripts present; claims treated as research/reference evidence only | [research/t3os/REPORT.md](../research/t3os/REPORT.md), [research/t3os/SOURCES.md](../research/t3os/SOURCES.md), [research/t3os/evidence.json](../research/t3os/evidence.json), [research/systems/README.md](../research/systems/README.md), [research/systems/sources.md](../research/systems/sources.md) |
| Repository/status/license | Repository has no project license file; root README/AGENTS state goal/non-claims/lane rules; `coordination/` central status/root causes owned elsewhere and linked as current dispositions; architecture lane edits only `architecture/` | [README.md](../README.md), [AGENTS.md](../AGENTS.md), [coordination/status.json](../coordination/status.json), [coordination/root-causes.json](../coordination/root-causes.json), [inventory/GAPS.md](../inventory/GAPS.md) §1/§4 |
| External references | Cited via pinned source registries in research reports; local checks verify reports/files/citations; no web re-fetch needed; upstream pins recorded below | [research/systems/sources.md](../research/systems/sources.md), [research/blood/REPORT.md](../research/blood/REPORT.md) §1, [research/t3os/REPORT.md](../research/t3os/REPORT.md) §2 |

## 2. Reconciliations, defects, and non-claims

1. **Inventory historical report vs current recheck; no pending regeneration.**
   `verification/inventory/REPORT.md` preserves the seven findings on the earlier build;
   `verification/inventory/RECHECK.md` records independent recheck of the regenerated baseline
   (ignored-self metadata, snap channel/revision separation, unique field counts, positive-only
   dependency edges vs separate relation edges, active/inactive unresolved separation, corrected
   archive wording, expanded tests/tamper checks/byte-determinism). Historical report/log remain
   preserved. Mutable defect disposition is in coordination status/root causes; do not copy
   generated totals or describe the baseline as pending regeneration.
2. **Inventory residual trust anchor remains tracked.** `G-TRUST-01`/`RC-INV-08` preserves the
   residual caveat: explicit offline verification now exists via
   `inventory/scripts/verify_external_trust.py` and `inventory/trust/external-anchor.json` with
   regression tests, verifying repository keyring/signatures against the host OS-provisioned
   `ubuntu-keyring` package/dpkg metadata and substitution/missing/mismatch failures. However it
   relies on host dpkg/package provenance and trusted host `gpg`/`gpgv` (not a cryptographically
   signed offline root), removed-key checks use only packaged removed keys (no network keyserver/
   expiry refresh), and the default fetch/build flow still uses repo-local keyring/lock with
   unsigned/lock-only manifest/list side files. Architecture must neither claim an independent
   signed offline trust root nor ignore the explicit verifier's host-provenance limits.
3. **Inventory metadata/graph is still not installed-state, compatibility, or a solver.** Even with
   prior findings addressed, the model is metadata + candidate relations (positive dependency and
   relation edges are candidate adjacency, not SAT-resolved closures), with architectural gaps
   `G-LICENSE-01`, `G-INTERFACE-01`, `G-FUNCTIONALITY-01`, `G-SOLVER-01`, `G-SNAP-01`,
   `G-EDITION-01`, `G-BUILDGRAPH-01`, `G-DATA-01`, etc. No Contents/global ownership, package
   behavior, licenses per closure, snap contents, build graph, other architectures, or solved
   install closure.
4. **Compatibility: static integrity verified, concrete defects/limits documented, no runtime
   compatibility.** Earlier architecture drafts observed only selection/scripts; current
   `compatibility/` has a hash-verified pinned `.deb` slice, `debs.lock.json`, deterministic static
   extraction outputs (files, ELF/symbols, headers, services/config, licenses/copyrights,
   unexecuted behavior criteria), and tests. Independent
   [verification/compatibility/REPORT.md](../verification/compatibility/REPORT.md) confirms the 21
   tests, deterministic rebuild, 44-deb pinning/ties to regenerated inventory/raw Packages, payload/
   file/header/license/service/representative-ELF consistency, and no package code execution, but
   records concrete defects/omissions: missing `DF_1_PIE` on 291 objects; 1,633 defined copy-
   relocation symbols losing VERNEED version/library; udev `rule_count` counting physical lines
   (19/50 files); omitted systemd unit alias/mask symlinks, polkit `.rules`, D-Bus main configs,
   GSettings overrides, config-fragment symlink; misleading PIE/interpreter summary metric and
   omitted REL count; freeform copyright metadata/wording gaps; unresolved selected-service Exec
   paths (scope gap). Behavioral criteria are static/unexecuted; there is no Contents index, full
   closure/install solver, ABI/import-export/type-layout verdict, header declaration parse,
   behavior/runtime result, legal SPDX review, or guest compatibility, and authentication relies on
   the inventory pipeline. Current fix/recheck disposition is linked from coordination status/root
   causes (`RC-COMPAT-*`).
5. **Boot milestone: verified narrow fixture; corrected syscall wording.**
   `verification/boot/REPORT.md` confirms reproducibility, QEMU/GDB execution path, and negative
   emitter controls, while clarifying: guest setup/GDT/page tables/trampoline are hand-encoded
   machine-code byte arrays in the Blood emitter (only payload `main`/helpers are compiled Blood);
   the payload contains compiler trap-helper Linux `write`/`exit_group` syscall instructions that
   are **reachable on checked-overflow/trap paths** but **unexecuted on the successful traced path**
   (no guest syscall interface: `EFER.SCE` off/no IDT; boot trampoline bypasses host startup-stub
   `exit_group`, so trap would fault rather than report); guest is CPL0 with RWX 1 GiB map, no
   `CR0.WP`/NX/IDT/guard page/NMI, 4080-byte stack above page-directory page, no `cld`/FPU/CPUID
   setup, ignored multiboot `EAX`/`EBX`/mmap; observation is QEMU `isa-debug-exit` only; host
   emitter build uses host LLVM/LLD/libc although standalone payload build trace avoids
   Clang/LLD/libLLVM loads; `boot/test.sh`/emitter have remaining negative-assertion/parser/hash/
   hermeticity gaps. Fixture/model evidence only, not G1/G2.
6. **Memory allocator verified core, unresolved guest handoff.** Independent
   `verification/memory/REPORT.md` finds allocator core logic matches an independent Python oracle
   and adversarial tests in host Blood VM/native runs (baseline/demo reproduce; metadata/layout
   consistency checked). Unresolved guest-handoff/fixture defects: documented 128 MiB window's
   bitmap needs 2 pages while fixture reserves 1; README's local `[u64; 1024]` exceeds the 4080-byte
   stack and overwrites page tables; successful init zeroes the entire supplied slice (beyond
   managed words); empty/zero-entry map returns `Ok` with no free frames and boot must refuse;
   real multiboot `EBX`/mmap consumption and bridge are absent. Not booted guest/kernel/security/
   performance evidence.
7. **Recovery evidence chain; latest model-scope recheck.** Preserved historical
   `verification/recovery/REPORT.md`, intermediate `RECHECK.md`, logs, and unchanged probes remain
   unchanged (hashes verified by script). Current
   [verification/recovery/D2-RECHECK.md](../verification/recovery/D2-RECHECK.md) records the latest
   model-scope recheck evidence (active explicit recovery markers and superseded markers follow
   documented gating/selection semantics; unchanged D1/D2 probes and adversarial model suite
   exercised); current finding/fix disposition is linked from coordination status/root causes.
   Remaining limits/observations: full I3 operations, durable journal/
   storage/fsync/atomic-sector/guest power-cut, migration receipts/checkpoints/state-schema data
   migration/invariants, service/session handoff, structured recovery reports/actions, journal
   sequence ownership/superseded-transaction ordering remain absent/unmodeled; malformed companion
   conflict precedence differs from one README row; FNV-1a is non-cryptographic. Current mutable
   finding disposition is linked from coordination status/root causes; not G4/G3/G6.
8. **Sessions evidence chain; latest model-scope recheck, still not enforcement.** Preserved
   historical `verification/sessions/REPORT.md`, original tests/logs remain byte-for-byte unchanged
   (recorded in `evidence-recheck/original-evidence-unchanged.log`). Current
   [verification/sessions/RECHECK.md](../verification/sessions/RECHECK.md) verifies model-scope
   fixes: failed display start revokes/invalidates pre-existing/deep-descendant capabilities while
   preserving unrelated grants; stale display reuse stays denied; typed clock/expiry overflow
   rejects without mutation/ID consumption; historical counterexamples pass; adapted green/random
   suites pass. Residual limits remain: policy model only, no OS/kernel/compositor/uid/LSM/cgroup/
   socket/secret enforcement, caller-supplied/forgeable IDs, no authentication/consent/secret
   broker/untrusted labels/filesystem/network/portals/real threads/in-flight cancellation/durable
   audit log/persistence/session-generation staleness. Current mutable finding disposition is
   linked from coordination status/root causes; not G3/G6.
9. **Evaluation host baseline vs OS evidence.** `evaluation/` reports explicitly label
   host-process baseline, no OS boot, no comparison claim; mock agent usage flagged; default
   holdout unsealed; no VM adapter implemented. Used only as framework-mechanics evidence.
10. **T3OS claims vs reproducible evidence.** T3OS's public performance claims have no published
    eval artifacts; independent checks reproduced mechanisms (headless display routing, MCP,
    firewall in namespaces, pinned artifacts), not 70%/2x/3x performance.
11. **Blood pin discrepancy across research lanes.** `research/blood/REPORT.md` §1 pins inspected
    source to `anomalyco/blood` branch `dev` commit `b04a14cdc212cd0dbddd5e9a0d8d049616ec381d`
    (archive SHA-256 recorded) and prebuilt v0.0.23 release tag commit
    `f3fc22cb0beab5bef698feaf274a7d472deb61af`; `research/systems/sources.md` S10 records a
    different commit `12e54b520e9330e8a01225f08cfe7d22caf29e13` for a docs/README snapshot. The
    discrepancy is surfaced, not merged; compiler/probe claims reference the researched probes.
12. **Architecture/prototype/status.** Root `README.md`/`AGENTS.md` state architecture selection is
    a separate lane and proposed work is not implemented; `architecture/` is provisional and passes
    no gate. Observed `components/` prototypes are other-lane artifacts with narrow host model
    evidence above, not booted guest/all-Blood OS/release evidence. Their latest reports and
    coordination status/root causes carry mutable finding/fix dispositions; architecture links
    those rather than duplicating verdicts.
13. **License/provenance.** No project license exists; inventory metadata has no license fields;
    compatibility extracts verbatim copyrights/licenses but performs no reviewed SPDX/legal
    normalization and inherits inventory authentication. Perpetual reuse/redistribution/provenance
    is an open G8 item.
14. **Count/status discipline.** Generated counts and mutable dispositions live in
    `inventory/dist/*`, `compatibility/dist/*`, current reports, and coordination status/root
    causes, not duplicated here.

## 3. Upstream pins and verified evidence inputs

| Input | Pin/record | Source in repo |
|---|---|---|
| Blood source inspected | `anomalyco/blood`, branch `dev`, commit `b04a14cdc212cd0dbddd5e9a0d8d049616ec381d`; full tarball SHA-256 `18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178` | [research/blood/REPORT.md](../research/blood/REPORT.md) §1; [research/blood/evidence/pins.txt](../research/blood/evidence/pins.txt) |
| Blood probe compiler | v0.0.23 release archive SHA-256 `22bc7b4896607dfc0d69dab91db54416b94367b81646e77d12054f682866ec9a`; local checksum manifest unsigned; `blood --version` recorded | Same; [verification/boot/REPORT.md](../verification/boot/REPORT.md) §1 |
| Ubuntu target | Ubuntu 26.04.1 LTS (Resolute Raccoon), amd64, snapshot `2026-12-26T07:15:00Z`; archive key fingerprint `F6ECB3762474EDA9D21B7022871920D1991BC93C`; CD key `843938DF228D22F7B3742BC0D94AA3F0EFE21092`; 48 locked input files; lock SHA-256 `a12e7d18a6f69a2c94a6774830657f912fc371077294a5441749ba43238916d0` | [inventory/README.md](../inventory/README.md), [inventory/PROVENANCE.md](../inventory/PROVENANCE.md), [verification/inventory/RECHECK.md](../verification/inventory/RECHECK.md), [inventory/sources.lock.json](../inventory/sources.lock.json) |
| Inventory current/historical verification | Historical REPORT/test-run preserved; current RECHECK and independent evidence JSON/logs; residual trust caveat tracked in root causes | [verification/inventory/RECHECK.md](../verification/inventory/RECHECK.md), [verification/inventory/REPORT.md](../verification/inventory/REPORT.md), [verification/inventory/recheck-independent.json](../verification/inventory/recheck-independent.json), [coordination/status.json](../coordination/status.json) |
| Compatibility static slice + verification | Selection + `debs.lock.json` tied to inventory record hashes; `dist/build.lock.json` pins criteria/selection/debs/inventory inputs and 52 static output hashes; no package code executed; independent static verification report/evidence confirms integrity and records defects/limits; current fix disposition linked from coordination | [compatibility/README.md](../compatibility/README.md), [compatibility/debs.lock.json](../compatibility/debs.lock.json), [compatibility/dist/build.lock.json](../compatibility/dist/build.lock.json), [verification/compatibility/REPORT.md](../verification/compatibility/REPORT.md), [coordination/root-causes.json](../coordination/root-causes.json) |
| Independent verification reports | Boot, memory, recovery chain (`REPORT`/`RECHECK`/`D2-RECHECK`), sessions chain (`REPORT`/`RECHECK`), compatibility REPORT with preserved historical evidence hashes/logs | [verification/boot/REPORT.md](../verification/boot/REPORT.md), [verification/memory/REPORT.md](../verification/memory/REPORT.md), [verification/recovery/REPORT.md](../verification/recovery/REPORT.md), [verification/recovery/RECHECK.md](../verification/recovery/RECHECK.md), [verification/recovery/D2-RECHECK.md](../verification/recovery/D2-RECHECK.md), [verification/sessions/REPORT.md](../verification/sessions/REPORT.md), [verification/sessions/RECHECK.md](../verification/sessions/RECHECK.md), [verification/compatibility/REPORT.md](../verification/compatibility/REPORT.md) |
| T3OS reference | `pingdotgg/t3os` tag `v0.0.6`, commit `808d72338a3f6459b57f8f6be5b9ac6f38ce233f`; base Ubuntu 26.04 Server ISO digest; unit suite and independent logs recorded | [research/t3os/REPORT.md](../research/t3os/REPORT.md) §2–§4, §7; [research/t3os/evidence.json](../research/t3os/evidence.json); [research/t3os/repro/](../research/t3os/repro/) |
| Systems sources | Numbered S1–S19/P1–P50 registry with URLs/DOIs/pins as of 2026-12-26 | [research/systems/sources.md](../research/systems/sources.md) |
| Evaluation target snapshot | Framework v0.1.0, host hardware profile id and git commit recorded in run JSON; deferred targets listed in targets.json | [evaluation/results/initial-host-baseline/run.json](../evaluation/results/initial-host-baseline/run.json), [evaluation/config/targets.json](../evaluation/config/targets.json), [evaluation/results/initial-host-baseline/report.md](../evaluation/results/initial-host-baseline/report.md) |

## 3a. Architecture lane verification run (read-only)

Run during this refresh on 2026-12-26:

- `python3 -B architecture/check_references.py` — exit 0 (38/38 checks: links, boot hash/ELF +
  verification report/evidence, inventory locks/output hashes/current invariants/residual trust
  caveat + explicit offline trust verifier/manifest, compatibility locks/debs/static-output hashes/
  independent verification report + evidence, memory/recovery/sessions preserved historical hashes
  and latest rechecks, coordination status links, legacy boot wording, evaluation labels).
- `python3 -B coordination/scripts/validate.py` — exit 0 (`coordination validation OK`).
- `python3 -B -m unittest discover -s coordination/tests -v` — exit 0 (31 tests passed).

These checks ran read-only. This lane wrote only under `architecture/`, made no commits, system
changes, or delegations, and left no temporary files or caches in the repository.

## 4. Citation conventions

- `[research/...]` links point to repo-local reports/evidence; research reports pin upstream
  sources/raw logs.
- S#/P# identifiers refer to [research/systems/sources.md](../research/systems/sources.md). They
  are secondary citations via the research lane; this lane verified local reports/facts and cited
  conclusions, not every upstream web page.
- Gate IDs (G0–G8), missing guest evidence IDs (MGE-1–MGE-11), and experiment IDs (E00–E14) are in
  [GATES.md](GATES.md) and [EXPERIMENTS.md](EXPERIMENTS.md); interface IDs (I1–I5) in
  [INTERFACES.md](INTERFACES.md).
