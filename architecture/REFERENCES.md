# Verified references, historical evidence, and reconciliation log

This file records what the architecture lane checked in local artifacts, which claims it relies on,
and how it distinguishes **historical evidence**, **latest verification/recheck results**, and
**unresolved scope limits**. It is a provisional proposal input, not implemented BloodOS behavior
or release evidence. Upstream web sources are pinned in research reports; the architecture lane
did not re-fetch them or modify other lanes.

Run `python3 -B architecture/check_references.py` to repeat local checks (read-only; prints current
values instead of freezing live metrics in prose). In a public clone without ignored `.deb`
payloads, use `--mode public-metadata-only` (optionally `--lightweight`): it verifies metadata and
reports blocked payload byte/size/SHA-256 checks plus retrieval commands from
[RETRIEVAL.md](../RETRIEVAL.md). Use `--mode hydrated` (or default `--mode auto` when all pinned
baseline + service-provider `.deb` files are present) for strict payload validation; missing or
mismatched payloads fail in hydrated mode.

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
  recheck; earlier reports/probes and historical old-hash claims are preserved, while privacy-
  redacted public logs are pinned to the manifest's new SHA-256 values. See current disposition in
  coordination status/root causes rather than treating an intermediate report as current.
- **Sessions:** [verification/sessions/REPORT.md](../verification/sessions/REPORT.md) is the
  preserved historical report/evidence; current model-scope recheck is
  [verification/sessions/RECHECK.md](../verification/sessions/RECHECK.md) with evidence under
  `verification/sessions/evidence-recheck/`. Residual non-enforcement limits remain; current
  finding disposition is in coordination status/root causes.
- **Introspection:** [verification/introspection/REPORT.md](../verification/introspection/REPORT.md)
  and [RECHECK.md](../verification/introspection/RECHECK.md) are preserved historical chains;
  current [VERDICT.md](../verification/introspection/VERDICT.md) confirms R1–R4 fixes and F1–F3
  regressions at host policy-model scope, with host trust/authentication/non-enforcement limits.
- **Compatibility:** [verification/compatibility/REPORT.md](../verification/compatibility/REPORT.md)
  is the historical independent report and its findings/claims are preserved; affected evidence
  logs are privacy-redacted per the manifest with public hashes pinned and historical old-hash
  claims retained;
  current [RECHECK.md](../verification/compatibility/RECHECK.md) closes findings 1–6 at static-schema
  scope and leaves Finding 7 behavioral criteria static/unexecuted, while current
  [SERVICE-PROVIDERS.md](../verification/compatibility/SERVICE-PROVIDERS.md) verifies the additional
  provider slice statically. Current mutable disposition is linked from coordination status/root
  causes.
- **Boot/memory:** [verification/boot/REPORT.md](../verification/boot/REPORT.md) (v1) and
  [verification/memory/REPORT.md](../verification/memory/REPORT.md) are preserved historical
  reports; current v2 boot evidence is [verification/boot/V2-STATIC-REVIEW.md](../verification/boot/V2-STATIC-REVIEW.md)
  plus the independent warm heavy rerun [verification/boot/V2-HEAVY-RERUN.md](../verification/boot/V2-HEAVY-RERUN.md)
  (clean wrapper exit, 53/53 `boot/test.sh` checks, independent QEMU/GDB handoff/bitmap/trap
  observations; earlier [V2-HEAVY-VERIFY.md](../verification/boot/V2-HEAVY-VERIFY.md) is preserved
  with its review-harness false negatives documented). Cold provisioning from source/patch remains
  pending, and remaining hardening items are in [boot/V2-RUNTIME-FOLLOWUP.md](../boot/V2-RUNTIME-FOLLOWUP.md).
  Current memory storage/fixture host evidence is
  [verification/memory/RECHECK-UPDATE.md](../verification/memory/RECHECK-UPDATE.md) (with
  `RECHECK.md` and v2 evidence); boot wording below distinguishes preserved legacy-v1
  overflow-reachable Linux syscalls from current v2 syscall-clean artifacts.

## 1. Local checks performed

| Check | Result at snapshot | Evidence pointer |
|---|---|---|
| Architecture Markdown relative links resolve to existing files/directories | Checked by `architecture/check_references.py` | This directory + sibling lanes |
| Architecture checker modes | `--mode public-metadata-only` verifies metadata and reports blocked payload checks + retrieval commands from [RETRIEVAL.md](../RETRIEVAL.md); `--mode hydrated` (and `auto` when all 44 baseline + 7 provider debs exist) strictly verifies pinned payload byte sizes/SHA-256; `--lightweight` defers listed full inventory/build-lock/selection scans | [architecture/check_references.py](check_references.py), [RETRIEVAL.md](../RETRIEVAL.md) |
| Privacy-redacted verification evidence | [VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json](../verification/VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json) SHA-256 `396a0e7a…ea74e` lists exact 200 modified files with old/new SHA-256, sizes, rules and counts (totals match); checker strictly pins each current public file to `new_sha256`/`new_bytes`, rejects tamper, and in historical hash manifests accepts an old hash claim only when it equals the manifest `old_sha256` for that exact path while current bytes still match `new_sha256`. Recovery logs `test-run.log`, `recheck-test-run.log`, `d2-recheck-test-run.log` are explicitly pinned this way; unchanged reports/probes keep historical hashes | [verification/VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json](../verification/VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json), [architecture/check_references.py](check_references.py) |
| Authorized path-migration transitions (separate from evidence redaction) | [compatibility/privacy-redaction-transitions.json](../verification/compatibility/privacy-redaction-transitions.json) SHA-256 `74d922055470b8d8f55e79befb8874ea7cc57276715adf141cc38ddbbd630dc5` and [introspection/privacy-redaction-transitions.json](../verification/introspection/privacy-redaction-transitions.json) SHA-256 `97433541422fd548c3c06a7d4a23d4c14cd3a7854caf0c0f1cc3d1c2751101b4` pin exact old/new SHA-256 and byte sizes for 35 overlapping redacted evidence paths plus exactly enumerated authorized paths: compatibility 5 scripts (`run.sh`, `tests/test_recheck.py`, `scripts/verify.py`, `scripts/run-historical.sh`, `scripts/recheck.py`) and introspection 3 scripts (`test_recheck.sh`, `test_r2.sh`, `test.sh`) plus exact docs `components/introspection/README.md` and `AGENTS.md`. Checker verifies both manifests are tampered-proof, cross-checks overlapping evidence transitions byte-for-byte with the global manifest, requires exact enumerated paths with no directory-prefix bypass, pins current targets to transition `new_sha256`/`new_bytes`, accepts historical manifest old claims only on exact transitions, and rejects missing/reverted/unenumerated/tampered transitions | [verification/compatibility/privacy-redaction-transitions.json](../verification/compatibility/privacy-redaction-transitions.json), [verification/introspection/privacy-redaction-transitions.json](../verification/introspection/privacy-redaction-transitions.json), [architecture/check_references.py](check_references.py) |
| Boot artifact hashes match published checksums | Current v2 `boot-image.elf`/`kernel-payload.elf` hashes match `boot/out/SHA256SUMS` and `boot/expected-sha256sums` (`809ddf3f…`, `fa6144fd…`); preserved legacy-v1 artifacts match `boot/out/legacy-v1/SHA256SUMS` and differ from v2; script verifies | [boot/out/SHA256SUMS](../boot/out/SHA256SUMS), [boot/expected-sha256sums](../boot/expected-sha256sums), [boot/out/legacy-v1/SHA256SUMS](../boot/out/legacy-v1/SHA256SUMS) |
| Boot image properties | Current v2 `boot-image.elf` is a static ELF32 i386 multiboot1 executable with no dynamic section/libc strings; `kernel-payload.elf` is ELF64 static freestanding with zero literal `0f 05` syscall bytes and `ud2`/IDT `#UD` trap path; script checks headers/segments/strings/opcodes and memory-mirror byte equality | [verification/boot/V2-STATIC-REVIEW.md](../verification/boot/V2-STATIC-REVIEW.md), [boot/out/boot-image.elf](../boot/out/boot-image.elf), [boot/out/kernel-payload.elf](../boot/out/kernel-payload.elf), [boot/test.sh](../boot/test.sh), [toolchain/boot_emit/main.blood](../toolchain/boot_emit/main.blood) |
| Boot static review, independent warm rerun, and historical v1 verification | Current [V2-STATIC-REVIEW.md](../verification/boot/V2-STATIC-REVIEW.md) statically confirms v2 hashes/headers/multiboot `EAX`/`EBX` handoff/GDT/IDT `#UD`/page-table W^X-NX claims/static reservations/memory mirror/patch-provenance hashes. Current [V2-HEAVY-RERUN.md](../verification/boot/V2-HEAVY-RERUN.md) independently reruns from an isolated scratch snapshot under the default `heavy_job.py` gate using the validated warm patched toolchain: wrapper exit 0, `boot/test.sh` **53 PASS / 0 FAIL**, pinned artifacts byte-identical, independent QEMU exits (64/96/128 MiB=85; negative=83; overflow=3; skip-call=1; hang timeout=124; raw ELF64=1+PVH diagnostic), GDB runtime handoff magic `BLOD`/reserved count 7, bitmap before/after samples (word 8 `0x…5550`, word 16 `0x…5555`, word 128 `0x…5400`), and `#UD` trap state; warm toolchain before/after identical with no `.build-*`/cold rebuild. Cold provisioning from tarball+patch remains pending. Remaining issues include boot/IDT RWX under `PD[0]`, unhandled guard `#PF`, trusted multiboot pointers, partial reserved-range checks, emitter/provisioning gaps. Preserved historical [REPORT.md](../verification/boot/REPORT.md)/evidence v1 verification confirms older fixture hashes/rebuild/QEMU/GDB/emitter negatives; earlier [V2-HEAVY-VERIFY.md](../verification/boot/V2-HEAVY-VERIFY.md) is preserved with review-harness false negatives recorded; v1 trap-helper Linux syscall code was reachable on overflow paths but unexecuted on successful traced path (`0f 05` tails remain only in preserved legacy-v1) | [verification/boot/V2-STATIC-REVIEW.md](../verification/boot/V2-STATIC-REVIEW.md), [verification/boot/V2-HEAVY-RERUN.md](../verification/boot/V2-HEAVY-RERUN.md), [verification/boot/v2-heavy-rerun-evidence/](../verification/boot/v2-heavy-rerun-evidence/), [verification/boot/V2-HEAVY-VERIFY.md](../verification/boot/V2-HEAVY-VERIFY.md), [boot/V2-RUNTIME-FOLLOWUP.md](../boot/V2-RUNTIME-FOLLOWUP.md), [verification/boot/REPORT.md](../verification/boot/REPORT.md), [verification/boot/evidence/](../verification/boot/evidence/) |
| Inventory input/build locks | `inventory/sources.lock.json` hash matches `inventory/dist/summary.json` and `inventory/dist/build.lock.json`; every output listed in `build.lock.json` matches its recorded SHA-256/bytes; script verifies live | [inventory/sources.lock.json](../inventory/sources.lock.json), [inventory/dist/summary.json](../inventory/dist/summary.json), [inventory/dist/build.lock.json](../inventory/dist/build.lock.json) |
| Inventory historical verification vs current recheck | Historical `REPORT.md`/test log preserved; current `RECHECK.md` records independent recheck evidence and current baseline structures pass script checks (zero self-loop edges, positive-only `dependency_edges` count/summary match, `relation_edges` separate conflict group/count match, relation matches complete, active/inactive relation separation, snap channel/revision preserved with `version: null`, deb fields preserved, unique field maps/unit present); current mutable disposition is linked from coordination status/root causes | [verification/inventory/RECHECK.md](../verification/inventory/RECHECK.md), [verification/inventory/REPORT.md](../verification/inventory/REPORT.md), [verification/inventory/recheck-independent.json](../verification/inventory/recheck-independent.json), [inventory/dist/coverage.json](../inventory/dist/coverage.json), [inventory/dist/summary.json](../inventory/dist/summary.json) |
| Inventory residual trust caveat | `G-TRUST-01` remains tracked in inventory coverage/root causes: default fetch/build flow trusts repo-local keyring/lock + hardcoded fingerprints; manifests/list side files unsigned/lock-only; keyring lock URL empty; explicit offline verification now exists via `inventory/scripts/verify_external_trust.py`, `inventory/trust/external-anchor.json`, and tests, but relies on host OS-provisioned ubuntu-keyring/dpkg provenance + trusted gpg/gpgv (not a cryptographically signed offline root), removed-key check limited to packaged removed keys, and external command is separate from default flow | [inventory/dist/coverage.json](../inventory/dist/coverage.json) `gaps[id=G-TRUST-01]`, [inventory/scripts/verify_external_trust.py](../inventory/scripts/verify_external_trust.py), [inventory/trust/external-anchor.json](../inventory/trust/external-anchor.json), [inventory/PROVENANCE.md](../inventory/PROVENANCE.md), [verification/inventory/RECHECK.md](../verification/inventory/RECHECK.md), [coordination/root-causes.json](../coordination/root-causes.json) |
| Compatibility static slice + service-provider verification | Selection IDs resolve in pinned inventory; baseline `debs.lock.json` package IDs match selection and pinned `.deb` hashes/sizes verify; `dist/build.lock.json` input hashes match current files and all 52 outputs match recorded hashes/sizes; service-provider slice (7 additional debs) matches selection/locks/12 outputs; no package code executed. Historical [REPORT.md](../verification/compatibility/REPORT.md) findings/claims preserved; privacy-redacted evidence logs are pinned to manifest public hashes with historical manifest old-hash claims preserved; current [RECHECK.md](../verification/compatibility/RECHECK.md) closes findings 1–6 at static-schema scope and leaves Finding 7 behavioral criteria static/unexecuted; current [SERVICE-PROVIDERS.md](../verification/compatibility/SERVICE-PROVIDERS.md) statically verifies six provider targets/13 Exec refs plus admin-created `/etc/rc.local` and site-local `/etc/modules`, with residual no-Contents/closure limits. In public clones, payload byte/hash checks are blocked unless debs are retrieved per [RETRIEVAL.md](../RETRIEVAL.md) and checked in hydrated mode. Current mutable disposition is linked from coordination status/root causes | [compatibility/selection.json](../compatibility/selection.json), [compatibility/debs.lock.json](../compatibility/debs.lock.json), [compatibility/dist/build.lock.json](../compatibility/dist/build.lock.json), [compatibility/service-providers/debs.lock.json](../compatibility/service-providers/debs.lock.json), [verification/compatibility/RECHECK.md](../verification/compatibility/RECHECK.md), [verification/compatibility/SERVICE-PROVIDERS.md](../verification/compatibility/SERVICE-PROVIDERS.md) |
| Memory storage/fixture verification | Historical [REPORT.md](../verification/memory/REPORT.md)/evidence preserved. Current [RECHECK.md](../verification/memory/RECHECK.md) and [RECHECK-UPDATE.md](../verification/memory/RECHECK-UPDATE.md) verify corrected `StorageOverflow`/`BadStorage` boundary, dedicated 2-page bitmap backing/full-backing reservation/validation-before-write, storage oracle, legacy-v1 + provisional-v2 source-derived fixture layouts, and harness isolation fixes in host VM/native runs. Published v2 static review confirms byte-identical boot mirror and v2 reservation/layout; independent warm rerun confirms the guest probe (`RAX=42`/QEMU exit 85 at 64/96/128 MiB), runtime handoff magic/count 7, zero-before/expected-sampled bitmap words after probe return, and `#UD` trap state. Cold provisioning remains pending; bitmap samples bracket the full probe call (not internal allocator boundaries); boot-owner mapping/alias/loader-trust/partial-reservation/guard obligations and lack of kernel memory management/security remain | [verification/memory/RECHECK.md](../verification/memory/RECHECK.md), [verification/memory/RECHECK-UPDATE.md](../verification/memory/RECHECK-UPDATE.md), [verification/memory/recheck/evidence-v2/](../verification/memory/recheck/evidence-v2/), [verification/boot/V2-HEAVY-RERUN.md](../verification/boot/V2-HEAVY-RERUN.md), [verification/boot/v2-heavy-rerun-evidence/](../verification/boot/v2-heavy-rerun-evidence/) |
| Introspection policy-model verification | Historical [REPORT.md](../verification/introspection/REPORT.md)/[RECHECK.md](../verification/introspection/RECHECK.md)/evidence preserved; current [VERDICT.md](../verification/introspection/VERDICT.md) independently confirms R1–R4 fixes and F1–F3 regressions preserved at host policy-model scope (unbound service fails closed, explicit-key isolation with key reuse as host trust obligation, uniform non-disclosing denials, dense caller-scoped audit projections, degraded `Depth.Summary` truthfulness) over the real sessions model. Not OS enforcement, authentication, unforgeable handles, secret broker, durable audit, actions/watch/explain/persistence, booted guest, or full I5/I2/G3/G6 | [verification/introspection/VERDICT.md](../verification/introspection/VERDICT.md), [verification/introspection/evidence-r2/](../verification/introspection/evidence-r2/) |
| Recovery historical chain vs latest recheck | Preserved historical hash claims from D2-RECHECK verify REPORT, intermediate RECHECK, test-run, recheck-test-run, D1 probe, D2 probe; privacy-redacted public `test-run.log`/`recheck-test-run.log`/`d2-recheck-test-run.log` are strictly pinned to manifest `new_sha256` while their historical `old_sha256` claims are preserved; current D2-RECHECK/evidence present and records latest model-scope verification; unchanged probes and adversarial model suite exercised; full I3/durability/migration/checkpoint/guest evidence absent; FNV non-crypto; current mutable disposition linked from coordination status/root causes | [verification/recovery/REPORT.md](../verification/recovery/REPORT.md), [verification/recovery/RECHECK.md](../verification/recovery/RECHECK.md), [verification/recovery/D2-RECHECK.md](../verification/recovery/D2-RECHECK.md), [verification/recovery/evidence/d2-recheck-test-run.log](../verification/recovery/evidence/d2-recheck-test-run.log) |
| Sessions model verification | Historical REPORT/claims and probes preserved; privacy-redacted evidence logs are pinned to manifest public hashes with historical old-hash claims retained; current [RECHECK.md](../verification/sessions/RECHECK.md) and `evidence-recheck/` record adapted model-scope verification (failed-start/deep-descendant invalidation, stale display reuse, unrelated-grant preservation, typed overflow/mutation-free rejection, green/randomized suites); model is not enforcement/I2; current mutable disposition linked from coordination status/root causes | [verification/sessions/REPORT.md](../verification/sessions/REPORT.md), [verification/sessions/RECHECK.md](../verification/sessions/RECHECK.md), [verification/sessions/evidence-recheck/](../verification/sessions/evidence-recheck/) |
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
4. **Compatibility: historical findings closed at static-schema scope; behavioral/closure gaps
   remain.** The preserved historical
   [verification/compatibility/REPORT.md](../verification/compatibility/REPORT.md) recorded the
   concrete metadata/coverage defects (missing `DF_1_PIE`, defined copy-relocation symbols losing
   VERNEED version/library, udev physical-line overcount, omitted service/config descriptors,
   misleading PIE/REL summary labels, freeform copyright gaps, unresolved service Exec paths and
   static-only scope). Current independent
   [verification/compatibility/RECHECK.md](../verification/compatibility/RECHECK.md) confirms
   findings 1–6 closed at the static-schema level with independent parity checks while preserving
   the historical report/evidence; Finding 7/RC-COMPAT-07 behavioral criteria remain static,
   unexecuted specifications. Current
   [verification/compatibility/SERVICE-PROVIDERS.md](../verification/compatibility/SERVICE-PROVIDERS.md)
   statically verifies the 7 additional provider packages: six executable targets cover all 14
   baseline unresolved Exec references (including a POSIX shell-script provider), `/etc/rc.local`
   is conditional admin-created, and `/etc/modules` resolves from the baseline symlink but is
   site-local/unresolved. Package code is never executed; Contents index/archive-wide absence
   proof, solved provider closure (`libgjs.so.0` absent), wrapper/runtime behavior,
   ABI/type-layout/behavior/VM/install-rootfs compatibility, legal SPDX review, and guest
   compatibility remain absent, and authentication relies on the inventory pipeline. Current
   mutable finding disposition is linked from coordination status/root causes (`RC-COMPAT-*`).
5. **Boot: preserved v1 historical report, current v2 static review + independent warm rerun,
   cold provisioning pending.** Preserved historical
   [verification/boot/REPORT.md](../verification/boot/REPORT.md)/evidence verify the older v1
   fixture's reproducibility/QEMU/GDB/emitter negatives and document its hand-encoded bridge,
   CPL0 RWX/no-IDT/no-guard map, ignored multiboot info, and compiler trap-helper Linux
   `write`/`exit_group` syscall instructions **reachable on checked-overflow/trap paths** but
   **unexecuted on the successful traced path** (no guest syscall interface; the trampoline
   bypassed startup-stub `exit_group`). That v1 report is historical; the preserved
   `boot/out/legacy-v1/` artifacts still contain three literal `0f 05` bytes each and are
   deliberately separate from current v2. Current v2 artifacts (`809ddf3f…`/`fa6144fd…`) are
   reviewed in [verification/boot/V2-STATIC-REVIEW.md](../verification/boot/V2-STATIC-REVIEW.md):
   static structure/hashes, multiboot `EAX`/`EBX` handoff, GDT/IDT `#UD` trap, payload memory
   probe, page-table W^X/NX claims over payload/table/stack/handoff/bitmap, zero literal `0f 05`
   bytes, byte-identical memory mirror, and pinned patch/provenance hashes.
   [verification/boot/V2-HEAVY-RERUN.md](../verification/boot/V2-HEAVY-RERUN.md) now independently
   verifies the pinned milestone with one clean-wrapper warm rerun under `heavy_job.py` from an
   isolated 39-file scratch snapshot: `boot/test.sh` 53 PASS/0 FAIL, rebuilt artifacts byte-identical
   to pinned/current artifacts, independent QEMU exits (64/96/128 MiB=85; negative 41=83; overflow
   trap=3; `--skip-call`=1; `--hang` timeout=124; raw ELF64=1+PVH diagnostic), GDB runtime handoff
   magic `BLOD`/reserved count 7 and multiboot info/mmap fields live, bitmap samples zero before and
   expected frame-state words after the probe (word 8 `0x…5550`, word 16 `0x…5555`, word 128
   `0x…5400`), and `#UD` trap handler state (`RAX`/`RDI`=1). Warm toolchain before/after manifests
   are identical with no `.build-*` or cold rebuild; earlier
   [V2-HEAVY-VERIFY.md](../verification/boot/V2-HEAVY-VERIFY.md) remains preserved with its two
   review-harness false negatives (wrapper exit 1) documented. **Cold provisioning from pinned
   tarball+patch remains pending** (warm validated toolchain only), and remaining risks in
   [boot/V2-RUNTIME-FOLLOWUP.md](../boot/V2-RUNTIME-FOLLOWUP.md) still apply: boot/IDT page remains
   RWX under `PD[0]`, absent stack guard lacks a `#PF` handler, multiboot pointers trust loader/RAM,
   reserved-range/cstring/map coverage is partial, and emitter/provisioning hardening gaps remain.
   This is independently warm-rerun-verified probe/seed evidence only, not G1/G2/kernel/OS evidence.
6. **Memory storage/fixture host rechecks + warm guest probe observation; no kernel memory
   manager.** Historical [verification/memory/REPORT.md](../verification/memory/REPORT.md) and
   evidence remain preserved and recorded the earlier handoff defects. Current
   [verification/memory/RECHECK.md](../verification/memory/RECHECK.md) and
   [verification/memory/RECHECK-UPDATE.md](../verification/memory/RECHECK-UPDATE.md) verify in host
   Blood VM/native runs the corrected `StorageOverflow`/`BadStorage` rounding boundary, dedicated
   two-page bitmap backing/full-backing reservation, validation-before-write behavior, baseline
   tests, independent storage oracle, and generated legacy-v1/provisional-v2 source-fixture layout
   oracles; harness isolation/absent-git fixes are also verified. The RECHECK-UPDATE snapshot
   predated the final v2 artifact rebuild and described v2 as source-only; published v2
   [V2-STATIC-REVIEW.md](../verification/boot/V2-STATIC-REVIEW.md) confirms current v2 artifact
   hashes, byte-identical memory mirror, and static reservation/layout. The independent warm
   [V2-HEAVY-RERUN.md](../verification/boot/V2-HEAVY-RERUN.md) observes the guest memory probe
   (`RAX=42`/QEMU exit 85 at 64/96/128 MiB), runtime handoff magic/reserved count 7, zero-before and
   expected-sampled bitmap words after probe return, and runtime page-table guard/payload entries.
   Limits: cold provisioning remains pending; bitmap samples bracket the full memory-probe call
   rather than internal allocator boundaries; `BitmapStorage` is metadata-only, so boot-owner
   validation of writable mapping/aliasing, loader pointer trust, partial reserved-range page
   checks, and unhandled guard `#PF` remain obligations. Not full kernel/booted-guest memory
   management, SMP/interrupt-safe, security, or performance evidence.
7. **Introspection: current model verdict confirms R1–R4/F1–F3; still not enforcement/I5.**
   Historical [verification/introspection/REPORT.md](../verification/introspection/REPORT.md) and
   [RECHECK.md](../verification/introspection/RECHECK.md) remain preserved; historical hash
   manifests retain old-hash claims while privacy-redacted public logs are pinned to manifest
   `new_sha256` values and tamper-checked.
   Current [verification/introspection/VERDICT.md](../verification/introspection/VERDICT.md)
   independently confirms R1–R4 fixed and F1–F3 regressions preserved at host policy-model scope:
   unbound `Service.new` fails closed; explicit distinct `Service.new_with_key` keys isolate
   histories (explicit key reuse intentionally shares identity and remains a host trust
   obligation, not authentication); denials are uniform/non-disclosing with own authority state
   preserved; caller-scoped audit `id`/`sequence` projections are dense and validated; `Summary`
   reports degraded completeness counts while Full keeps details. Missing/unverified: OS
   enforcement, authentication/unforgeable handles/secret broker, durable/tamper-evident audit,
   mutating actions (`preview`/`apply`/`verify`/undo), `watch`/events, `explain`, schema/state
   registry persistence, partial-scope providers, real concurrency, UI/guest transport, booted
   guest, and full I5/I2/G3/G6. Current mutable finding disposition is linked from coordination
   status/root causes.
8. **Recovery evidence chain; latest model-scope recheck.** Preserved historical
   `verification/recovery/REPORT.md`, intermediate `RECHECK.md`, and unchanged probes retain
   historical hashes; privacy-redacted public recovery logs are pinned strictly to
   `VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json` `new_sha256` values while their
   historical old-hash claims remain preserved and any mismatch fails the checker. Current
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
9. **Sessions evidence chain; latest model-scope recheck, still not enforcement.** Preserved
   historical `verification/sessions/REPORT.md`, tests, and historical claims remain; affected
   public evidence logs are privacy-redacted per the manifest with public hashes pinned and
   historical old-hash claims retained. Current
   [verification/sessions/RECHECK.md](../verification/sessions/RECHECK.md) verifies model-scope
   fixes: failed display start revokes/invalidates pre-existing/deep-descendant capabilities while
   preserving unrelated grants; stale display reuse stays denied; typed clock/expiry overflow
   rejects without mutation/ID consumption; historical counterexamples pass; adapted green/random
   suites pass. Residual limits remain: policy model only, no OS/kernel/compositor/uid/LSM/cgroup/
   socket/secret enforcement, caller-supplied/forgeable IDs, no authentication/consent/secret
   broker/untrusted labels/filesystem/network/portals/real threads/in-flight cancellation/durable
   audit log/persistence/session-generation staleness. Current mutable finding disposition is
   linked from coordination status/root causes; not G3/G6.
10. **Evaluation host baseline vs OS evidence.** `evaluation/` reports explicitly label
   host-process baseline, no OS boot, no comparison claim; mock agent usage flagged; default
   holdout unsealed; no VM adapter implemented. Used only as framework-mechanics evidence.
11. **T3OS claims vs reproducible evidence.** T3OS's public performance claims have no published
    eval artifacts; independent checks reproduced mechanisms (headless display routing, MCP,
    firewall in namespaces, pinned artifacts), not 70%/2x/3x performance.
12. **Blood pin discrepancy across research lanes.** `research/blood/REPORT.md` §1 pins inspected
    source to `anomalyco/blood` branch `dev` commit `b04a14cdc212cd0dbddd5e9a0d8d049616ec381d`
    (archive SHA-256 recorded) and prebuilt v0.0.23 release tag commit
    `f3fc22cb0beab5bef698feaf274a7d472deb61af`; `research/systems/sources.md` S10 records a
    different commit `12e54b520e9330e8a01225f08cfe7d22caf29e13` for a docs/README snapshot. The
    discrepancy is surfaced, not merged; compiler/probe claims reference the researched probes.
13. **Architecture/prototype/status.** Root `README.md`/`AGENTS.md` state architecture selection is
    a separate lane and proposed work is not implemented; `architecture/` is provisional and passes
    no gate. Observed `components/` prototypes are other-lane artifacts with narrow host model
    evidence above, not booted guest/all-Blood OS/release evidence. Their latest reports and
    coordination status/root causes carry mutable finding/fix dispositions; architecture links
    those rather than duplicating verdicts.
14. **License/provenance.** No project license exists; inventory metadata has no license fields;
    compatibility extracts verbatim copyrights/licenses but performs no reviewed SPDX/legal
    normalization and inherits inventory authentication. Perpetual reuse/redistribution/provenance
    is an open G8 item.
15. **Count/status discipline.** Generated counts and mutable dispositions live in
    `inventory/dist/*`, `compatibility/dist/*`, current reports, and coordination status/root
    causes, not duplicated here.
16. **Verification privacy redaction is public-hash pinned without rewriting historical claims.**
    [VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json](../verification/VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json)
    (SHA-256 `396a0e7a7e54a99cae46ca9914ed67a3de068d8336a668bd91612c5e8d5ea74e`) records 200 exact
    `verification/` evidence files whose paths/usernames were redacted (`home_path`, `user_slice`,
    `user_service`, `run_user`, `heavy_scope_uid`, `uid_number`), with per-file old/new SHA-256,
    old/new byte sizes, per-rule counts, and totals summing to the declared totals. The manifest
    explicitly preserves `old_sha256` as historical claims and lists `architecture/check_references.py`
    among still-referencing files for the recovery logs; architecture therefore does not rewrite
    those claims or verification manifests. `check_references.py` pins the manifest itself and
    verifies every one of the 200 exact paths against `new_bytes`/`new_sha256`, rejecting missing,
    resized, or tampered public files. Historical hash-manifest verification accepts an old claim
    only when it equals `old_sha256` for that exact manifest path (or the public `new_sha256` if
    refreshed), while always requiring current bytes to match `new_sha256`; unexpected claims or
    tampered public bytes fail. Private pre-redaction originals are out-of-repo and not claimed or
    inspected here.
17. **Authorized path-migration transitions are pinned separately from private evidence
    transformations.** Authorized script/doc path-migration edits are recorded in lane-local
    transition manifests:
    [compatibility](../verification/compatibility/privacy-redaction-transitions.json), SHA-256
    `74d922055470b8d8f55e79befb8874ea7cc57276715adf141cc38ddbbd630dc5`, enumerates exact
    `run.sh`, `tests/test_recheck.py`, `scripts/verify.py`, `scripts/run-historical.sh`, and
    `scripts/recheck.py` transitions plus 4 overlapping redacted logs;
    [introspection](../verification/introspection/privacy-redaction-transitions.json), SHA-256
    `97433541422fd548c3c06a7d4a23d4c14cd3a7854caf0c0f1cc3d1c2751101b4`, enumerates exact
    `test_recheck.sh`, `test_r2.sh`, `test.sh`, `components/introspection/README.md`, and
    `components/introspection/AGENTS.md` transitions plus 31 overlapping redacted logs.
    `check_references.py` validates these pinned manifests separately from the global
    privacy-redaction manifest, requires their shared evidence entries to match the global
    `old_sha256`/`new_sha256`/sizes, requires exact enumerated path membership with no directory
    prefix bypass, pins current targets to transition `new_sha256`/`new_bytes`, and accepts
    historical hash-manifest old claims only on exact transitions while rejecting missing,
    reverted, unenumerated, or tampered transitions. This keeps authorized path-migration updates
    distinct from private evidence redaction and preserves strict tamper detection.

## 3. Upstream pins and verified evidence inputs

| Input | Pin/record | Source in repo |
|---|---|---|
| Blood source inspected | `anomalyco/blood`, branch `dev`, commit `b04a14cdc212cd0dbddd5e9a0d8d049616ec381d`; full tarball SHA-256 `18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178` | [research/blood/REPORT.md](../research/blood/REPORT.md) §1; [research/blood/evidence/pins.txt](../research/blood/evidence/pins.txt) |
| Blood probe compiler | v0.0.23 release archive SHA-256 `22bc7b4896607dfc0d69dab91db54416b94367b81646e77d12054f682866ec9a`; local checksum manifest unsigned; `blood --version` recorded | Same; [verification/boot/REPORT.md](../verification/boot/REPORT.md) §1 |
| Ubuntu target | Ubuntu 26.04.1 LTS (Resolute Raccoon), amd64, snapshot `2026-12-26T07:15:00Z`; archive key fingerprint `F6ECB3762474EDA9D21B7022871920D1991BC93C`; CD key `843938DF228D22F7B3742BC0D94AA3F0EFE21092`; 48 locked input files; lock SHA-256 `a12e7d18a6f69a2c94a6774830657f912fc371077294a5441749ba43238916d0` | [inventory/README.md](../inventory/README.md), [inventory/PROVENANCE.md](../inventory/PROVENANCE.md), [verification/inventory/RECHECK.md](../verification/inventory/RECHECK.md), [inventory/sources.lock.json](../inventory/sources.lock.json) |
| Inventory current/historical verification | Historical REPORT/test-run preserved; current RECHECK and independent evidence JSON/logs; residual trust caveat tracked in root causes | [verification/inventory/RECHECK.md](../verification/inventory/RECHECK.md), [verification/inventory/REPORT.md](../verification/inventory/REPORT.md), [verification/inventory/recheck-independent.json](../verification/inventory/recheck-independent.json), [coordination/status.json](../coordination/status.json) |
| Compatibility static slice + service-provider verification | Baseline selection + `debs.lock.json` tied to inventory record hashes; `dist/build.lock.json` pins inputs and 52 static output hashes; service-provider selection/`debs.lock.json`/build.lock pin 12 outputs; no package code executed. Historical REPORT preserved; current RECHECK closes findings 1–6 at static-schema scope, Finding 7 remains static/unexecuted; SERVICE-PROVIDERS statically resolves six executable targets/13 Exec references + admin-created `/etc/rc.local` + site-local `/etc/modules`; active payloads are ignored in clones and retrieved via RETRIEVAL.md | [compatibility/README.md](../compatibility/README.md), [compatibility/debs.lock.json](../compatibility/debs.lock.json), [compatibility/dist/build.lock.json](../compatibility/dist/build.lock.json), [compatibility/service-providers/debs.lock.json](../compatibility/service-providers/debs.lock.json), [verification/compatibility/RECHECK.md](../verification/compatibility/RECHECK.md), [verification/compatibility/SERVICE-PROVIDERS.md](../verification/compatibility/SERVICE-PROVIDERS.md), [RETRIEVAL.md](../RETRIEVAL.md) |
| Verification privacy redaction manifest | Schema 1 `verification_privacy_redaction_manifest` dated 2026-12-26; SHA-256 `396a0e7a7e54a99cae46ca9914ed67a3de068d8336a668bd91612c5e8d5ea74e`; 200 exact modified files with old/new hashes/bytes/counts and matching totals; public files strictly pinned to new hashes, historical old claims preserved, tamper rejected; private originals out-of-repo | [verification/VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json](../verification/VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json), [verification/PRIVACY-REDACTIONS.md](../verification/PRIVACY-REDACTIONS.md) |
| Authorized path-migration manifests | Compatibility SHA-256 `74d922055470b8d8f55e79befb8874ea7cc57276715adf141cc38ddbbd630dc5` (5 exact scripts + 4 overlapping redacted logs); introspection SHA-256 `97433541422fd548c3c06a7d4a23d4c14cd3a7854caf0c0f1cc3d1c2751101b4` (3 exact scripts + 2 exact `components/introspection` docs + 31 overlapping redacted logs); exact old/new hashes/sizes pinned independently without directory-prefix bypass | [verification/compatibility/privacy-redaction-transitions.json](../verification/compatibility/privacy-redaction-transitions.json), [verification/introspection/privacy-redaction-transitions.json](../verification/introspection/privacy-redaction-transitions.json) |
| Independent verification reports | Boot historical v1 REPORT + v2 `V2-STATIC-REVIEW.md` + independent warm `V2-HEAVY-RERUN.md` (cold provisioning pending; earlier `V2-HEAVY-VERIFY.md` preserved), memory REPORT + `RECHECK`/`RECHECK-UPDATE` + v2/warm rerun evidence, recovery chain (`REPORT`/`RECHECK`/`D2-RECHECK`), sessions chain (`REPORT`/`RECHECK`), introspection chain (`REPORT`/`RECHECK`/`VERDICT`), compatibility historical REPORT + current `RECHECK`/`SERVICE-PROVIDERS`, with historical claims preserved and redacted public evidence pinned via manifest | [verification/boot/REPORT.md](../verification/boot/REPORT.md), [verification/boot/V2-STATIC-REVIEW.md](../verification/boot/V2-STATIC-REVIEW.md), [verification/boot/V2-HEAVY-RERUN.md](../verification/boot/V2-HEAVY-RERUN.md), [verification/boot/V2-HEAVY-VERIFY.md](../verification/boot/V2-HEAVY-VERIFY.md), [verification/boot/v2-heavy-rerun-evidence/](../verification/boot/v2-heavy-rerun-evidence/), [verification/memory/REPORT.md](../verification/memory/REPORT.md), [verification/memory/RECHECK.md](../verification/memory/RECHECK.md), [verification/memory/RECHECK-UPDATE.md](../verification/memory/RECHECK-UPDATE.md), [verification/recovery/REPORT.md](../verification/recovery/REPORT.md), [verification/recovery/RECHECK.md](../verification/recovery/RECHECK.md), [verification/recovery/D2-RECHECK.md](../verification/recovery/D2-RECHECK.md), [verification/sessions/REPORT.md](../verification/sessions/REPORT.md), [verification/sessions/RECHECK.md](../verification/sessions/RECHECK.md), [verification/introspection/REPORT.md](../verification/introspection/REPORT.md), [verification/introspection/RECHECK.md](../verification/introspection/RECHECK.md), [verification/introspection/VERDICT.md](../verification/introspection/VERDICT.md), [verification/compatibility/REPORT.md](../verification/compatibility/REPORT.md), [verification/compatibility/RECHECK.md](../verification/compatibility/RECHECK.md), [verification/compatibility/SERVICE-PROVIDERS.md](../verification/compatibility/SERVICE-PROVIDERS.md) |
| T3OS reference | `pingdotgg/t3os` tag `v0.0.6`, commit `808d72338a3f6459b57f8f6be5b9ac6f38ce233f`; base Ubuntu 26.04 Server ISO digest; unit suite and independent logs recorded | [research/t3os/REPORT.md](../research/t3os/REPORT.md) §2–§4, §7; [research/t3os/evidence.json](../research/t3os/evidence.json); [research/t3os/repro/](../research/t3os/repro/) |
| Systems sources | Numbered S1–S19/P1–P50 registry with URLs/DOIs/pins as of 2026-12-26 | [research/systems/sources.md](../research/systems/sources.md) |
| Evaluation target snapshot | Framework v0.1.0, host hardware profile id and git commit recorded in run JSON; deferred targets listed in targets.json | [evaluation/results/initial-host-baseline/run.json](../evaluation/results/initial-host-baseline/run.json), [evaluation/config/targets.json](../evaluation/config/targets.json), [evaluation/results/initial-host-baseline/report.md](../evaluation/results/initial-host-baseline/report.md) |

## 3a. Architecture lane verification run (read-only)

Run during this refresh on 2026-12-26 (lightweight architecture checker modes only; no heavy/scope
suites, no inventory/build-lock full sweeps, no Git writes):

- `python3 -B architecture/check_references.py --mode public-metadata-only --lightweight` — exit 0
  (42/42 checks): privacy-redaction manifest schema/pinned manifest hash/200 exact public file
  hashes+sizes/tamper rejection with historical old claims preserved; separate pinned
  compatibility/introspection path-migration manifests (10 exact enumerated authorized paths:
  8 scripts + 2 `components/introspection` docs, no directory-prefix bypass, exact old/new
  hashes/sizes, 35 overlapping evidence paths cross-checked against global manifest, tamper
  rejected); links; v2 boot hashes/static review + independent `V2-HEAVY-RERUN.md` warm-rerun
  evidence with pending cold provisioning + preserved legacy-v1/prior-heavy evidence; inventory
  locks/current invariants/residual trust caveat + explicit offline trust verifier/manifest;
  compatibility/service-provider metadata/recheck/provider evidence with old hash-manifest claims
  mapped to public evidence/authorized transitions; memory/recovery/sessions/introspection
  historical+latest rechecks/verdict evidence including manifest-pinned recovery logs;
  coordination status links; boot stale-deferred-runtime wording; evaluation labels. It reported
  blocked baseline (44 debs) + service-provider (7 debs) payload byte/hash checks and
  `RETRIEVAL.md` commands, plus deferred lightweight checks.
- `python3 -B architecture/check_references.py --mode hydrated --lightweight` — exit 0 (43/43
  checks): all pinned baseline + service-provider payload sizes/SHA-256 verified in addition to
  metadata; same lightweight deferrals explicit.

These checks ran read-only. This lane wrote only under `architecture/`, made no commits, system
changes, or delegations, and left no temporary files or caches in the repository. Public clones
without ignored `.deb` files must expect blocked payload checks in explicit `public-metadata-only`
mode until retrieval per `RETRIEVAL.md`; hydrated validation remains strict. The heavy rerun itself
is cited from the published `verification/boot/V2-HEAVY-RERUN.md`, not re-executed by this lane.

## 4. Citation conventions

- `[research/...]` links point to repo-local reports/evidence; research reports pin upstream
  sources/raw logs.
- S#/P# identifiers refer to [research/systems/sources.md](../research/systems/sources.md). They
  are secondary citations via the research lane; this lane verified local reports/facts and cited
  conclusions, not every upstream web page.
- Gate IDs (G0–G8), missing guest evidence IDs (MGE-1–MGE-11), and experiment IDs (E00–E14) are in
  [GATES.md](GATES.md) and [EXPERIMENTS.md](EXPERIMENTS.md); interface IDs (I1–I5) in
  [INTERFACES.md](INTERFACES.md).
