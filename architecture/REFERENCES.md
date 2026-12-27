# Verified references, historical evidence, and reconciliation log

This file records what the architecture lane checked in local artifacts, which claims it relies on,
and how it distinguishes **historical evidence**, **latest verification/recheck results**, and
**unresolved scope limits**. It is a provisional proposal input, not implemented BloodOS behavior
or release evidence. Upstream web sources are pinned in research reports; the architecture lane
did not re-fetch them or modify other lanes.

**Python retirement note (2026-12-27):** the architecture Python checker
`architecture/check_references.py` was removed from the tracked tree (copy archived under
`.bloodos/work/python-retired/trust-research/`). Historical checker results, hashes, JSON metadata,
and evidence reports/logs are preserved unchanged below. No active command in this lane invokes
Python; local link/hash/invariant checks are reduced and currently unavailable in-repo until
replaced by Blood or another non-Python implementation.

Before retirement, the checker was invoked read-only in explicit `--mode
auto|public-metadata-only|hydrated` and optional `--lightweight` modes. In a public clone without
ignored `.deb` payloads, `public-metadata-only` verified metadata, reported blocked payload
byte/size/SHA-256 checks, and printed retrieval commands from [RETRIEVAL.md](../RETRIEVAL.md)
(referring to compatibility/service-provider Python scripts since retired in this lane). Hydrated
mode strictly validated all pinned baseline + service-provider `.deb` payloads and failed on
missing/mismatch; historical results are preserved in §3a.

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
  reports. **Preserved v2 archival** pins/artifacts remain at original `boot/out/` and
  `boot/expected-sha256sums` paths with frozen source snapshot
  [boot/evidence/v2-source/SHA256SUMS](../boot/evidence/v2-source/SHA256SUMS); v2 evidence is
  [verification/boot/V2-STATIC-REVIEW.md](../verification/boot/V2-STATIC-REVIEW.md) plus warm
  heavy rerun [verification/boot/V2-HEAVY-RERUN.md](../verification/boot/V2-HEAVY-RERUN.md).
  **Current local v3 candidate source/artifacts** are tracked at `boot/` and `boot/out/v3/`
  with [boot/V3-INTEGRATION-HANDOFF.md](../boot/V3-INTEGRATION-HANDOFF.md), initial own-check
  [boot/evidence/v3-acceptance/SUMMARY.md](../boot/evidence/v3-acceptance/SUMMARY.md) (87/0 and
  53/0, not independent), and independent
  [verification/boot/v3/REPORT.md](../verification/boot/v3/REPORT.md): **95/0 static** plus
  **gated warm runtime** (`boot/test.sh` **88 PASS/0 FAIL**, independent `runtime_check.py`
  **81/81**, GDB handler/IST/CR2/error-code/stack/W^X-fault checks) using warm toolchain only,
  no cold provisioning. Offline early-map fixtures remain **15/15 offline reference only**, not a
  booted-guest early-map rejection harness; remaining actionable correction is a boot-lane wording
  update in `04-qemu-controls.md` only. Cold provisioning from source/patch remains pending;
  remaining v2 items are in [boot/V2-RUNTIME-FOLLOWUP.md](../boot/V2-RUNTIME-FOLLOWUP.md).
  Current memory storage/fixture host evidence is
  [verification/memory/RECHECK-UPDATE.md](../verification/memory/RECHECK-UPDATE.md) (with
  `RECHECK.md` and v2/v3 boot evidence); boot wording below distinguishes preserved legacy-v1
  overflow-reachable Linux syscalls from preserved v2 and current v3 syscall-clean probes.
- **Recently verified host models:** independent gated host Blood VM verification exists for
  IPC ([verification/ipc/README.md](../verification/ipc/README.md), 7/7), journal sequence
  ownership ([verification/journal/README.md](../verification/journal/README.md), 5/5), VM
  mapping-plan ([verification/vm/REPORT.md](../verification/vm/REPORT.md), 46/46), scheduler
  ([verification/scheduler/README.md](../verification/scheduler/README.md), 5/5), and VFS
  ([verification/vfs/README.md](../verification/vfs/README.md), 8/8). Model/host scope only:
  no kernel/syscall/wire ABI, kernel mapping/VFS/scheduler/preemption, durable storage/device/
  fsync/power-cut, real concurrency, booted guest, integration, enforcement, or security proof.

## 1. Local checks performed

| Check | Result at snapshot | Evidence pointer |
|---|---|---|
| Architecture Markdown relative links resolve to existing files/directories | Historically checked by now-retired `architecture/check_references.py`; no active in-repo link checker remains after Python retirement | This directory + sibling lanes; historical result recorded here |
| Architecture checker modes (historical) | The now-retired checker's `--mode public-metadata-only` verified metadata and reported blocked payload checks + retrieval commands from [RETRIEVAL.md](../RETRIEVAL.md); `--mode hydrated` (and `auto` when all 44 baseline + 7 provider debs existed) strictly verified pinned payload byte sizes/SHA-256; `--lightweight` deferred listed full inventory/build-lock/selection scans. No active in-repo mode remains after Python retirement | Historical `architecture/check_references.py` (retired), [RETRIEVAL.md](../RETRIEVAL.md) |
| Privacy-redacted verification evidence | [VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json](../verification/VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json) SHA-256 `396a0e7a…ea74e` lists exact 200 modified files with old/new SHA-256, sizes, rules and counts (totals match); before retirement the checker strictly pinned each current public file to `new_sha256`/`new_bytes`, rejected tamper, and in historical hash manifests accepted an old hash claim only when it equalled the manifest `old_sha256` for that exact path while current bytes still matched `new_sha256`. Recovery logs `test-run.log`, `recheck-test-run.log`, `d2-recheck-test-run.log` are explicitly pinned this way; unchanged reports/probes keep historical hashes. Manifest and public evidence files are preserved unchanged; no active in-repo checker now performs this validation | [verification/VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json](../verification/VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json) |
| Authorized path-migration transitions (separate from evidence redaction) | [compatibility/privacy-redaction-transitions.json](../verification/compatibility/privacy-redaction-transitions.json) SHA-256 `74d922055470b8d8f55e79befb8874ea7cc57276715adf141cc38ddbbd630dc5` and [introspection/privacy-redaction-transitions.json](../verification/introspection/privacy-redaction-transitions.json) SHA-256 `97433541422fd548c3c06a7d4a23d4c14cd3a7854caf0c0f1cc3d1c2751101b4` pin exact old/new SHA-256 and byte sizes for 35 overlapping redacted evidence paths plus exactly enumerated authorized paths: compatibility 5 scripts (`run.sh`, `tests/test_recheck.py`, `scripts/verify.py`, `scripts/run-historical.sh`, `scripts/recheck.py`) and introspection 3 scripts (`test_recheck.sh`, `test_r2.sh`, `test.sh`) plus exact docs `components/introspection/README.md` and `AGENTS.md`. Before retirement, the checker verified both manifests were tampered-proof, cross-checked overlapping evidence transitions byte-for-byte with the global manifest, required exact enumerated paths with no directory-prefix bypass, pinned current targets to transition `new_sha256`/`new_bytes`, accepted historical manifest old claims only on exact transitions, and rejected missing/reverted/unenumerated/tampered transitions; no active in-repo validator remains after Python retirement | [verification/compatibility/privacy-redaction-transitions.json](../verification/compatibility/privacy-redaction-transitions.json), [verification/introspection/privacy-redaction-transitions.json](../verification/introspection/privacy-redaction-transitions.json) |
| Boot version separation and archival source pins | Preserved v2 archival artifacts match pinned `boot/out/SHA256SUMS` and `boot/expected-sha256sums` (`809ddf3f…`, `fa6144fd…`, manifest `101e3b3b…`); frozen v2 source snapshot `boot/evidence/v2-source/SHA256SUMS` is pinned at `bc5ec93e…` and verifies all restored v2 source files; current v3 candidate at `boot/out/v3/` matches `boot/expected-sha256sums.v3` (`bd5be4d7…`, `67550f54…`, manifest `321f39c9…`) and differs from v2; legacy v1 remains separate; `boot/test.sh` publishes only `boot/out/v3/` and preserves v2. The historical checker verified all pins/hashes and static correction hashes; no active in-repo checker remains after Python retirement | [boot/V3-INTEGRATION-HANDOFF.md](../boot/V3-INTEGRATION-HANDOFF.md), [boot/evidence/v2-source/SHA256SUMS](../boot/evidence/v2-source/SHA256SUMS), [boot/expected-sha256sums](../boot/expected-sha256sums), [boot/expected-sha256sums.v3](../boot/expected-sha256sums.v3), [boot/out/v3/SHA256SUMS](../boot/out/v3/SHA256SUMS), [boot/test.sh](../boot/test.sh) |
| Boot image properties | Preserved v2 archive and current v3 candidate `boot-image.elf` are static ELF32 i386 multiboot1 executables with no dynamic section/libc strings; `kernel-payload.elf` are ELF64 static freestanding with zero literal `0f 05` syscall bytes; v2 uses `#UD` trap; v3 adds supervisor-only W^X page spec, TSS/IST #UD/#GP/#NP/#PF/#DF handlers; the historical checker checked hashes/headers/segments/strings/opcodes and memory-mirror byte equality (no active checker remains after Python retirement) | [verification/boot/V2-STATIC-REVIEW.md](../verification/boot/V2-STATIC-REVIEW.md), [boot/hardening-specs/01-full-wx-page-permissions.md](../boot/hardening-specs/01-full-wx-page-permissions.md), [verification/boot/v3/REPORT.md](../verification/boot/v3/REPORT.md), [boot/out/v3/boot-image.elf](../boot/out/v3/boot-image.elf), [boot/out/v3/kernel-payload.elf](../boot/out/v3/kernel-payload.elf) |
| Boot static review, independent v3 static+warm review, warm rerun, and historical v1 verification | Preserved v2 [V2-STATIC-REVIEW.md](../verification/boot/V2-STATIC-REVIEW.md) plus independent warm [V2-HEAVY-RERUN.md](../verification/boot/V2-HEAVY-RERUN.md) (53/0, warm toolchain; cold provisioning pending). Current v3 candidate [V3-INTEGRATION-HANDOFF.md](../boot/V3-INTEGRATION-HANDOFF.md) and initial own-check [v3-acceptance/SUMMARY.md](../boot/evidence/v3-acceptance/SUMMARY.md) (87/0+53/0, not independent) are supplemented by independent [verification/boot/v3/REPORT.md](../verification/boot/v3/REPORT.md): **static 95 PASS/0 FAIL** (all paging supervisor, effective no-W+X over 1 GiB, GDT/TSS/table RW+NX, IDT R+NX, absent guards/holes, TSS/IST, handler/vector checks, 30 probes) and **gated warm runtime** in sole heavy slot isolated copy warm toolchain: `boot/test.sh` **88 PASS/0 FAIL**, independent `runtime_check.py` **81/81 PASS**, signal-aware QEMU statuses, GDB normal/exception stack RSP/IST1/IF/CR0/TSS/CR2/error-code checks; no cold provisioning. Offline early-map tests remain **15/15 offline synthetic reference model only, not a booted guest early-map rejection harness**; one remaining actionable correction is docs-only in boot lane (`04-qemu-controls.md`). Historical v1 preserved separately; v2/v3 artifacts contain no Linux syscall opcodes | [verification/boot/V2-STATIC-REVIEW.md](../verification/boot/V2-STATIC-REVIEW.md), [verification/boot/V2-HEAVY-RERUN.md](../verification/boot/V2-HEAVY-RERUN.md), [boot/V3-INTEGRATION-HANDOFF.md](../boot/V3-INTEGRATION-HANDOFF.md), [boot/evidence/v3-acceptance/SUMMARY.md](../boot/evidence/v3-acceptance/SUMMARY.md), [verification/boot/v3/REPORT.md](../verification/boot/v3/REPORT.md), [verification/boot/v3/evidence/static-checks.log](../verification/boot/v3/evidence/static-checks.log), [verification/boot/v3/evidence/gated-runtime.log](../verification/boot/v3/evidence/gated-runtime.log), [verification/boot/REPORT.md](../verification/boot/REPORT.md) |
| Inventory input/build locks | `inventory/sources.lock.json` hash matched `inventory/dist/summary.json` and `inventory/dist/build.lock.json`; every output listed in `build.lock.json` matched its recorded SHA-256/bytes in the historical checker run; no active in-repo verifier remains after Python retirement | [inventory/sources.lock.json](../inventory/sources.lock.json), [inventory/dist/summary.json](../inventory/dist/summary.json), [inventory/dist/build.lock.json](../inventory/dist/build.lock.json) |
| Inventory historical verification vs current recheck | Historical `REPORT.md`/test log preserved; `RECHECK.md` records independent recheck evidence and baseline structures passed historical checker checks (zero self-loop edges, positive-only `dependency_edges` count/summary match, `relation_edges` separate conflict group/count match, relation matches complete, active/inactive relation separation, snap channel/revision preserved with `version: null`, deb fields preserved, unique field maps/unit present); current mutable disposition is linked from coordination status/root causes. Inventory Python scripts/tests were retired on 2026-12-27; preserved JSON/locks/evidence remain historical artifacts | [verification/inventory/RECHECK.md](../verification/inventory/RECHECK.md), [verification/inventory/REPORT.md](../verification/inventory/REPORT.md), [verification/inventory/recheck-independent.json](../verification/inventory/recheck-independent.json), [inventory/dist/coverage.json](../inventory/dist/coverage.json), [inventory/dist/summary.json](../inventory/dist/summary.json) |
| Inventory residual trust caveat | `G-TRUST-01` remains tracked in inventory coverage/root causes: historical default fetch/build flow trusted repo-local keyring/lock + hardcoded fingerprints; manifests/list side files unsigned/lock-only; keyring lock URL empty; historical explicit offline verification was provided by now-retired `inventory/scripts/verify_external_trust.py` with preserved `inventory/trust/external-anchor.json` and now-retired tests, but relied on host OS-provisioned ubuntu-keyring/dpkg provenance + trusted gpg/gpgv (not a cryptographically signed offline root), removed-key check limited to packaged removed keys, and its external command was separate from the default flow; no active in-repo command now reruns it | [inventory/dist/coverage.json](../inventory/dist/coverage.json) `gaps[id=G-TRUST-01]`, [inventory/trust/external-anchor.json](../inventory/trust/external-anchor.json), [inventory/PROVENANCE.md](../inventory/PROVENANCE.md), [verification/inventory/RECHECK.md](../verification/inventory/RECHECK.md), [coordination/root-causes.json](../coordination/root-causes.json) |
| Compatibility static slice + service-provider verification | Historical verification confirmed selection IDs resolved in pinned inventory, baseline `debs.lock.json` package IDs matched selection and pinned `.deb` hashes/sizes verified, `dist/build.lock.json` input hashes matched then-current files and all 52 outputs matched recorded hashes/sizes, service-provider slice (7 additional debs) matched selection/locks/12 outputs, and no package code was executed. Historical [REPORT.md](../verification/compatibility/REPORT.md) findings/claims preserved; privacy-redacted evidence logs are pinned to manifest public hashes with historical manifest old-hash claims preserved; [RECHECK.md](../verification/compatibility/RECHECK.md) closes findings 1–6 at static-schema scope and leaves Finding 7 behavioral criteria static/unexecuted; [SERVICE-PROVIDERS.md](../verification/compatibility/SERVICE-PROVIDERS.md) statically verifies six provider targets/13 Exec refs plus admin-created `/etc/rc.local` and site-local `/etc/modules`, with residual no-Contents/closure limits. In public clones, payload byte/hash checks were blocked unless debs were retrieved per [RETRIEVAL.md](../RETRIEVAL.md) and checked in hydrated mode. Compatibility Python scripts/tests were retired on 2026-12-27; preserved artifacts/locks/evidence remain unchanged historical records and no active rebuild/test command remains. Current mutable disposition is linked from coordination status/root causes | [compatibility/selection.json](../compatibility/selection.json), [compatibility/debs.lock.json](../compatibility/debs.lock.json), [compatibility/dist/build.lock.json](../compatibility/dist/build.lock.json), [compatibility/service-providers/debs.lock.json](../compatibility/service-providers/debs.lock.json), [verification/compatibility/RECHECK.md](../verification/compatibility/RECHECK.md), [verification/compatibility/SERVICE-PROVIDERS.md](../verification/compatibility/SERVICE-PROVIDERS.md) |
| Memory storage/fixture verification | Historical [REPORT.md](../verification/memory/REPORT.md)/evidence preserved. Current [RECHECK.md](../verification/memory/RECHECK.md) and [RECHECK-UPDATE.md](../verification/memory/RECHECK-UPDATE.md) verify corrected `StorageOverflow`/`BadStorage` boundary, dedicated 2-page bitmap backing/full-backing reservation/validation-before-write, storage oracle, legacy-v1 + provisional-v2 source-derived fixture layouts, and harness isolation fixes in host VM/native runs. Preserved v2 static review/warm rerun confirm byte-identical mirror/layout, guest probe (`RAX=42`/exit 85), handoff magic/count 7, bitmap samples. Independent v3 static+warm review confirms handoff v2/reserved count 8, bitmap words 8/16/128 after probe, TSS/IST and guard/hole fault controls, effective no-W+X; 15/15 early-map tests remain offline reference model only, not booted guest rejection harness. Cold provisioning remains pending, bitmap samples bracket probe calls, and `BitmapStorage` is metadata-only: boot-owner mapping/alias/loader-trust/partial-reservation/guard obligations and lack of kernel memory management/security remain | [verification/memory/RECHECK.md](../verification/memory/RECHECK.md), [verification/memory/RECHECK-UPDATE.md](../verification/memory/RECHECK-UPDATE.md), [verification/memory/recheck/evidence-v2/](../verification/memory/recheck/evidence-v2/), [verification/boot/V2-HEAVY-RERUN.md](../verification/boot/V2-HEAVY-RERUN.md), [verification/boot/v3/REPORT.md](../verification/boot/v3/REPORT.md), [boot/evidence/v3-acceptance/SUMMARY.md](../boot/evidence/v3-acceptance/SUMMARY.md) |
| Introspection policy-model verification | Historical [REPORT.md](../verification/introspection/REPORT.md)/[RECHECK.md](../verification/introspection/RECHECK.md)/evidence preserved; current [VERDICT.md](../verification/introspection/VERDICT.md) independently confirms R1–R4 fixes and F1–F3 regressions preserved at host policy-model scope (unbound service fails closed, explicit-key isolation with key reuse as host trust obligation, uniform non-disclosing denials, dense caller-scoped audit projections, degraded `Depth.Summary` truthfulness) over the real sessions model. Not OS enforcement, authentication, unforgeable handles, secret broker, durable audit, actions/watch/explain/persistence, booted guest, or full I5/I2/G3/G6 | [verification/introspection/VERDICT.md](../verification/introspection/VERDICT.md), [verification/introspection/evidence-r2/](../verification/introspection/evidence-r2/) |
| Recovery historical chain vs latest recheck | Preserved historical hash claims from D2-RECHECK verify REPORT, intermediate RECHECK, test-run, recheck-test-run, D1 probe, D2 probe; privacy-redacted public logs are strictly pinned to manifest `new_sha256` while their historical `old_sha256` claims are preserved; current D2-RECHECK/evidence present and records latest model-scope verification; unchanged probes and adversarial model suite exercised; full I3/durability/migration/checkpoint/guest evidence absent; FNV non-crypto; current mutable disposition linked from coordination status/root causes | [verification/recovery/REPORT.md](../verification/recovery/REPORT.md), [verification/recovery/RECHECK.md](../verification/recovery/RECHECK.md), [verification/recovery/D2-RECHECK.md](../verification/recovery/D2-RECHECK.md), [verification/recovery/evidence/d2-recheck-test-run.log](../verification/recovery/evidence/d2-recheck-test-run.log) |
| Recently verified host-model components | Independent gated host Blood VM suites: IPC 7/7 endpoint/handle/message/wait/revocation/cancellation/teardown-fault policy; journal 5/5 sequence ownership over actual recovery slots; VM mapping-plan 46/46 over real ELF/placement/memory contracts; scheduler 5/5 logical-clock fairness/starvation/credit/generation model; VFS 8/8 in-memory confinement/symlink/mount/handle/denial policy. Model/host scope only: no kernel/syscall/wire ABI, kernel mapping/VFS/scheduler/preemption, durable block/journal/fsync/power-cut, real concurrency, booted guest, integration/enforcement, or security proof; open gaps tracked in coordination | [verification/ipc/README.md](../verification/ipc/README.md), [verification/journal/README.md](../verification/journal/README.md), [verification/vm/REPORT.md](../verification/vm/REPORT.md), [verification/scheduler/README.md](../verification/scheduler/README.md), [verification/vfs/README.md](../verification/vfs/README.md) |
| Sessions model verification | Historical REPORT/claims and probes preserved; privacy-redacted evidence logs are pinned to manifest public hashes with historical old-hash claims retained; current [RECHECK.md](../verification/sessions/RECHECK.md) and `evidence-recheck/` record adapted model-scope verification (failed-start/deep-descendant invalidation, stale display reuse, unrelated-grant preservation, typed overflow/mutation-free rejection, green/randomized suites); model is not enforcement/I2; current mutable disposition linked from coordination status/root causes | [verification/sessions/REPORT.md](../verification/sessions/REPORT.md), [verification/sessions/RECHECK.md](../verification/sessions/RECHECK.md), [verification/sessions/evidence-recheck/](../verification/sessions/evidence-recheck/) |
| Evaluation labels and targets | Stored baseline report labels evidence scope `host-process-baseline`, OS boot measured `false`, host-baseline-only `true`, comparative OS claim false; comparison smoke verdict is `DESCRIPTIVE_PAIRED_HOST_BASELINE_COMPARISON_NOT_OS_CLAIM`; VM/SSH targets deferred with activation requirements; mock harness scripted/mock, human/external disabled/not run, default holdout unsealed | [evaluation/README.md](../evaluation/README.md), [evaluation/ADAPTERS.md](../evaluation/ADAPTERS.md), [evaluation/config/targets.json](../evaluation/config/targets.json), [evaluation/config/harnesses.json](../evaluation/config/harnesses.json), [evaluation/config/profiles.json](../evaluation/config/profiles.json), [evaluation/results/initial-host-baseline/report.md](../evaluation/results/initial-host-baseline/report.md), [evaluation/results/compare-smoke/comparison.md](../evaluation/results/compare-smoke/comparison.md) |
| Blood research evidence exists | Report and raw probe logs/probes present under `research/blood/`; pins/limits summarized below | [research/blood/REPORT.md](../research/blood/REPORT.md), [research/blood/evidence/pins.txt](../research/blood/evidence/pins.txt), [research/blood/evidence/](../research/blood/evidence/) |
| T3OS and systems research references exist | Reports, catalogs, source indexes, and historical independent mechanism logs preserved (Python scripts retired 2026-12-27); claims treated as research/reference evidence only | [research/t3os/REPORT.md](../research/t3os/REPORT.md), [research/t3os/SOURCES.md](../research/t3os/SOURCES.md), [research/t3os/evidence.json](../research/t3os/evidence.json), [research/systems/README.md](../research/systems/README.md), [research/systems/sources.md](../research/systems/sources.md) |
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
   residual caveat: historical explicit offline verification was provided by now-retired
   `inventory/scripts/verify_external_trust.py` and preserved `inventory/trust/external-anchor.json`
   with now-retired regression tests, verifying repository keyring/signatures against the host
   OS-provisioned `ubuntu-keyring` package/dpkg metadata and substitution/missing/mismatch failures.
   It relied on host dpkg/package provenance and trusted host `gpg`/`gpgv` (not a cryptographically
   signed offline root), removed-key checks used only packaged removed keys (no network keyserver/
   expiry refresh), and the historical default fetch/build flow used repo-local keyring/lock with
   unsigned/lock-only manifest/list side files. Inventory Python scripts/tests were retired on
   2026-12-27, so no active in-repo verifier remains; the preserved provenance artifact and recorded
   limits stand. Architecture must neither claim an independent signed offline trust root nor ignore
   the historical verifier's host-provenance limits or the loss of active tooling.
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
   compatibility remain absent, and authentication relied on the inventory pipeline (also retired).
   Compatibility Python build/test scripts were retired on 2026-12-27; preserved `dist/` outputs,
   locks, JSON metadata, and evidence logs remain historical artifacts and cannot be rebuilt or
   rechecked with active in-repo tooling. Current mutable finding disposition is linked from
   coordination status/root causes (`RC-COMPAT-*`).
5. **Boot: preserved v1/v2 archive vs current local v3 candidate; independent v3 static and
   gated warm runtime review recorded, cold provisioning pending.** Preserved historical
   [verification/boot/REPORT.md](../verification/boot/REPORT.md) v1 evidence remains separate;
   `boot/out/legacy-v1/` retains its historical Linux syscall opcode tails. Preserved **v2
   archival** artifacts stay at original `boot/out/` paths (`809ddf3f…`, `fa6144fd…`, manifest
   `101e3b3b…`) and frozen source
   [boot/evidence/v2-source/SHA256SUMS](../boot/evidence/v2-source/SHA256SUMS) (`bc5ec93e…`)
   verifies all restored v2 source files; [V2-HEAVY-RERUN.md](../verification/boot/V2-HEAVY-RERUN.md)
   and [V2-STATIC-REVIEW.md](../verification/boot/V2-STATIC-REVIEW.md) remain valid for that v2
   archive (53/0, cold provisioning pending). **Current tracked source/artifacts are the v3
   candidate** at `boot/out/v3/` (`bd5be4d7…`, `67550f54…`, manifest `321f39c9…`) with additive
   `boot/expected-sha256sums.v3`; `boot/test.sh` publishes only `boot/out/v3/` and preserves v2.
   [boot/V3-INTEGRATION-HANDOFF.md](../boot/V3-INTEGRATION-HANDOFF.md) records W^X spec
   (supervisor-only pages, effective no-W+X, GDT/TSS/tables RW+NX, IDT R+NX, absent guards/holes),
   TSS/IST `#UD/#GP/#NP/#PF/#DF` handling and v2/v3 version separation. Initial isolated self-run
   [v3-acceptance/SUMMARY.md](../boot/evidence/v3-acceptance/SUMMARY.md) is **own checks only**
   (87/0 `boot/test.sh`, 53/0 separate checks; 30 fixed W^X/fault probes) and explicitly not
   independent; its 87/0 predates the static correction controls. Independent
   [verification/boot/v3/REPORT.md](../verification/boot/v3/REPORT.md) now records **static 95/0**
   (`verify_static.py`, no effective W+X, all-supervisor page walk, TSS/IST/handler/vector checks,
   30 probes) and **gated warm runtime verification** in the sole heavy slot from an isolated
   copy: `boot/test.sh` **88 PASS/0 FAIL**, independent `runtime_check.py` **81/81 PASS**
   (positive 64/96/128 MiB=85, negative 83, overflow 3, skip 1, hang timeout, raw ELF64 1+PVH,
   all 30 probes, signal-aware statuses), and independent GDB stack/trap/IST1/CR2/error-code
   checks. Warm toolchain only; **cold provisioning from source/patch remains pending**.
   **Offline early-map fixtures remain distinct:** 15/15 historical `early_map_fixture_tests.py`
   cases are an offline synthetic reference model, **not a booted-guest early-map rejection
   harness**; guest rejection harness remains deferred. Python verification checkers in those
   owning lanes were retired on 2026-12-27 with reports/logs preserved (see their retirement notes).
   One actionable doc-only correction remains in boot lane
   (`boot/hardening-specs/04-qemu-controls.md`). No cold-provisioning, kernel/init/user-mode,
   serial, hardware, or OS claim is made.
6. **Memory storage/fixture rechecks + v2/v3 guest probe observations; no kernel memory
   manager.** Historical [verification/memory/REPORT.md](../verification/memory/REPORT.md) and
   evidence remain preserved. Current
   [verification/memory/RECHECK.md](../verification/memory/RECHECK.md) and
   [RECHECK-UPDATE.md](../verification/memory/RECHECK-UPDATE.md) verify corrected
   `StorageOverflow`/`BadStorage` boundary, dedicated two-page bitmap backing/full-backing
   reservation/validation-before-write, storage oracle/fixtures, and harness isolation fixes in
   host VM/native runs. Preserved v2 static/warm rerun confirms mirror, handoff count 7, bitmap
   samples and probe success. Independent v3 static+warm review confirms handoff v2/reserved count
   8, bitmap words 8/16/128 after probe, TSS/IST and guard/hole faults under controlled probes,
   and no effective W+X. Limits: cold provisioning remains pending; bitmap samples bracket probe
   calls; early-map 15/15 is offline reference only, not a booted guest rejection harness;
   `BitmapStorage` is metadata-only so boot-owner mapping/alias/loader-trust/partial-reservation/
   guard obligations and lack of kernel memory management/security remain.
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
    explicitly preserves `old_sha256` as historical claims and historically listed
    `architecture/check_references.py` among still-referencing files for the recovery logs;
    architecture does not rewrite those claims or verification manifests. Before retirement,
    `check_references.py` pinned the manifest itself and verified every one of the 200 exact paths
    against `new_bytes`/`new_sha256`, rejecting missing, resized, or tampered public files.
    Historical hash-manifest verification accepted an old claim only when it equalled `old_sha256`
    for that exact manifest path (or the public `new_sha256` if refreshed), while always requiring
    current bytes to match `new_sha256`; unexpected claims or tampered public bytes failed. After
    the 2026-12-27 Python retirement no active in-repo checker performs this validation, while the
    manifest and public evidence files remain unchanged. Private pre-redaction originals are
    out-of-repo and not claimed or inspected here.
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
    Before retirement, `check_references.py` validated these pinned manifests separately from the
    global privacy-redaction manifest: it required shared evidence entries to match the global
    `old_sha256`/`new_sha256`/sizes, exact enumerated path membership with no directory prefix
    bypass, current targets pinned to transition `new_sha256`/`new_bytes`, and historical
    hash-manifest old claims only on exact transitions while rejecting missing, reverted,
    unenumerated, or tampered transitions. This kept authorized path-migration updates distinct
    from private evidence redaction and preserved strict tamper detection; no active in-repo
    validator remains after the 2026-12-27 Python retirement.
18. **Recently verified host models remain model-scope evidence, not OS integration.** Independent
    gated host Blood VM reports verify bounded IPC policy (`verification/ipc/README.md`, 7/7:
    endpoint/handle/message/wait/revocation/cancellation/teardown-fault policy), journal sequence
    ownership over actual recovery slots (`verification/journal/README.md`, 5/5), VM mapping-plan
    over real ELF/placement/memory contracts (`verification/vm/REPORT.md`, 46/46), scheduler
    logical-clock fairness/starvation/credit/generation handling
    (`verification/scheduler/README.md`, 5/5), and VFS in-memory confinement/symlink/mount/handle/
    denial policy (`verification/vfs/README.md`, 8/8). Observed counterlimits/limitations remain
    explicit (e.g., bounded history/identity limits, static-only exhaustion paths, no unbounded
    proof). None establishes kernel/syscall/wire ABI, real concurrency/preemption, kernel page
    mapping/VFS/scheduler, durable devices/journal/fsync/power-cut, booted guest integration, or
    security/G3/G4/I2/I3/I5/G6 evidence; integration/enforcement gaps remain open in coordination.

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
| Independent verification reports | Boot historical v1 REPORT + preserved v2 `V2-STATIC-REVIEW.md`/`V2-HEAVY-RERUN.md` + v2 source snapshot `boot/evidence/v2-source/SHA256SUMS` vs current v3 handoff/initial `v3-acceptance/SUMMARY.md` own-check labels + independent `verification/boot/v3/REPORT.md` (static 95/0 + gated warm runtime 88/0 boot/test + 81/81 runtime checks, warm toolchain only, offline early-map 15/15 distinct, cold provisioning pending), recent host-model `verification/{ipc,journal,scheduler,vfs}/README.md` + `verification/vm/REPORT.md`, memory REPORT + `RECHECK`/`RECHECK-UPDATE` + v2/v3 evidence, recovery chain (`REPORT`/`RECHECK`/`D2-RECHECK`), sessions chain (`REPORT`/`RECHECK`), introspection chain (`REPORT`/`RECHECK`/`VERDICT`), compatibility historical REPORT + current `RECHECK`/`SERVICE-PROVIDERS`, with historical claims preserved and redacted public evidence pinned via manifest | [verification/boot/REPORT.md](../verification/boot/REPORT.md), [verification/boot/V2-STATIC-REVIEW.md](../verification/boot/V2-STATIC-REVIEW.md), [verification/boot/V2-HEAVY-RERUN.md](../verification/boot/V2-HEAVY-RERUN.md), [verification/boot/V2-HEAVY-VERIFY.md](../verification/boot/V2-HEAVY-VERIFY.md), [verification/boot/v2-heavy-rerun-evidence/](../verification/boot/v2-heavy-rerun-evidence/), [verification/boot/v3/REPORT.md](../verification/boot/v3/REPORT.md), [verification/boot/v3/evidence/static-checks.log](../verification/boot/v3/evidence/static-checks.log), [verification/boot/v3/evidence/gated-runtime.log](../verification/boot/v3/evidence/gated-runtime.log), [verification/memory/REPORT.md](../verification/memory/REPORT.md), [verification/memory/RECHECK.md](../verification/memory/RECHECK.md), [verification/memory/RECHECK-UPDATE.md](../verification/memory/RECHECK-UPDATE.md), [verification/recovery/REPORT.md](../verification/recovery/REPORT.md), [verification/recovery/RECHECK.md](../verification/recovery/RECHECK.md), [verification/recovery/D2-RECHECK.md](../verification/recovery/D2-RECHECK.md), [verification/ipc/README.md](../verification/ipc/README.md), [verification/journal/README.md](../verification/journal/README.md), [verification/vm/REPORT.md](../verification/vm/REPORT.md), [verification/scheduler/README.md](../verification/scheduler/README.md), [verification/vfs/README.md](../verification/vfs/README.md), [verification/sessions/REPORT.md](../verification/sessions/REPORT.md), [verification/sessions/RECHECK.md](../verification/sessions/RECHECK.md), [verification/introspection/REPORT.md](../verification/introspection/REPORT.md), [verification/introspection/RECHECK.md](../verification/introspection/RECHECK.md), [verification/introspection/VERDICT.md](../verification/introspection/VERDICT.md), [verification/compatibility/REPORT.md](../verification/compatibility/REPORT.md), [verification/compatibility/RECHECK.md](../verification/compatibility/RECHECK.md), [verification/compatibility/SERVICE-PROVIDERS.md](../verification/compatibility/SERVICE-PROVIDERS.md) |
| T3OS reference | `pingdotgg/t3os` tag `v0.0.6`, commit `808d72338a3f6459b57f8f6be5b9ac6f38ce233f`; base Ubuntu 26.04 Server ISO digest; unit suite and independent logs recorded | [research/t3os/REPORT.md](../research/t3os/REPORT.md) §2–§4, §7; [research/t3os/evidence.json](../research/t3os/evidence.json); [research/t3os/repro/](../research/t3os/repro/) |
| Systems sources | Numbered S1–S19/P1–P50 registry with URLs/DOIs/pins as of 2026-12-26 | [research/systems/sources.md](../research/systems/sources.md) |
| Evaluation target snapshot | Framework v0.1.0, host hardware profile id and git commit recorded in run JSON; deferred targets listed in targets.json | [evaluation/results/initial-host-baseline/run.json](../evaluation/results/initial-host-baseline/run.json), [evaluation/config/targets.json](../evaluation/config/targets.json), [evaluation/results/initial-host-baseline/report.md](../evaluation/results/initial-host-baseline/report.md) |

## 3a. Architecture lane verification run (historical, pre-retirement)

Historical read-only run recorded on 2026-12-26 using the now-retired Python checker (lightweight
modes only; no heavy/scope suites, no inventory/build-lock full sweeps, no Git writes). No active
in-repo command reproduces these checks after the 2026-12-27 Python retirement; the results below
are preserved history, not fresh verification coverage.

- Historical `architecture/check_references.py --mode public-metadata-only --lightweight` recorded
  exit 0 (51/51 checks): privacy-redaction manifest schema/pinned manifest hash/200 exact public
  file hashes+sizes/tamper rejection with historical old claims preserved; separate pinned
  compatibility/introspection path-migration manifests (10 exact enumerated authorized paths:
  8 scripts + 2 `components/introspection` docs, no directory-prefix bypass, exact old/new
  hashes/sizes, 35 overlapping evidence paths cross-checked against global manifest, tamper
  rejected); links; preserved v2 archival artifacts/source snapshot pins/static review/
  `V2-HEAVY-RERUN.md` vs current v3 candidate `expected-sha256sums.v3`/`boot/out/v3/` pins, W^X
  spec, initial own-check labels, and independent `verification/boot/v3/REPORT.md` static 95/0 +
  gated warm runtime 88/0 boot/test + 81/81 runtime checks with evidence-log anchors and
  offline early-map 15/15 distinctness; recently verified IPC/journal/scheduler/VFS/VM independent
  host-model reports/evidence; inventory locks/current invariants/residual trust caveat + explicit
  offline trust verifier/manifest; compatibility/service-provider metadata/recheck/provider
  evidence with old hash-manifest claims mapped to public evidence/authorized transitions;
  memory/recovery/sessions/introspection historical+latest rechecks/verdict evidence including
  manifest-pinned recovery logs; coordination status links; boot/version-separation wording;
  evaluation labels. It reported blocked baseline (44 debs) + service-provider (7 debs) payload
  byte/hash checks and `RETRIEVAL.md` commands, plus deferred lightweight checks.
- Historical `architecture/check_references.py --mode hydrated --lightweight` recorded exit 0
  (52/52 checks): all pinned baseline + service-provider payload sizes/SHA-256 verified in
  addition to metadata; same lightweight deferrals explicit.

These checks ran read-only. This lane wrote only under `architecture/`, made no commits, system
changes, or delegations, and left no temporary files or caches in the repository. Public clones
without ignored `.deb` files would expect blocked payload checks in explicit `public-metadata-only`
mode until retrieval per `RETRIEVAL.md`; hydrated validation was strict. Heavy reruns/self-run
acceptance/static-review corrections are cited from published boot/verification evidence, not
re-executed by this lane.

## 4. Citation conventions

- `[research/...]` links point to repo-local reports/evidence; research reports pin upstream
  sources/raw logs.
- S#/P# identifiers refer to [research/systems/sources.md](../research/systems/sources.md). They
  are secondary citations via the research lane; this lane verified local reports/facts and cited
  conclusions, not every upstream web page.
- Gate IDs (G0–G8), missing guest evidence IDs (MGE-1–MGE-11), and experiment IDs (E00–E14) are in
  [GATES.md](GATES.md) and [EXPERIMENTS.md](EXPERIMENTS.md); interface IDs (I1–I5) in
  [INTERFACES.md](INTERFACES.md).
