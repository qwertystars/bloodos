# Implementation experiments (dependency-ordered, falsifiable)

These experiments turn the provisional proposal into cheap-to-run checks before expensive
implementation or ABI commitments. They apply the six rules from
`doriterm-ultimate/references/orchestration.md` §0 as recorded in `AGENTS.md`:

1. **Dependency order:** only edges listed in §2 are serialized; independent experiments can run
   in parallel.
2. **Root-cause guards:** each guard is scoped to the exact missing capability/root cause and its
   test; no blanket disable/retry cap hides an unexplained failure.
3. **Re-check decisions each wave:** reconcile interfaces/artifacts, remove duplicates, surface
   contradictions; architecture changes go through ADR revision.
4. **Reuse paid-for work:** use pinned artifacts, existing reports, harnesses, and test results at
   the same commit; do not rebuild/fetch without need.
5. **Replaceable boundaries:** virtual clocks, deterministic state-machine models, injected
   faults, and fake/stub device or provider boundaries replace real waits/outages where possible;
   real hardware/humans/models are reserved for their gates.
6. **Cheapest first, stop at first failure:** static/link/type checks → targeted unit/model tests →
   integration → QEMU/guest → real hardware/human trials. A failed cheap check stops promotion.

All experiments are proposals by the architecture lane; they are not implemented in `architecture/`.
Scratch work must stay outside the repository or in the owning lane and be cleaned up.

**Python retirement note (2026-12-27):** the architecture Python checker
`architecture/check_references.py` was removed from the tracked tree (copy archived under
`.bloodos/work/python-retired/trust-research/`). Historical checker results, artifacts, JSON
metadata/pins, and evidence reports/logs are preserved unchanged. No active command in this lane
invokes Python; fresh E00-style checks are reduced and unavailable in-repo until replaced by Blood
or another non-Python implementation.

## 1. Experiment rules and evidence hygiene

- Each experiment records: question/uncertainty, dependencies, method/commands, artifacts/logs
  paths and hashes, result (pass/fail/inconclusive), labelled evidence scope, and which gate it
  advances or falsifies.
- No experiment may claim a metric unless measured on a named artifact/hardware/workload with
  variance/limits. Performance measurements are descriptive until gate G7 and paired baseline runs;
  do not derive architecture targets from microbenchmarks.
- Tests use virtual clock and fault injection at contract boundaries; real waits/timeouts/faults
  are not used where a deterministic boundary can be substituted.
- A test pass means the asserted postcondition was observed — not merely an exit code 0.
- Skipped capability/scope is reported as skip, not pass; labels (`host-process-baseline`,
  `mock`, `target-os-boot`, etc.) remain explicit.
- Any experiment that cannot pass with the provisional interface/decomposition triggers an ADR
  reopen discussion rather than silent scope widening.

## 2. Experiment dependency graph

```
E00 Reference/hash/link verification (G0)
 |
 +--> E01 Native freestanding target + no-libc IR/ELF (G1)
 |      |
 |      +--> E02 64-bit freestanding runtime/allocator/type glue +
 |      |       x64 backend data/BSS/relocs/runtime imports (G1)
 |      |        |
 |      |        +--> E03 Privilege-separated kernel mechanism seed:
 |      |        |       paging/domains, trap/event entry, IPC/capability
 |      |        |       handle test, user-mode negative controls (G2)
 |      |        +--> E04 Clean LLVM/Clang-free compiler self-host +
 |      |                diverse/reproducible bootstrap experiment (G1/G8)
 |      +--> E05 Boot contract/manifest state-machine with virtual clock/
 |              fault injection; then OVMF/UEFI boot path (G2/G4/G7)
 |
 +--> E06 Inventory interface/license/solver extraction experiment (G5)
 |      |
 |      +--> E10 POSIX/source compatibility workload design/baseline;
 |      +--> E11 Optional Linux compatibility domain boundary experiment
 |
 +--> E07 Structured state/action/diagnostics schema + conformance harness
 |      (can start with stubs before guest; guest test needs E03/E08)
 |
 +--> E08 Capability/session/state/init integration in booted guest (G2/G3)
        |
        +--> E09 State/update/recovery fault-injection campaign + state schema
        |        migration/rollback (G3/G4)
        +--> E12 Evaluation VM/SSH adapters + booted guest campaign with
                 Ubuntu/T3OS references, real agents/humans, sealed holdout (G5/G6)
        +--> E13 Reference physical hardware bring-up/qualification (G7)
        +--> E14 Paired performance/resource/power baseline after correctness gates (G7)
```

Edges are real dependencies: E03 needs E01/E02; E08 needs E03 (+E05 for boot evidence); E12 needs
a booted guest with readiness (E05/E08) and evaluation adapters; E14 needs E13/E12 and correctness
gates. E06/E10/E11 can start early independently as long as they do not share mutable files with
kernel/boot work. Each shared artifact/interface has one writer at a time.

## 3. Experiments

### E00 — Reference and artifact integrity check (G0; do first, cheap)

- **Question:** Are architecture claims pointing to real, current local artifacts with correct
  labels/hashes, with historical reports and current recheck/open findings distinguished?
- **Method:** Historically, run the now-retired Python checker `architecture/check_references.py`
  (retired 2026-12-27; copy archived under `.bloodos/work/python-retired/trust-research/`) plus
  existing lane tests/validator as available; its recorded modes were
  `--mode public-metadata-only --lightweight` for public clones without ignored `.deb` payloads
  (reported blocked payload checks + retrieval instructions from
  [../RETRIEVAL.md](../RETRIEVAL.md)), and `--mode hydrated` (full mode) when all baseline/service-
  provider payloads were present for strict byte/hash validation. No active in-repo Python
  command remains; future E00 reruns require a Blood or other non-Python replacement (or manual
  read-only review) and must not claim fresh checker execution. Preserve historical verification
  reports while checking latest published-HEAD evidence chains: inventory RECHECK, preserved v2
  archive/source (`boot/evidence/v2-source/SHA256SUMS`, `V2-STATIC-REVIEW.md`, `V2-HEAVY-RERUN.md`)
  vs current v3 candidate (`V3-INTEGRATION-HANDOFF.md`, `boot/expected-sha256sums.v3`,
  `boot/out/v3/`, initial `v3-acceptance/SUMMARY.md` own-check labels,
  `verification/boot/v3/REPORT.md` independent static 95/0 + gated warm runtime 88/0/81/81
  evidence/logs; offline early-map 15/15 distinct; cold provisioning pending) + historical v1
  REPORT, memory `RECHECK.md`/`RECHECK-UPDATE.md` + v2/v3 probe evidence, recovery REPORT/
  RECHECK/D2-RECHECK, recently verified host-model IPC/journal/VM/scheduler/VFS reports,
  sessions REPORT/RECHECK,
  introspection REPORT/RECHECK/VERDICT, compatibility REPORT/RECHECK/SERVICE-PROVIDERS; link current mutable
  dispositions from `coordination/status.json` and `coordination/root-causes.json`; check
  evaluation labels/adapters; record paths/pointers rather than copied live metrics. Pin the
  verification privacy-redaction manifest and each exact affected public evidence file to its
  manifest public SHA-256/size while preserving historical old-hash claims only for exact
  manifest entries; separately validate pinned lane-local authorized path-migration manifests
  (exact old/new hashes/sizes, cross-checked overlap with global evidence manifest, exact
  enumerated authorized paths with no directory-prefix bypass) for the 8 compatibility/
  introspection scripts plus the 2 explicitly enumerated `components/introspection` docs; reject
  tampered public bytes, missing/reverted/unenumerated transitions, or unexpected hash claims.
- **Falsifier:** any broken link/hash, missing file, stale/contradictory claim, mislabeled evidence
  (host baseline/static review/model called OS/enforcement, metadata called closure, boot probe
  called kernel), public metadata-only checks mistaken for payload validation, duplicated mutable
  verdict, tampered/unpinned privacy-redacted evidence, redaction mistaken for rewritten historical
  claims, or historical finding cited as current fails E00.
- **Artifacts:** historical pre-retirement checker results recorded in
  [REFERENCES.md](REFERENCES.md) §3a (no active checker command remains); contradiction list in
  [REFERENCES.md](REFERENCES.md). Reduced coverage after Python retirement: fresh automated
  link/hash/invariant checks are unavailable in-repo until replacement tooling exists.
- **Gate:** G0.

### E01 — Native freestanding target and emitted artifacts (G1)

- **Question:** Can Blood name and emit a native freestanding target without libc/LLVM symbols?
- **Requires:** pinned Blood source/compiler seed from `research/blood/evidence/`; no shared writes.
- **Method:** Add/validate a distinct native freestanding target/profile (not conflating Wasm's
  `TargetOsKind.Unknown`); emit IR/ELF for a minimal `fn main` and a kernel-style program; inspect
  declarations/imports/dynamic sections; build a negative control with an unsupported feature.
- **Cheapest checks:** target name/parse/type tests and emitted IR inspection before full link/boot.
- **Pass:** target accepted by `blood check`/emit; generated IR/ELF has zero libc declarations/
  `DT_NEEDED`/foreign runtime imports; deterministic deterministic output where expected; existing
  supported targets not regressed.
- **Falsifier:** unrecognized target, libc/LLVM import leaks, silent fallback to host target, or
  tests passing only by host/LLVM route.
- **Artifacts:** command traces, IR/ELF files/hashes, test results; gate G1.

### E02 — Native 64-bit freestanding runtime and x64 backend features (G1; feeds E03)

- **Question:** Can the native backend/runtime cover actual kernel/service needs: writable data/
  BSS, relocations, constants/type glue, heap allocator, traps/entry, runtime imports, no libc?
- **Requires:** E01.
- **Method:** Generalize freestanding runtime to 64-bit/native page source; extend x64 standalone
  lowering for `.data`/`.bss`, relocations, type glue, runtime seams; build probes (loop/call,
  heap `Vec`, globals, traps) as static ELF; inspect dependencies and run host/QEMU-isolated where
  applicable (host run only validates ELF/user behavior, not kernel). The updated memory module
  (`components/memory/`) has independent host oracle/storage/fixture rechecks
  (`verification/memory/RECHECK.md`/`RECHECK-UPDATE.md`, v2 evidence) and a byte-identical boot
  mirror; reuse it while preserving the dedicated two-page bitmap backing, caller mapping/alias
  validation, and corrected overflow boundary. Preserved v2 archive has static/warm rerun
  (`V2-HEAVY-RERUN.md`, 53/0); current v3 candidate adds supervisor W^X/no-effective-W+X spec,
  TSS/IST safe-fault handlers, handoff v2 and 30 fixed W^X/fault probes. Independent
  `verification/boot/v3/REPORT.md` records static 95/0 and gated warm runtime (`boot/test.sh`
  88/0, independent runtime_check 81/81, QEMU/GDB stack/IST/CR2/error checks; warm toolchain
  only); initial self-run 87/0 predates static corrections. Offline early-map 15/15 remains
  synthetic reference only, not guest rejection harness. Cold provisioning and booted-guest
  early-map harness remain pending; address residual loader/RAM, reservation, map-empty and
  emitter/provisioning limits.
- **Cheapest checks:** compile/IR/ELF/symbol checks, unit tests for allocator/struct/type glue,
  negative unsupported target/feature controls.
- **Pass:** heap/global/type programs produce static ELF with no provider `.so`, libc, libm,
  Clang/LLVM runtime; codegen produces expected exits/markers; no silently degraded fallback;
  allocator handoff contract covers reserved bitmap pages, guarded stack/whole-slice ownership,
  and boot refuses zero-usable-frame maps.
- **Falsifier:** heap probe falls back to `libblood_rt_dev-*.so`, any `DT_NEEDED` libc/LLVM,
  compile fails on required kernel-type constructs, or memory handoff still exceeds reserved
  workspace/stack into page tables.
- **Artifacts:** binaries/hashes, symbol/dynamic tables, logs; gate G1.

### E03 — Kernel mechanism seed and privilege-boundary negative controls (G2)

- **Question:** Can a Blood privilege core enforce address-space isolation, mode transitions,
  interrupt/event entry, capability-mediated IPC, and user-mode boundaries?
- **Requires:** E01/E02 (and E05 boot fixture if booting it). Treat preserved v2
  `V2-STATIC-REVIEW.md`/`V2-HEAVY-RERUN.md`/`boot/V2-RUNTIME-FOLLOWUP.md` plus current v3
  handoff/W^X spec/independent `verification/boot/v3/REPORT.md` static 95/0 + gated warm runtime
  88/0+81/81 evidence and memory recheck/boot-owner obligations as preconditions; cold
  provisioning and booted-guest early-map rejection harness remain pending and historical v1
  findings remain historical evidence.
- **Method:** Treat preserved v2 archive and current v3 candidate probes only as seeds; preserve
  v2 syscall-clean payload/#UD/handoff/memory probe and v3 supervisor W^X spec, TSS/IST
  #UD/#GP/#NP/#PF/#DF handlers, guard/hole faults and handoff v2 verified by independent
  static/warm report. Fix remaining limits: cold provisioning (warm toolchain only); booted guest
  early-map rejection fixture harness (offline 15/15 model is not guest evidence); loader pointer/
  RAM validation; partial/dynamic reserved-range/cstring/map-entry coverage; emitter/provisioning
  gaps; complete IDT/NMI/exception semantics. Add user/kernel permission separation, scheduler/
  thread context switch, endpoint/capability handle
  operation, and a user-mode test task; both probes remain CPL0 without kernel/privilege boundary.
  Use serial/debug-exit markers plus negative tests (user privileged instruction, write kernel
  page, unmapped access, forge/transfer unauthorized handle, unchecked DMA stub).
- **Cheapest checks:** host/unit model tests for page-table/capability/memory-handoff invariants
  before QEMU; static disassembly/section checks; then QEMU run.
- **Pass:** user task reaches marker then is denied on each negative test; kernel receives only
  capability-mediated operations; no libc/foreign runtime in guest image; no RWX control data/no
  stack-to-page-table overflow; multiboot/module map is validated or refused; QEMU timings captured
  but no performance claim.
- **Falsifier:** any negative test succeeds, marker only proves a CPL0 probe (e.g., QEMU exit
  code/static review), guest contains foreign runtime or unhandled syscall/trap paths, memory
  handoff overwrites page tables, or failure cannot distinguish user/kernel paths.
- **Artifacts:** QEMU logs, serial/exit markers, page-table/trap test outputs; gates G2/G3 (partial).

### E04 — Compiler self-host closure and bootstrap trust experiment (G1/G8)

- **Question:** Can Blood build its compiler/runtime with the Blood-native backend without LLVM/
  Clang/libc and with an explicit reproducible bootstrap?
- **Requires:** E01/E02; compiler source/seed pins.
- **Method:** Port the compiler's required subset to native backend/runtime incrementally
  (reuse pinned source); capture full build trace; rebuild compiler twice/self-build; attempt
  independent/diverse build comparison where feasible; enumerate seed/host artifacts, hashes,
  trust assumptions, and removal criteria; run ownership/unsafe/FFI test inventory and crypto/TLS
  audit scope. Include the host boot-emitter path (which currently uses host LLVM/LLD/libc) and
  eliminate/audit compiler trap-helper Linux syscall code reachable on overflow paths (unexecuted
  on successful traced path) in payload/runtime artifacts.
- **Cheapest checks:** feature matrix/source dependency scan, static import/process trace checks,
  unit/self-host build steps; do not jump to full OS build.
- **Pass:** trace shows no `libLLVM`/`clang`/`ld.lld`/host libc dependency in production build
  path; rebuilt compiler builds itself; artifacts reproducible (or divergence explained and
  measured); seed/minimal bootstrap documented; no undocumented unsafe/FFI platform primitive.
- **Falsifier:** compiler still requires LLVM/Clang/libc; self-host only reproduces seed behavior
  without independence; bootstrap trust not documented; soundness/crypto audit missing.
- **Artifacts:** build traces, compiler binary hashes, self-build/diverse results, dependency/seed
  inventory; gates G1/G8.

### E05 — Boot manifest/transaction model then Blood UEFI path (G2/G4/G7)

- **Question:** Does the boot contract preserve verified selection, bounded attempts, readiness
  gating, fallback/recovery across power loss, and eventually boot via UEFI/OVMF?
- **Requires:** model can start now; booted implementation needs E01–E03.
- **Method:** Build a deterministic boot state-machine model with virtual clock/fault injection at
  each durable write; exhaustive edge/negative tests for corrupt manifest/image, interrupted
  write, attempt exhaustion, unready generation, recovery selection. Preserve v2 archive and
  current v3 candidate probes plus historical v1 evidence only as seeds; v3 has independent
  static 95/0 and gated warm runtime 88/0 + 81/81 checks (warm toolchain only), while cold
  source/patch provisioning and booted-guest early-map rejection harness remain pending (offline
  15/15 early-map fixtures are synthetic reference only). Fix remaining loader pointer/per-page
  reservation/emitter/provisioning/hardening limits. Then implement Blood UEFI application path
  (OVMF/QEMU) using the logical Boot contract without fixing serialization; do not rely on
  hand-encoded setup bytes as kernel semantics or
  ignore loader information.
- **Cheapest checks:** state-machine/model tests and negative controls first; boot-file/format unit
  tests; then OVMF QEMU; physical hardware at E13.
- **Pass:** model never yields unknown/unbootable commit under injected faults; OVMF boot reaches
  Blood init/supervisor readiness marker with target timestamps; corrupted/invalid manifest refuses
  or enters recovery; attempt limit triggers fallback; no foreign bootloader/libc code in guest
  beyond declared firmware boundary.
- **Falsifier:** power cut leaves silent half-selected boot; unverified generation advances default;
  recovery requires normal root; only multiboot/QEMU works while UEFI path claims equivalence;
  model passes but QEMU fails (or vice versa).
- **Artifacts:** model test logs, OVMF logs/screens, boot manifest/stage records; gates G2/G4/G7.

### E06 — Inventory interface/license/solver extraction and defect closure (G5)

- **Question:** Can the metadata baseline + static compatibility slice become a usable
  coverage/compatibility oracle without hiding stale/dangling/scope/trust defects?
- **Requires:** `verification/inventory/RECHECK.md` with historical `REPORT.md` preserved, static
  compatibility baseline + service-provider slices (`compatibility/README.md`/`GAPS.md`,
  `compatibility/service-providers/README.md`), and independent
  `verification/compatibility/RECHECK.md`/`SERVICE-PROVIDERS.md`; current fix/recheck disposition
  is tracked in coordination status/root causes; pinned archive/payload inputs (public clones use
  RETRIEVAL.md commands; checker public metadata-only mode reports blocked payload checks).
- **Method:** Build on the existing hash-verified static extraction: preserve the closed static
  findings regression tests and service-provider static resolutions; add signed `Contents`/global
  file ownership to prove archive-wide absence/ownership, executed behavioral criteria (Finding 7/
  RC-COMPAT-07), provider closure (e.g. missing `libgjs.so.0`), public header declarations/
  generated ABI summaries, transitive import/export symbol closure, build-graph source/dsc
  verification, and suite priority/pinning/provides/conflicts solver policy; compare closures to
  real apt/dpkg in a controlled environment. Keep residual trust-anchor caveat (`G-TRUST-01`/
  `RC-INV-08`, including historical explicit offline verifier) explicit. Inventory and
  compatibility Python scripts/tests were retired on 2026-12-27 (preserved artifacts/locks/JSON/
  evidence remain); future parser/solver/regression work needs a Blood or other non-Python
  implementation, and historical tests cannot be rerun from the tracked tree.
- **Cheapest checks:** a future emulated/reimplemented parser test suite and negative fixtures on
  stored metadata/payloads (historical Python tests are retired); lock/hash verification by
  read-only inspection or replacement tooling (including compatibility locks); only then
  solver/apt comparison.
- **No writes outside owned lanes:** this experiment defines requirements/evidence and may run
  read-only validation; other lanes own inventory/compatibility edits.
- **Pass:** documented static verification defects fixed/rechecked or explicitly tracked in
  coordination status; extraction corpus with hashes/provenance covers closure/ABI/behavior
  prerequisites; solver closures checked against apt/dpkg; regression tests preserve inventory/
  compatibility fixes; trust residual either closed with external anchor evidence or explicitly
  tracked; snap/multiarch/channel scope explicit.
- **Falsifier:** static slice/ABI metadata presented as behavioral compatibility; static-verification
  defects hidden or mislabeled; self-loop/snap/unique-count regressions; license/interface claims
  beyond extraction; install closure diverges from apt/dpkg unexplained; residual trust caveat
  misrepresented as a signed offline root or hidden; solver treated as solved while still candidate
  adjacency.
- **Artifacts:** corpus schema/hashes, solver comparison logs, regression tests; gate G5.

### E07 — Structured state/action schema and conformance harness (G3/G6)

- **Question:** Can every service expose truthful observed/declared/running state, diagnostics,
  action preview/apply/verify/undo, and generation-pinned docs through one contract used by humans
  and agents?
- **Requires:** interface schema design can start with stub services; integration into guest needs
  E03/E08. Current `components/introspection` + `VERDICT.md` model verifies scoped queries/snapshots/
  diagnostics/docs/evidence/pagination/audit and R1-R4/F1-F3 model scope, but mutating actions,
  watch/explain/persistence/partial providers and OS enforcement are absent; historical REPORT/
  RECHECK remain preserved.
- **Method:** Prototype schema/action contracts and conformance harness with stub providers using
  the introspection model where applicable; simulate service down/degraded (including Summary
  degraded truthfulness), stale session/generation, partial scopes, unavailable capabilities,
  unsupported action, secret redaction, preview/apply mismatch, idempotent replay, docs pinning;
  later bind to real services in E08. Do not treat the model's structured query output as OS
  enforcement or full I5 conformance.
- **Pass:** negative cases yield structured codes with evidence and no false success; declared vs
  observed vs running separated; human/agent clients get identical underlying facts; generation/
  schema negotiation works with unknown fields; tests run deterministically with virtual time.
- **Falsifier:** any query reports declared state as observed; missing capability treated as pass;
  action returns success without verified postcondition; stale state hidden; client must parse
  prose.
- **Artifacts:** schema drafts, harness results, stub/guest bindings; gate G3/G6.

### E08 — Capability/session/init integration in a booted guest (G2/G3)

- **Question:** Do supervisor/init, authz/session, storage/state, and structured state run as
  least-privilege Blood components on the Blood kernel with no ambient root?
- **Requires:** E03, E05 (boot readiness); E07 can inform schemas. Preserved
  `verification/recovery/D2-RECHECK.md`/`boot/V3-INTEGRATION-HANDOFF.md`/`verification/boot/v3/REPORT.md`
  /v2 archive evidence/memory rechecks constrain preconditions (v3 independent static/warm probe
  verification only, cold provisioning pending; v2 archive preserved); recent independent host
  models for IPC/journal/VM/scheduler/VFS inform expectations but remain non-integrated/
  non-enforced model evidence. Historical v1 report remains historical. Current `verification/sessions/RECHECK.md`
  and `verification/introspection/VERDICT.md` policy-model subsets (with historical reports
  preserved) can inform/regress tests but are not enforcement; enforce identity/unforgeable
  handles/secrets/session futures in guest and link current mutable disposition from coordination.
- **Method:** Boot kernel to supervisor/init; create service endpoints/capability grants from a
  manifest; start minimal storage/state/authz/session/structured-state services; launch human-like
  and agent-like test sessions with explicit grants; enforce identity, unforgeable kernel-backed
  handles, session generation/schema staleness, scoped consent, secret broker, untrusted-input
  labels, and persisted/tamper-evident audit that the model lacks. Preserve model-scope regression
  cases (failed-start/deep-descendant invalidation, stale display reuse, typed overflow/no
  mutation) and run negative/red-team tests:
  forged handles, aliasing/path escapes, privilege inheritance through forks/children, ambient
  environment/display/secret leakage, unauthorized service calls, service kill/restart, session
  stop/revoke, audit correlation/tamper checks.
- **Pass:** all positive operations complete through mediated contracts; negative tests fail
  closed; no service has ambient root/all-resources by default; failed display/start revokes or
  denies derived capabilities; clock overflow yields typed failure; kill/restart contained; session
  revocation/stale detection works; logs/evidence/audit are structured.
- **Falsifier:** any ambient root/uid bypass/secret leak/escape; human UI requires hidden authority;
  structured state diverges from actual; skip hides missing enforcement; policy-model tests
  substituted for OS enforcement/I2 conformance.
- **Artifacts:** guest logs/tests, audit records, capability/policy traces; gates G2/G3.

### E09 — State transition/update/recovery and schema-migration campaign (G4)

- **Question:** Do boot/activation/state transactions, rollback, migration, checkpoints, service
  handoff, and recovery preserve data and avoid mixed states under injected faults?
- **Requires:** E05/E08 for guest; model tests can precede integration. Current
  `verification/recovery/REPORT.md`/`RECHECK.md`/`D2-RECHECK.md` preserve the historical chain and
  verify only a narrow model-scope record/selection/replay subset (including explicit-recovery
  gating); current mutable finding disposition is linked from coordination status/root causes. Full
  I3 journal/durability/migration/checkpoint behavior and journal-sequence-ownership/superseded-
  transaction ordering remain absent/unmodeled; preserve D1/D2 regression probes and fix remaining
  gaps before relying on full fail-closed claims.
- **Method:** Deterministic transaction/journal model with virtual clock + fault injection at every
  durable write/step; then booted guest fault injection (crash/reboot between phases, service
  kill during activation/handoff, corrupted checkpoint/manifest). Run schema lifecycle: create v1
  data, migrate v2, rollback v1, upgrade v2; pause/interrupt migrations; simulate marker-lies
  (marker present but invariants unmet); test runtime extension/plugin/GC dangling refs; verify
  stale sessions detected and user data preserved; test recovery when normal root/services
  unavailable. Implement real durable storage/fsync/ordering rather than only FNV-framed byte-buffer
  simulations; do not treat FNV-1a as tamper evidence.
- **Pass:** every fault leaves old, fully verified new, or recovery state; readiness gates default
  advance; migration receipts check real invariants; rollback preserves data/conflicts explicit;
  recovery succeeds without normal root; no silent mixed state or dangling refs; historical/current
  recovery probes stay preserved and passing at their model scope.
- **Falsifier:** any unbootable/unknown/mixed outcome; user data loss; marker accepted without
  invariant; stale session runs with old generation assumptions; rollback hides schema conflict;
  regressions in preserved D1/D2 probes or record-selection simulation presented as schema data
  migration.
- **Artifacts:** fault-injection matrix/results, journal/recovery logs, schema/migration fixtures;
  gate G4.

### E10 — POSIX/source compatibility workload and package-conformance design (G5)

- **Question:** What exact POSIX/source/filesystem/service semantics does BloodOS promise, and can
  a booted BloodOS satisfy the corresponding tests?
- **Requires:** E06 inventory verification/extraction/scope; guest test needs E08/E05. Account for
  `verification/compatibility/RECHECK.md` (static-schema findings closed/residual behavioral),
  `SERVICE-PROVIDERS.md` static target resolution/closure limits (`libgjs.so.0` absent, `/etc/rc.local`,
  `/etc/modules`), and current disposition in coordination status/root causes before relying on
  extracted criteria.
- **Method:** Derive compatibility contract/workloads from actual requirements (not package-name
  count): shell semantics, coreutils/file ops, portable source-build conventions, users/groups/
  permissions subset, service/session conventions, package install/update semantics; compare
  expected behavior to `evaluation` compatibility families and extended cases; run inside booted
  BloodOS guest; classify supported/unsupported explicitly; do not treat static interface presence
  as runtime equivalence.
- **Pass:** declared contract maps each tested behavior to observed pass/fail with evidence; booted
  guest passes required declared scope; unsupported cases fail explicitly/documented; no host
  baseline substituted; install/update closure safe (E09).
- **Falsifier:** host process results presented as guest; compatibility score counts only host
  tools; unsupported feature silently no-ops; package metadata counted as compatibility.
- **Artifacts:** compatibility contract/coverage matrix, guest results/raw captures; gate G5.

### E11 — Optional Linux compatibility domain boundary experiment (G5/G8; decide if offered)

- **Question:** If Linux binary compatibility is offered, can it be contained behind I4 portals
  without root/hardware authority or becoming the place where the usable OS lives?
- **Requires:** E06 interface/ABI data; E08 session/portal foundation; isolation platform (hardware
  virtualization/IOMMU or equivalent) for strong claims.
- **Method:** Prototype the smallest domain using I4 contract with fake/real minimal Linux workload;
  grant scoped filesystem root/network/display/input/secrets portals; test symlink/mount/FD/ptrace/
  device escape, portal revocation, resource quotas, crash/kill isolation, unsupported
  syscall/feature structured reporting; run independence audit (no Linux kernel/repacked Ubuntu in
  base image; foreign runtime provenance/label); measure overhead later in E14 if kept.
- **Pass:** domain cannot exceed portals/quotas; core survives domain escape/failure; unsupported
  behavior explicit; base image independent/all-Blood audit passes; declared compatibility scope
  tested and labelled non-Blood.
- **Falsifier:** domain needs host root/device authority or host filesystem/network/display ambient
  access; base boot/desktop depends on Linux kernel; unsupported syscalls silently succeed; VM
  isolation assumptions untested/unavailable.
- **Artifacts:** portal/escape test results, domain spec/provenance, independence audit; gates
  G5/G8.

### E12 — Evaluation VM/SSH adapters and controlled booted campaign (G5/G6)

- **Question:** Can the evaluation framework measure booted BloodOS and reference Ubuntu/T3OS
  guests using identical plans/hardware and produce honest paired results with real agents/humans?
- **Requires:** E05/E08 booted guest with readiness markers; evaluation `config/targets.json`/ADAPTERS
  requirements; sealed holdout key for final selection.
- **Method:** Implement VM adapter (QEMU fixed CPU/mem profile, serial/9p or virtio read-only
  runner, target-time boot start/ready markers, guest runner execution, guest hardware
  fingerprint, artifact copy-back, cleanup ledger) and SSH adapter where appropriate; run same
  plan on BloodOS/Ubuntu/T3OS guests sequentially under matched conditions; use sealed external
  holdout for final campaign; wire real external agent CLI harnesses and human packets; record raw
  outputs/rusage/limits/sandbox modes/skips; report descriptive paired deltas, not universal
  rankings; include failure/limitations.
- **Cheapest checks:** adapter contract/unit tests with synthetic guest/markers first; smoke run
  small plan; only then full campaign.
- **Pass:** adapter rejects missing/fake boot evidence; `compare` refuses mismatched profiles/
  scopes/mock-real mixing; booted guest results carry `target-os-boot`/`os_boot_measured=true`;
  real human and real model trials complete with evidence and labelled limitations; cleanup
  verified.
- **Falsifier:** host estimate substituted for boot timestamp; image not actually booted; mixed
  plan/hardware/scopes compared; mock counted as real model; unsealed holdout presented as sealed;
  missing capability skipped as pass.
- **Artifacts:** adapter tests, plans/runs/raw/campaign reports, sealed fingerprint, cleanup
  ledgers; gates G5/G6.

### E13 — Reference physical hardware bring-up and qualification (G7)

- **Question:** Does the system install/boot/run devices/suspend/power/firmware on named physical
  hardware, not only QEMU?
- **Requires:** E03/E05 boot/kernel seed, E08 core services for meaningful qualification; can
  start with boot/device probes earlier but no equivalence claim until later.
- **Method:** Choose a named reference x86_64 machine with documented CPU/GPU/storage/network/
  audio/input/USB/firmware; capture hardware profile; run install (blank/dual-boot/encrypted),
  boot/recovery/rollback/rescue/factory-reset/power-loss, device/driver tests, suspend/resume,
  firmware/microcode flow/Secure Boot/TPM if claimed; record failures/quirks and driver recovery;
  expand matrix by tier only after reference pass. VM results remain prefilter.
- **Pass:** named matrix with reproducible results/evidence per item; all claimed reference
  capabilities pass; failures are explicit and scoped; no claiming unsupported devices.
- **Falsifier:** QEMU passes but physical hardware fails (e.g., firmware/microcode/Wi-Fi/GPU);
  check only exercises constant conditions; physical power/install corrupts boot/state; driver
  fault causes unrecoverable hang/data loss.
- **Artifacts:** hardware profiles, install/boot/device/suspend logs, matrix/quirks report; gate G7.

### E14 — Paired performance, resource, and power baseline (G7; only after correctness gates)

- **Question:** What are the measured performance/resource/power characteristics of BloodOS vs
  defined baselines on the same hardware/workloads, and do they meet any defined UX requirement?
- **Requires:** E12 adapters + E13 reference hardware; correctness gates first so benchmarks measure
  a functioning system rather than broken shortcuts; same plan/suite/workloads.
- **Method:** Predefine workloads (boot readiness, input/display latency, app start, file/IO/fsync,
  CPU/memory-bound, compile/build/update/GC, suspend/power, long tasks) and conditions; run
  paired booted BloodOS/Ubuntu/T3OS on matched hardware profiles with repeats/variance/confidence
  reporting; isolate noise/load; report raw metrics and methodology; set targets only after
  baseline measurement and never generalize microbenchmarks to desktop usability.
- **Pass:** reproducible method/artifacts, matched profiles/scopes, paired descriptive results with
  limitations; any declared UX target justified by data and validated by human/agent studies.
- **Falsifier:** performance claim without measured artifact/paired baseline; IPC/microbenchmark
  extrapolated to desktop; target invented before measurement; hosts/profiles mismatched; power/
  thermal/suspend omitted from claimed "usable/laptop" equivalence.
- **Artifacts:** workload definitions, paired runs/reports, variance/limitations; gate G7.

## 4. First-recommended execution slice (cheapest first)

1. **E00** (minutes; read-only): confirm references/hashes/labels; record contradictions.
2. **E01 + E02** targeted toolchain probes (cheap compile/IR/ELF/symbol checks) before kernel work;
   stop at first missing freestanding/backend capability.
3. **E05 model** (boot transaction/fault model) can proceed in parallel with E01/E02; no QEMU claim
   yet.
4. **E03** minimal kernel privilege/negative controls as soon as E02 covers entry/data/type glue.
5. **E07 schema/harness** with stubs in parallel; **E06** extraction design/read-only validation
   in parallel (separate files/writers).
6. **E04** compiler self-host closure begins when E02 feature slice stabilizes.
7. Only after a booted guest with init/privilege evidence: **E08/E09/E12**, then compatibility
   (E10/E11), then physical hardware (E13), then performance (E14), and only then any gate G8
   release-equivalence claim.
