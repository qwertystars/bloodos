# Framework evidence (explicitly labelled; host baseline and boot fixture only)

These artifacts validate the independent evaluation framework before BloodOS
architecture selection. They are **not** booted BloodOS/T3OS/Ubuntu OS-image results.

- `initial-host-baseline/` — standard profile, dev split, 4 variants/family,
  2 repeats, mock scripted harness, all declared targets in plan
  (`host-local` available; BloodOS/Ubuntu T3OS/Ubuntu/other targets deferred and
  recorded as unavailable). Safe workloads execute on the current host OS inside
  the minimal-root bwrap sandbox; boot_readiness is skipped (no OS image adapter).
  Includes `sandbox_disclosure` denial checks. Contains `plan.json`,
  `results.jsonl`, `raw/` captures, `summary.json`, `report.md`,
  `removal_ledger.json`, `run.json`.
- `holdout-smoke/` — sealed-key holdout split smoke run (one holdout variant per
  family); framework path validation only, not a final holdout campaign.
- `compare-smoke-a/`, `compare-smoke-b/`, `compare-smoke/` — paired comparison
  smoke run on a small identical plan, producing
  `DESCRIPTIVE_PAIRED_HOST_BASELINE_COMPARISON_NOT_OS_CLAIM`.
- `qemu-boot-fixture-success/`, `qemu-boot-fixture-failure/`,
  `qemu-boot-fixture-timeout/`, `qemu-boot-fixture-bad-checksum/` — bounded QEMU
  boot evidence for the **evaluation boot-sector fixture only**
  (`evidence_scope=qemu-boot-fixture-not-os`, `os_boot_measured=false`). Shows
  guest-specific nonce+checksum readiness, distinct failure vs timeout vs
  verification-failure evidence, artifact hashes, resource limits, and cleanup.
  These are **not** guest OS/BloodOS/T3OS boot results.
- `blood-payload-smoke/` — **preserved historical** actual Blood-emitted multiboot
  ELF payload smoke evidence (`evidence_scope=blood-payload-smoke-not-os`,
  `os_boot_measured=false`): QEMU `-kernel` exact exit 85 positive, pinned
  image/payload hashes, negative controls (41→83, skip-call→1, emitter invalid→1,
  raw ELF64 rejection→1), timeout/failure/pin-mismatch classification controls, and
  documented source/layout drift at that time. Preserved as historical evidence and
  not overwritten by later runs. Separate from fixture, serial readiness and OS claims.
- `blood-legacy-v1-artifact-only/` — decoupled historical legacy-v1 artifact-only
  QEMU evaluation (`blood-smoke --artifact-only`): uses only pinned preserved
  artifacts in `evaluation/historical/legacy-v1-manifest.json`, no Blood compiler or
  current-source rebuild, exact exits 85/83/1/1 and classification controls, fail
  closed on missing/tampered artifacts; exact dependencies reported in evidence.
- `blood-current-source-check/` — explicit fail-closed current-source integration
  check (`blood-smoke --current-source-check`): exact current compiler/source/boot
  script dependencies, isolated scratch/cache, current failure reported (on this
  snapshot `blood_check_kernel` rc 1: `std.PhysRegion` unbound versus pinned Blood
  v0.0.23), no historical-artifact substitution, no legacy fallback, no silent skip.
- `environment-probe.json` — read-only host/sandbox mount policy/targets/harness/
  workload/QEMU capability probe.
- `plans/` — generated plans and plan summaries used for these runs.

Every run/boot report carries its own evidence labels, gaps, holdout sealing status,
temporary scratch removal verification, and artifact hashes. Scratch is outside the
repository under `~/.cache/tmp/opencode/bloodos-eval` and is verified removed.
