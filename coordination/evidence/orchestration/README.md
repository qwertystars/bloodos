# Coordination orchestration evidence and host-tooling cleanup

This directory stores bounded, machine-readable snapshots from
`coordination/scripts/orchestrate.py` (`orchestrator_version=1.2.0`,
`config_version=3`). All active build/test work runs on checkout-relative
private copies under `.bloodos/work`, never in place. Heavy suite reruns must be
coordinated through the memory-safe opt-in gate in
[`coordination/scripts/heavy_job.py`](../../scripts/heavy_job.py); see root
[`AGENTS.md`](../../../AGENTS.md) and [`../../README.md`](../../README.md) for
the UID-stable abstract-socket lock, child-held lock, fixed per-user scope,
4 GiB budget plus 5 GiB remaining reservation, cgroup control fail-closed rules,
real cgroup `/memory.pressure` plus `/proc/pressure/memory`
monitoring (caller, `user@<uid>.service`, user slice, job), safe initial PSI
refusal, fast-stall deltas, pinned owned-cgroup/validated-pidfd stop with
identity-reuse refusal, bounded diagnostics, and deferral guidance.

## Reproduce

```sh
# Stable default subset (6 suites; private scratch/caches, bounded time/output)
# Run under the single heavy-job gate (one scope; never nest).
python3 -B coordination/scripts/heavy_job.py run -- \
  python3 -B coordination/scripts/orchestrate.py run \
    --scratch-root .bloodos/work/coordination-orch \
    --out coordination/evidence/orchestration/stable-subset.json \
    --log coordination/evidence/orchestration/stable-subset.log

# Fault-injected self-test (statuses/deadlines/output/diagnostics/isolation/source-identity/boot)
python3 -B coordination/scripts/orchestrate.py self-test \
  --out coordination/evidence/orchestration/fault-injection.json \
  --log coordination/evidence/orchestration/fault-injection.log

# Fail-closed pinned artifact check: preserved v2 archive + current local v3 candidate + separate historical v1 archive
python3 -B coordination/scripts/orchestrate.py verify-boot --json

# Opt-in suites (each runs in its own private scratch copy under .bloodos/work).
# Self-gating boot/evaluation suites must not be wrapped in an outer scope.
python3 -B coordination/scripts/heavy_job.py run -- \
  python3 -B coordination/scripts/orchestrate.py run --suite compatibility-tests \
    --out .bloodos/work/compat.json

# Memory-safe gate for heavy reruns (one heavy job per user at a time)
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- <heavy command> [args...]
```

The default stable subset is `sessions-model`, `recovery-model`,
`memory-model`, `boot-artifacts`, `elf-model`, and `introspection-model`.
`elf-model` and `introspection-model` are default with settled inputs;
`introspection-model` also runs `components/introspection/conformance-probes.sh`
against the copied probes under the final sanitized `verification/introspection`
tree (which also carries its privacy checker and pinned transition manifest).
Validation, verification, current-boot-candidate, and explicit warm
archived-v2/tracked-v3 evaluation suites remain opt-in; the opt-in
`boot-milestone-current` suite copies `boot`, `toolchain`,
`coordination/scripts/heavy_job.py` (self-gating dependency) and
`components/memory` (required byte-checked mirror dependency), and child-suite
environment propagates verified heavy-scope markers/serial settings without
trusting them until `boot/test.sh` checks its own cgroup limits. Current tracked
boot source covers the verified v3 candidate; independent static/warm-runtime
review is recorded in `verification/boot/v3/REPORT.md` (warm toolchain only;
fixed synthetic probes/offline early-map reference; owner doc correction and
ongoing cold work excluded from this frozen publication). The explicit opt-in
`evaluation-v2-current-source` suite runs the fail-closed warm v2
archived-source check (`--current-source-check`) with isolated shim and no
tracked-v3 substitution; the distinct opt-in `evaluation-v3-current-source`
suite runs `--v3-current-source-check` against current tracked v3 closure/
artifacts with output under `.bloodos/tmp/evaluation/evaluation-v3-current-source`
and no v2/legacy substitution. Both copy `evaluation`, `boot`, `toolchain`,
`components/memory`, and `heavy_job.py`, run as a single verified heavy-job child
(preflight then `heavy_job.py run -- ...`, no nested scope), use warm toolchain
only and have a 180 s bound; neither cold-provisions. The lightweight
`evaluation-tests` suite remains artifact-only/lightweight. Opt-in
`serial-model`, `scheduler-model`, `vfs-model`, `verification-ipc`,
`verification-journal`, `verification-vm`, `verification-scheduler`, and
`verification-vfs` suites preserve their scoped inputs and remain disabled by
default; published `verification/serial` model evidence at `8ab3163` is outside
orchestration preserve profiles and cold-provisioning work is excluded. The
standalone `boot/serial-guest-v1/` overlay adds no orchestration suite; its
independent static recheck at `verification/boot/serial-guest-v1/` adds no suite
and remains outside profiles; the
additive `toolchain/guest-decoder-v1/` static overlay adds no orchestration
suite either and its deferred gated runner remains outside profiles and heavy
runs stay deferred; its independent static recheck at
`verification/toolchain/guest-decoder-v1/` likewise adds no suite and remains
outside profiles. The additive `boot/task-guest-v1/` lightweight scheduler/IPC
overlay also adds no orchestration suite; its host-static runner stays
lightweight/outside heavy orchestration and only the existing `boot` preserve
path covers its files until an authorized fresh gated rerun is separately
published; its independent static/public-package recheck at
`verification/boot/task-guest-v1/` adds no suite and remains outside profiles.
The additive `boot/vm-guest-v1/` pure mapping-plan overlay adds no orchestration
suite; it is covered only via the existing `boot` preserve-path hash with no
added heavy run, and its independent warm gated rerun at
`verification/boot/vm-guest-v1/` adds no suite and remains outside profile
coverage; owner stack-bound reconciliation, integration, and publication
metadata stay open under `RC-BOOT-VM-01`.
Suites requiring downloaded `.deb` payloads (`elf-model`, `compatibility-tests`,
`verification-compatibility`) require `hydrated:compatibility/debs.lock.json`;
on a public checkout without hydrated payloads they are `blocked`, never passed
or silently skipped.

## Evidence and immutable identities

- `stable-subset.json` / `.log` — immutable-snapshot summary (`schema=1`,
  `type=orchestration_summary`, `orchestrator_version=1.2.0`,
  `config_version=3`) with per-suite status/scope/prerequisites/steps/log hash,
  diagnostic excerpt, source before/after hashes, scratch ownership, config/
  orchestrator/git `input_freshness`, and per-preserve-path + combined
  `source_identities`. Recorded run: **pass 6/6** at
  `2026-12-26T10:18:49Z` from the immutable snapshot below; it is historical
  evidence maturity relative to later boot v2 hardening/introspection R1-R4
  changes and not a current live claim.
- `fault-injection.json` / `.log` — deterministic self-test: pass/failure/
  blocked/skipped statuses, bounded timeout/cumulative deadline, live output
  cap + bounded log, bounded diagnostics retaining FAIL/Traceback/Assertion,
  copy isolation, scratch-root preservation, source identities, and boot
  tamper/pin/manifest/extra/unlisted/legacy-archive/missing checks plus
  historical-vs-current boot scope separation. Recorded **22/22 checks pass**
  at `2026-12-26T10:18:50Z`.
- `opt-in-diagnostics.json` / `.log` — immutable-snapshot opt-in diagnostics
  from `2026-12-26T10:21:28Z` (6 pass, 2 failure: `boot-milestone-current`
  `std.PhysRegion` against old pinned compiler and `verification-compatibility`
  step exit 1). It is historical diagnostic evidence only; the boot lane has
  since completed v2 and compatibility changed after the snapshot.
- `snapshot-provenance.json` — immutable source snapshot identity (non-`.git`
  manifest hash/count/bytes, git head, config/orchestrator hashes, and per-input
  hashes at snapshot time). `snapshot_manifest_sha256` is the SHA-256 of the
  source manifest, not a host path.
- `input-profiles.json` — reproducible source profiles generated by
  `coordination/scripts/generate_profiles.py` from the current checkout,
  excluding ignored `.bloodos` state from all tree hashes, including the
  publication-sanitized frozen `evaluation/` v2 handoff/results and final
  sanitized `verification/` preserved trees with updated compatibility and
  introspection `privacy_redaction_check.py` /
  `privacy-redaction-transitions.json` transitions:
  - `public_checkout`: clean public candidate materialized from Git's
    tracked/non-ignored candidate file list with hydrated `.deb` payloads and
    ignored `.bloodos` excluded (`hydration=absent`); suites requiring
    `hydrated:` prerequisites (`elf-model`, `compatibility-tests`,
    `verification-compatibility`) are blocked, never passed/skipped.
  - `hydrated_inputs`: live checkout hashes including present pinned
    `compatibility/primary/debs` and
    `compatibility/service-providers/primary/debs` payloads
    (`hydration=complete`); hydrated suites may run.
  The generator records exact per-input and combined hashes for all configured
  preserve paths, published Git head/subject, immutable snapshot tree identity,
  and current config/orchestrator hashes. Staged/committed clean-export parity
  is intentionally left for the Git owner after staging; do not edit historical
  orchestration outputs to force parity. Sanitization changed only historical
  coordination evidence private home-path text (`/home/<actual-user>` ->
  `/home/<user>`) in logs/JSON excerpts, preserving statuses, source/hash
  identities, and historical claims; verification evidence uses its documented
  placeholders (`<user>`, `<uid>`, etc.). Final profiles were generated after
  evaluation freeze and cover all configured preserve paths for the published
  scheduler/VFS/serial and verification lanes; published `verification/serial`
  model evidence at `8ab3163` remains outside profile coverage and cold work is
  excluded from the profile/preserve set.
- `freshness-deferred.json` — explicit heavy-validation deferral marker:
  recorded orchestration evidence is validated strictly against its immutable
  snapshot provenance; current source identities are validated strictly against
  the selected reproducible profile, not mutable per-path live hashes. Final
  profiles now match the frozen config and include frozen archived-v2/tracked-v3
  evaluation evidence; orchestration heavy-suite reruns remain deferred under
  memory-safe policy. Published `verification/serial` model evidence at `8ab3163`
  remains outside orchestration profile coverage and cold work is excluded; the
  standalone `boot/serial-guest-v1/` overlay adds no orchestration suite; its
  independent static recheck at `verification/boot/serial-guest-v1/` is outside
  preserve profiles, and
  the additive `toolchain/guest-decoder-v1/` static package is covered only via
  the existing `toolchain` preserve-path hash with no added suite or gated run;
  its independent static recheck at `verification/toolchain/guest-decoder-v1/`
  adds no suite and remains outside preserve profiles; the additive
  `boot/task-guest-v1/` static package is likewise covered only via
  the existing `boot` preserve-path hash with no added suite or heavy run; its
  independent static/public-package recheck at
  `verification/boot/task-guest-v1/` adds no suite and remains outside preserve
  profiles. The additive `boot/vm-guest-v1/` mapping-plan overlay is likewise
  covered only via the existing `boot` preserve-path hash with no added suite
  or heavy orchestration run; its independent warm gated rerun at
  `verification/boot/vm-guest-v1/` adds no suite and remains outside preserve
  profiles.
- `historical-opt-in-diagnostics.json` / `.log` — preserved earlier v1.1.0
  snapshot (`2026-12-26T09:26:53Z`, 5 failures), kept only as historical
  evidence. Updated ELF `RECHECK.md` attributes the old `elf-model` failure to
  empty-slice standalone-helper fallback (now fixed); historical compatibility/
  inventory failures recorded concurrent protected-path edits and were
  superseded by lane fixes/rechecks.

The summaries record bounded tails/diagnostic excerpts and hashes rather than
copying large logs or live inventory counts. A run that detects any protected
source-tree mutation fails closed (`source_tree_preserved=false`).

## Boot v2 archive, current local v3 candidate, and historical v1 archive

- `boot-artifacts` verifies **exact pinned preserved v2 artifacts** at top
  level: `boot/out/boot-image.elf` SHA-256
  `809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340`,
  `boot/out/kernel-payload.elf`
  `fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a`,
  `boot/out/SHA256SUMS` and `boot/expected-sha256sums` file SHA-256
  `101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6`.
- The additive current local v3 candidate under `boot/out/v3/` must exactly
  match its separate pins: `boot/out/v3/boot-image.elf`
  `bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988`,
  `boot/out/v3/kernel-payload.elf`
  `67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6`,
  `boot/out/v3/SHA256SUMS` and `boot/expected-sha256sums.v3` file SHA-256
  `321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790`.
  The v3 candidate has independent static/warm-runtime review recorded at
  `verification/boot/v3/REPORT.md` (static 95/0; warm gated runtime 88/0 +
  81/81 runtime/GDB checks; fixed synthetic probes and offline early-map cases;
  no cold provisioning); the pin check itself makes no current-source/OS/cold
  claim.
- The separate `legacy-v1/` directory must exactly match historical v1 pins:
  `boot-image.elf`
  `7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c`,
  `kernel-payload.elf`
  `56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea`,
  `SHA256SUMS`
  `256035dab7cb90b61c3c1b737889ca8ea66822187672cee11cfe79fc111474db`.
  Preserved v2, current v3, and legacy-v1 roles never substitute across one
  another; cross-role manifest/artifact/expected-pin collisions, missing, extra/
  unlisted, symlink, duplicate, malformed, stale, changed, or mismatched entries
  fail closed. This verifies pinned artifacts only and makes no current-source
  rebuild claim.
- `boot-milestone-current` is opt-in for the current local v3 candidate
  freestanding check (patched Blood toolchain/std-store, QEMU required, private
  patched/boot work dirs) and copies `coordination/scripts/heavy_job.py` plus the
  required `components/memory` mirror. Historical v2 evidence records 53/53
  checks; preserved v3 acceptance self-run own checks record 87/0 and the
  independent warm static/runtime report records static 95/0 and runtime 88/0 +
  81/81 with fixed synthetic/offline fixture boundaries; ongoing cold work is
  excluded and historical v1 evidence is preserved under `boot/evidence/legacy-v1`;
  independent static review `verification/boot/V2-STATIC-REVIEW.md` confirms
  artifact/structure/handoff/provenance static claims. The static-hardening
  pass (`boot/V2-RUNTIME-FOLLOWUP.md`, `boot/evidence/v2-static-hardening.txt`)
  corrected legacy-v1 syscall-byte wording and guard #PF docs, strengthened
  provisioning fixed-hash checks, self-gated `boot/test.sh` through
  `heavy_job.py` without nested scopes, required/byte-checked the memory
  mirror, and staged/verified publication with error handling while preserving
  v2 binaries. Independent warm heavy rerun
  `verification/boot/V2-HEAVY-RERUN.md` now records actual verified scope:
  heavy-job wrapper exit 0, full `boot/test.sh` 53/53 in 33 s with no nested
  scope, source inputs byte-unchanged, warm toolchain validated unchanged (no
  cold provisioning), rebuilt v2 pins separate from legacy v1, all QEMU
  controls exact, and GDB handoff/bitmap/trap/page-table checks. Cold
  provisioning/build reproducibility from tarball+patch and remaining hardening
  items (boot/IDT RWX huge page, MAPPED_LIMIT/raw-pointer trust, partial
  multi-page probe coverage, emitter input/duplicate-page/alias/OSABI details,
  unhandled guard #PF handler) stay open under `RC-BOOT-V2-01`.

## Frozen warm v2 archived-source and v3 tracked-source evaluation evidence

Historical `evaluation/results/blood-current-source-v2-check/evidence.json`
remains preserved as the earlier warm v2 current-source pass (53/53; 27-file
source closure; no cold provisioning). After tracked source moved to v3,
`evaluation/results/blood-current-source-v2-archived-check/evidence.json`
records a distinct `current_source_v2_pass` restoring only the pinned v2 archive
`boot/evidence/v2-source/SHA256SUMS` (never tracked v3 as v2): warm toolchain
only, 53/53 copied archived `boot/test.sh` and exact sandboxed QEMU outcomes,
rebuilt v2 pins, legacy substitution false. Because the archived v2 script's
cache-env line conflicts with the newer pinned compiler checkout guard, a
documented one-line isolated-scratch compatibility shim
(`_apply_v2_checkout_cache_compat_shim`, `unset BLOOD_CACHE_DIR; export
XDG_CACHE_HOME="$S/cache"`) is applied only after verifying the archived
`boot/test.sh` pin; archived bytes remain pinned and shim/runtime hashes/reason
are recorded in evidence.

`evaluation/results/blood-current-source-v3-check/evidence.json` records the
distinct `current_source_v3_pass`: tracked v3 closure/artifacts only, warm
toolchain only, copied `boot/test.sh` 88/88, 38 independent sandboxed QEMU
outcomes (including 30 fixed synthetic probes), signal-safe process controls and
offline early-map reference checks, rebuilt artifacts matching v3 pins, no
v2/legacy substitution. Both frozen warm checks refuse execution outside a
verified scope and never launch a nested heavy scope; they are integration
checks only, not cold provisioning, OS/guest hardware, independent GDB replay or
equivalence claims. Ongoing cold-provisioning work is excluded from this
publication.

## Verification evidence sanitization and final sanitized trees

Tracked verification logs/evidence were host-path sanitized using placeholders
such as `/home/<user>`, `<uid>`, `<repo>`, and `<approved-temp>`; see
`verification/PRIVACY-REDACTIONS.md`. The verification owner completed the
compatibility and introspection consumer edits and added pinned
`privacy_redaction_check.py` / `privacy-redaction-transitions.json` files while
leaving historical hash-claim manifests byte-unchanged. `verification-compatibility`
copies the final `verification/compatibility` tree, and `introspection-model`
now copies the final `verification/introspection` tree, so both are
profile-covered. Coordination did not edit verification files or rerun those
suites; out-of-lane architecture consumer pins remain separate.

## Introspection verification reconciliation

`introspection-model` runs the component harness plus F1-F3 conformance probes
and negative Caller compile probes in isolated scratch. The updated component
implements F1-F3 and R1-R4: unbound `Service.new` fails closed and positive
callers require trusted explicit `Service.new_with_key` identity (covering
identical histories and differing omitted config/manifest fields), caller-local
audit sequences are dense, and `Depth.Summary` reports `Completeness.Degraded`
with error/critical counts. Independent `verification/introspection/VERDICT.md`
confirms R1-R4 fixed and F1-F3 regression behavior preserved in gated VM/native
runs (5/5 conformance, 1/1 key-reuse observation, negative Caller probes, and
historical-artifact preservation); `RC-COMP-INTRO-01` is closed at verified
host policy-model scope. Historical `REPORT.md`, `RECHECK.md`, old probes and
evidence are preserved exactly and distinguished from current behavior (old
probes that call unbound `Service.new` for positive issuance or expect pre-fix
R1-R4 behavior are superseded, not claimed green). Same-key reuse intentionally
shares identity for colliding raw ids/generations/epochs and remains a host
trust obligation; no OS enforcement, authentication, secret broker, durable
audit, or I5/I2/G3/G6 conformance is claimed.

## Isolation, deadlines, output limits, and scratch ownership

- Each run creates a private `0700` run directory under checkout-relative
  `.bloodos/work` (override `--scratch-root` must resolve inside
  `.bloodos/work`; symlink escapes are rejected). Existing scratch roots are
  never chmodded/deleted; only a root created by this run is removed, and
  ownership fields are reported. Tests use `.bloodos/tmp`; legacy overrides
  point at `.bloodos/...` only.
- Every suite uses isolated `repo/`, `cache/`, `db/`, `pkgcache/`, `tmp/`,
  `home/`, and optional `setup_dirs`, propagates `BLOODOS_WORKSPACE_ROOT`
  (isolated copy root with fresh `.bloodos` subdirs) and `BLOODOS_TOOLCHAIN`,
  and rejects symlink or recursive-private copies.
  Copies are complete for suite inputs and must be covered by `preserve_paths`.
- One monotonic global deadline covers suites and cumulative steps; remaining
  suites are `blocked` when budget exhausts. Output is captured live through
  pipes; crossing `max_output_bytes` kills the process group and logs are
  bounded; diagnostic excerpts preserve head/tail plus matching failure lines.
- Config/orchestrator hashes, git HEAD, immutable provenance, per-path source
  identities, public/hydrated profiles, and scratch cleanup are recorded.
  Required prerequisites include `tool:strings` for `verification-memory` and
  `hydrated:compatibility/debs.lock.json` where needed; missing required
  prerequisites produce `blocked`, missing optional prerequisites `skipped`.
- **Temporary host tooling:** Python stdlib, bash/coreutils, `file`/`readelf`/
  `ldd`/`strings`/`objdump`, `dpkg-deb`, `gpgv`, optional QEMU, preserved Blood
  compiler plus temporary Clang/LLD extraction, and for the opt-in heavy gate
  user `systemd-run`/`systemctl` transient scopes only. Nothing is installed or
  redistributed; no package code is executed; no source lane runs in place.
  Dependencies remain tracked in
  [`../../temporary-dependencies.json`](../../temporary-dependencies.json)
  (TD-01, TD-02, TD-05, TD-06, TD-07, TD-11).
- Cleanup verification: no orphaned `run-*`/`self-test-*` directories, no
  `__pycache__` under `coordination/`, and source paths preserved.

## Scope and non-claims

Orchestrated suites validate pure Blood component prototypes and static/
validation suites on the host from isolated copies. They do not execute Ubuntu
packages, boot an OS image, establish kernel/loader/enforcement/durability
behavior, or make Ubuntu-equivalence, all-Blood release, agent-performance, or
security claims. Public/hydrated profile matches and immutable snapshot
identity checks do not convert historical results into current-source or
independent verification results; deferred heavy validations are explicitly
marked and not claimed complete.
