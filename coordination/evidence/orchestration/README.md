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
`serial-model`, `scheduler-model`, `vfs-model`, `pipe-model`,
`verification-ipc`, `verification-journal`, `verification-vm`,
`verification-scheduler`, and `verification-vfs` suites preserve their scoped
inputs and remain disabled by default; `pipe-model` copies and preserves the
canonical `components/pipe` prototype plus its minimal relocation closure
(`PROJECT.md` and `components/ipc/ipc.blood`) with warm-only
original/independent-reproduced evidence labels, while published
`verification/serial` model evidence at `8ab3163` is outside orchestration
preserve profiles and cold-provisioning work is excluded. Published
`verification/scheduler/clock-samples/` is covered by the existing
`verification/scheduler` preserve path and adds no orchestration suite; the
`verification-scheduler` suite copies/preserves that tree but runs only
`verification/scheduler/test.sh` and does not execute the clock-samples stage
commands. Published
`components/fdtable/` adds no orchestration suite and remains outside
configured preserve paths, so orchestration profiles do not include it and
require no refresh; do not add a broad `components` preserve path to cover it.
Overlapping preserve paths across suites (for example broad `components/ipc`
plus pipe's nested `components/ipc/ipc.blood`, and repeated `PROJECT.md`) are
accepted and hashed deterministically. The
standalone `boot/serial-guest-v1/` overlay adds no orchestration suite; its
independent static recheck at `verification/boot/serial-guest-v1/` adds no suite
and remains outside profiles; the
additive `toolchain/guest-decoder-v1/` static overlay adds no orchestration
suite either and its deferred gated runner remains outside profiles and heavy
runs stay deferred; its independent static recheck at
`verification/toolchain/guest-decoder-v1/` likewise adds no suite and remains
outside profiles. The additive `toolchain/contract-provider-candidate/` static
package likewise adds no orchestration suite; it is covered only via the
existing `toolchain` preserve-path hash with no added heavy or gated run, while
owner activation, cold measurement, gated validation, and independent review
remain outside orchestration under `RC-TOOLCHAIN-CONTRACT-01`. The standalone
static `verification/toolchain/contract-provider-candidate/` harness package
likewise adds no orchestration suite and remains outside preserve profiles;
its 22 synthetic tests, 22 independent controls, fixture identity,
clean-snapshot portability, privacy checks, and real rc=1 refusal are static
Python/unittest evidence only, with no activation, build, QEMU, runtime, or
release claim. The opt-in static/model-only
`verification/sessions/bounded-storage/` package adds no new orchestration
suite and is covered via the existing `verification/sessions` preserve-path
hash with no heavy or gated run; its mocked-command checks and snapshot/model
refusals are synthetic static evidence only; attempt 3 warm host-process PASS
(30/37/44 across published_host/ready/quota_release) is versioned with tested
snapshot identity intact, attempt-1/attempt-2 FAIL archives remain immutable,
live `evidence/gated/` is absent, and no QEMU/guest, cold, enforcement, or
release claim follows. The additive
`boot/task-guest-v1/` lightweight scheduler/IPC
overlay also adds no orchestration suite; its host-static runner stays
lightweight/outside heavy orchestration and only the existing `boot` preserve
path covers its files until an authorized fresh gated rerun is separately
published; its independent static/public-package recheck at
`verification/boot/task-guest-v1/` adds no suite and remains outside profiles.
The additive `boot/vm-guest-v1/` pure mapping-plan overlay adds no orchestration
suite; it is covered only via the existing `boot` preserve-path hash with no
added heavy run, and its independent warm gated rerun at
`verification/boot/vm-guest-v1/` adds no suite and remains outside profile
coverage; its dated stack-bound correction and portable regressions are
published, while integration, independent review, and publication metadata
stay open under `RC-BOOT-VM-01`.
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
  - The same generator exposes a read-only explicit Git-tree snapshot helper
    (`--validate-public-snapshot --git-tree <treeish> [--snapshot <path>]`)
    that hashes public preserve paths directly from Git objects with
    SHA-256/SHA-1 tree-ID validation, path containment, symlink/gitlink
    refusal, and regular-file mode metadata, without reading or copying the
    live worktree. Snapshot validation reports `live_worktree_checked=false`
    and never replaces live `profile_matrices`/`--check` drift checks; the
    recorded `public_checkout` profile carries optional regular-file
    `mode_inputs`/`combined_mode_sha256` metadata to detect executable-bit-only
    drift strictly. Full regression coverage is in
    `coordination/tests/test_profile_snapshot_review.py` plus the
    `PublicSnapshotGitTreeTests` cases in `test_orchestration.py`.
  The generator records exact per-input and combined hashes for all configured
  preserve paths, published Git head/subject, immutable snapshot tree identity,
  and current config/orchestrator hashes. The latest refresh was generated from
  a clean isolated public snapshot at published head `2a77870` (`Separate
  current gate pin from archived map-guest evidence`) with pinned hydration
  debs only, including `components/pipe`, `PROJECT.md`, and
  `components/ipc/ipc.blood` via the `pipe-model` closure, tracked
  decoder/vm/task/serial/journal lanes, the published map-guest-v1 overlay with
  archived gated own-check evidence and dated current-vs-archived gate-pin
  separation, the contract-provider-candidate package, the bounded-storage
  package under `verification/sessions/`, and the published
  `verification/scheduler/clock-samples/` package under the existing
  `verification/scheduler` preserve path (no preserve-path widening), excluding
  unrelated untracked overlays, generated `__pycache__/`, and runner logs; the
  tracked published head/identity metadata is recorded in
  `input-profiles.json`. The refresh updates the existing `boot` and
  `boot/map-guest-v1` content hashes, published head/subject, and combined
  input hashes; all mode hashes, `orchestrator_sha256`,
  `verification/scheduler`/clock-samples, and other per-path inputs remain
  unchanged. The map-guest gate-pin separation keeps the current
  `coordination/scripts/heavy_job.py` pin
  `239ddf593ab035801ef5a55b38eaa0dc67d8bd9315127b19cadaee1565f78ecc`
  distinct from the archived tested hash
  `12e3e17f7ede0911fa9383b73b9646cc19874f1a7bf116f1f19fc42e0cc97f9a`
  preserved byte-for-byte in `evidence/runtime/input-sha256.txt`/results, with
  no QEMU/runtime rerun claimed. Later published verification/boot/stack-analysis/ adds no orchestration suite
  and is outside all preserve paths, so it is absent from both profiles and
  requires no profile refresh. Published components/fdtable/
  is likewise outside all preserve paths, adds no suite, and is absent from
  both profiles with no profile refresh required. Staged/committed
  clean-export parity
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
  `toolchain/contract-provider-candidate/` static package is likewise covered
  only via the existing `toolchain` preserve-path hash with no added suite or
  heavy run; its standalone static verification package
  `verification/toolchain/contract-provider-candidate/` adds no suite and
  remains outside preserve profiles (static Python/unittest only; no
  activation, build, QEMU, runtime, or release claim); the additive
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

## Journal/recovery guest opt-in suite and safe profile refresh

`journal-guest-v1` is an explicit opt-in (`default_enabled: false`) isolated
orchestration suite for the blocked RAM experiment at
`boot/journal-guest-v1/` over the frozen boot v3 candidate, real
`components/journal` and `components/recovery` sources, and pinned
emitter/toolchain inputs. Its exact `copies`/`preserve_paths` list includes
`PROJECT.md` plus only those inputs (never broad `boot`), so isolated root
discovery cannot climb into the live checkout and unrelated published or
concurrent overlays such as `boot/serial-guest-v1/`, `boot/vm-guest-v1/`,
`boot/map-guest-v1/`, or `verification/serial` trees are not copied or hashed
by the suite. Work scratch is
`{workspace_root}/.bloodos/work/journal-guest-work` inside the isolated copy,
and the runner accepts the parent checkout `.bloodos` warm toolchain read-only
while confining work/scratch to the isolated root. Before staging it verifies
pinned provision inputs and an existing verified warm freestanding cache
(stamp plus pinned compiler/std-store hashes) read-only, fails closed (exit 2)
without staging/logs or parent-toolchain writes when absent/invalid, isolates
provisioning behind a runner-scratch symlink view of the verified cache, and
sanitizes `<toolchain>`/`<parent-checkout>` paths including provision stderr.
It is a heavy-gated path only, and the first step refuses a nested heavy gate
(exit 77) before preflight/run:

```sh
python3 -B coordination/scripts/orchestrate.py run --suite journal-guest-v1
# equivalent direct gated path (not run in the lightweight pass):
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- ./boot/journal-guest-v1/staging/run.sh
```

Lightweight evidence in `boot/journal-guest-v1/evidence/self-check.txt` and
`evidence/bounds.json` is static/oracle/staging/layout evidence only:
`guest_runtime_verified` is false. Guest runtime is pending and blocked before
emit/W^X/QEMU by the pinned standalone freestanding x64 toolchain missing
provider symbol `__blood_blame` for dev `Requires/Ensures` reached from
`components/recovery` `frame_checksum`; a sanitized failed-attempt record with
honest provenance (and explicit absent later-step logs) is published at
`boot/journal-guest-v1/evidence/failed-attempt.txt`. Exact post-attempt source
provenance (main sha256 `ff298415...`, byte-identical staging), the failed
final scratch build attempt status, and lane-local isolation negative tests
(workspace containment, missing `PROJECT.md`, stale hash, failed build status
propagation, warm-cache/missing-input fail-closed with no parent writes, parent
path/provision-stderr sanitization) are preserved. Guest build/emit, emitted
W^X, QEMU success/exit 181, runtime `check_evidence`, and compiled frame/stack
headroom remain deferred/pending; no QEMU success or recovery claim is made.
Storage is volatile guest RAM only (two bounded 104-byte slots in the v3
non-stack scratch window); there is no block device, filesystem, fsync
ordering, reset persistence, disk durability, data-recovery, booted-OS,
hardware, security, performance, or release claim. The opt-in suite is not run
in this pass and this profile/registration does not promote it. Source hash
identity is fail-closed: `tools/run_gated.sh`, regenerated `staging/run.sh`,
and `staging/MANIFEST.sha256` must match via `tools/stage.py`, recorded profile
hashes must match the hydrated/public fresh matrices, and the original strict
hydration detector assertion is retained.

Safe profile refresh (after this publication, after decoder publication, and
after any later serial/VM integration):

1. Do not run `generate_profiles.py` on a dirty checkout that contains
   concurrent untracked overlays. Materialize a clean isolated tree from
   tracked files (`git ls-files`/`git archive` at the published commit, or
   read-only `GIT_DIR`/`GIT_WORK_TREE`) plus only intentionally unpublished
   overlay directories (`boot/journal-guest-v1`, `boot/map-guest-v1`,
   `verification/sessions/bounded-storage`, or
   `toolchain/contract-provider-candidate` before their own publication;
   tracked published decoder/vm/task/serial/journal lanes are already included
   by the published commit). Hardlink or copy only the pinned hydrated compatibility
   and service-provider `.deb` payloads into the same isolated paths; they
   remain Git-ignored so the public candidate excludes them. Exclude
   `.bloodos`, `.git`, concurrent untracked trees, generated
   `__pycache__/`, and runner-owned scratch/logs such as
   `boot/journal-guest-v1/evidence/logs/`. Tracked
   `verification/boot/stack-analysis/` is outside preserve paths and is not an
   orchestration input; do not add broad `verification/boot` copying to cover
   it. Tracked `components/fdtable/` is likewise outside preserve paths and is
   not an orchestration input; do not add broad `components` copying to cover
   it.
2. Generate `coordination/evidence/orchestration/input-profiles.json` from
   that isolated hydrated root using the published generator (`--root
   <isolated>` and read-only Git metadata pointing at the checkout's `.git`
   with `GIT_WORK_TREE=<isolated>` and `GIT_OPTIONAL_LOCKS=0`). Never
   hand-edit profile hashes. Verify `hydrated_inputs_present=true` with the
   real hydrated `compatibility/primary/debs` hash and `hydrated_inputs`
   per-path/combined hashes equal fresh `profile_matrices` live results,
   while `public_checkout` equals fresh deb-free public results; keep the
   original strict `test_orchestration.py` hydration detector assertion
   unchanged. `generate_profiles.py --check`, explicit Git-tree snapshot
   validation of the recorded `public_checkout` matrix against the published
   head (`--validate-public-snapshot --git-tree <published_head>`), and
   coordination tests run on that hydrated isolated tree; the profile must not
   include concurrent untracked overlays or `.bloodos` state. Do not label an
   absent-deb profile as hydrated.
3. After serial publication of a new tracked lane such as
   `toolchain/guest-decoder-v1/` or `toolchain/contract-provider-candidate/`,
   the tracked tree under preserve path
   `toolchain` changes even before any overlay is applied, so regenerate
   `input-profiles.json` from a fresh clean tree containing the new published
   commit plus any intended public overlay, then rerun validator, profile
   check, and coordination tests. If the decoder overlay is later applied to
   tracked `toolchain/boot_emit/{main,x86,x86_decode_tests}.blood`, the journal
   lane's pinned emitter hash and copied emitter source set are stale: update
   `pins.json`/input keys/copy list through the owning generation and
   regeneration commands (`tools/stage.py`, `tools/check_bounds.py`,
   `tools/self_check.sh`) and recapture static evidence; never hand-edit pins,
   generated evidence, or runner/staging hashes.
4. If serial/VM overlays are integrated later, add each only as its own
   opt-in disabled suite with exact minimal copies/preserve paths and its own
   evidence/limits, regenerate profiles after the tracked tree is clean, and
   rerun validation/tests. Do not copy broad `boot` into a guest-only suite and
   do not let one guest profile substitute for another.
5. Run lightweight `python3 -B coordination/scripts/validate.py`,
   `python3 -B coordination/scripts/generate_profiles.py --check`, and
   `TMPDIR=$PWD/.bloodos/tmp python3 -B -m unittest discover -s coordination/tests -v`.
   Heavy gated suites remain deferred until explicitly authorized under
   `coordination/scripts/heavy_job.py`.

## Map-guest opt-in suite, archived gated own-check limits, and gate-pin separation

`map-guest-v1` is an explicit opt-in (`default_enabled: false`) isolated suite
for the additive early-map overlay at `boot/map-guest-v1/` over the frozen boot
v3/v2 inputs. Its exact `copies`/`preserve_paths` closure includes `PROJECT.md`
plus only that overlay, preserved v3/v2 pins/artifacts, `boot/test.sh`,
`boot/kernel` sources, `boot/hardening-fixtures`/`boot/hardening-specs`,
published QEMU/W^X helpers (including `qemu_status_regression.py`),
`components/memory/memory.blood`, pinned toolchain patch/provision/boot-emit
inputs, and `coordination/scripts/heavy_job.py`; broad `boot`/`toolchain` and
unrelated guest profiles (`boot/journal-guest-v1`, `boot/serial-guest-v1`,
`boot/vm-guest-v1`, `boot/task-guest-v1`, `verification/serial`,
`toolchain/guest-decoder-v1`, `toolchain/contract-provider-candidate`) are not
copied or hashed by it. The suite refuses a nested heavy gate before
preflight/run, then invokes the single heavy-gated runner
(`./boot/map-guest-v1/scripts/gated_acceptance.sh`) with
`BLOODOS_MAP_GUEST_WORK={workspace_root}/.bloodos/work/map-guest-work`. The
runner requires pinned provision inputs and an already-verified warm
freestanding cache read-only before scratch/log/work creation, fails closed
(exit 2) without parent-toolchain writes when absent/stale, confines the warm
cache view to runner scratch, sanitizes logs/provision stderr, and refuses
nested heavy markers (exit 77) before the warm probe. The suite was not run in
this lightweight pass.

**Archived gated evidence, gate-pin separation, and future runtime refresh.**
Published `boot/map-guest-v1/` evidence is archived sanitized own-check gated
warm QEMU 10.2.1/SeaBIOS/isa-debug-exit emulator output plus independent
static/runtime artifact review
(`status=lightweight-static-plus-gated-own-check-runtime-evidence`,
`runtime.state=gated-own-check-evidence-recorded`, one offline-only case,
`artifacts_published=false`, no `boot/out/map-guest-v1/` namespace or
`boot/expected-sha256sums.map-guest-v1` pin file). Following commit `83c2dc5`
hardening current `coordination/scripts/heavy_job.py` to
`239ddf593ab035801ef5a55b38eaa0dc67d8bd9315127b19cadaee1565f78ecc`,
published head `2a77870` records the dated 2026-12-27 gate-pin separation:
current checks pin the current gate hash, while archived
`evidence/runtime/input-sha256.txt`/`results.json` retain the historical tested
gate hash `12e3e17f7ede0911fa9383b73b9646cc19874f1a7bf116f1f19fc42e0cc97f9a`
byte-for-byte and all other archived tested inputs still match published bytes;
the pin-separation correction performed no QEMU or runtime rerun. A future
authorized gated rerun remains deferred to `coordination/scripts/heavy_job.py`
with independent review/publication decisions; do not claim hardware/booted-OS/
security/performance/release evidence or artifact publication from this
overlay. If the overlay changes, regenerate overlay manifests with
`boot/map-guest-v1/scripts/generate_manifests.py --write` and regenerate
`input-profiles.json` from a fresh isolated clean hydrated tree containing the
final published commit and intended overlay (pinned `.deb` payloads copied only
for the hydrated matrix; public candidate deb-free), using
`coordination/scripts/generate_profiles.py --root <isolated>` with read-only
`GIT_DIR`/`GIT_WORK_TREE` and `GIT_OPTIONAL_LOCKS=0`; never hand-edit hashes.
Verify `generate_profiles.py --check`, `--validate-public-snapshot --git-tree
<published_head>`, `validate.py`, and coordination tests on that isolated tree,
and keep public/hydrated profile parity and existing slot/guest profiles
unsubstituted.
