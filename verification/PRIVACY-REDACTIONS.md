# Public privacy redactions

Date: 2026-12-26. Scope: remove unnecessary raw transient terminal-session
cgroup scope identifiers from the public current tree without rewriting Git
history or historical evidence facts. No live boot verification files were
modified.

## Redacted files

Three tracked files contained a transient `ptyxis-spawn-<session>.scope`
identifier (two distinct identifiers total). Each raw session-scoped segment
was replaced with the literal `ptyxis-spawn-REDACTED.scope`; line layout and
surrounding strace/preflight evidence were otherwise unchanged.

| File | Occurrences / lines | Old bytes | New bytes | Old SHA-256 | New SHA-256 |
|---|---:|---:|---:|---|---|
| `verification/introspection/evidence-r2/preflight.txt` | 1 / 1 | 675 | 647 | `5a0ba7942aa0907436f5077fcf77342e8a4e1d0867ce811c96b3a7e047d2d8f4` | `3c74bf091511127cc5fe4b32d896ca65c95e7bd4c7f82dc444b4f351879da6cb` |
| `verification/boot/evidence/strace-payload.log` | 16 / 16 | 55236 | 54788 | `b62de299df24daba09c12e700c518c8a51188153d123546f00104ae871d51f03` | `d08c7d7f134de3838e771ad3b3ca51e5f6dde5c7cc6fd29504c9ed8fc9ede0e6` |
| `verification/boot/evidence/strace-boot-emit-build.log` | 26 / 26 | 384403 | 383675 | `be22ae37f9dfec6150831c4e70aaccd5d72d87447fa1cf080c9d02034f5638f0` | `d476df6f74eb4b90598d0745a90de057e5887ef68b18bbd65af5f6825f0dcd44` |

The two boot strace logs shared one identifier; the introspection preflight
log contained a different identifier.

## Hash-reference coordination without rewriting history

Historical snapshot manifests remain byte-for-byte unchanged because they
record the repository state at their original timestamps:

- `verification/orchestration/evidence/isolation/repo-before.sha256`,
  `repo-before.meta`, `repo-after.sha256`, `repo-after.meta`
- `verification/orchestration/recheck-evidence/snapshot-files.sha256`,
  `snapshot-files-after.sha256`, `snapshot-meta.txt`

Those historical manifests record the pre-redaction SHA-256 values (and
sizes) for the two boot strace logs above. A direct `sha256sum -c` against
current redacted files will therefore report mismatches for those historical
snapshot entries; the redacted hashes are recorded in the table above. No
current profile pin or active validation manifest includes these three files:
`verification/introspection/evidence-r2/inputs.sha256` and
`run-inputs.sha256` cover component/test/probe inputs, not `preflight.txt`.

No repository history was rewritten. Prior commits still contain the original
bytes; the current public tree retains no raw session-scoped identifier in
these files. No unredacted copies were added to the repository.

## Heavy boot v2 verification/rerun evidence redactions

Date: 2026-12-26. The new heavy verification (`V2-HEAVY-VERIFY.md`,
`v2-heavy-evidence/`) and clean-wrapper rerun (`V2-HEAVY-RERUN.md`,
`v2-heavy-rerun-evidence/`) were audited before first staging. No raw
transient terminal-session UUID (`ptyxis-spawn-...scope`) was present in these
80 files. Redacted host/session metadata in 23 files:

- host username/home paths (`/home/<original-user>` -> `/home/<user>` and
  remaining owner/group occurrences -> `<user>`), including `kept-work-list.txt`
  owner columns;
- fixed user-ID scope fragments (`user-<uid>.slice`,
  `user@<uid>.service`, `bloodos-heavy-<uid>.scope`) - actual UID replaced with
  generic `<uid>`;
- the full host `PATH=...` dump in both `job.log` files ->
  `PATH=<redacted-host-path>`, removing host toolchain/local path inventory;
- termination process identifiers (`pid <n>` -> `pid <pid>`).

Historical narrative is preserved: the earlier wrapper-exit-1 harness-issue
context in `V2-HEAVY-VERIFY.md` and the clean wrapper-exit-0 corrected rerun in
`V2-HEAVY-RERUN.md` are unchanged in meaning; only identifiers were replaced
with generic placeholders. Original unredacted files were preserved privately
outside the repository under
`~/.cache/tmp/opencode/bloodos-heavy-redaction-originals-20261226/` (directory
mode `0700`, files mode `0600`), not added to Git.

Residuals: generic placeholders `<user>`, `<uid>`, `<pid>`, and
`<redacted-host-path>` remain; fixed gate scope semantics and local scratch
run-directory timestamps/names remain as evidence. No hostname, boot ID,
machine ID, IP address, or secret/token was present or retained. No existing
public profile pin or hash manifest references these newly added files.

| File | Old bytes | New bytes | Old SHA-256 | New SHA-256 |
|---|---:|---:|---|---|
| `verification/boot/v2-heavy-evidence/artifact-compare.log` | 715 | 715 | `7b043dbb2450c0df6388b618709b854981c13652f2e42f065ed8dc55dcb72d90` | `4cf881eede63e5c90e5c9bde3fd9d86674012d976ec11c842295f9b2953943bb` |
| `verification/boot/v2-heavy-evidence/boot-test.log` | 3165 | 3165 | `588a9660640afc4b6202b2260afbfc1ebead9a7cce787834901695a284034bd6` | `cd59cdb244bf458a63c667aee94b1604d3d1619ba2a8f5e61d626939326a4fbf` |
| `verification/boot/v2-heavy-evidence/job.log` | 13902 | 13574 | `af5bc3251a46f511dd012ccbe2005c0714e9f751571f082307be240efd1ac6ea` | `c66770a30b9da27c35d3883355b0ad9df9b000c5f1b4ccd04c3a147d8f212843` |
| `verification/boot/v2-heavy-evidence/job.sh` | 8562 | 8562 | `e29c6c8a66f62180a553f6c87c8a35ca25754fc1bb4b80a1ca76d22f8373e04e` | `286afc5d7b2c772dc548563b02247f94374385d6f8a6915f77f7d19f40ac067c` |
| `verification/boot/v2-heavy-evidence/kept-work-list.txt` | 2683 | 2683 | `c283d0c996c926c9701f789b265e7481b96431d0092c301b93d1523ed9221d3b` | `d56541206abdbc42fbfdf787575cdc45d337d2bc4742c3577e82517e65cbad6a` |
| `verification/boot/v2-heavy-evidence/kept-work.txt` | 72 | 72 | `d1b192b2ebf5a31961d2d59c6ab3626ede6f16092308cffa34dfdcfe280e0f0f` | `f7a546937392d90b4df07de73cec7ef3b03ef9e9d9887aa18be8b02fd4d4487a` |
| `verification/boot/v2-heavy-evidence/qemu-hang.err` | 71 | 70 | `56e0405acd9543942683f056776d73104add7d4267e6a5e0fff22f6f4cb181b5` | `69b586d37852d9022eaa8e4460e981c60a3decfb527cfcf8735e13fedb5e831f` |
| `verification/boot/v2-heavy-evidence/warm-after.log` | 1496 | 1496 | `46f8f235b2fed9e8704872ff53c0761a9c4788571fa57eafd093094be075f31a` | `9c6056fa9a79fa67fc8df3b107285b431699a2c813582ee91a5240ccf34d8977` |
| `verification/boot/v2-heavy-evidence/warm-before.log` | 1281 | 1281 | `b6541dc129300088b67e4b29cca44beca3505e141098c4a55896b724ef602953` | `5c06468b276d83c255e6f9edbe1cb5fc72329b74359dc5f80f0f8156c3a80959` |
| `verification/boot/v2-heavy-evidence/warm-drift.diff` | 1041 | 1041 | `55dda18461dbc682b160bd683a2de2a21b6256fdff4190743ceb0302ad50516a` | `55607f904bb7e59505ae4205b74c5fd2610d885b6dd76c8971b75e2cda7acd8a` |
| `verification/boot/v2-heavy-evidence/warm-toolchain-check.log` | 1653 | 1653 | `1d1bc8f864efd0f4c109e1905a2f4210e9f592a2031bce357f48abf8e804edba` | `8ead88a9a5c4a5b83d482fc505c11907a1bf5b0e4b73c1d85e55c54b5c2322d9` |
| `verification/boot/v2-heavy-rerun-evidence/artifact-compare.log` | 715 | 715 | `e75230f0ff1deef10e3cc1840dfa3ad7681f689961904849f4d520e802049f6e` | `05e681af62af00191a38a34965505dcea9b20d964bcb1f6ca2a6243e44fcc7cb` |
| `verification/boot/v2-heavy-rerun-evidence/boot-test.log` | 3165 | 3165 | `1e039e00e81f94d04856e4af4f138610ff711d978cb8ec7b274eca60bdffa8a3` | `1af60587545212a93c821dfe2686343bc8ae5706af963b0e47487859156657c1` |
| `verification/boot/v2-heavy-rerun-evidence/job.log` | 14451 | 14123 | `192db48dec2cefa3395ffde42178c0d64f519b9e46703a7c16710f91aa21b8c4` | `f2e1ca4d9cb3027a8e9f73ce70f6aacb2e0ea130126dcbd0e56c834714eda906` |
| `verification/boot/v2-heavy-rerun-evidence/job.sh` | 10707 | 10707 | `1759f20fd9b6ef4126de46c5080ce65d0fdbca1001795b29a5d920edde827ae3` | `c0a129e916ffcca11539549a7f0fdb07c502b75fc2a7b97fbf9c917fc90e19e7` |
| `verification/boot/v2-heavy-rerun-evidence/kept-work-list.txt` | 2683 | 2683 | `067712985c79757e42274df2b2b8667ee4669949fc80fc92f83d5ea25ee3ec33` | `6391e461daeb12f913800c476f2449e7138de6a2f5dd484199dea9a999ced502` |
| `verification/boot/v2-heavy-rerun-evidence/kept-work.txt` | 72 | 72 | `451bff73eb125053ebb2fe65266ee87dea0ae61a02008d4b8b09bb3cdd69667e` | `6c4839cb4e21b7edb11a2fbbbf75dfcced4038dd5f69e5f0de9be327609516e7` |
| `verification/boot/v2-heavy-rerun-evidence/qemu-hang.err` | 71 | 70 | `3ee140ba0c1164bccd874927d3b9e6cd16995ab36a624714e32b88c326e9faeb` | `69b586d37852d9022eaa8e4460e981c60a3decfb527cfcf8735e13fedb5e831f` |
| `verification/boot/v2-heavy-rerun-evidence/warm-after.log` | 1306 | 1306 | `aed910c4fe979f6ce447e35aceaad44fdf32337d3b0f5a06991e780b1d3f6e9e` | `13531b1aa9c50ce14972e0064e3c3ec93924a29dfeb9c0a5ad78a763e1f56297` |
| `verification/boot/v2-heavy-rerun-evidence/warm-before.log` | 1306 | 1306 | `aed910c4fe979f6ce447e35aceaad44fdf32337d3b0f5a06991e780b1d3f6e9e` | `13531b1aa9c50ce14972e0064e3c3ec93924a29dfeb9c0a5ad78a763e1f56297` |
| `verification/boot/v2-heavy-rerun-evidence/warm-toolchain-check.log` | 1513 | 1513 | `233a11b72aa094a3e475012a254b945a9d4111f8ca8ad923e51d1324b4464ecc` | `0533001aaac229f11a57a3d5f873e97d89a1ed3593f98cee623edd6f776967b5` |
| `verification/boot/V2-HEAVY-VERIFY.md` | 11479 | 11480 | `0737c10fc1725e3fc41b2cb584253e3845d2875ddc76483d40be6a5d2a36aece` | `188fe1727e2159c815ab6055897fab0858977b7d1b71b047569b9504a4421eda` |
| `verification/boot/V2-HEAVY-RERUN.md` | 9336 | 9337 | `28377ea289847576361abdd6d7a9099f7f1137c8bba64436584869fff0d532bd` | `a569940cb20a165ca7f61967590a9eb9a5ede718ea12b57ba976ecc203c2c399` |

## Tracked `verification/` evidence host-path cleanup (uncommitted, 2026-12-26)

Scope: tracked `verification/` recorded logs/evidence text only. All in-progress
untracked `verification/boot/COLD-PROVISION-HARNESS.md`,
`cold-provision-evidence/`, `cold-provision-harness.sh`, and
`cold-provision-logcap.py` files were left untouched. Other lanes were not
edited.

- **Modified:** 200 tracked verification files; 3,829 placeholder replacements:
  - 3,554 `/home/<actual>` home paths -> `/home/<user>`
  - 142 `user-<numeric>.slice` + 108 `user@<numeric>.service` fragments ->
    `<uid>`
  - 8 `/run/user/<numeric>` runtime paths -> `/run/user/<uid>`
  - 13 `bloodos-heavy-<numeric>.scope` scope UIDs -> `<uid>`
  - 4 `uid <numeric>` recorded error-message UIDs -> `uid <uid>`
- **Protected / excluded from redaction:**
  - Program behavior (1 file, unchanged):
    `verification/orchestration/reproduce_heavy_job_recheck.py`.
  - Historical hash-claim manifests/logs (13 files, unchanged):
    `verification/boot/evidence/artifact-hashes.log`,
    `verification/elf/evidence/{inputs,placement-inputs,recheck-inputs}-sha256.log`,
    `verification/introspection/evidence/inputs-sha256.log`,
    `verification/memory/{evidence,recheck/evidence,recheck/evidence-v2}/inputs-sha256.log`,
    `verification/orchestration/evidence/isolation/shared-toolchain-key-{before,after}.sha256`,
    `verification/orchestration/recheck-evidence/snapshot-target-sha256.txt`,
    `verification/sessions/{evidence,evidence-recheck}/inputs-sha256.log`.
  - Example-only files/lines: `verification/memory/RECHECK.md`,
    `verification/memory/RECHECK-UPDATE.md`,
    `verification/orchestration/HEAVY-JOB-REVIEW.md` (unchanged), plus the
    reproduction-command example line retained in
    `verification/memory/REPORT.md`.
- **Originals preserved privately:** 200 files under
  `~/.cache/tmp/opencode/bloodos-verification-privacy-originals-20261226/`
  (`0700` directory, `0600` files), outside the repository.
- **Full machine-readable transformation map (old/new SHA-256, bytes, counts)
  and reference mapping:**
  [`VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json`](VERIFICATION-PRIVACY-REDACTION-MANIFEST-20261226.json).
- **Affected active integrity references for reconciliation** (intentionally
  left unchanged; historical hash claims not rewritten): 29 tracked files
  reference pre-redaction hashes of modified evidence, including active
  consumers `architecture/check_references.py` (hardcoded recovery-log pins),
  `verification/introspection/test_recheck.sh` and `test_r2.sh`
  (`historical-preserved.sha256` checks), `verification/compatibility/run.sh`
  and `run-service-providers.sh` (`historical-hashes.sha256` /
  `prior-verification-hashes.sha256` checks), `verification/elf/run_placement.sh`
  / `run_recheck.sh`, and `verification/memory/recheck/exercise_isolated.sh`.
  Full reference file list with reference counts is in the manifest JSON
  (`affected_active_integrity_references.references`). Reconciliation/refresh
  is deferred until owner approval and coordination profile refresh; no commit
  or history rewrite was performed.

### Active consumer repair and pinned transition manifests (uncommitted, 2026-12-26)

Active `verification/` consumers now validate historical hash claims against
strict, path-keyed old-to-new transition manifests pinned by exact SHA-256.
Historical hash-claim manifests remain byte-for-byte unchanged; unapproved
file changes, changed manifest claims, duplicate entries, unsafe paths, and
tampered transition manifests fail closed.

- **Compatibility lane:**
  - Checker: `verification/compatibility/privacy_redaction_check.py`
  - Public transition manifest:
    `verification/compatibility/privacy-redaction-transitions.json`
    (mapping id `verification-compatibility-redaction-transitions-20261226`,
    SHA-256 `d54bcf1361d2c23ddd9d70b84f9098b05b4fd7e03e8138f0ac1af3113ac8138d`,
    6 exact transitions: 4 redacted logs plus the 2 previously pinned consumer
    scripts `run.sh` and `tests/test_recheck.py`)
  - Updated consumers: `verification/compatibility/run.sh`,
    `verification/compatibility/run-service-providers.sh`,
    `verification/compatibility/tests/test_recheck.py`,
    `verification/compatibility/tests/test_service_providers_recheck.py`
- **Introspection lane:**
  - Checker: `verification/introspection/privacy_redaction_check.py`
  - Public transition manifest:
    `verification/introspection/privacy-redaction-transitions.json`
    (mapping id `verification-introspection-redaction-transitions-20261226`,
    SHA-256 `9014af678ac21416e9b38c9dfd8ca1033b72feef6a906a1c94d7986d682ffebc`,
    33 exact transitions: 31 redacted evidence logs plus the 2 consumer scripts
    `test_recheck.sh` and `test_r2.sh`)
  - Updated consumers: `verification/introspection/test_recheck.sh`,
    `verification/introspection/test_r2.sh`
- **Tests:** `verification/tests/test_privacy_redaction_consumers.py`
  (real manifests, tamper rejection, transition schema/path sanitization, and
  isolated lane-copy checks).
- **Isolated-copy dependencies checked:**
  - `verification-compatibility` already copies `verification/compatibility`;
    both new compatibility files are inside that copy root, so no new copy
    path or tool prerequisite is needed.
  - `introspection-model` copies only `verification/introspection/probes` and
    does not run `test_recheck.sh` or `test_r2.sh`. If those scripts are added
    to an isolated-copy suite, the new dependencies to copy are
    `verification/introspection/privacy_redaction_check.py` and
    `verification/introspection/privacy-redaction-transitions.json` (in
    addition to the existing script/evidence/tests/probes/components paths;
    copying the whole `verification/introspection` lane covers them).
  - Memory, ELF, sessions, recovery, and orchestration active scripts were
    checked: none parse historical hash-manifest entries at runtime (they only
    hash current files or pass historical manifests as input files), so no
    consumer edits or new copy paths are needed there.
- **Coordination reconciliation path list (not edited outside owned lane):**
  - New pinned files: `verification/compatibility/privacy_redaction_check.py`,
    `verification/compatibility/privacy-redaction-transitions.json`,
    `verification/introspection/privacy_redaction_check.py`,
    `verification/introspection/privacy-redaction-transitions.json`,
    `verification/tests/test_privacy_redaction_consumers.py`.
  - Changed consumer scripts: `verification/compatibility/run.sh`,
    `verification/compatibility/run-service-providers.sh`,
    `verification/compatibility/tests/test_recheck.py`,
    `verification/compatibility/tests/test_service_providers_recheck.py`,
    `verification/introspection/test_recheck.sh`,
    `verification/introspection/test_r2.sh`.
  - Unchanged historical claims that now contain old hashes of changed
    consumer scripts (resolved by the lane transition manifests above, pending
    coordination/architecture reconciliation):
    `verification/compatibility/service-providers-evidence/prior-verification-hashes.sha256`,
    `verification/introspection/evidence-r2/historical-preserved.sha256`,
    `verification/introspection/evidence-r2/run-inputs.sha256`.
  - Existing coordination/architecture consumers outside this lane
    (for example `architecture/check_references.py`) must refresh their
    allowed-transition/profile pins for these paths before staging.

### Final publication audit and remaining historical caveats (2026-12-26)

The audited publication snapshot keeps the historical hash claims intact and
excludes all untracked `verification/boot/COLD-PROVISION-*` and
`verification/boot/cold-provision-*` work. The compatibility and introspection
consumer repairs, pinned transition manifests, final sanitized verification
trees, frozen evaluation results, architecture pins, and coordination
public/hydrated profiles are published together.

- **Verified absent from the staged publication tree:** actual hostname, boot
  ID (dashed and canonical forms), machine ID, raw transient session-scope
  UUIDs, and newly introduced home paths or username tokens.
- **Remaining historical/example caveats (preserved intentionally):**
  - The 13 protected historical hash-claim manifests/logs listed above retain
    their original path text, including historical home/username paths, so their
    historical hash claims remain byte-for-byte truthful.
  - `verification/memory/REPORT.md` retains one reproduction-command example
    line containing the historical home path.
  - `verification/boot/evidence/strace-boot-emit-build.log` retains two
    pre-existing bare username tokens in original strace argument lines, while
    all recorded home paths and raw session-scope identifiers in that log were
    replaced with placeholders.
- These residuals are confined to protected historical hash claims or explicit
  example/strace lines and contain no actual hostname, boot ID, machine ID, or
  raw session-scope identifier.

### Architecture reconciliation after script path migration (append-only, 2026-12-26)

Architecture reconciled the updated lane-local transition manifests without rewriting historical claims:

- Updated public transition pins: `verification/compatibility/privacy-redaction-transitions.json` SHA-256 `e81d92681efa5a779a14d82553e2b2467b24e26d39c17a98c3e7edd78651c9cd` and `verification/introspection/privacy-redaction-transitions.json` SHA-256 `46562edcacaeec720ba2aee2900e9b1c6f95ac65be4b1d599a5f683797fc5815`.
- `architecture/check_references.py` now verifies exact old/new hash and byte-size transitions for all 35 overlapping redacted evidence paths plus 10 explicitly enumerated authorized paths: compatibility `run.sh`, `tests/test_recheck.py`, `scripts/verify.py`, `scripts/run-historical.sh`, `scripts/recheck.py`; introspection `test_recheck.sh`, `test_r2.sh`, `test.sh`, `components/introspection/README.md`, and `components/introspection/AGENTS.md`. No directory-prefix bypass is accepted, historical old-hash claims remain valid only on exact transitions, and tampered/missing/reverted/unenumerated paths fail.
- Architecture code/tests/docs were checked for external scratch roots; none were present. Lightweight tamper validation ran only under `.bloodos/tmp` inside the checkout and was cleaned afterward; public metadata-only and hydrated lightweight checks passed (42/42 and 43/43).

## Pre-publication sanitization of `verification/boot/vm-guest-v1/evidence/preflight-runs.log` (2026-12-27)

Before first publication of the new untracked `verification/boot/vm-guest-v1/`
lane, the two fresh preflight blocks in `evidence/preflight-runs.log` were
sanitized with the existing generic placeholders: `user-<numeric>.slice` ->
`user-<uid>.slice`, `user@<numeric>.service` -> `user@<uid>.service`, and the
raw transient `ptyxis-spawn-...scope` identifier ->
`ptyxis-spawn-REDACTED.scope`.
The command-generated `evidence/MANIFEST.sha256` entry for that file was
updated to the sanitized SHA-256. Historical rerun/QEMU logs and JSON were not
modified.

| File | Old bytes | New bytes | Old SHA-256 | New SHA-256 |
|---|---:|---:|---|---|
| `verification/boot/vm-guest-v1/evidence/preflight-runs.log` | 1604 | 1562 | `feccfe10a43aa485fa98d11ec25e1b875045430a164e6b618ab32adda8c30f18` | `415978e829a21132fe004fcd9900191ca0cc2bf32304f0735e540f47413f5c69` |

### Final guard-fix transition identity reconciliation (append-only, 2026-12-26)

Final guard fixes updated the pinned transition identities to `verification/compatibility/privacy-redaction-transitions.json` SHA-256 `74d922055470b8d8f55e79befb8874ea7cc57276715adf141cc38ddbbd630dc5` and `verification/introspection/privacy-redaction-transitions.json` SHA-256 `97433541422fd548c3c06a7d4a23d4c14cd3a7854caf0c0f1cc3d1c2751101b4`. Architecture updated the checker and documentation to those exact public hashes and re-verified exact old/new hashes and byte sizes for all 35 redacted evidence paths plus 10 explicitly enumerated authorized paths, including `components/introspection/{README.md,AGENTS.md}`, with no directory-prefix bypass and historical old-hash claims preserved. Checkout-local tamper rejection passed under `.bloodos/tmp`; lightweight public/hydrated checks passed (42/42 and 43/43).
