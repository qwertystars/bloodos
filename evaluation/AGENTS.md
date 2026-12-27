# evaluation/ lane guide

Start with `evaluation/README.md`; ownership is `evaluation/` only. Work is serial,
DeepSeek-only, no delegation, no commits/Git writes, no host/system changes, and no
new external scratch roots.

## Python retirement and active commands

- Policy: **Python files must be in Blood or no file**. `evaluation/` has no active
  tracked or working-tree Python files. Every removed tracked `.py` file is preserved
  outside Git under `.bloodos/work/python-retired/evaluation/` (with
  `RETIRED.sha256`). Do not add new Python files or restore the retired package into
  the lane.
- `evaluation/verify.sh` is the active shell-only check for policy compliance (no
  active `.py`/`.pyc` or `__pycache__`) and frozen `evaluation/results/` manifest
  integrity. It is read-only and uses no Python.
- Executable evaluation operations (probe, plan, run, compare, qemu-boot, validate,
  blood-smoke, human-packet/ingest, publicize) are blocked pending a Blood
  implementation or explicitly approved non-Python replacement. Docs retain preserved
  contracts and historical evidence labels, not active Python commands.
- Historical `evaluation/results/` (including its README and publication-sanitization
  records) and dated `RECONCILIATION-20261226.md` remain frozen/unchanged even where
  they mention retired Python modules.

## Workspace and sandbox

- All evaluation scratch/cache/work/toolchains live repo-locally under ignored
  `.bloodos/{tmp,cache,work,toolchains/bloodos-toolchain}` (`work/evaluation`,
  `tmp/evaluation`, `cache/evaluation`). Never use `$HOME`, host `/tmp`, or
  `.bloodos/private` for evaluation writes.
- `BLOODOS_WORKSPACE_ROOT` must be the checkout root or an isolated copied checkout
  under its `.bloodos` tree (never `.bloodos` itself, outside/unrelated, or `private`).
  `BLOODOS_TOOLCHAIN` must resolve to `toolchains/bloodos-toolchain` inside the resolved
  checkout anchor's `.bloodos` tree (parent checkout toolchain is valid for an isolated
  copy; reject outside/private/symlink paths). Propagate validated values; copied
  `boot/test.sh` gets its isolated copied checkout root and boot work under
  `<copied-root>/.bloodos/tmp/`, never `.bloodos` as root.
- Bubblewrap workdirs must be repo-backed under `.bloodos/work/evaluation`; mounts
  bind only the disposable workdir and approved read-only evaluation/harness stages.
  `.bloodos/private` is never bound or exposed; guest `/tmp` is ephemeral tmpfs only.

## Evidence and heavy gate

- Preserve `evaluation/results/` historical evidence, frozen manifests, and legacy
  artifacts unchanged. New evidence is additive/dated. Public evidence must be
  sanitized with no hostnames, usernames/home paths, raw scope/cgroup IDs, UIDs, boot
  IDs, or private paths; update derived hash links consistently and document
  transformations/hash changes without raw identifiers. The historical Python
  sanitizer (`bloodos_eval/publicize.py`) is retired (preserved only outside Git);
  future sanitization must come from the migrated Blood sanitizer or an explicitly
  approved non-Python procedure, and new evidence generation is blocked until that
  migration exists.
- Heavy builds/tests run only through `coordination/scripts/heavy_job.py run` after
  preflight in the verified transient scope; never nest scopes or wrap the agent
  session. v2 current-source evaluation requires an already-verified scope. Use
  warm provisioned toolchains only; no cold provisioning inside evaluation.
- While a cold build is active, run only lightweight serial static/hash checks.

## Source pin refresh dependencies

Explicit refresh set when boot/toolchain/workspace sources change: v2 artifact pins
(`V2_BOOT_IMAGE_SHA256`, `V2_KERNEL_PAYLOAD_SHA256`), `V2_EXPECTED_SHA256SUMS_SHA256`,
`V2_BOOT_TEST_SH_SHA256`, `V2_MEMORY_SOURCE_SHA256`, `V2_PATCH_SHA256`,
`V2_SOURCE_TARBALL_SHA256`, `V2_SEED_ARCHIVE_SHA256`, `V2_SEED_COMPILER_SHA256`,
`V2_COMPILER_SHA256`, `V2_STD_STORE_SHA256`, `V2_PROVISIONED_KEY`,
`V2_PROVISION_SCRIPT_EVIDENCE_SHA256`, and the legacy-v1 manifest pins (only for a
new dated migration, never by rewriting frozen results), plus `V2_ARCHIVE_MANIFEST_SHA256`
and the v3 tracked-source closure/artifact/control pins in `V3_HANDOFF.md`. Workspace
path/env migration itself changes no artifact hashes; update `V2_HANDOFF.md` /
`V3_HANDOFF.md` copy/env lists. Frozen `evaluation/results/` stays immutable.
