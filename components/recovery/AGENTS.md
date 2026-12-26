# components/recovery/ agent rules

- **Ownership:** this lane owns `components/recovery/` only (sources, tests, docs, harness,
  evidence). Do not edit `coordination/`, `architecture/`, `research/`, other `components/`
  lanes, or the shared `<checkout>/.bloodos/toolchains/bloodos-toolchain/` cache. Resolve
  the checkout root dynamically; `BLOODOS_WORKSPACE_ROOT` must be this checkout or an
  isolated checkout under `.bloodos/` (never private), and `BLOODOS_TOOLCHAIN`/work/cache
  overrides must resolve inside checkout `.bloodos/` without symlink, traversal, or
  external paths. Keep scratch under `.bloodos/tmp/` and per-job cache under
  `.bloodos/cache/`. Direct `blood` commands must source
  `.bloodos/toolchains/bloodos-toolchain/env.sh` or set `BLOODOS_TOOLCHAIN`,
  `BLOOD_CACHE_DIR`, and `TMPDIR` under `.bloodos/`. No system installs, commits, or
  delegation without explicit instruction.
- **Native Blood component:** `recovery.blood`, `recovery_tests.blood`, and `demo.blood` are
  pure Blood (`caps: []`) with no C/assembly/FFI/foreign wrappers and no `std.os.Libc` or
  OS-service dependency in the component. Build/test tooling uses the preserved pinned Blood
  v0.0.23 toolchain and its temporary host Clang/LLD extraction; keep that host-only boundary
  explicit in `README.md`.
- **Private scratch/cache:** run the compiler with a private `BLOOD_CACHE_DIR` and work dir
  under `<checkout>/.bloodos/tmp/bloodos-recovery-<pid>/` and `<checkout>/.bloodos/cache/`
  (created by `test.sh`, `chmod 700`). Never point `BLOOD_CACHE_DIR` at the shared
  `bloodos-toolchain/cache`. Clean private scratch after
  capturing lane evidence.
- **Model vs device honesty:** this component models bounded record bytes, deterministic
  prefix-overwrite/truncated torn writes, selection, and replay on the host/VM engine. It is
  **not** a block device, filesystem, journal, `fsync`/flush-ordering proof, atomic-sector
  guarantee, QEMU/guest boot result, or real power-cut/hardware result. Do not claim G4,
  Ubuntu equivalence, booted integration, crash-durable storage, or tamper-resistant records.
- **Format and verification discipline:** the fixed 104-byte version-1 frame and its golden
  vector are experimental (no frozen ABI). Any layout/version change must update the layout
  constants/docs, golden vector, and all negative controls together. Never loosen rejection of
  truncated/oversized/trailing bytes, reserved fields/bits, unknown version/status, bad
  checksum, unverified ready/committed records, zero identities, out-of-range schema pairing,
  equal-sequence ambiguity, explicit recovery, or corrupt slots. `recover` and `check_replay`
  must share the one store classification and effective recovery decision: equal-sequence
  duplicate/divergent stores block with `CorruptStore`, active explicit recovery (sole/newest
  `Recovery` marker) blocks fresh and older replay with typed `ExplicitRecovery`, while
  superseded older markers, valid empty/empty first-install stores, malformed companion
  blocking, and in-progress continuation keep their documented semantics. Quick check:
  `recover` and replay gating must never make independent status/sequence decisions. Preserve
  typed `RecordError`/`ReplayConflict`/`SlotHealth` failures. Every selection and
  blocked-transition rule needs a serialized-byte test; keep the torn-write matrix for both
  slot directions, the full status-pair/sequence ordering matrix, and unchanged independent
  probe coverage.
- **Verification order (§0 rule 6):** cheapest first — after sourcing
  `.bloodos/toolchains/bloodos-toolchain/env.sh` (or setting `BLOODOS_TOOLCHAIN`,
  `BLOOD_CACHE_DIR`, and `TMPDIR` under `.bloodos/`), run `blood check .`, then
  `blood test --engine vm .`, then build/run the demo, then inspect evidence/logs. Stop at the
  first failure and fix the exact cause without widening skips. Run the repository checks if a
  change touches central coordination (this lane does not).
- **Evidence and docs:** record exact evidence paths under `evidence/` and keep `README.md`
  ownership, build commands, model/device boundary, and remaining integration gaps current.
  Cite architecture/research by path/heading instead of duplicating live metrics. Do not leave
  `__pycache__` or scratch artifacts in the lane.
