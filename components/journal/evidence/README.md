# components/journal/ evidence

`test-run.log` is captured from the owning command:

```sh
python3 -B coordination/scripts/heavy_job.py run -- ./components/journal/test.sh \
  > components/journal/evidence/test-run.log 2>&1
```

The harness uses the preserved pinned Blood v0.0.23 compiler and a private
`BLOOD_CACHE_DIR` under checkout `.bloodos/cache`; it stages unchanged
`components/journal` and `components/recovery` package sources into an isolated
private workspace under `.bloodos/tmp` (with an empty scratch `.git` boundary
marker) so the journal manifest's local recovery dependency resolves without
copying/duplicating recovery code. It removes the private workspace/cache on
exit and never uses the shared toolchain cache as a cache target or edits the
recovery lane/verification artifacts.

The log records the pinned compiler version; hashes of `journal.blood`,
`journal_tests.blood`, `demo.blood`, `package.blood` and the staged actual
`recovery.blood`, recovery demo, and recovery package manifest; `blood check`
(`ok: check`), `blood lint` (`ok: 0 lint findings`), `blood test --engine vm`
(`12/12` passed), and demo build/run (`demo_exit=0`).

**Verified scope and non-claims:** deterministic host Blood VM/native byte-model
results over actual serialized `recovery` records. Tests cover bounded
lifecycle/sequence transitions, illegal/unverified/finalized transition refusal,
superseded-transaction refusal where generic recovery replay still returns
`Fresh`, concurrent append/continuation/rollback writer conflicts, explicit
rollback to verified older terminal/repair active markers, rollback
conflict/target refusal, failed-transaction ownership, sequence gaps/overflow,
corrupt/ambiguous/damaged refusal, deterministic torn-write byte-boundary crash
matrices (`0..=104`), and deterministic repeatability. They do **not** establish
durable storage, filesystem/journal files, `fsync`/write ordering, atomic
sectors, real lock/multi-process concurrency, guest/QEMU boot, hardware power
cuts, cryptographic tamper evidence, user-data-preserving checkpoint restore,
schema migration, full I3 operations, or G4/G3/G6 passage. See
[`../README.md`](../README.md), [`../AGENTS.md`](../AGENTS.md), and
[`../../../architecture/GATES.md`](../../../architecture/GATES.md).
