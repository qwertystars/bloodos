# verification/journal/ — independent conformance over actual recovery slots

**Status:** independent conformance tests executed under the authorized serialized
heavy-job campaign; **5/5 VM tests passed** and sanitized evidence is recorded in
[`evidence/test-run.log`](evidence/test-run.log). The first gated attempt stopped
at `blood check` because the independent test omitted an
`Option<recovery.Pair>` annotation; that verification-test defect was fixed
without changing component logic, and the rerun passed. Scope remains host
byte-model evidence only.

This lane tests `components/journal/` as a black-box public API over
`components/recovery/` serialized two-slot images, using `components/recovery/`
source unchanged (staged beside `components/journal/` in a private workspace so
the journal package's local `.Path` dependency resolves without duplicating
recovery code). It is independent of `components/journal/journal_tests.blood`.

## Files

- `tests/conformance_tests.blood` — namespace `journal.verify`, five tests:
  1. **Concurrent stale writers:** racing claims on empty, continuation, new
     transaction, and rollback bases; stale append, stale ownership advance, and
     stale rollback all fail `WriterConflict` without a second commit.
  2. **Sequence exhaustion:** a `MAX - 1` record advances once to `u64::MAX`;
     claim, append (including forged base `MAX` claiming sequence `0`), advance,
     and rollback to a valid older verified target all fail `SequenceOverflow`
     with no wrap.
  3. **Rollback:** rejects current/mismatched/reused/unverified targets,
     repairs an interrupted and a `Failed` head, supersedes the prior current
     transaction still present in the other slot, and allows the next
     transaction on the preserved pair.
  4. **Replay after history eviction:** after three committed transactions the
     oldest transaction record has been overwritten from both slots; recovery
     replay returns `Fresh` and journal accepts the evicted identity at the next
     sequence. This asserts the documented bounded two-slot history limitation,
     not unbounded identity-reuse prevention; still-present older identities and
     idempotencies remain refused.
  5. **Consecutive interruptions:** three interrupted updates, each repaired by
     explicit rollback to the preserved `p1` baseline, with byte-level prefix
     tear checks over every `written` boundary `0..=104`: partial writes keep
     the baseline sequence, only the complete verified `RolledBack` frame
     selects the new sequence, and malformed torn slots refuse normal claims
     with `RecoveryBlocked`.
- `test.sh` — gated-lane harness. It validates checkout-contained `.bloodos`
  scratch/toolchain overrides, hashes sources, scans for forbidden foreign
  libc/asm/ffi use, stages actual journal+recovery plus the conformance file in a
  private workspace, and runs `blood check`, `blood test --list`, and
  `blood test --engine vm`. Scratch and private cache are removed on exit.

## Running (only when the serialized heavy-job slot is explicitly authorized)

From the checkout root:

```sh
python3 -B coordination/scripts/heavy_job.py preflight
python3 -B coordination/scripts/heavy_job.py run -- ./verification/journal/test.sh \
  > verification/journal/evidence/test-run.log 2>&1
```

The first gated attempt exposed the verification-test annotation defect at
`blood check`; after fixing that test annotation only, the rerun passed 5/5
tests and recorded sanitized evidence under `evidence/test-run.log`.

## Scope and non-claims

Deterministic host Blood VM byte/model tests only. They are not a block device,
filesystem/journal file, `fsync`/ordering, atomic sector, real lock or concurrent
process test, QEMU/guest boot, hardware power-cut, G4/G3/G6, or full I3 evidence.
`journal` remains a pure Blood (`caps: []`) policy prototype over two serialized
recovery frames with non-cryptographic checksums and bounded two-slot history.
