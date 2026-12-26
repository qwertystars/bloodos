# components/journal/ — journal sequence ownership over recovery (native Blood)

**Status:** native Blood journal sequence-ownership policy layer over the actual
[`components/recovery/`](../recovery/README.md) record model (model scope only;
independent verification is pending). Pure Blood package (`caps: []`) plus
deterministic VM/native byte-model tests and a runnable demo. It is **not** a
block device, filesystem, journal file, durable storage engine,
kernel/service/init integration, or guest/G4 recovery result.

**Ownership:** this lane owns `components/journal/` only. It does not edit
`coordination/`, `architecture/`, `components/recovery/`, `verification/`,
other component lanes, or Git metadata; no commits or system changes were
made. See [AGENTS.md](AGENTS.md).

## Why this layer exists

Independent recovery recheck [`verification/recovery/D2-RECHECK.md`](../../verification/recovery/D2-RECHECK.md)
closed explicit-recovery replay gating at recovery model scope and left one
I3-aware gap explicit: recovery models per-record identity/idempotency and
effective selection, not journal sequence ownership or refusal of continuing a
superseded transaction. A recovery `check_replay` on a store whose older record
is a `Recovery` marker and whose newer record is a non-terminal transaction
returns `Fresh` for a candidate continuing the **older** marker's transaction.

`journal` adds only that ownership layer:

- `components/journal/journal.blood` never defines a frame layout, checksum,
  slot classification, recovery decision, or replay rule. Every record is a
  `recovery.Record` written by `recovery.encode` and read by `recovery.decode`;
  store decisions come from `recovery.recover`; identity/idempotency consistency
  comes from `recovery.check_replay`. Recovery's typed
  `RecordError`/`RecoveryReason`/`ReplayConflict` values pass through
  `JournalError`.
- The journal owns monotonic sequence +1 allocation, current head ownership,
  bounded status transitions, optimistic concurrent-writer base conflicts, and
  explicit rollback to a verified terminal record still present in the other
  slot of the two-slot store.

## Package and integration

[`package.blood`](package.blood) declares the actual recovery package as a local
workspace dependency:

```blood
deps: [Dep { name: "recovery", source: .Path { path: "../recovery" }, caps: [] }]
```

The dependency is resolved when `journal` and `recovery` are members of a
common workspace at their common ancestor. This lane cannot edit the shared
component workspace/manifest outside `components/journal/`, so [`test.sh`](test.sh)
stages the unchanged `journal` and `recovery` package files into an isolated
private workspace under `.bloodos/tmp/bloodos-journal-<pid>/workspace` (with an
isolated scratch `.git` boundary marker so the pinned compiler keeps its private
cache inside checkout `.bloodos/cache`) and runs:

1. `blood check .` on the isolated workspace;
2. `blood lint .` with the lane's scoped allowances;
3. `blood test --engine vm .` (12 serialized-byte tests);
4. builds and runs `journal.demo.main` (`demo_exit=0`).

The staged `components/recovery/*` files are copied byte-for-byte from the
actual recovery component; no recovery code is duplicated here. The test
harness removes its private workspace/cache on exit and never touches the
shared toolchain cache or recovery lane. `journal` source/test/demo hashes and
the staged recovery source hashes are recorded in
[`evidence/test-run.log`](evidence/test-run.log); see
[`evidence/README.md`](evidence/README.md).

To integrate in a real workspace, add both `components/journal` and
`components/recovery` as members of the common ancestor `workspace.blood` (or a
future build manifest) and keep `caps: []` on both; no coordination register or
root workspace was edited by this lane. Because the isolated workspace lint
uses the root `blood-lint.json`, include the existing scoped allowances
(`large_copy_struct`, `unwired_export`) there when integrating both packages.

## Public interface

Source: [`journal.blood`](journal.blood), namespace `journal`; tests:
[`journal_tests.blood`](journal_tests.blood); smoke entry:
[`demo.blood`](demo.blood) (`journal.demo.main`).

### Types

| Type | Meaning |
|---|---|
| `JournalError` | Typed refusal: wrapped `Record { error }`, `RecoveryBlocked { reason }`, `ReplayConflict { reason }`; `InvalidIdentity`, `ClaimMismatch`, `SequenceNotNext`, `SequenceOverflow`, `WriterConflict { expected_base, observed_head }`, `SupersededTransaction { transaction, owner, owner_sequence }`, `TransactionInProgress`, `TransactionFinalized`, `TransactionNotNew`, `NewTransactionNotPrepared`, `InvalidTransition { from, to }`, `NoRollbackTarget`, `RollbackTargetIsCurrent`, `RollbackTargetMismatch`, `RollbackRequiresVerifiedTarget`. |
| `Claim` | Optimistic next-sequence reservation: nonzero `writer`, `transaction`, `idempotency`, observed `base_sequence`, and `sequence = base_sequence + 1`. Not persisted; stale claims lose on commit. |
| `Ownership` | Proof returned after a successful write: writer/transaction/idempotency, new `sequence`, target `slot`, current `status`. |
| `AppendResult` | New serialized `slot_a` and `slot_b` byte vectors, target `slot`, exact `recovery.Record` written, and new `Ownership`. |

### Operations

| Operation | Contract |
|---|---|
| `journal.transition_allowed(from, to)` | Bounded status graph: `Prepared -> Staged` or `Failed`; `Staged -> Activating` or `Failed`; `Activating -> Ready` or `Failed`; `Ready -> Committed` or `Failed`. Nothing leaves `Committed`, `RolledBack`, `Failed`, or `Recovery`; `RolledBack` is written only by explicit `rollback`. |
| `journal.claim(slot_a, slot_b, writer, transaction, idempotency)` | Uses `recovery.recover` decision. Empty or journal-terminal head (`Committed`/`RolledBack`/`Failed`) permits a new transaction identity/idempotency at `head + 1`; a non-terminal head permits only continuing its same transaction/idempotency at `head + 1`. Refuses malformed/corrupt/ambiguous/explicit-recovery stores (`RecoveryBlocked`), zero identities, overflow, finalized head transaction, superseded/older transaction identities, reused idempotency, and non-owner new transactions. |
| `journal.append(slot_a, slot_b, claim, record)` | Validates the candidate through `recovery.encode` first (passing typed `RecordError`, including unverified `Ready`/`Committed`); checks claim shape, observed base (`WriterConflict`), store writability, claim/record identity match, ownership/transition graph, and `recovery.check_replay` identity/idempotency (`ReplayConflict`). Writes exactly one serialized slot. |
| `journal.begin(...)` | Claims a new transaction and appends its unverified `Prepared` record at the claimed sequence. |
| `journal.advance(slot_a, slot_b, ownership, status, verified, tick)` | Continues the provided ownership proof at `sequence + 1` with the same pair/schema range and bounded next status. Stale ownership is `WriterConflict`; terminal head is `TransactionFinalized`; illegal step is `InvalidTransition`; invalid verification fails through `recovery.encode`. |
| `journal.claim_rollback(slot_a, slot_b, writer, transaction, idempotency, target_pair)` | Claims an explicit rollback transaction at `head + 1`. Requires a new nonzero transaction/idempotency, an older **verified terminal** record in the other slot whose atomic pair equals `target_pair`, target sequence below head, and target not equal to the current recovery-terminal pair. Allows repair of an interrupted non-terminal head or active explicit `Recovery` marker; refuses empty/missing, mismatched, current, unverified, corrupt, ambiguous, and damaged stores. |
| `journal.rollback(slot_a, slot_b, claim, target_pair, tick)` | Revalidates base/store/target, then writes a verified `RolledBack` terminal record carrying `target_pair` and the target record's schema range. Supersedes the previous owner; old owner continuation and rollback replay are refused. |

### Slot policy and crash behavior

Write target is chosen to preserve the bootable baseline in the other slot:

- empty store: slot A (`Prepared` first install);
- non-terminal head or `Failed`/`Recovery` head: overwrite the head slot, so
  an older committed terminal in the other slot remains selectable;
- recovery-terminal head (`Committed`/`RolledBack`): write the other slot, so
  the current committed/rolled-back terminal remains intact during a new
  transaction or explicit rollback.

`tests` inject a deterministic prefix-overwrite/truncation using the actual
`recovery.simulate_torn_write` at every byte boundary `0..=104` for first
install, every bounded transition (`Prepared`, `Staged`, `Activating`, `Ready`,
`Committed`, `Failed`), a second transaction, explicit rollback, subsequent
transaction, and interrupted-update rollback repair. For every partial write
the selected pair is the old verified pair (or `None` if no baseline existed);
only a complete verified terminal frame selects the new pair; malformed torn
stores refuse journal claims with `RecoveryBlocked`. These are deterministic
byte-model assertions, not durable-device behavior.

## Trust boundary and model/device limits

**What is trusted inside the model:** the host Blood VM/native runtime, the
pinned Blood v0.0.23 compiler and its temporary host Clang/LLD/libc link path
for the native demo, and the two supplied serialized slot byte images plus the
`recovery` component's actual encode/decode/recover/check_replay
implementation. The journal trusts `recovery.recover` as the sole store
classifier and effective recovery decision; it adds no second classifier.

**What is not established:**

- **No real storage or power-cut durability:** no block device, filesystem,
  journal file, `fsync`/barrier/ordering, atomic sector, write cache/controller
  reordering, medium error, real interruption, QEMU/guest boot, hardware
  power-cut, or G4/G3/G6 evidence. `recovery.simulate_torn_write` is a
  deterministic prefix model over bytes, not a device guarantee.
- **No real concurrency or mutual exclusion:** `Claim`/`base_sequence` model
  optimistic linearizable conflict detection in pure sequential calls over
  slot bytes. There is no mutex, atomic CAS, shared-memory/thread safety,
  multi-process writer lock, crash-mid-commit protocol, or lease expiry. Two
  callers that both read the same bytes can independently produce a result;
  only committing the second against the first's updated bytes yields
  `WriterConflict`. A real implementation needs durable compare-and-swap or
  serialization.
- **No unforgeable identity/authority/tamper evidence:** `writer`,
  `transaction`, and `idempotency` are model `u64` identities, not
  authenticated principals or capabilities. The recovery frame checksum is
  non-cryptographic FNV-1a; an adversary who can rewrite bytes and checksum can
  forge records, claims, and rollback targets. No MAC, signature, audit log,
  or tamper-evident provenance exists.
- **Bounded two-slot ownership history:** ownership and superseded-transaction
  refusal derive only from the two current slot images. A transaction identity
  whose records have both been overwritten beyond those two slots is no longer
  detectable as superseded; the model does not claim unbounded transaction-ID
  reuse prevention or full history/GС provenance.
- **Rollback is record-level only:** `rollback` selects a verified terminal
  pair still present in the other slot and writes an explicit `RolledBack`
  record. It does not restore files/state, preserve user data, prove captured
  invariants, implement checkpoints, schema migration/reapplication, or
  `MigrationReceipt`/`StateCheck`/`RestoreResult` semantics. No arbitrary older
  checkpoint or history beyond the other current slot is reachable.
- **Not full I3/OS integration:** no `plan_transition`, service handoff/stale
  session detection, actual readiness/health handshake beyond the recovery
  `verified` flag, `watch_transitions`, structured recovery actions/report for
  humans/agents, kernel/service/init integration, recovery-context boot without
  normal root, or coordination register update. No `RECOVERY_REQUIRED`/
  `SCHEMA_INCOMPATIBLE`/etc. full I3 operation outcome vocabulary beyond
  wrapped recovery errors and journal errors.

**Evidence scope:** [`evidence/test-run.log`](evidence/test-run.log) is a host
Blood VM/native byte-model run only. See
[`architecture/GATES.md`](../../architecture/GATES.md) and
[`verification/recovery/D2-RECHECK.md`](../../verification/recovery/D2-RECHECK.md)
for the remaining G4/real-device and coordination disposition; this lane does
not edit those files.
