# Independent verification: `components/recovery/` against architecture I3

**Scope owner:** `verification/recovery/` only. No edits were made to `components/recovery/`,
`coordination/`, `architecture/`, the shared toolchain cache, or the host system; no commits
or delegation were performed.

**Evidence:** [`evidence/test-run.log`](evidence/test-run.log) records the pinned compiler,
component/test source hashes, baseline component harness run, independent adversarial VM test
run, demo exit status, expected-failure conformance probe, and public API surface scan.

**Result in one paragraph:** the model's byte frame, corruption refusal, interrupted-update
fallback, rollback/re-upgrade selection, and replay checks pass the component's own 9 tests and
the 13 independent adversarial tests plus demo in private scratch with cached Blood v0.0.23.
One concrete replay-store defect is confirmed: `check_replay` does not fail closed on two valid
slots with equal sequence numbers, even though `recover` refuses that same store as
`AmbiguousSequence`. The component remains a narrow record/selection/replay model, not the full
I3 state-transition/recovery contract; the remaining I3 surface, durability, migration/checkpoint,
journal, and gate gaps are listed below and are not claimed as passed.

## Reproduction

The harness uses the preserved cached compiler and a private cache/work directory under
`~/.cache/tmp/opencode/bloodos-recovery-verify/run/`; an `EXIT` trap removes that scratch after
capturing output. It never points `BLOOD_CACHE_DIR` at the shared toolchain cache and does not
modify the component.

```sh
./verification/recovery/test.sh \
  > verification/recovery/evidence/test-run.log 2>&1
```

The harness performs, in order:

1. prints `blood --version` and SHA-256 hashes of the component sources plus its recorded log;
2. statically scans `recovery.blood`, `demo.blood`, and `package.blood` for `std.os.Libc`,
   `extern`, `ffi`, and `asm`, and confirms `caps: []`;
3. runs `components/recovery/test.sh` with `BLOODOS_RECOVERY_WORK` overridden to private scratch
   (baseline `blood check`, 9/9 tests, demo exit 0);
4. builds an isolated package containing only the three component source files and
   [`tests/adversarial_tests.blood`](tests/adversarial_tests.blood), then runs `blood check`,
   `blood test --list`, `blood test --engine vm`, builds/runs its demo (13/13 tests, demo exit 0);
5. builds an isolated package with
   [`probes/check_replay_ambiguous_conformance.blood`](probes/check_replay_ambiguous_conformance.blood)
   and verifies that the conformance probe fails (exit 1) as expected for the confirmed defect;
6. prints the public symbols extracted from `recovery.blood`.

## Confirmed behavior (independent tests)

All tests operate on encoded 104-byte records and raw slot byte vectors, not abstract tuples.

- **Frame/checksum layout:** magic/version/status/flags/sequence/transaction/idempotency/
  generation/state schema/range/epoch/digest/tick/reserved/checksum offsets match the documented
  version-1 layout for all eight statuses; trailer equals an independent local FNV-1a reference
  over bytes `0..96`; encode/decode round-trips and re-encoding is byte-identical.
- **Malformed-frame refusal:** every truncated length `0..103` returns `Truncated`; appended
  bytes and 1025-byte input return `Oversized`; bad magic, versions `0/2/65535`, statuses
  `0/9/10/127/255`, every reserved flag bit, nonzero reserved bytes, checksum flips, zero
  sequence/transaction/idempotency/generation/digest, zero schema majors, invalid ranges,
  out-of-range state schema, and unverified `Ready`/`Committed` records are rejected.
- **Pair/schema boundaries:** one-zero generation/digest halves are allowed (pair not all zero);
  exact min/max schema boundaries and cross-major `1.65535` within `[1.0, 2.0]` are accepted;
  inverted ranges and state schemas outside declared range are rejected at encode.
- **Interrupted transitions:** all five non-terminal statuses (`Prepared`, `Staged`,
  `Activating`, verified `Ready`, `Failed`) with a higher sequence than both a `Committed` and a
  `RolledBack` terminal record fall back to the older terminal pair in both slot directions with
  `FallbackAfterInterruptedUpdate`; two non-terminal records return `NoCommittedRecord`; equal
  sequences return `AmbiguousSequence` across all tested status/identity/duplicate combinations;
  max-`u64` sequence ordering works.
- **Corrupt/empty classification:** a sole terminal record boots cleanly; a valid non-terminal
  with a malformed other slot returns `CorruptStore`; two malformed slots or malformed+empty
  return `CorruptStore`; empty+empty returns `EmptyStore`; one terminal plus any malformed frame
  boots the terminal with `DamagedSlotIgnored` naming the bad slot.
- **Rollback/re-upgrade model:** interrupted rollback phases (`Prepared` through `Failed`) keep
  the currently committed generation/state pair; full `RolledBack` selects the recorded rollback
  target pair; prefix-torn rollback in both slot directions never selects the target early;
  interrupted re-upgrade after rollback keeps the rolled-back pair while a complete verified
  `Committed` record selects the newer pair. Rollback records whose target state schema falls
  outside their own range are rejected. This is record-level only, not schema data migration.
- **Replay conflicts (other than the defect below):** exact transaction/idempotency/pair/range
  replays return the original terminal record even with different sequence/tick; changing pair
  generation/state schema/range returns `TransactionIdentityMismatch`; reusing an idempotency key
  for another transaction returns `IdempotencyReused`; a different terminal outcome returns
  `TransactionAlreadyFinalized`; malformed either slot returns `CorruptStore`; non-terminal
  identities check continuation/conflicts as expected; invalid candidates return their
  validation error before slot scanning.
- **Non-prefix/partial writes (built externally; component API only simulates prefix writes):**
  all 5,460 contiguous `[start, end)` overwrite windows over one terminal old/new record pair
  (split across four partitions to respect the VM byte cap) are rejected whenever the resulting
  bytes differ from both complete frames; any window reconstructing exactly the full new frame
  selects the new pair, which is byte-identical to a completed write. Field splices omitting the
  checksum, zeroed body/checksum fields, alternating old/new bytes, trailing bytes, reverse-order
  sector writes (sector sizes 4, 8, 13, 16), sparse first-install fragments, and non-prefix
  truncated frames never select a new/mixed pair.

## Confirmed defect

### D1 — `check_replay` does not fail closed on equal-sequence ambiguous stores

**Where:** `components/recovery/recovery.blood`, `recover` (`AmbiguousSequence` branch) versus
`check_replay` (slot health/scanning logic). **Evidence:** independent characterization test
`independent finding: check_replay does not fail closed on equal-sequence ambiguous stores` in
[`tests/adversarial_tests.blood`](tests/adversarial_tests.blood), and the failing conformance
probe [`probes/check_replay_ambiguous_conformance.blood`](probes/check_replay_ambiguous_conformance.blood)
recorded in [`evidence/test-run.log`](evidence/test-run.log) (`expected_failure_probe_exit=1`).

Observed with two valid `Committed` records at the same sequence `1` but different
transactions/generations/state pairs, and with duplicate identical equal-sequence bytes:

| Operation | Observed result |
|---|---|
| `recover(a, b)` for conflicting equal-sequence records | `RecoveryRequired { AmbiguousSequence }` |
| `recover(a, a)` for identical equal-sequence records | `RecoveryRequired { AmbiguousSequence }` |
| `check_replay(a, b, unrelated fresh candidate)` | `Fresh` |
| `check_replay(a, b, candidate matching a)` | `Replay { record: a }` |
| `check_replay(a, b, candidate matching b)` | `Replay { record: b }` |
| `check_replay(a, a, candidate matching a)` | `Replay { record: a }` |
| Conformance probe expecting `Conflict { CorruptStore }` | test fails (`assertion_failed`) |

`recover` treats equal sequences as an ambiguous store, including when bytes are identical.
`check_replay` only tests per-slot malformed health and per-record transaction/idempotency
relations; it never checks whether the two valid slots form an ambiguous equal-sequence pair.
As a result it can return `Fresh` or return a `Replay` record for a store that recovery refuses
to boot. This contradicts the README's replay contract ("`Conflict` for corrupt stores ... fail
closed") and the fail-closed handling of ambiguous pairs in `recover`. The probe is intentionally
expected to fail until the component lane makes replay refuse equal-sequence ambiguity (for
example `Conflict { CorruptStore }` or a dedicated ambiguity conflict reason); when it passes,
this report and the characterization test must be updated.

## Behavioral boundary to clarify

- **Older explicit `Recovery` status is superseded by a newer terminal record.** A higher-sequence
  valid `Committed` record plus a lower-sequence `Recovery` record selects the committed record
  cleanly; a higher-sequence non-terminal plus lower `Recovery` yields `NoCommittedRecord`.
  `ExplicitRecovery` is returned only when the sole/newest valid record is `Recovery` (or a
  higher-sequence valid `Recovery` beats a lower terminal). This is consistent with sequence
  precedence but is broader than the component README's phrase "explicit `Recovery` status";
  document whether explicit recovery is strictly newest-record-only.

## I3 conformance gaps (not implemented by this component)

Relative to [`architecture/INTERFACES.md`](../../architecture/INTERFACES.md) I3, the component is
a bounded record/selection/replay model and does not satisfy the full contract:

- **Missing operations:** `plan_transition`, `stage`, `activate`, `verify`, `commit`,
  `abort/rollback`, `checkpoint`, `restore`, `migrate`, `verify_state`, `watch_transitions`, and
  a recovery-context entry point are absent. Only `encode`/`decode`/record validation,
  `classify_slot`/`recover`, `simulate_torn_write`, and `check_replay` exist (plus helpers and
  data types listed in the surface scan).
- **Partial I3 data:** `GenerationId` is two opaque hash halves with no manifest, boot entries,
  service definitions, docs/index refs, or provenance; state schema is only `major.minor` plus
  a generation-declared range, with no owner scope/schema ID/invariants/checkpoint policy.
  A transaction record has sequence/tx/idempotency/status/pair tick but no scope, preconditions,
  staged steps, journal step entries, or audit refs. `MigrationReceipt`, `Checkpoint`, and
  structured observed-state `StateCheck` are absent. `RecoveryReport` carries decision, slot
  health, and selected/pair/status sequence/transaction/idempotency/tick, but no
  attempted/recommended actions, unresolved conflict list, boot/generation version summary, or
  user/agent next steps.
- **Mandatory failure vocabulary absent:** no handling/representation for
  `PRECONDITION_FAILED`, `SCHEMA_INCOMPATIBLE`, `VERIFY_FAILED`, `MIGRATION_FAILED`,
  `RESTORE_CONFLICT`, `CHECKPOINT_CORRUPT`, `TRANSACTION_IN_DOUBT`, or `RECOVERY_REQUIRED` as
  I3-defined operation outcomes; frame errors and coarse recovery reasons are a subset.
- **Invariants not demonstrated:** no journaled before/after durable write protocol, boot default
  or attempt-exhaustion state, health/readiness handshake beyond the `verified` bit, checkpoint
  restore with post-checkpoint conflict reporting, user-data preservation, actual v1→v2→v1
  schema migration/invariant checking, migration reapplication after rollback, service
  handoff/session staleness, runtime-extension provenance, or recovery-context operation without
  normal root. The rollback/re-upgrade tests are record-selection simulations only.
- **No clock/fault-injection semantics beyond bytes:** `tick` is a stored `u64` with no clock
  behavior; the only write-failure model is `simulate_torn_write`'s prefix overwrite/truncation.
  Non-prefix patterns were constructed externally by this verification; no fault injection exists
  at every durable transition boundary. There is no block device/filesystem/journal, `fsync`/
  flush ordering, atomic-sector guarantee, write-cache/controller model, guest/QEMU boot, or
  hardware power-cut evidence. G4 (and G3/G6) remain unmet; see
  [`architecture/GATES.md`](../../architecture/GATES.md).

## Limits of this verification

- Tests run on the host Blood VM engine and native host demo using the preserved cached Blood
  v0.0.23 compiler plus its temporary host-only Clang/LLD/libc link path
  ([`components/recovery/README.md`](../../components/recovery/README.md)). The component source
  static scan confirms `caps: []` and no Libc/extern/FFI/asm references in the three scanned
  source files; this is not booted-guest, all-Blood OS, or G4 evidence.
- The frame checksum is non-cryptographic FNV-1a as the component documents. Corruption tests
  cover accidental/structural byte damage and single-bit flips; a crafted frame with a
  recomputed checksum is accepted by design and is not tamper evidence.
- Non-prefix window and sector tests use one representative committed old/new record pair;
  they are not an exhaustive search over all possible record values or FNV collision search.
- This verification owns only `verification/recovery/` and does not fix D1 or expand the
  component. No central coordination register was edited.
