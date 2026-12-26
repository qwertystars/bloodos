# components/recovery/ — transactional recovery record model (native Blood)

**Status:** first testable native Blood component prototype for the logical
[I3 recovery contract](../../architecture/INTERFACES.md); pure model source, tests, and
serialized-byte evidence only. It is **not** booted, integrated with a kernel/service/
authority layer, or G4/G3 evidence, and no durability, Ubuntu-equivalence, all-Blood OS, or
security claim follows. The record layout is an experiment-defined version-1 frame, not a
frozen ABI ([ADR-0005](../../architecture/adr/ADR-0005-state-recovery.md)).

**Ownership:** this lane owns `components/recovery/` only. It did not edit `coordination/`,
`architecture/`, `research/`, other `components/` lanes, or the shared toolchain cache; no
commits, system changes, or delegation were performed. See [AGENTS.md](AGENTS.md).

## What is implemented

`recovery.blood` is a pure Blood package (`caps: []`) with no C/assembly/FFI/foreign wrapper
dependency and no `std.os.Libc` use. It implements:

1. **Bounded versioned persistent record encoding** — one fixed 104-byte little-endian frame
   (`FORMAT_VERSION = 1`, magic `BTRC`), deterministic encoding, and strict decoding. Unknown
   lengths (including every torn prefix and trailing bytes) are rejected before bounded field
   parsing; all fields are fixed-width and no variable-length allocation is driven by input.
2. **Immutable generation + mutable-state pairing** — every record atomically carries both the
   immutable generation identity (`GenerationId`, 128-bit manifest/content-hash halves) and
   the mutable state reference (`StateRef`: schema major/minor, epoch, 128-bit state digest),
   plus the generation's declared compatible state-schema range. Decoding rejects zero
   generation/state/transaction/idempotency/sequence placeholders, invalid schema versions,
   and a state schema outside the generation's declared range. Selection returns the pair from
   one validated record and never mixes generation and state across slots.
3. **Recovery selection across interrupted updates** — reads two serialized slot images
   (`recover(slot_a, slot_b)`), shares one store classification with replay (typed slot health
   plus empty/corrupt/ambiguous/single-valid/two-valid structure), selects the newest valid
   terminal record (`Committed` or `RolledBack`), falls back to the older terminal record when
   a higher sequence record is non-terminal (interrupted update), and refuses with
   `RecoveryRequired { reason }` for empty/corrupt stores, no committed baseline, explicit
   `Recovery` status, or equal-sequence ambiguity. Equal sequence numbers in both slots are
   ambiguous even if their bytes are identical. A malformed slot is rejected rather than
   parsed; a valid committed slot can still boot with `DamagedSlotIgnored`.
4. **Replay/idempotency checks** — `check_replay` derives its store eligibility from the
   same shared effective recovery decision returned by `recover`, and returns `Fresh`,
   `Replay` (the original terminal record for the same transaction/idempotency/pair/status),
   or typed `Conflict` values. Candidate validation returns its typed `RecordError` before
   store inspection. Active explicit recovery (`RecoveryRequired { ExplicitRecovery }`, i.e.
   the sole or newest valid record is `Recovery`) blocks both fresh and older-record replay
   with typed `Conflict { ExplicitRecovery }` in either slot order; a newer valid record
   supersedes an older `Recovery` marker (the older marker remains usable store context:
   recovered cleanly when the newer record is terminal, or an in-progress store when newer is
   non-terminal). Malformed non-empty slots, ambiguous equal-sequence stores, and corrupt
   stores block with `Conflict { CorruptStore }`; transaction identity mismatches, reused
   idempotency keys, and different terminal outcomes retain their typed `ReplayConflict`
   values. A valid empty/empty store is a fresh first-install store for replay (`Fresh`), and
   a valid in-progress non-terminal store may continue its matching transaction. Re-reading
   the same persisted bytes is deterministic.
5. **Explicit model failure/status vocabulary** — `TxStatus` covers I3's `prepared`, `staged`,
   `activating`, `ready`, `committed`, `rolled_back`, `failed`, `recovery`; `RecordError`
   reports malformed frames; `RecoveryReason`, `RecoveryDiagnosis`, and `RecoveryReport`
   provide structured diagnosis for humans/agents (decision, slot health, ignored record,
   selected pair/versions). `Ready`/`Committed` require the verified flag (commit only after
   verification in the model). This is a subset of I3, not the full service contract.

### Fixed version-1 record layout (104 bytes, little-endian)

| Offset | Size | Field | Validation |
|---|---|---|---|
| 0 | 4 | magic `BTRC` | exact match |
| 4 | 2 | format version `1` | any other value rejected |
| 6 | 1 | transaction status | codes 1..8 = Prepared, Staged, Activating, Ready, Committed, RolledBack, Failed, Recovery; others rejected |
| 7 | 1 | flags | bit 0 = verified; bits 1..7 must be zero |
| 8 | 8 | sequence / journal cursor | `>= 1` |
| 16 | 8 | transaction ID | `>= 1` |
| 24 | 8 | idempotency key | `>= 1` |
| 32 | 8 | generation hash lo | pair not all zero |
| 40 | 8 | generation hash hi | pair not all zero |
| 48 | 2 | state schema major | `>= 1` |
| 50 | 2 | state schema minor | — |
| 52 | 2 | generation min-schema major | `>= 1` and `min <= max` |
| 54 | 2 | generation min-schema minor | `min <= state schema <= max` |
| 56 | 2 | generation max-schema major | `>= 1` and `>= min` |
| 58 | 2 | generation max-schema minor | `state schema <= max` |
| 60 | 8 | mutable state epoch | — |
| 68 | 8 | mutable state digest lo | pair not all zero |
| 76 | 8 | mutable state digest hi | pair not all zero |
| 84 | 8 | logical observation tick (replaceable clock) | any `u64` |
| 92 | 4 | reserved | must be zero |
| 96 | 8 | non-cryptographic FNV-1a 64-bit checksum | covers bytes `0..96` |

The frame is little-endian and bounded at `RECORD_BYTES = 104`. The checksum detects torn
corruption and single-bit flips; it is **not** a MAC or tamper-evidence mechanism. The golden
104-byte vector is pinned in `recovery_tests.blood` and verified by the test run.

## Store classification: valid empty/first install vs blocked transitions

`recover` and `check_replay` share the same store classification (typed slot health plus
`Empty`/`Corrupt`/`AmbiguousSequence`/`SingleValid`/`TwoValid` structure). The table documents
which stores are valid fresh/first-install or in-progress stores and which transitions are
blocked:

| Serialized store state | `recover` outcome | `check_replay` outcome |
|---|---|---|
| Both slots empty | `RecoveryRequired { EmptyStore }` (no bootable record yet) | **Valid empty/first-install store:** `Fresh` for a valid candidate; candidate validation errors still propagate as typed `RecordError` |
| One valid terminal record + empty slot | `BootSelected` cleanly from that slot | `Fresh` for another transaction, `Replay` for the matching terminal identity, or typed identity/idempotency/finalization conflict |
| One valid non-terminal record (`Prepared`/`Staged`/`Activating`/`Ready`/`Failed`) + empty slot | `RecoveryRequired { NoCommittedRecord }` | In-progress transition: `Fresh` for the matching transaction continuation, typed conflicts for mismatched identity/idempotency |
| Sole/newest valid `Recovery` marker (including with an older terminal in the other slot) | **Blocked:** `RecoveryRequired { ExplicitRecovery }` | **Blocked:** `Conflict { ExplicitRecovery }` for fresh and older-record replay attempts in both slot orders; candidate validation errors still propagate as typed `RecordError` |
| Older `Recovery` marker + newer valid record | Marker is superseded by the newer record: newest terminal boots cleanly, or newer non-terminal gives `NoCommittedRecord` | Superseded marker is usable context: `Fresh` for a new transaction and `Replay` for the newer terminal as appropriate, or in-progress continuation when newer is non-terminal |
| Two valid records with distinct sequences | Newest terminal selected; interrupted non-terminal falls back to older terminal; active explicit-recovery/newest rules apply | Both records are checked in slot order; `Fresh`/`Replay`/typed conflicts as above, except active explicit recovery blocks all attempts |
| Two valid records with equal sequence (byte-identical duplicate or divergent records, either slot order) | **Blocked:** `RecoveryRequired { AmbiguousSequence }` | **Blocked:** `Conflict { CorruptStore }`; never `Fresh` or `Replay`, including attempts shaped like `Fresh` or matching either record |
| Any malformed non-empty slot | Malformed record is rejected; a valid terminal in the other slot may still boot with `DamagedSlotIgnored`, otherwise `CorruptStore`/`NoCommittedRecord` as applicable | **Blocked:** `Conflict { CorruptStore }` regardless of the other slot; `classify_slot`/`SlotHealth` preserves the typed `RecordError` |

These are deterministic model rules over serialized bytes, not durable-device behavior. The
status-pair/sequence-ordering matrix (all 8×8 status pairs in both slot orders, for equal and
distinct sequences) is exercised by regression tests so replay gating stays aligned with the
effective recovery decision.

## Model vs durable device guarantees

The tests exercise **actual serialized bytes** (`Vec<u8>` frames and raw slot images), not
abstract tuples. `simulate_torn_write(old, new, written)` deterministically models a
prefix-overwrite into a fixed slot (or truncation of a fresh write): `written` bytes of `new`
replace the slot and any suffix of `old` remains. The torn-write matrix checks every byte
boundary `0..=104` for every phase and commit in both slot directions.

What the model shows: within these byte-overwrite assumptions, a partial commit never
becomes selectable, a completed verified commit is selected, an uncommitted first install or
conflicting/corrupt store yields `RecoveryRequired`, and returned generation/state pairs come
from one valid record. What it does **not** guarantee:

- no block device, filesystem, journal, page cache, write ordering, `fsync`/flush
  implementation, atomic-sector assumption, disk-controller reordering, or real power-cut test;
- no QEMU/guest boot or independent recovery console, and no hardware/device evidence;
- no tamper resistance (the checksum is non-cryptographic and an adversary rewriting the
  whole frame can recompute it);
- no concurrent/multi-writer protocol, runtime crash-during-recovery marker, or background
  device failure model;
- no OS integration, kernel/service/authority enforcement, or release-gate passage.

These boundaries are deliberate per [GATES.md](../../architecture/GATES.md) and the
[systems evidence](../../research/systems/pain-points.md): the model addresses the separation
between atomic generation selection and activation/rollback (PP-3) and the outliving of
mutable home/schema state and sticky migration markers after root rollback (PP-4), by keeping
the immutable generation and mutable-state reference paired in one validated record and
refusing ambiguous recovery. Marker-based migration receipts and real checkpoint conflict
handling are not implemented here (see gaps below).

## Build, test, and evidence

Pinned toolchain: Blood v0.0.23 (see
[`research/blood/REPORT.md`](../../research/blood/REPORT.md) and
[`toolchain/README.md`](../../toolchain/README.md) for the compiler pin and temporary
host-only Clang/LLD/glibc link path; the guest/component is pure Blood). This lane uses the
preserved compiler with a **private** cache and scratch directory:
`<checkout>/.bloodos/tmp/bloodos-recovery-<pid>/{cache,work}` and
`<checkout>/.bloodos/cache/bloodos-recovery-<pid>` (mode `0700`, created by the harness;
validates `BLOODOS_WORKSPACE_ROOT` as this checkout or isolated checkout under `.bloodos/`
and rejects private/symlink/traversal/external toolchain/work/cache overrides; sets
`TMPDIR`/`TMP`/`TEMP`); direct `blood` commands must source
`<checkout>/.bloodos/toolchains/bloodos-toolchain/env.sh` or set `BLOODOS_TOOLCHAIN`,
`BLOOD_CACHE_DIR`, and `TMPDIR` under `.bloodos/`;
the shared `<checkout>/.bloodos/toolchains/bloodos-toolchain/cache` is not used as the cache target.

```sh
./components/recovery/test.sh
```

The harness runs, in cheapest-first order: `blood check .`, `blood test --engine vm .`, and
builds/runs the native host demo (`recovery.demo.main`). Manual equivalent (from this
directory):

```sh
REPO="${BLOODOS_WORKSPACE_ROOT:-$(git rev-parse --show-toplevel)}"
TOOL="${BLOODOS_TOOLCHAIN:-$REPO/.bloodos/toolchains/bloodos-toolchain}"
WORK="$REPO/.bloodos/tmp/bloodos-recovery-demo"
CACHE="$REPO/.bloodos/cache/bloodos-recovery-demo"
mkdir -p "$WORK/tmp" "$CACHE"
export TMPDIR="$WORK/tmp" TMP="$WORK/tmp" TEMP="$WORK/tmp"
export BLOOD="$TOOL/v0.0.23/blood"
export BLOODOS_TOOLCHAIN="$TOOL"
export BLOOD_CACHE_DIR="$CACHE"
export PATH="$TOOL/temp-deps/root/usr/lib/llvm-21/bin:$PATH"
chmod 700 "$WORK" "$WORK/tmp" "$CACHE"
"$BLOOD" check .
"$BLOOD" test --engine vm .
"$BLOOD" build --dev recovery.demo.main -o "$WORK/recovery-demo"
"$WORK/recovery-demo"   # exits 0
```

Tests in [`recovery_tests.blood`](recovery_tests.blood):

1. pinned golden version-1 bytes (104 bytes, exact vector) and round-trip;
2. every truncated length `0..103` and oversized frames rejected;
3. all 8 transaction statuses round-trip; unverified `Ready`/`Committed` rejected;
4. every single-bit flip (all 8 bit masks across all 104 bytes) rejected, plus sealed malformed
   magic/version/status/flags/reserved/checksum/identity/schema-range/digest/unverified cases;
5. generation + mutable-state atomic pairing, range compatibility, and zero-placeholder
   refusal;
6. clean committed selection, newest terminal selection, and equal-sequence ambiguity
   (conflicting and identical duplicates);
7. interrupted non-terminal fallback for every status, explicit recovery status, corrupt/
   empty/non-terminal-only stores, damaged-slot diagnosis, and slot health classification;
8. torn-write matrix across every byte boundary for first install (no baseline) and for two
   alternating updates plus rollback, proving partial commits never select new state before a
   full verified commit (and never mix pairs);
9. replay/idempotency outcome identity/conflicts, corrupt-store conflict, and deterministic
   re-read/re-encode;
10. equal-sequence duplicate and divergent stores (both slot orders, terminal,
    terminal/non-terminal, and duplicate non-terminal) refuse `Fresh` and `Replay` with typed
    `Conflict { CorruptStore }` while candidate validation errors remain typed `RecordError`;
11. valid empty/first-install stores allow `Fresh`/`Replay` appropriately in both slot orders,
    in-progress non-terminal continuation is allowed, and malformed companion slots block
    replay while preserving typed slot errors;
12. independent conformance probe for equal-sequence stores in recovery and replay, both slot
    orders and identical duplicates;
13. explicit recovery marker gating: fresh and older-terminal replay blocked in both slot
    orders, typed candidate errors preserved, and older markers superseded by newer terminal
    or in-progress records remain usable;
14. full 8×8 status-pair matrix with distinct sequences in both slot orders, verifying
    recovery decisions and replay outcomes derive consistently from the effective decision;
15. full 8×8 status-pair matrix with equal sequences in both slot orders, blocking both
    recovery and fresh/replay attempts under D1 semantics.

Captured run: [`evidence/test-run.log`](evidence/test-run.log) (see
[`evidence/README.md`](evidence/README.md) for scope and reproduction). The log records
`blood check`, 15/15 tests passed on the Blood VM engine, and demo exit 0 on the host. Both
unchanged independent verification probes pass against this component in private scratch:
D1 (`verification/recovery/probes/check_replay_ambiguous_conformance.blood`) 1/1 in
[`evidence/independent-probe.log`](evidence/independent-probe.log), and D2
(`verification/recovery/probes/explicit_recovery_conformance.blood`) 4/4 in
[`evidence/d2-probe.log`](evidence/d2-probe.log). The verification lane's artifacts were left
unchanged.

## Remaining integration gaps

- **No guest/OS integration:** not booted, no kernel/supervisor/init, no service endpoints,
  no capability/I2 authority checks, no independent recovery context, no `components/sessions`
  or structured-state/I5 binding; no coordination register entry was edited (other lane owns
  `coordination/`).
- **Incomplete I3 surface:** I3 operations such as `plan_transition`, `stage`, `activate`,
  `verify`, `commit`, `abort/rollback`, `checkpoint`/`restore`, `migrate`/`verify_state`,
  `watch_transitions`, `RecoveryReport` guidance/attempt logs, and `MigrationReceipt` actual
  observed invariant checks are future work. This component covers the record/selection core
  and idempotent replay check only.
- **No real persistence/durability:** no block device, filesystem, journal file, atomic
  sector, `fsync`/barriers, write-cache/controller failure, fault injection at a real durable
  boundary, or QEMU/hardware power cut (G4 / MGE-6 remain open). The torn-write model is a
  replaceable deterministic test boundary, not a device guarantee.
- **No schema migration/checkpoint engine:** schema version compatibility ranges are checked
  per record, but real v1→v2→v1 state migration, invariant verification, checkpoint restore
  with post-checkpoint writes/conflicts, preservation of user data, and reapplying migrations
  after rollback are not implemented.
- **No service handoff, stale-session detection, runtime extension/GC provenance checks, or
  recovery UX for humans/agents.**
- **No tamper-evident audit/cryptographic integrity:** FNV-1a 64 detects accidental/torn
  corruption only; audit correlation and cryptographic integrity remain separate work.
- **No multi-writer/crash-mid-recovery protocol** or generation-manifest content-addressed
  store; the two-slot alternating-candidate protocol is modeled in tests but only selection
  and replay are public operations.
