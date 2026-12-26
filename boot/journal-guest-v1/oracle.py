#!/usr/bin/env python3
"""Independent byte-level oracle for published components/recovery and components/journal.

Derived by reading the published Blood source at:
  components/recovery/recovery.blood (sha256 82e8b156...3338fce)
  components/journal/journal.blood   (sha256 78650629...b394096)
It is a host-side test oracle only.  It is not product source, not a storage-device
model, and it does not claim durability, fsync ordering, atomic sectors, or QEMU
guest execution.  Frame bytes, checksum, selection, replay, claims, and rollback
follow the published component rules; nothing is imported from any component's
own reference model.
"""
from __future__ import annotations

from dataclasses import dataclass

RECORD_BYTES = 104
BODY_BYTES = 96
MAGIC = b"BTRC"
FORMAT_VERSION = 1
FNV_OFFSET = 14695981039346656037
FNV_PRIME = 1099511628211
U64_MAX = (1 << 64) - 1

STATUS_CODE = {
    "Prepared": 1,
    "Staged": 2,
    "Activating": 3,
    "Ready": 4,
    "Committed": 5,
    "RolledBack": 6,
    "Failed": 7,
    "Recovery": 8,
}
CODE_STATUS = {v: k for k, v in STATUS_CODE.items()}
RECOVERY_TERMINAL = frozenset(("Committed", "RolledBack"))
JOURNAL_TERMINAL = frozenset(("Committed", "RolledBack", "Failed"))
REQUIRES_VERIFIED = frozenset(("Ready", "Committed"))


class OracleFail(Exception):
    """Typed failure matching a published Blood `fails` error value."""

    def __init__(self, error):
        self.error = error
        super().__init__(repr(error))


def _record_err(value: str):
    return OracleFail(("RecordError", value))


def _journal_err(value):
    return OracleFail(("JournalError", value))


@dataclass(frozen=True)
class Generation:
    lo: int
    hi: int

    def is_zero(self) -> bool:
        return self.lo == 0 and self.hi == 0


@dataclass(frozen=True)
class Schema:
    major: int
    minor: int


@dataclass(frozen=True)
class StateRef:
    schema: Schema
    epoch: int
    digest_lo: int
    digest_hi: int

    def is_zero(self) -> bool:
        return self.digest_lo == 0 and self.digest_hi == 0


@dataclass(frozen=True)
class Pair:
    generation: Generation
    state: StateRef


@dataclass(frozen=True)
class Record:
    sequence: int
    status: str
    verified: bool
    transaction: int
    idempotency: int
    generation: Generation
    state: StateRef
    min_schema: Schema
    max_schema: Schema
    tick: int

    def pair(self) -> Pair:
        return Pair(self.generation, self.state)


@dataclass(frozen=True)
class Claim:
    writer: int
    transaction: int
    idempotency: int
    base_sequence: int
    sequence: int


@dataclass(frozen=True)
class Ownership:
    writer: int
    transaction: int
    idempotency: int
    sequence: int
    slot: str
    status: str


@dataclass(frozen=True)
class AppendResult:
    slot_a: bytes
    slot_b: bytes
    slot: str
    record: Record
    ownership: Ownership


@dataclass(frozen=True)
class Report:
    decision: tuple
    slot_a: object
    slot_b: object


def schema_at_least(a: Schema, b: Schema) -> bool:
    if a.major != b.major:
        return a.major > b.major
    return a.minor >= b.minor


def status_is_terminal(status: str) -> bool:
    return status in RECOVERY_TERMINAL


def requires_verified(status: str) -> bool:
    return status in REQUIRES_VERIFIED


def fnv1a(data: bytes) -> int:
    h = FNV_OFFSET
    for byte in data:
        h ^= byte
        h = (h * FNV_PRIME) & U64_MAX
    return h


def validate_record(r: Record):
    """Return RecordError name or None, in published validate order."""
    if r.sequence == 0:
        return "InvalidSequence"
    if r.transaction == 0:
        return "InvalidTransaction"
    if r.idempotency == 0:
        return "InvalidIdempotency"
    if r.generation.is_zero():
        return "InvalidGeneration"
    if (
        r.state.schema.major == 0
        or r.min_schema.major == 0
        or r.max_schema.major == 0
    ):
        return "InvalidSchemaVersion"
    if r.state.is_zero():
        return "InvalidStateDigest"
    if not schema_at_least(r.max_schema, r.min_schema):
        return "InvalidSchemaRange"
    if not schema_at_least(r.state.schema, r.min_schema) or not schema_at_least(
        r.max_schema, r.state.schema
    ):
        return "InvalidSchemaRange"
    if requires_verified(r.status) and not r.verified:
        return "UnverifiedCommit"
    return None


def encode(r: Record) -> bytes:
    err = validate_record(r)
    if err:
        raise OracleFail(("RecordError", err))
    body = b"".join(
        [
            MAGIC,
            FORMAT_VERSION.to_bytes(2, "little"),
            bytes([STATUS_CODE[r.status]]),
            bytes([1 if r.verified else 0]),
            r.sequence.to_bytes(8, "little"),
            r.transaction.to_bytes(8, "little"),
            r.idempotency.to_bytes(8, "little"),
            r.generation.lo.to_bytes(8, "little"),
            r.generation.hi.to_bytes(8, "little"),
            r.state.schema.major.to_bytes(2, "little"),
            r.state.schema.minor.to_bytes(2, "little"),
            r.min_schema.major.to_bytes(2, "little"),
            r.min_schema.minor.to_bytes(2, "little"),
            r.max_schema.major.to_bytes(2, "little"),
            r.max_schema.minor.to_bytes(2, "little"),
            r.state.epoch.to_bytes(8, "little"),
            r.state.digest_lo.to_bytes(8, "little"),
            r.state.digest_hi.to_bytes(8, "little"),
            r.tick.to_bytes(8, "little"),
            (0).to_bytes(4, "little"),
        ]
    )
    assert len(body) == BODY_BYTES
    return body + fnv1a(body).to_bytes(8, "little")


def decode(raw: bytes):
    """Return Record; raise OracleFail(('RecordError', name))."""
    raw = bytes(raw)
    if len(raw) < RECORD_BYTES:
        raise OracleFail(("RecordError", "Truncated"))
    if len(raw) > RECORD_BYTES:
        raise OracleFail(("RecordError", "Oversized"))
    if raw[:4] != MAGIC:
        raise OracleFail(("RecordError", "BadMagic"))
    if int.from_bytes(raw[4:6], "little") != FORMAT_VERSION:
        raise OracleFail(("RecordError", "UnsupportedVersion"))
    status = CODE_STATUS.get(raw[6])
    if status is None:
        raise OracleFail(("RecordError", "InvalidStatus"))
    flags = raw[7]
    if flags & 0xFE:
        raise OracleFail(("RecordError", "InvalidFlags"))
    if int.from_bytes(raw[92:96], "little") != 0:
        raise OracleFail(("RecordError", "ReservedNonZero"))
    if int.from_bytes(raw[96:104], "little") != fnv1a(raw[:BODY_BYTES]):
        raise OracleFail(("RecordError", "BadChecksum"))
    r = Record(
        sequence=int.from_bytes(raw[8:16], "little"),
        status=status,
        verified=bool(flags & 1),
        transaction=int.from_bytes(raw[16:24], "little"),
        idempotency=int.from_bytes(raw[24:32], "little"),
        generation=Generation(
            int.from_bytes(raw[32:40], "little"),
            int.from_bytes(raw[40:48], "little"),
        ),
        state=StateRef(
            schema=Schema(
                int.from_bytes(raw[48:50], "little"),
                int.from_bytes(raw[50:52], "little"),
            ),
            epoch=int.from_bytes(raw[60:68], "little"),
            digest_lo=int.from_bytes(raw[68:76], "little"),
            digest_hi=int.from_bytes(raw[76:84], "little"),
        ),
        min_schema=Schema(
            int.from_bytes(raw[52:54], "little"),
            int.from_bytes(raw[54:56], "little"),
        ),
        max_schema=Schema(
            int.from_bytes(raw[56:58], "little"),
            int.from_bytes(raw[58:60], "little"),
        ),
        tick=int.from_bytes(raw[84:92], "little"),
    )
    err = validate_record(r)
    if err:
        raise OracleFail(("RecordError", err))
    return r


def parse_slot(raw: bytes):
    raw = bytes(raw)
    if len(raw) == 0:
        return ("Empty",), None
    try:
        rec = decode(raw)
        return ("Valid", rec.status, rec.sequence), rec
    except OracleFail as exc:
        assert exc.error[0] == "RecordError"
        return ("Malformed", exc.error[1]), None


def classify_slot(raw: bytes):
    health, _ = parse_slot(raw)
    return health


def classify_store(slot_a: bytes, slot_b: bytes):
    health_a, rec_a = parse_slot(slot_a)
    health_b, rec_b = parse_slot(slot_b)
    if rec_a is not None and rec_b is not None:
        if rec_a.sequence == rec_b.sequence:
            cls = ("AmbiguousSequence", None)
        elif rec_a.sequence > rec_b.sequence:
            cls = ("TwoValid", ("B", rec_b, "A", rec_a))
        else:
            cls = ("TwoValid", ("A", rec_a, "B", rec_b))
    elif rec_a is not None:
        cls = ("SingleValid", ("A", rec_a))
    elif rec_b is not None:
        cls = ("SingleValid", ("B", rec_b))
    elif health_a[0] == "Malformed" or health_b[0] == "Malformed":
        cls = ("Corrupt", None)
    else:
        cls = ("Empty", None)
    return health_a, health_b, cls


def _boot(slot, record: Record, diagnosis) -> tuple:
    return (
        "BootSelected",
        slot,
        record.pair(),
        record.status,
        record.sequence,
        record.transaction,
        record.idempotency,
        record.tick,
        diagnosis,
    )


def effective_decision(slot_a: bytes, slot_b: bytes):
    health_a, health_b, cls = classify_store(slot_a, slot_b)
    kind, data = cls
    if kind == "Empty":
        return ("RecoveryRequired", "EmptyStore")
    if kind == "Corrupt":
        return ("RecoveryRequired", "CorruptStore")
    if kind == "AmbiguousSequence":
        return ("RecoveryRequired", "AmbiguousSequence")
    if kind == "SingleValid":
        slot, rec = data
        other_slot = "B" if slot == "A" else "A"
        other_health = health_b if other_slot == "B" else health_a
        if rec.status == "Recovery":
            return ("RecoveryRequired", "ExplicitRecovery")
        if status_is_terminal(rec.status):
            diagnosis = (
                ("DamagedSlotIgnored", other_slot)
                if other_health[0] == "Malformed"
                else "Clean"
            )
            return _boot(slot, rec, diagnosis)
        if other_health[0] == "Malformed":
            return ("RecoveryRequired", "CorruptStore")
        return ("RecoveryRequired", "NoCommittedRecord")
    # TwoValid
    low_slot, low, high_slot, high = data
    if high.status == "Recovery":
        return ("RecoveryRequired", "ExplicitRecovery")
    if status_is_terminal(high.status):
        return _boot(high_slot, high, "Clean")
    if status_is_terminal(low.status):
        diagnosis = (
            "FallbackAfterInterruptedUpdate",
            high_slot,
            high.status,
            high.sequence,
            high.transaction,
        )
        return _boot(low_slot, low, diagnosis)
    return ("RecoveryRequired", "NoCommittedRecord")


def recover(slot_a: bytes, slot_b: bytes) -> Report:
    health_a, health_b, _ = classify_store(slot_a, slot_b)
    return Report(effective_decision(slot_a, slot_b), health_a, health_b)


def replay_against(existing: Record, candidate: Record):
    """Return None or a ReplayCheck tuple by published replay_against."""
    if existing.transaction != candidate.transaction:
        if existing.idempotency == candidate.idempotency:
            return ("Conflict", "IdempotencyReused")
        return None
    if (
        existing.idempotency != candidate.idempotency
        or existing.pair() != candidate.pair()
        or existing.min_schema != candidate.min_schema
        or existing.max_schema != candidate.max_schema
    ):
        return ("Conflict", "TransactionIdentityMismatch")
    if status_is_terminal(existing.status):
        if status_is_terminal(candidate.status) and existing.status == candidate.status:
            return ("Replay", existing)
        return ("Conflict", "TransactionAlreadyFinalized")
    return ("Fresh",)


def check_replay_pair(first: Record, second: Record, candidate: Record):
    check_first = replay_against(first, candidate)
    check_second = replay_against(second, candidate)
    if check_first is not None and check_first[0] == "Conflict":
        return check_first
    if check_second is not None and check_second[0] == "Conflict":
        return check_second
    if check_first is not None and check_first[0] == "Replay":
        return check_first
    if check_second is not None and check_second[0] == "Replay":
        return check_second
    return ("Fresh",)


def replay_store_records(slot_a: bytes, slot_b: bytes, candidate: Record):
    _, _, cls = classify_store(slot_a, slot_b)
    kind, data = cls
    if kind == "Empty":
        return ("Fresh",)
    if kind in ("Corrupt", "AmbiguousSequence"):
        return ("Conflict", "CorruptStore")
    if kind == "SingleValid":
        _, rec = data
        got = replay_against(rec, candidate)
        return ("Fresh",) if got is None else got
    # TwoValid: first/second are slot-A/slot-B order per published source
    low_slot, low, high_slot, high = data
    first = low if low_slot == "A" else high
    second = high if low_slot == "A" else low
    return check_replay_pair(first, second, candidate)


def check_replay(slot_a: bytes, slot_b: bytes, candidate: Record):
    """Return Fresh/Replay/Conflict tuple; raise OracleFail(('RecordError', err))."""
    err = validate_record(candidate)
    if err:
        raise OracleFail(("RecordError", err))
    decision = effective_decision(slot_a, slot_b)
    if decision[0] == "BootSelected":
        diagnosis = decision[8]
        if isinstance(diagnosis, tuple) and diagnosis[0] == "DamagedSlotIgnored":
            return ("Conflict", "CorruptStore")
        return replay_store_records(slot_a, slot_b, candidate)
    reason = decision[1]
    if reason == "EmptyStore":
        return ("Fresh",)
    if reason == "NoCommittedRecord":
        return replay_store_records(slot_a, slot_b, candidate)
    if reason in ("CorruptStore", "AmbiguousSequence"):
        return ("Conflict", "CorruptStore")
    if reason == "ExplicitRecovery":
        return ("Conflict", "ExplicitRecovery")
    raise AssertionError(reason)


# ---- journal layer -------------------------------------------------------


def journal_terminal(status: str) -> bool:
    return status in JOURNAL_TERMINAL


def transition_allowed(src: str, dst: str) -> bool:
    if src == "Prepared":
        return dst in ("Staged", "Failed")
    if src == "Staged":
        return dst in ("Activating", "Failed")
    if src == "Activating":
        return dst in ("Ready", "Failed")
    if src == "Ready":
        return dst in ("Committed", "Failed")
    return False


def opposite_slot(slot: str) -> str:
    return "B" if slot == "A" else "A"


@dataclass(frozen=True)
class Snapshot:
    report: Report
    head: object
    head_slot: str
    other: object
    other_slot: str
    malformed: bool


def slot_record(raw: bytes):
    if len(raw) == 0:
        return None
    try:
        return decode(raw)
    except OracleFail:
        return None


def analyze(slot_a: bytes, slot_b: bytes) -> Snapshot:
    report = recover(slot_a, slot_b)
    rec_a = slot_record(slot_a)
    rec_b = slot_record(slot_b)
    malformed = (
        report.slot_a[0] == "Malformed" or report.slot_b[0] == "Malformed"
    )
    if rec_a is not None and rec_b is not None:
        head_slot = "A" if rec_a.sequence >= rec_b.sequence else "B"
    elif rec_a is not None:
        head_slot = "A"
    elif rec_b is not None:
        head_slot = "B"
    else:
        head_slot = "A"
    other_slot = opposite_slot(head_slot)
    head = rec_a if head_slot == "A" else rec_b
    other = rec_b if head_slot == "A" else rec_a
    return Snapshot(report, head, head_slot, other, other_slot, malformed)


def check_normal_writes(snap: Snapshot):
    if snap.malformed:
        raise _journal_err(("RecoveryBlocked", "CorruptStore"))
    decision = snap.report.decision
    if decision[0] == "BootSelected":
        diagnosis = decision[8]
        if isinstance(diagnosis, tuple) and diagnosis[0] == "DamagedSlotIgnored":
            raise _journal_err(("RecoveryBlocked", "CorruptStore"))
        return
    reason = decision[1]
    if reason in ("EmptyStore", "NoCommittedRecord"):
        return
    raise _journal_err(("RecoveryBlocked", reason))


def check_rollback_store(snap: Snapshot):
    if snap.malformed:
        raise _journal_err(("RecoveryBlocked", "CorruptStore"))
    decision = snap.report.decision
    if decision[0] == "BootSelected":
        diagnosis = decision[8]
        if isinstance(diagnosis, tuple) and diagnosis[0] == "DamagedSlotIgnored":
            raise _journal_err(("RecoveryBlocked", "CorruptStore"))
        return
    reason = decision[1]
    if reason in ("CorruptStore", "AmbiguousSequence"):
        raise _journal_err(("RecoveryBlocked", reason))
    return


def write_slot_for(snap: Snapshot) -> str:
    if snap.head is None:
        return "A"
    if status_is_terminal(snap.head.status):
        return snap.other_slot
    return snap.head_slot


def other_transaction_matches(snap: Snapshot, transaction: int) -> bool:
    return snap.other is not None and snap.other.transaction == transaction


def any_idempotency_matches(snap: Snapshot, idempotency: int) -> bool:
    if snap.head is not None and snap.head.idempotency == idempotency:
        return True
    return snap.other is not None and snap.other.idempotency == idempotency


def check_claim_shape(claim: Claim):
    if claim.writer == 0 or claim.transaction == 0 or claim.idempotency == 0:
        raise _journal_err("InvalidIdentity")
    if claim.base_sequence == U64_MAX:
        raise _journal_err("SequenceOverflow")
    if claim.sequence != claim.base_sequence + 1:
        raise _journal_err("SequenceNotNext")


def claim(slot_a: bytes, slot_b: bytes, writer: int, transaction: int, idempotency: int) -> Claim:
    if writer == 0 or transaction == 0 or idempotency == 0:
        raise _journal_err("InvalidIdentity")
    snap = analyze(slot_a, slot_b)
    check_normal_writes(snap)
    base = snap.head.sequence if snap.head is not None else 0
    if base == U64_MAX:
        raise _journal_err("SequenceOverflow")
    if snap.head is not None:
        head = snap.head
        if journal_terminal(head.status):
            if transaction == head.transaction:
                raise _journal_err("TransactionFinalized")
            if other_transaction_matches(snap, transaction):
                raise _journal_err(
                    (
                        "SupersededTransaction",
                        transaction,
                        head.transaction,
                        head.sequence,
                    )
                )
            if any_idempotency_matches(snap, idempotency):
                raise _journal_err(("ReplayConflict", "IdempotencyReused"))
        elif transaction == head.transaction:
            if idempotency != head.idempotency:
                raise _journal_err(
                    ("ReplayConflict", "TransactionIdentityMismatch")
                )
        else:
            if other_transaction_matches(snap, transaction):
                raise _journal_err(
                    (
                        "SupersededTransaction",
                        transaction,
                        head.transaction,
                        head.sequence,
                    )
                )
            raise _journal_err("TransactionInProgress")
    return Claim(writer, transaction, idempotency, base, base + 1)


def _encode_record_journal(record: Record) -> bytes:
    try:
        return encode(record)
    except OracleFail as exc:
        assert exc.error[0] == "RecordError"
        raise _journal_err(("Record", exc.error[1]))


def _require_fresh_replay(slot_a: bytes, slot_b: bytes, record: Record):
    try:
        check = check_replay(slot_a, slot_b, record)
    except OracleFail as exc:
        assert exc.error[0] == "RecordError"
        raise _journal_err(("Record", exc.error[1]))
    if check[0] == "Fresh":
        return
    if check[0] == "Replay":
        raise _journal_err("TransactionFinalized")
    assert check[0] == "Conflict"
    raise _journal_err(("ReplayConflict", check[1]))


def _replace_slot(slot_a: bytes, slot_b: bytes, target: str, raw: bytes):
    if target == "A":
        return bytes(raw), bytes(slot_b)
    return bytes(slot_a), bytes(raw)


def append(slot_a: bytes, slot_b: bytes, cl: Claim, record: Record) -> AppendResult:
    raw = _encode_record_journal(record)
    check_claim_shape(cl)
    snap = analyze(slot_a, slot_b)
    head_sequence = snap.head.sequence if snap.head is not None else 0
    if head_sequence != cl.base_sequence:
        raise _journal_err(
            ("WriterConflict", cl.base_sequence, head_sequence)
        )
    check_normal_writes(snap)
    if (
        record.sequence != cl.sequence
        or record.transaction != cl.transaction
        or record.idempotency != cl.idempotency
    ):
        raise _journal_err("ClaimMismatch")
    if snap.head is None:
        if record.status != "Prepared":
            raise _journal_err("NewTransactionNotPrepared")
    else:
        head = snap.head
        if record.transaction == head.transaction:
            if journal_terminal(head.status):
                raise _journal_err("TransactionFinalized")
            if not transition_allowed(head.status, record.status):
                raise _journal_err(
                    ("InvalidTransition", head.status, record.status)
                )
        else:
            if not journal_terminal(head.status):
                if other_transaction_matches(snap, record.transaction):
                    raise _journal_err(
                        (
                            "SupersededTransaction",
                            record.transaction,
                            head.transaction,
                            head.sequence,
                        )
                    )
                raise _journal_err("TransactionInProgress")
            if record.status != "Prepared":
                raise _journal_err("NewTransactionNotPrepared")
            if other_transaction_matches(snap, record.transaction):
                raise _journal_err(
                    (
                        "SupersededTransaction",
                        record.transaction,
                        head.transaction,
                        head.sequence,
                    )
                )
    _require_fresh_replay(slot_a, slot_b, record)
    target = write_slot_for(snap)
    new_a, new_b = _replace_slot(slot_a, slot_b, target, raw)
    return AppendResult(
        new_a,
        new_b,
        target,
        record,
        Ownership(
            cl.writer,
            record.transaction,
            record.idempotency,
            record.sequence,
            target,
            record.status,
        ),
    )


def begin(
    slot_a: bytes,
    slot_b: bytes,
    writer: int,
    transaction: int,
    idempotency: int,
    pair: Pair,
    min_schema: Schema,
    max_schema: Schema,
    tick: int,
) -> AppendResult:
    cl = claim(slot_a, slot_b, writer, transaction, idempotency)
    record = Record(
        cl.sequence,
        "Prepared",
        False,
        transaction,
        idempotency,
        pair.generation,
        pair.state,
        min_schema,
        max_schema,
        tick,
    )
    return append(slot_a, slot_b, cl, record)


def advance(
    slot_a: bytes,
    slot_b: bytes,
    ownership: Ownership,
    status: str,
    verified: bool,
    tick: int,
) -> AppendResult:
    snap = analyze(slot_a, slot_b)
    observed_head = snap.head.sequence if snap.head is not None else 0
    if observed_head != ownership.sequence:
        raise _journal_err(
            ("WriterConflict", ownership.sequence, observed_head)
        )
    if snap.head is None:
        raise _journal_err(
            ("WriterConflict", ownership.sequence, observed_head)
        )
    head = snap.head
    if (
        head.transaction != ownership.transaction
        or head.idempotency != ownership.idempotency
        or head.status != ownership.status
    ):
        raise _journal_err("ClaimMismatch")
    cl = claim(slot_a, slot_b, ownership.writer, ownership.transaction, ownership.idempotency)
    record = Record(
        cl.sequence,
        status,
        verified,
        head.transaction,
        head.idempotency,
        head.generation,
        head.state,
        head.min_schema,
        head.max_schema,
        tick,
    )
    return append(slot_a, slot_b, cl, record)


def claim_rollback(
    slot_a: bytes,
    slot_b: bytes,
    writer: int,
    transaction: int,
    idempotency: int,
    target: Pair,
) -> Claim:
    if writer == 0 or transaction == 0 or idempotency == 0:
        raise _journal_err("InvalidIdentity")
    snap = analyze(slot_a, slot_b)
    check_rollback_store(snap)
    head = snap.head
    if head is None:
        raise _journal_err("NoRollbackTarget")
    if transaction == head.transaction:
        if journal_terminal(head.status):
            raise _journal_err("TransactionFinalized")
        raise _journal_err("TransactionNotNew")
    if other_transaction_matches(snap, transaction):
        raise _journal_err(
            ("SupersededTransaction", transaction, head.transaction, head.sequence)
        )
    if any_idempotency_matches(snap, idempotency):
        raise _journal_err(("ReplayConflict", "IdempotencyReused"))
    target_record = snap.other
    if target_record is None:
        raise _journal_err("NoRollbackTarget")
    if not status_is_terminal(target_record.status):
        raise _journal_err("NoRollbackTarget")
    if not target_record.verified:
        raise _journal_err("RollbackRequiresVerifiedTarget")
    if target_record.sequence >= head.sequence:
        raise _journal_err("NoRollbackTarget")
    if status_is_terminal(head.status) and head.pair() == target:
        raise _journal_err("RollbackTargetIsCurrent")
    if target_record.pair() != target:
        raise _journal_err("RollbackTargetMismatch")
    if head.sequence == U64_MAX:
        raise _journal_err("SequenceOverflow")
    return Claim(
        writer,
        transaction,
        idempotency,
        head.sequence,
        head.sequence + 1,
    )


def rollback(
    slot_a: bytes,
    slot_b: bytes,
    cl: Claim,
    target: Pair,
    tick: int,
) -> AppendResult:
    check_claim_shape(cl)
    snap = analyze(slot_a, slot_b)
    head_sequence = snap.head.sequence if snap.head is not None else 0
    if head_sequence != cl.base_sequence:
        raise _journal_err(("WriterConflict", cl.base_sequence, head_sequence))
    checked = claim_rollback(
        slot_a, slot_b, cl.writer, cl.transaction, cl.idempotency, target
    )
    if checked.base_sequence != cl.base_sequence or checked.sequence != cl.sequence:
        raise _journal_err("ClaimMismatch")
    target_record = snap.other
    if target_record is None:
        raise _journal_err("NoRollbackTarget")
    record = Record(
        cl.sequence,
        "RolledBack",
        True,
        cl.transaction,
        cl.idempotency,
        target.generation,
        target.state,
        target_record.min_schema,
        target_record.max_schema,
        tick,
    )
    raw = _encode_record_journal(record)
    target_slot = write_slot_for(snap)
    new_a, new_b = _replace_slot(slot_a, slot_b, target_slot, raw)
    return AppendResult(
        new_a,
        new_b,
        target_slot,
        record,
        Ownership(
            cl.writer,
            record.transaction,
            record.idempotency,
            record.sequence,
            target_slot,
            record.status,
        ),
    )


def simulate_torn_write(old: bytes, new: bytes, written: int) -> bytes:
    old = bytes(old)
    new = bytes(new)
    if len(old) > RECORD_BYTES or len(new) > RECORD_BYTES or written > len(new):
        raise ValueError("simulate_torn_write out of bounds")
    out_len = max(len(old), written)
    out = bytearray(out_len)
    for i in range(out_len):
        if i < written and i < len(new):
            out[i] = new[i]
        elif i < len(old):
            out[i] = old[i]
        else:
            out[i] = 0
    return bytes(out)


# ---- fixture helpers -----------------------------------------------------


def schema(major: int, minor: int) -> Schema:
    return Schema(major, minor)


def make_pair(n: int) -> Pair:
    table = {
        1: Pair(
            Generation(0x1111111111111111, 0x2222222222222222),
            StateRef(schema(1, 0), 1, 0x3333333333333333, 0x4444444444444444),
        ),
        2: Pair(
            Generation(0x5555555555555555, 0x6666666666666666),
            StateRef(schema(2, 0), 2, 0x7777777777777777, 0x8888888888888888),
        ),
        3: Pair(
            Generation(0x9999999999999999, 0xAAAAAAAAAAAAAAAA),
            StateRef(schema(2, 1), 3, 0xBBBBBBBBBBBBBBBB, 0xCCCCCCCCCCCCCCCC),
        ),
    }
    return table[n]


def make_record(
    sequence: int,
    status: str,
    verified: bool,
    transaction: int,
    idempotency: int,
    pair: Pair,
    tick: int,
    min_schema: Schema | None = None,
    max_schema: Schema | None = None,
) -> Record:
    return Record(
        sequence,
        status,
        verified,
        transaction,
        idempotency,
        pair.generation,
        pair.state,
        min_schema or schema(1, 0),
        max_schema or schema(2, 9),
        tick,
    )
