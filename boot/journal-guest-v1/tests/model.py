"""Test-only static reference model for the guest-journal scenario expectations.

Not product source and not a recovery implementation for guest use. It models the documented
recovery/journal rules only to sanity-check expected outcomes of the guest checks in the
lightweight static pass.
"""
from __future__ import annotations

import struct

RECORD_BYTES = 104
MAGIC = b"BTRC"
STATUS_BY_CODE = {1: "Prepared", 2: "Staged", 3: "Activating", 4: "Ready", 5: "Committed", 6: "RolledBack", 7: "Failed", 8: "Recovery"}
TERMINAL = {"Committed", "RolledBack"}
JOURNAL_TERMINAL = {"Committed", "RolledBack", "Failed"}
SCHEMA_MIN = (1, 0)
SCHEMA_MAX = (2, 9)


def schema_at_least(a, b):
    return a[0] > b[0] or (a[0] == b[0] and a[1] >= b[1])


def fnv1a(data: bytes) -> int:
    h = 14695981039346656037
    for b in data:
        h = ((h ^ b) * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return h


def pair_of(r):
    return (r["gen_lo"], r["gen_hi"], r["schema"], r["epoch"], r["digest_lo"], r["digest_hi"])


def validate(r):
    if r["sequence"] == 0:
        return "InvalidSequence"
    if r["transaction"] == 0:
        return "InvalidTransaction"
    if r["idempotency"] == 0:
        return "InvalidIdempotency"
    if r["gen_lo"] == 0 and r["gen_hi"] == 0:
        return "InvalidGeneration"
    if r["schema"][0] == 0 or r["min_schema"][0] == 0 or r["max_schema"][0] == 0:
        return "InvalidSchemaVersion"
    if r["digest_lo"] == 0 and r["digest_hi"] == 0:
        return "InvalidStateDigest"
    if not schema_at_least(r["max_schema"], r["min_schema"]):
        return "InvalidSchemaRange"
    if not schema_at_least(r["schema"], r["min_schema"]) or not schema_at_least(r["max_schema"], r["schema"]):
        return "InvalidSchemaRange"
    if r["status"] in ("Ready", "Committed") and not r["verified"]:
        return "UnverifiedCommit"
    return None


def decode(raw: bytes):
    if len(raw) < RECORD_BYTES:
        return None, "Truncated"
    if len(raw) > RECORD_BYTES:
        return None, "Oversized"
    if raw[:4] != MAGIC:
        return None, "BadMagic"
    if struct.unpack_from("<H", raw, 4)[0] != 1:
        return None, "UnsupportedVersion"
    status = STATUS_BY_CODE.get(raw[6])
    if status is None:
        return None, "InvalidStatus"
    if raw[7] & 0xFE:
        return None, "InvalidFlags"
    if struct.unpack_from("<I", raw, 92)[0] != 0:
        return None, "ReservedNonZero"
    if struct.unpack_from("<Q", raw, 96)[0] != fnv1a(raw[:96]):
        return None, "BadChecksum"
    r = {
        "sequence": struct.unpack_from("<Q", raw, 8)[0],
        "transaction": struct.unpack_from("<Q", raw, 16)[0],
        "idempotency": struct.unpack_from("<Q", raw, 24)[0],
        "gen_lo": struct.unpack_from("<Q", raw, 32)[0],
        "gen_hi": struct.unpack_from("<Q", raw, 40)[0],
        "schema": struct.unpack_from("<HH", raw, 48),
        "min_schema": struct.unpack_from("<HH", raw, 52),
        "max_schema": struct.unpack_from("<HH", raw, 56),
        "epoch": struct.unpack_from("<Q", raw, 60)[0],
        "digest_lo": struct.unpack_from("<Q", raw, 68)[0],
        "digest_hi": struct.unpack_from("<Q", raw, 76)[0],
        "tick": struct.unpack_from("<Q", raw, 84)[0],
        "status": status,
        "verified": bool(raw[7] & 1),
    }
    err = validate(r)
    if err:
        return None, err
    return r, None


def parse_slot(raw: bytes):
    if len(raw) == 0:
        return {"kind": "empty", "record": None, "error": None}
    r, err = decode(raw)
    if err:
        return {"kind": "malformed", "record": None, "error": err}
    return {"kind": "valid", "record": r, "error": None}


def classify_store(a: bytes, b: bytes):
    pa, pb = parse_slot(a), parse_slot(b)
    if pa["kind"] == "valid" and pb["kind"] == "valid":
        if pa["record"]["sequence"] == pb["record"]["sequence"]:
            cls = ("ambiguous", None, None)
        elif pa["record"]["sequence"] > pb["record"]["sequence"]:
            cls = ("two", ("B", pb["record"], "A", pa["record"]), None)
        else:
            cls = ("two", ("A", pa["record"], "B", pb["record"]), None)
    elif pa["kind"] == "valid":
        cls = ("one", ("A", pa["record"]), None)
    elif pb["kind"] == "valid":
        cls = ("one", ("B", pb["record"]), None)
    elif pa["kind"] == "malformed" or pb["kind"] == "malformed":
        cls = ("corrupt", None, None)
    else:
        cls = ("empty", None, None)
    return pa, pb, cls


def effective_decision(a: bytes, b: bytes):
    pa, pb, (kind, data, _) = classify_store(a, b)
    malformed_a = pa["kind"] == "malformed"
    malformed_b = pb["kind"] == "malformed"
    if kind == "empty":
        return ("RecoveryRequired", "EmptyStore")
    if kind == "corrupt":
        return ("RecoveryRequired", "CorruptStore")
    if kind == "ambiguous":
        return ("RecoveryRequired", "AmbiguousSequence")
    if kind == "one":
        slot, rec = data
        other_malformed = malformed_b if slot == "A" else malformed_a
        if rec["status"] == "Recovery":
            return ("RecoveryRequired", "ExplicitRecovery")
        if rec["status"] in TERMINAL:
            return ("BootSelected", slot, pair_of(rec), rec, "DamagedSlotIgnored" if other_malformed else "Clean")
        return ("RecoveryRequired", "CorruptStore" if other_malformed else "NoCommittedRecord")
    low_slot, low, high_slot, high = data
    if high["status"] == "Recovery":
        return ("RecoveryRequired", "ExplicitRecovery")
    if high["status"] in TERMINAL:
        return ("BootSelected", high_slot, pair_of(high), high, "Clean")
    if low["status"] in TERMINAL:
        return ("BootSelected", low_slot, pair_of(low), low, ("FallbackAfterInterruptedUpdate", high_slot, high))
    return ("RecoveryRequired", "NoCommittedRecord")


def recover(a: bytes, b: bytes):
    return effective_decision(a, b)


def analyze(a: bytes, b: bytes):
    pa, pb = parse_slot(a), parse_slot(b)
    ra, rb = pa["record"], pb["record"]
    if ra is not None and rb is not None:
        if ra["sequence"] >= rb["sequence"]:
            head_slot, head, other_slot, other = "A", ra, "B", rb
        else:
            head_slot, head, other_slot, other = "B", rb, "A", ra
    elif ra is not None:
        head_slot, head, other_slot, other = "A", ra, "B", None
    elif rb is not None:
        head_slot, head, other_slot, other = "B", rb, "A", None
    else:
        head_slot, head, other_slot, other = "A", None, "B", None
    malformed = pa["kind"] == "malformed" or pb["kind"] == "malformed"
    return {"decision": effective_decision(a, b), "head": head, "head_slot": head_slot,
            "other": other, "other_slot": other_slot, "malformed": malformed}


def journal_terminal(status):
    return status in JOURNAL_TERMINAL


def check_normal_writes(snap):
    if snap["malformed"]:
        return ("RecoveryBlocked", "CorruptStore")
    dec = snap["decision"]
    if dec[0] == "BootSelected":
        if dec[4] == "DamagedSlotIgnored":
            return ("RecoveryBlocked", "CorruptStore")
        return None
    reason = dec[1]
    if reason in ("EmptyStore", "NoCommittedRecord"):
        return None
    return ("RecoveryBlocked", reason)


def check_rollback_store(snap):
    if snap["malformed"]:
        return ("RecoveryBlocked", "CorruptStore")
    dec = snap["decision"]
    if dec[0] == "BootSelected":
        if dec[4] == "DamagedSlotIgnored":
            return ("RecoveryBlocked", "CorruptStore")
        return None
    reason = dec[1]
    if reason in ("CorruptStore", "AmbiguousSequence"):
        return ("RecoveryBlocked", reason)
    return None


def claim(a: bytes, b: bytes, writer: int, tx: int, idem: int):
    if writer == 0 or tx == 0 or idem == 0:
        return ("error", "InvalidIdentity")
    snap = analyze(a, b)
    err = check_normal_writes(snap)
    if err:
        return ("error", err)
    head = snap["head"]
    base = head["sequence"] if head else 0
    if base == 0xFFFFFFFFFFFFFFFF:
        return ("error", "SequenceOverflow")
    if head is None:
        return ("ok", {"writer": writer, "transaction": tx, "idempotency": idem, "base_sequence": base, "sequence": base + 1})
    if journal_terminal(head["status"]):
        if tx == head["transaction"]:
            return ("error", "TransactionFinalized")
        if snap["other"] and snap["other"]["transaction"] == tx:
            return ("error", ("SupersededTransaction", tx, head["transaction"], head["sequence"]))
        if head["idempotency"] == idem or (snap["other"] and snap["other"]["idempotency"] == idem):
            return ("error", ("ReplayConflict", "IdempotencyReused"))
        return ("ok", {"writer": writer, "transaction": tx, "idempotency": idem, "base_sequence": base, "sequence": base + 1})
    if tx == head["transaction"]:
        if idem != head["idempotency"]:
            return ("error", ("ReplayConflict", "TransactionIdentityMismatch"))
        return ("ok", {"writer": writer, "transaction": tx, "idempotency": idem, "base_sequence": base, "sequence": base + 1})
    if snap["other"] and snap["other"]["transaction"] == tx:
        return ("error", ("SupersededTransaction", tx, head["transaction"], head["sequence"]))
    return ("error", "TransactionInProgress")


def claim_rollback(a: bytes, b: bytes, writer: int, tx: int, idem: int, target_pair):
    if writer == 0 or tx == 0 or idem == 0:
        return ("error", "InvalidIdentity")
    snap = analyze(a, b)
    err = check_rollback_store(snap)
    if err:
        return ("error", err)
    head = snap["head"]
    if head is None:
        return ("error", "NoRollbackTarget")
    if tx == head["transaction"]:
        return ("error", "TransactionFinalized" if journal_terminal(head["status"]) else "TransactionNotNew")
    if snap["other"] and snap["other"]["transaction"] == tx:
        return ("error", ("SupersededTransaction", tx, head["transaction"], head["sequence"]))
    if head["idempotency"] == idem or (snap["other"] and snap["other"]["idempotency"] == idem):
        return ("error", ("ReplayConflict", "IdempotencyReused"))
    target_record = snap["other"]
    if target_record is None:
        return ("error", "NoRollbackTarget")
    if target_record["status"] not in TERMINAL:
        return ("error", "NoRollbackTarget")
    if not target_record["verified"]:
        return ("error", "RollbackRequiresVerifiedTarget")
    if target_record["sequence"] >= head["sequence"]:
        return ("error", "NoRollbackTarget")
    if head["status"] in TERMINAL and pair_of(head) == target_pair:
        return ("error", "RollbackTargetIsCurrent")
    if pair_of(target_record) != target_pair:
        return ("error", "RollbackTargetMismatch")
    if head["sequence"] == 0xFFFFFFFFFFFFFFFF:
        return ("error", "SequenceOverflow")
    return ("ok", {"writer": writer, "transaction": tx, "idempotency": idem,
                   "base_sequence": head["sequence"], "sequence": head["sequence"] + 1})


def replay_against(existing, cand):
    if existing["transaction"] != cand["transaction"]:
        if existing["idempotency"] == cand["idempotency"]:
            return ("Conflict", "IdempotencyReused")
        return None
    if (existing["idempotency"] != cand["idempotency"] or pair_of(existing) != pair_of(cand)
            or existing["min_schema"] != cand["min_schema"] or existing["max_schema"] != cand["max_schema"]):
        return ("Conflict", "TransactionIdentityMismatch")
    if existing["status"] in TERMINAL:
        if cand["status"] in TERMINAL and existing["status"] == cand["status"]:
            return ("Replay", existing)
        return ("Conflict", "TransactionAlreadyFinalized")
    return None


def replay_store_records(a: bytes, b: bytes, cand):
    pa, pb, (kind, data, _) = classify_store(a, b)
    if kind == "empty":
        return ("Fresh",)
    if kind in ("corrupt", "ambiguous"):
        return ("Conflict", "CorruptStore")
    if kind == "one":
        slot, rec = data
        return replay_against(rec, cand) or ("Fresh",)
    low_slot, low, high_slot, high = data
    first, second = (low, high) if low_slot == "A" else (high, low)
    checks = [replay_against(first, cand), replay_against(second, cand)]
    for c in checks:
        if c and c[0] == "Conflict":
            return c
    for c in checks:
        if c and c[0] == "Replay":
            return c
    return ("Fresh",)


def check_replay(a: bytes, b: bytes, cand):
    err = validate(cand)
    if err:
        return ("error", err)
    dec = effective_decision(a, b)
    if dec[0] == "BootSelected":
        if dec[4] == "DamagedSlotIgnored":
            return ("Conflict", "CorruptStore")
        return replay_store_records(a, b, cand)
    reason = dec[1]
    if reason == "EmptyStore":
        return ("Fresh",)
    if reason == "NoCommittedRecord":
        return replay_store_records(a, b, cand)
    if reason in ("CorruptStore", "AmbiguousSequence"):
        return ("Conflict", "CorruptStore")
    if reason == "ExplicitRecovery":
        return ("Conflict", "ExplicitRecovery")
    raise AssertionError(reason)


def make_candidate(sequence, status, verified, transaction, idempotency, pair, tick):
    gen_lo, gen_hi, schema, epoch, digest_lo, digest_hi = pair
    return {
        "sequence": sequence, "status": status, "verified": verified,
        "transaction": transaction, "idempotency": idempotency,
        "gen_lo": gen_lo, "gen_hi": gen_hi, "schema": schema,
        "min_schema": SCHEMA_MIN, "max_schema": SCHEMA_MAX,
        "epoch": epoch, "digest_lo": digest_lo, "digest_hi": digest_hi,
        "tick": tick,
    }
