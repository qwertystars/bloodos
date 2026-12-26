#!/usr/bin/env python3
"""Generate reproduction, hidden-boundary, fixed-control, and exhaustion evidence.

Standalone host-side analyzer. It imports the independent byte oracle copied into
this overlay (never a component's own reference model), reads the generated
fixtures plus tracked published recovery/journal golden inputs, and reproduces the
16 historical stale-retention boundaries by simulating the legacy reduced-slice
control against the independent oracle. It writes only fixtures/.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / "tools"))
import overlay_common as C  # noqa: E402

ROOT = C.find_checkout_root(BASE)
FIXTURES = BASE / "fixtures"


def load_oracle():
    spec = importlib.util.spec_from_file_location("journal_overlay_oracle", BASE / "oracle.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules["journal_overlay_oracle"] = mod
    spec.loader.exec_module(mod)
    return mod


O = load_oracle()
U64_MAX = O.U64_MAX


def sha(path: Path) -> str:
    return C.sha256_file(path)


def load_frames(path: Path):
    manifest = json.loads(path.read_text())
    return {
        name: bytes.fromhex(entry["bytes_hex"])
        for name, entry in manifest["frames"].items()
    }


def claim_outcome(a: bytes, b: bytes, writer: int, tx: int, idem: int):
    try:
        c = O.claim(a, b, writer, tx, idem)
        return ("ok", c.writer, c.transaction, c.idempotency, c.base_sequence, c.sequence)
    except O.OracleFail as exc:
        return ("err", exc.error)


def rb_outcome(a: bytes, b: bytes, writer: int, tx: int, idem: int, target):
    try:
        c = O.claim_rollback(a, b, writer, tx, idem, target)
        return ("ok", c.writer, c.transaction, c.idempotency, c.base_sequence, c.sequence)
    except O.OracleFail as exc:
        return ("err", exc.error)


def guest_prefix_write(ram: bytearray, off: int, old_len: int, src: bytes, written: int) -> int:
    out_len = old_len if old_len > written else written
    i = 0
    while i < written and i < len(src):
        ram[off + i] = src[i]
        i += 1
    return out_len


def guest_clear_slot(ram: bytearray, off: int) -> int:
    for i in range(O.RECORD_BYTES):
        ram[off + i] = 0
    return 0


def copy_slot(ram: bytearray, off: int, src: bytes) -> int:
    for i, byte in enumerate(src):
        ram[off + i] = byte
    return len(src)


def prefix_matches(slot: bytes, src: bytes, written: int) -> bool:
    n = min(written, len(src))
    return slot[:n] == src[:n]


def suffix_zeroed(slot: bytes, start: int) -> bool:
    return all(b == 0 for b in slot[start:O.RECORD_BYTES])


def suffix_matches(slot: bytes, old: bytes, start: int) -> bool:
    return slot[start:min(len(old), O.RECORD_BYTES)] == old[start:min(len(old), O.RECORD_BYTES)]


def slot_equals(slot: bytes, want: bytes) -> bool:
    return slot == want


def slot_zeroed(slot: bytes) -> bool:
    return slot == b"\x00" * O.RECORD_BYTES


def mutate_byte(slot: bytes, index: int) -> bytes:
    out = bytearray(slot)
    out[index] ^= 0x01
    return bytes(out)


def full_predicate(slot: bytes, new: bytes, written: int, old: bytes | None) -> bool:
    if old is None:
        return prefix_matches(slot, new, written) and suffix_zeroed(slot, written)
    return prefix_matches(slot, new, written) and suffix_matches(slot, old, written)


def mutation_test(slot: bytes, predicate, written: int):
    """Deliberately mutate written prefix and retained suffix bytes."""
    tested = 0
    detected = 0
    if written > 0:
        idx = written - 1
        tested += 1
        if not predicate(mutate_byte(slot, idx)):
            detected += 1
    if written < O.RECORD_BYTES:
        idx = written
        tested += 1
        if not predicate(mutate_byte(slot, idx)):
            detected += 1
    if tested == 0:
        tested = 1
        if not predicate(mutate_byte(slot, 0)):
            detected += 1
    return tested, detected


PAIR_NAMES = {O.make_pair(n): f"pair{n}" for n in (1, 2, 3)}


def simplify(value):
    if isinstance(value, O.Pair):
        return PAIR_NAMES[value]
    if isinstance(value, O.Claim):
        return {
            "writer": value.writer,
            "transaction": value.transaction,
            "idempotency": value.idempotency,
            "base_sequence": value.base_sequence,
            "sequence": value.sequence,
        }
    if isinstance(value, tuple):
        return [simplify(v) for v in value]
    if isinstance(value, list):
        return [simplify(v) for v in value]
    if isinstance(value, dict):
        return {k: simplify(v) for k, v in value.items()}
    return value


def boot(slot, pair_n, status, seq, tx, idem, tick, diag):
    return (
        "BootSelected",
        slot,
        O.make_pair(pair_n),
        status,
        seq,
        tx,
        idem,
        tick,
        diag,
    )


def golden_check():
    golden_src = (ROOT / "components/recovery/recovery_tests.blood").read_text()
    match = re.search(r"let expected: \[u8; 104\] = \[(.*?)\]", golden_src, re.S)
    assert match is not None
    golden = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})u8", match.group(1)))
    golden_rec = O.Record(
        1, "Committed", True, 7, 9,
        O.Generation(0x1111111111111111, 0x2222222222222222),
        O.StateRef(O.Schema(1, 0), 3, 0x3333333333333333, 0x4444444444444444),
        O.Schema(1, 0), O.Schema(2, 5), 5,
    )
    assert O.encode(golden_rec) == golden
    assert O.decode(golden) == golden_rec
    return golden


def analyze_baseline(pins, frames):
    """Reproduce the historical 16 stale-retention boundaries with the oracle.

    The legacy guest passed old_len=0 after previously-used full slots, so the
    guest slice used a reduced length while the physical 104-byte slot retained
    stale suffix bytes. This simulation keeps the full physical RAM slot beside
    the reduced logical slice and compares the oracle's decisions.
    """
    R1, R2, R3 = frames["COMMITTED_R1"], frames["COMMITTED_R2"], frames["COMMITTED_R3"]
    P2 = frames["PREPARED_R2"]
    ram = bytearray(0x4000)
    guest_clear_slot(ram, 0)
    guest_clear_slot(ram, 104)
    copy_slot(ram, 0, R1)

    specs = {
        1: ("first_install_from_empty_old_len", 0, 0, R2, 5, 55, 505, R1),
        2: ("update_into_empty_slot", 0, 104, R2, 3, 33, 303, None),
        3: ("overwrite_full_slot", 104, 0, R3, 4, 44, 404, None),
        4: ("prepared_update_from_empty_old_len", 0, 104, P2, 3, 33, 303, R2),
    }
    mismatch_rows = {1: [], 2: [], 3: [], 4: []}
    for loop in (1, 2, 3, 4):
        name, old_len, off, target, writer, tx, idem, _leftover = specs[loop]
        if loop == 1:
            copy_slot(ram, 0, R1)
        elif loop == 2:
            copy_slot(ram, 0, R1)
        elif loop == 3:
            copy_slot(ram, 104, R2)
        else:
            copy_slot(ram, 0, R1)
        for written in range(105):
            if loop == 3:
                copy_slot(ram, 0, R1)
            if off == 0:
                len_a = guest_prefix_write(ram, 0, old_len, target, written)
                len_b = 0
            else:
                len_b = guest_prefix_write(ram, 104, old_len, target, written)
                len_a = 104
            slice_a = bytes(ram[0:len_a])
            slice_b = bytes(ram[104:104 + len_b])
            retained_a = bytes(ram[0:104])
            retained_b = bytes(ram[104:208])
            slice_dec = O.recover(slice_a, slice_b).decision
            if off == 0:
                retained_dec = O.recover(retained_a, slice_b).decision
            else:
                retained_dec = O.recover(slice_a, retained_b).decision
            slice_claim = claim_outcome(slice_a, slice_b, writer, tx, idem)
            if off == 0:
                retained_claim = claim_outcome(retained_a, slice_b, writer, tx, idem)
            else:
                retained_claim = claim_outcome(slice_a, retained_b, writer, tx, idem)
            if (slice_dec, slice_claim) != (retained_dec, retained_claim):
                mismatch_rows[loop].append(
                    {
                        "written": written,
                        "logical_len": len_a if off == 0 else len_b,
                        "slice_decision": simplify(slice_dec),
                        "slice_claim": simplify(slice_claim),
                        "retained_decision": simplify(retained_dec),
                        "retained_claim": simplify(retained_claim),
                        "retained_slot_hex": (retained_a if off == 0 else retained_b).hex(),
                    }
                )

    fixed_main = (BASE / "source/guest/main.blood").read_text()
    slot_equals_calls = len(re.findall(r"\bslot_equals\(", fixed_main)) - 1
    hidden = []
    stale_sources = {
        1: ("COMMITTED_R1", "legacy phase left slot A full of COMMITTED_R1"),
        4: ("COMMITTED_R2", "legacy loops 2/3 left slot B full of COMMITTED_R2"),
    }
    for loop in (1, 4):
        name, old_len, off, target, writer, tx, idem, leftover = specs[loop]
        for row in mismatch_rows[loop]:
            hidden.append(
                {
                    "index": len(hidden) + 1,
                    "loop": loop,
                    "loop_name": name,
                    "written": row["written"],
                    "stale_frame": stale_sources[loop][0],
                    "physical_old_source": stale_sources[loop][1],
                    "cause": "legacy prefix_write old_len=0 returns a reduced slice; the fixed "
                    "104-byte physical slot retains prior frame bytes",
                    "guest_slice_decision": row["slice_decision"],
                    "guest_slice_claim": row["slice_claim"],
                    "retained_decision": row["retained_decision"],
                    "retained_claim": row["retained_claim"],
                    "retained_slot_hex": row["retained_slot_hex"],
                    "fixed_controls": [
                        "phase_interruption clears the full target slot before the loop and "
                        "checks prefix_matches + suffix_zeroed at every boundary",
                        "phase_retained_hidden_boundaries exposes old-suffix retention with "
                        "old_len=104 and checks prefix_matches + suffix_matches at every boundary",
                    ],
                }
            )
    assert len(hidden) == 16, len(hidden)
    assert [h["written"] for h in hidden if h["loop"] == 1] == list(range(9))
    assert [h["written"] for h in hidden if h["loop"] == 4] == list(range(7))
    loops = []
    for loop in (1, 2, 3, 4):
        name, old_len, off, target, writer, tx, idem, leftover = specs[loop]
        loops.append(
            {
                "loop": loop,
                "name": name,
                "old_len_arg": old_len,
                "full_retained_mismatch_written": [r["written"] for r in mismatch_rows[loop]],
                "stale_byte_defect": loop in (1, 4),
                "inspects_full_retained_bytes_before_fix": loop == 3,
            }
        )
    obs = pins["historical_baseline"]["observed_defects"]
    inputs = {
        "oracle.py": sha(BASE / "oracle.py"),
        "pins.json": sha(BASE / "pins.json"),
        "generated/frames.json": sha(BASE / "generated/frames.json"),
        "source/guest/main.blood": sha(BASE / "source/guest/main.blood"),
        "components/journal/journal.blood": sha(ROOT / "components/journal/journal.blood"),
        "components/recovery/recovery.blood": sha(ROOT / "components/recovery/recovery.blood"),
        "components/recovery/recovery_tests.blood": sha(
            ROOT / "components/recovery/recovery_tests.blood"
        ),
    }
    doc = {
        "schema": "bloodos.journal-overlay.findings-repro.v1",
        "legacy_simulation": "reduced logical slice (old_len=0) vs full 104-byte physical RAM slot",
        "historical_baseline_pins": pins["historical_baseline"]["files_sha256"],
        "inputs_sha256": inputs,
        "golden_vector_sha256": hashlib.sha256(golden_check()).hexdigest(),
        "golden_vector_validated": True,
        "loops": loops,
        "hidden_boundaries": hidden,
        "summary": {
            "stale_retained_defect_loops": [1, 4],
            "stale_retained_mismatch_boundaries": len(hidden),
            "loop1_hidden_boundaries": [h["written"] for h in hidden if h["loop"] == 1],
            "loop4_hidden_boundaries": [h["written"] for h in hidden if h["loop"] == 4],
            "loop2_fixed_empty_zero_suffix_only_written0": mismatch_rows[2] != [],
            "loop3_full_retained_matches": mismatch_rows[3] == [],
            "baseline_retained_checks_after_failed_ops": obs["retained_checks_after_failed_ops"],
            "baseline_retained_check_assertions": (
                "historical baseline lacked prefix_matches/suffix checks after failed ops; "
                f"fixed source now has {slot_equals_calls} slot_equals call sites"
            ),
            "baseline_sequence_exhaustion_controls_in_guest": obs[
                "sequence_exhaustion_controls_in_guest"
            ],
            "baseline_ram_only_scope_present": obs["ram_only_scope_present"],
            "baseline_runner_checker_hash_key_mismatch": obs[
                "runner_checker_hash_key_mismatch"
            ],
        },
    }
    return doc, hidden


def analyze_fixed(pins):
    frames = load_frames(BASE / "generated/frames.json")
    for required in (
        "COMMITTED_R1", "COMMITTED_R2", "COMMITTED_R3", "PREPARED_R2",
        "RECOVERY_R1", "RECOVERY_R2", "COMMITTED_MAXM1_R1",
        "COMMITTED_MAXM1_R2", "COMMITTED_MAX_R1", "PREPARED_MAX_R2",
    ):
        assert required in frames, required
    R1, R2, R3 = frames["COMMITTED_R1"], frames["COMMITTED_R2"], frames["COMMITTED_R3"]
    P2 = frames["PREPARED_R2"]
    M1_1 = frames["COMMITTED_MAXM1_R1"]
    M1_2 = frames["COMMITTED_MAXM1_R2"]
    MAX1 = frames["COMMITTED_MAX_R1"]
    P_MAX = frames["PREPARED_MAX_R2"]
    p1, p2, p3 = O.make_pair(1), O.make_pair(2), O.make_pair(3)

    loop_results = []

    def run_cleared_loop(label, slot, target, companion_physical, companion_slice, written_checks):
        tested = detected = oracle_matches = 0
        for written in range(105):
            slot_bytes = bytearray(O.RECORD_BYTES)
            slot_bytes[:written] = target[:written]
            slot_bytes = bytes(slot_bytes)
            old = None
            assert full_predicate(slot_bytes, target, written, old)
            t, d = mutation_test(
                slot_bytes, lambda s, w=written: full_predicate(s, target, w, None), written
            )
            tested += t
            detected += d
            slot_slice = target[:written]
            if slot == "A":
                sa, sb = slot_slice, companion_slice
            else:
                sa, sb = companion_slice, slot_slice
            assert written_checks(written, sa, sb)
            oracle_matches += 1
        return {
            "label": label,
            "slot": slot,
            "boundaries": 105,
            "oracle_expectation_matches": oracle_matches,
            "mutations_tested": tested,
            "mutations_detected": detected,
            "full_104_byte_predicate": True,
        }

    def loop1_check(written, a, b):
        dec = O.recover(a, b).decision
        if written == 104:
            want = boot("A", 2, "Committed", 2, 22, 202, 2, "Clean")
            assert dec == want, (written, dec, want)
            assert claim_outcome(a, b, 5, 55, 505) == ("ok", 5, 55, 505, 2, 3)
        elif written == 0:
            assert dec == ("RecoveryRequired", "EmptyStore")
            assert claim_outcome(a, b, 5, 55, 505) == ("ok", 5, 55, 505, 0, 1)
        else:
            assert dec == ("RecoveryRequired", "CorruptStore"), (written, dec)
            assert claim_outcome(a, b, 5, 55, 505) == (
                "err", ("JournalError", ("RecoveryBlocked", "CorruptStore"))
            )
        return True

    loop_results.append(
        run_cleared_loop(
            "loop1_first_install_cleared", "A", R2,
            b"\x00" * O.RECORD_BYTES, b"", loop1_check,
        )
    )

    def loop2_check(written, a, b):
        dec = O.recover(a, b).decision
        if written == 0:
            assert dec == boot("A", 1, "Committed", 1, 11, 101, 1, "Clean")
            assert claim_outcome(a, b, 3, 33, 303) == ("ok", 3, 33, 303, 1, 2)
        elif written == 104:
            assert dec == boot("B", 2, "Committed", 2, 22, 202, 2, "Clean")
            assert claim_outcome(a, b, 3, 33, 303) == ("ok", 3, 33, 303, 2, 3)
        else:
            assert dec == boot("A", 1, "Committed", 1, 11, 101, 1, ("DamagedSlotIgnored", "B")), (written, dec)
            assert claim_outcome(a, b, 3, 33, 303) == (
                "err", ("JournalError", ("RecoveryBlocked", "CorruptStore"))
            )
        return True

    loop_results.append(
        run_cleared_loop(
            "loop2_update_into_empty_cleared", "B", R2, R1, R1, loop2_check,
        )
    )

    tested = detected = oracle_matches = 0
    for written in range(105):
        slot = bytearray(R1)
        slot[:written] = R3[:written]
        slot_bytes = bytes(slot)
        assert full_predicate(slot_bytes, R3, written, R1)
        t, d = mutation_test(
            slot_bytes, lambda s, w=written: full_predicate(s, R3, w, R1), written
        )
        tested += t
        detected += d
        dec = O.recover(slot_bytes, R2).decision
        if written <= 8:
            assert dec == boot("B", 2, "Committed", 2, 22, 202, 2, "Clean")
            assert claim_outcome(slot_bytes, R2, 4, 44, 404) == ("ok", 4, 44, 404, 2, 3)
        elif written == 104:
            assert dec == boot("A", 3, "Committed", 3, 33, 303, 3, "Clean")
            assert claim_outcome(slot_bytes, R2, 4, 44, 404) == ("ok", 4, 44, 404, 3, 4)
        else:
            assert dec == boot("B", 2, "Committed", 2, 22, 202, 2, ("DamagedSlotIgnored", "A"))
            assert claim_outcome(slot_bytes, R2, 4, 44, 404) == (
                "err", ("JournalError", ("RecoveryBlocked", "CorruptStore"))
            )
        oracle_matches += 1
    loop_results.append({
        "label": "loop3_overwrite_full_slot",
        "slot": "A",
        "boundaries": 105,
        "oracle_expectation_matches": oracle_matches,
        "mutations_tested": tested,
        "mutations_detected": detected,
        "full_104_byte_predicate": True,
    })

    def loop4_check(written, a, b):
        dec = O.recover(a, b).decision
        if written == 0:
            assert dec == boot("A", 1, "Committed", 1, 11, 101, 1, "Clean")
            assert claim_outcome(a, b, 3, 33, 303) == ("ok", 3, 33, 303, 1, 2)
        elif written == 104:
            assert dec == boot(
                "A", 1, "Committed", 1, 11, 101, 1,
                ("FallbackAfterInterruptedUpdate", "B", "Prepared", 2, 22),
            )
            assert claim_outcome(a, b, 3, 33, 303) == (
                "err", ("JournalError", "TransactionInProgress")
            )
        else:
            assert dec == boot("A", 1, "Committed", 1, 11, 101, 1, ("DamagedSlotIgnored", "B"))
            assert claim_outcome(a, b, 3, 33, 303) == (
                "err", ("JournalError", ("RecoveryBlocked", "CorruptStore"))
            )
        return True

    loop_results.append(
        run_cleared_loop(
            "loop4_prepared_cleared", "B", P2, R1, R1, loop4_check,
        )
    )

    tested = detected = 0
    dmg_b = (R2[:20] + b"\x00" * (O.RECORD_BYTES - 20))
    assert prefix_matches(dmg_b, R2, 20) and suffix_zeroed(dmg_b, 20)
    t, d = mutation_test(
        dmg_b, lambda s: prefix_matches(s, R2, 20) and suffix_zeroed(s, 20), 20
    )
    tested += t
    detected += d
    assert O.recover(R1, R2[:20]).decision == boot(
        "A", 1, "Committed", 1, 11, 101, 1, ("DamagedSlotIgnored", "B")
    )
    loop_results.append({
        "label": "loop5_damaged_companion",
        "slot": "B",
        "boundaries": 1,
        "oracle_expectation_matches": 1,
        "mutations_tested": tested,
        "mutations_detected": detected,
        "full_104_byte_predicate": True,
    })

    hidden_results = []
    for label, old, new, slot, max_old_boundary in (
        ("stale_loop1_R1_under_R2_prefix", R1, R2, "A", 8),
        ("stale_loop4_R2_under_PREPARED_prefix", R2, P2, "B", 6),
    ):
        exposed = []
        tested = detected = 0
        for written in range(105):
            slot_bytes = bytearray(old)
            slot_bytes[:written] = new[:written]
            slot_bytes = bytes(slot_bytes)
            assert full_predicate(slot_bytes, new, written, old)
            t, d = mutation_test(
                slot_bytes, lambda s, w=written: full_predicate(s, new, w, old), written
            )
            tested += t
            detected += d
            if slot == "A":
                a, b = slot_bytes, b""
            else:
                a, b = R1, slot_bytes
            dec = O.recover(a, b).decision
            if written <= max_old_boundary:
                exposed.append(written)
                if slot == "A":
                    assert dec == boot("A", 1, "Committed", 1, 11, 101, 1, "Clean"), (label, written, dec)
                    assert claim_outcome(a, b, 5, 55, 505) == ("ok", 5, 55, 505, 1, 2)
                else:
                    assert dec == boot("B", 2, "Committed", 2, 22, 202, 2, "Clean"), (label, written, dec)
                    assert claim_outcome(a, b, 3, 33, 303) == ("ok", 3, 33, 303, 2, 3)
            elif written == 104:
                if slot == "A":
                    assert dec == boot("A", 2, "Committed", 2, 22, 202, 2, "Clean")
                    assert claim_outcome(a, b, 5, 55, 505) == ("ok", 5, 55, 505, 2, 3)
                else:
                    assert dec == boot(
                        "A", 1, "Committed", 1, 11, 101, 1,
                        ("FallbackAfterInterruptedUpdate", "B", "Prepared", 2, 22),
                    )
                    assert claim_outcome(a, b, 3, 33, 303) == (
                        "err", ("JournalError", "TransactionInProgress")
                    )
            else:
                if slot == "A":
                    assert dec == ("RecoveryRequired", "CorruptStore"), (label, written, dec)
                    assert claim_outcome(a, b, 5, 55, 505) == (
                        "err", ("JournalError", ("RecoveryBlocked", "CorruptStore"))
                    )
                else:
                    assert dec == boot("A", 1, "Committed", 1, 11, 101, 1, ("DamagedSlotIgnored", "B"))
                    assert claim_outcome(a, b, 3, 33, 303) == (
                        "err", ("JournalError", ("RecoveryBlocked", "CorruptStore"))
                    )
        assert exposed == list(range(max_old_boundary + 1))
        hidden_results.append({
            "label": label,
            "slot": slot,
            "exposed_stale_boundaries": exposed,
            "exposed_count": len(exposed),
            "boundaries": 105,
            "mutations_tested": tested,
            "mutations_detected": detected,
        })
    assert sum(x["exposed_count"] for x in hidden_results) == 16

    snapshot_groups = []
    group_specs = [
        ("phase_empty_failed_claim_rollback", b"\x00" * 104, b"\x00" * 104),
        ("phase_baseline_failed_claims_rollback", R1, b"\x00" * 104),
        ("phase_baseline_replay_controls", R1, b"\x00" * 104),
        ("phase_baseline_transition_checks", R1, b"\x00" * 104),
        ("phase_markers_explicit_recovery_ops", R1, frames["RECOVERY_R2"]),
        ("phase_superseded_ops", frames["RECOVERY_R1"], P2),
        ("phase_ambiguous_equal_sequence_ops", R2, P2),
    ]
    for label, a, b in group_specs:
        tested = detected = 0
        for slot_bytes in (a, b):
            is_zero = slot_bytes == b"\x00" * O.RECORD_BYTES
            predicate = slot_zeroed if is_zero else (lambda s, want=slot_bytes: slot_equals(s, want))
            assert predicate(slot_bytes)
            for idx in (0, 51, 103):
                tested += 1
                if not predicate(mutate_byte(slot_bytes, idx)):
                    detected += 1
        snapshot_groups.append({
            "label": label,
            "snapshot_bytes": 208,
            "slot_a_sha256": hashlib.sha256(a).hexdigest(),
            "slot_b_sha256": hashlib.sha256(b).hexdigest(),
            "mutations_tested": tested,
            "mutations_detected": detected,
        })

    exhaustion = {
        "frames_hex": {
            "max_minus_one_committed_pair1": M1_1.hex(),
            "max_minus_one_committed_pair2": M1_2.hex(),
            "max_committed_pair1": MAX1.hex(),
            "max_prepared_pair2": P_MAX.hex(),
        },
        "max_minus_one_checks": [],
        "max_head_checks": [],
        "torn_max_frame_checks": [],
    }
    for slot in ("A", "B"):
        a, b = (M1_1, b"") if slot == "A" else (b"", M1_1)
        assert O.recover(a, b).decision == boot(slot, 1, "Committed", U64_MAX - 1, 11, 101, 1, "Clean")
        assert claim_outcome(a, b, 5, 55, 505) == ("ok", 5, 55, 505, U64_MAX - 1, U64_MAX)
        exhaustion["max_minus_one_checks"].append({
            "slot": slot,
            "recover_sequence": U64_MAX - 1,
            "claim_base_sequence": U64_MAX - 1,
            "claim_sequence": U64_MAX,
        })
    for slot in ("A", "B"):
        a, b = (MAX1, M1_2) if slot == "A" else (M1_2, MAX1)
        assert O.recover(a, b).decision == boot(slot, 1, "Committed", U64_MAX, 11, 101, 1, "Clean")
        assert claim_outcome(a, b, 3, 33, 303) == (
            "err", ("JournalError", "SequenceOverflow")
        )
        assert rb_outcome(a, b, 3, 33, 303, p2) == (
            "err", ("JournalError", "SequenceOverflow")
        )
        assert rb_outcome(a, b, 3, 33, 303, p3) == (
            "err", ("JournalError", "RollbackTargetMismatch")
        )
        exhaustion["max_head_checks"].append({
            "max_slot": slot,
            "recover_sequence": U64_MAX,
            "claim_next": ["err", ["JournalError", "SequenceOverflow"]],
            "claim_rollback_target_pair2": ["err", ["JournalError", "SequenceOverflow"]],
            "claim_rollback_target_pair3": [
                "err", ["JournalError", "RollbackTargetMismatch"]
            ],
        })
    torn_tested = torn_detected = 0
    for slot in ("A", "B"):
        selected = []
        oracle_matches = 0
        for written in range(105):
            raw = bytearray(O.RECORD_BYTES)
            raw[:written] = MAX1[:written]
            slot_bytes = bytes(raw)
            assert full_predicate(slot_bytes, MAX1, written, None)
            t, d = mutation_test(
                slot_bytes, lambda s, w=written: full_predicate(s, MAX1, w, None), written
            )
            torn_tested += t
            torn_detected += d
            slot_slice = MAX1[:written]
            a, b = (slot_slice, b"") if slot == "A" else (b"", slot_slice)
            rep = O.recover(a, b).decision
            if rep[0] == "BootSelected":
                selected.append(written)
                assert written == 104 and rep == boot(slot, 1, "Committed", U64_MAX, 11, 101, 1, "Clean")
                assert claim_outcome(a, b, 6, 66, 606) == (
                    "err", ("JournalError", "SequenceOverflow")
                )
            elif written == 0:
                assert rep == ("RecoveryRequired", "EmptyStore")
                assert claim_outcome(a, b, 6, 66, 606) == ("ok", 6, 66, 606, 0, 1)
            else:
                assert rep == ("RecoveryRequired", "CorruptStore")
                assert claim_outcome(a, b, 6, 66, 606) == (
                    "err", ("JournalError", ("RecoveryBlocked", "CorruptStore"))
                )
            oracle_matches += 1
        assert selected == [104]
        exhaustion["torn_max_frame_checks"].append({
            "slot": slot,
            "selected_only_at_written": selected,
            "boundaries": 105,
            "oracle_expectation_matches": oracle_matches,
        })

    mut_tested = sum(x["mutations_tested"] for x in loop_results) + sum(
        x["mutations_tested"] for x in hidden_results
    ) + sum(x["mutations_tested"] for x in snapshot_groups) + torn_tested
    mut_detected = sum(x["mutations_detected"] for x in loop_results) + sum(
        x["mutations_detected"] for x in hidden_results
    ) + sum(x["mutations_detected"] for x in snapshot_groups) + torn_detected
    assert mut_tested == mut_detected, (mut_tested, mut_detected)

    fixed_main = (BASE / "source/guest/main.blood").read_text()
    code = "\n".join(
        line for line in fixed_main.splitlines() if not line.lstrip().startswith("///")
    )
    required_tokens = [
        "priv fn prefix_matches",
        "priv fn suffix_zeroed",
        "priv fn suffix_matches",
        "clear_slot(mut ram, SLOT_A_OFF) == 0u64, 29u8",
        "clear_slot(mut ram, SLOT_B_OFF) == 0u64, 44u8",
        "clear_slot(mut ram, SLOT_B_OFF) == 0u64, 48u8",
        "prefix_matches(ram, SLOT_A_OFF, COMMITTED_R2, written), 45u8",
        "suffix_zeroed(ram, SLOT_A_OFF, written), 45u8",
        "prefix_matches(ram, SLOT_B_OFF, COMMITTED_R2, written), 46u8",
        "suffix_zeroed(ram, SLOT_B_OFF, written), 46u8",
        "prefix_matches(ram, SLOT_A_OFF, COMMITTED_R3, written), 47u8",
        "suffix_matches(ram, SLOT_A_OFF, COMMITTED_R1, written), 47u8",
        "prefix_matches(ram, SLOT_B_OFF, PREPARED_R2, written), 49u8",
        "suffix_zeroed(ram, SLOT_B_OFF, written), 49u8",
        "phase_retained_hidden_boundaries",
        "phase_sequence_exhaustion",
        "SequenceOverflow",
        "SEQ_MAX",
        "SEQ_MAX_M1",
        "no block",
        "clearing RAM",
        "discards the store",
        "persistence",
    ]
    missing = [token for token in required_tokens if token not in fixed_main]
    assert not missing, missing

    inputs = {
        "oracle.py": sha(BASE / "oracle.py"),
        "pins.json": sha(BASE / "pins.json"),
        "generated/frames.json": sha(BASE / "generated/frames.json"),
        "source/guest/main.blood": sha(BASE / "source/guest/main.blood"),
        "source/guest/frames.blood": sha(BASE / "source/guest/frames.blood"),
        "components/journal/journal.blood": sha(ROOT / "components/journal/journal.blood"),
        "components/recovery/recovery.blood": sha(ROOT / "components/recovery/recovery.blood"),
        "components/recovery/recovery_tests.blood": sha(
            ROOT / "components/recovery/recovery_tests.blood"
        ),
    }
    return {
        "schema": "bloodos.journal-overlay.fixed-controls.v1",
        "independent_oracle_sha256": sha(BASE / "oracle.py"),
        "fixed_frames_sha256": sha(BASE / "generated/frames.json"),
        "fixed_main_sha256": sha(BASE / "source/guest/main.blood"),
        "fixed_guest_tokens_present": True,
        "published_pins_sha256": pins["files"],
        "loop_results": loop_results,
        "hidden_boundary_controls": hidden_results,
        "failed_operation_snapshot_groups": snapshot_groups,
        "sequence_exhaustion": exhaustion,
        "mutation_summary": {
            "deliberate_stale_byte_mutations_tested": mut_tested,
            "deliberate_stale_byte_mutations_detected": mut_detected,
            "all_detected": mut_tested == mut_detected and mut_tested > 0,
            "scope": "host-side simulation of fixed guest full-104-byte slot assertions; "
                     "does not claim guest execution",
        },
        "ram_only_scope_preserved": True,
        "inputs_sha256": inputs,
    }


def json_dump(doc):
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def expected_outputs():
    pins = C.load_pins(BASE)
    frames = load_frames(BASE / "generated/frames.json")
    repro, hidden = analyze_baseline(pins, frames)
    fixed = analyze_fixed(pins)
    hidden_doc = {
        "schema": "bloodos.journal-overlay.hidden-boundaries.v1",
        "source_reproduction": "fixtures/findings-repro.json",
        "count": len(hidden),
        "boundaries": hidden,
    }
    exhaustion_doc = {
        "schema": "bloodos.journal-overlay.sequence-exhaustion.v1",
        "frames_hex": fixed["sequence_exhaustion"]["frames_hex"],
        "max_minus_one_checks": fixed["sequence_exhaustion"]["max_minus_one_checks"],
        "max_head_checks": fixed["sequence_exhaustion"]["max_head_checks"],
        "torn_max_frame_checks": fixed["sequence_exhaustion"]["torn_max_frame_checks"],
        "guest_coverage": {
            "has_sequence_exhaustion_phase": True,
            "has_max_frames": True,
            "has_max_torn_both_slots_boundaries": True,
        },
        "inputs_sha256": {
            "oracle.py": sha(BASE / "oracle.py"),
            "pins.json": sha(BASE / "pins.json"),
            "source/guest/main.blood": sha(BASE / "source/guest/main.blood"),
            "source/guest/frames.blood": sha(BASE / "source/guest/frames.blood"),
            "generated/frames.json": sha(BASE / "generated/frames.json"),
            "components/journal/journal.blood": sha(ROOT / "components/journal/journal.blood"),
            "components/recovery/recovery.blood": sha(ROOT / "components/recovery/recovery.blood"),
            "components/recovery/recovery_tests.blood": sha(
                ROOT / "components/recovery/recovery_tests.blood"
            ),
        },
    }
    return {
        FIXTURES / "findings-repro.json": json_dump(repro),
        FIXTURES / "hidden-boundaries.json": json_dump(hidden_doc),
        FIXTURES / "fixed-controls.json": json_dump(fixed),
        FIXTURES / "sequence-exhaustion.json": json_dump(exhaustion_doc),
    }


def main() -> int:
    outputs = expected_outputs()
    if "--check" in sys.argv[1:]:
        ok = True
        for path, want in outputs.items():
            if not path.is_file() or path.read_text() != want:
                label = path.relative_to(BASE)
                print(f"analyze_guest: stale or missing {label}", file=sys.stderr)
                ok = False
        if not ok:
            return 1
        print("analyze_guest: fixtures match independent oracle reproduction and fixed controls")
        return 0
    FIXTURES.mkdir(parents=True, exist_ok=True)
    for path, data in outputs.items():
        path.write_text(data)
    print(
        "analyze_guest: wrote fixtures/findings-repro.json, fixtures/hidden-boundaries.json, "
        "fixtures/fixed-controls.json, fixtures/sequence-exhaustion.json"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
