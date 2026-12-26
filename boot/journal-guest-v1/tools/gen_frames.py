#!/usr/bin/env python3
"""Generate bounded serialized recovery frame fixtures for the guest experiment.

Static test-fixture generator, not a recovery implementation. It emits bounded
byte arrays validated against the authoritative golden vector in tracked
components/recovery/recovery_tests.blood. All parsing, selection, replay, and
ownership decisions in the guest call the real staged Blood sources.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / "tools"))
import overlay_common as C  # noqa: E402

FRAMES_BLOOD = BASE / "source/guest/frames.blood"
FRAMES_JSON = BASE / "generated/frames.json"

RECORD_BYTES = 104
BODY_BYTES = 96

STATUS_CODES = {
    "Prepared": 1,
    "Staged": 2,
    "Activating": 3,
    "Ready": 4,
    "Committed": 5,
    "RolledBack": 6,
    "Failed": 7,
    "Recovery": 8,
}

MAGIC = b"BTRC"
VERSION = 1
FNV_OFFSET = 14695981039346656037
FNV_PRIME = 1099511628211

PAIRS = {
    "pair1": {
        "gen_lo": 0x1111111111111111,
        "gen_hi": 0x2222222222222222,
        "schema": (1, 0),
        "epoch": 1,
        "digest_lo": 0x3333333333333333,
        "digest_hi": 0x4444444444444444,
    },
    "pair2": {
        "gen_lo": 0x5555555555555555,
        "gen_hi": 0x6666666666666666,
        "schema": (2, 0),
        "epoch": 2,
        "digest_lo": 0x7777777777777777,
        "digest_hi": 0x8888888888888888,
    },
    "pair3": {
        "gen_lo": 0x9999999999999999,
        "gen_hi": 0xAAAAAAAAAAAAAAAA,
        "schema": (2, 1),
        "epoch": 3,
        "digest_lo": 0xBBBBBBBBBBBBBBBB,
        "digest_hi": 0xCCCCCCCCCCCCCCCC,
    },
}

MIN_SCHEMA = (1, 0)
MAX_SCHEMA = (2, 9)


@dataclass(frozen=True)
class RecordSpec:
    sequence: int
    status: str
    verified: bool
    transaction: int
    idempotency: int
    pair: str
    min_schema: tuple[int, int]
    max_schema: tuple[int, int]
    tick: int


FRAME_SPECS = {
    "COMMITTED_R1": RecordSpec(1, "Committed", True, 11, 101, "pair1", MIN_SCHEMA, MAX_SCHEMA, 1),
    "COMMITTED_R2": RecordSpec(2, "Committed", True, 22, 202, "pair2", MIN_SCHEMA, MAX_SCHEMA, 2),
    "COMMITTED_R3": RecordSpec(3, "Committed", True, 33, 303, "pair3", MIN_SCHEMA, MAX_SCHEMA, 3),
    "PREPARED_R2": RecordSpec(2, "Prepared", False, 22, 202, "pair2", MIN_SCHEMA, MAX_SCHEMA, 2),
    "RECOVERY_R1": RecordSpec(1, "Recovery", False, 11, 101, "pair1", MIN_SCHEMA, MAX_SCHEMA, 1),
    "RECOVERY_R2": RecordSpec(2, "Recovery", False, 55, 505, "pair2", MIN_SCHEMA, MAX_SCHEMA, 2),
    "COMMITTED_MAXM1_R1": RecordSpec(0xFFFFFFFFFFFFFFFF - 1, "Committed", True, 11, 101, "pair1", MIN_SCHEMA, MAX_SCHEMA, 1),
    "COMMITTED_MAXM1_R2": RecordSpec(0xFFFFFFFFFFFFFFFF - 1, "Committed", True, 22, 202, "pair2", MIN_SCHEMA, MAX_SCHEMA, 2),
    "COMMITTED_MAX_R1": RecordSpec(0xFFFFFFFFFFFFFFFF, "Committed", True, 11, 101, "pair1", MIN_SCHEMA, MAX_SCHEMA, 1),
    "PREPARED_MAX_R2": RecordSpec(0xFFFFFFFFFFFFFFFF, "Prepared", False, 44, 404, "pair2", MIN_SCHEMA, MAX_SCHEMA, 2),
}

# Pinned golden vector copied byte-for-byte from components/recovery/recovery_tests.blood.
GOLDEN_RECORD = RecordSpec(1, "Committed", True, 7, 9, "golden", (1, 0), (2, 5), 5)
GOLDEN_PAIR = {
    "gen_lo": 0x1111111111111111,
    "gen_hi": 0x2222222222222222,
    "schema": (1, 0),
    "epoch": 3,
    "digest_lo": 0x3333333333333333,
    "digest_hi": 0x4444444444444444,
}
GOLDEN_BYTES = bytes([
    0x42, 0x54, 0x52, 0x43, 0x01, 0x00, 0x05, 0x01,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
    0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
    0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x02, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x33, 0x33, 0x33, 0x33,
    0x33, 0x33, 0x33, 0x33, 0x44, 0x44, 0x44, 0x44,
    0x44, 0x44, 0x44, 0x44, 0x05, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xb9, 0x40, 0xde, 0x12, 0xe8, 0xd1, 0x06, 0x1b,
])


def tracked_golden(root: Path) -> bytes:
    src = (root / "components/recovery/recovery_tests.blood").read_text()
    match = re.search(r"let expected: \[u8; 104\] = \[(.*?)\]", src, re.S)
    if match is None:
        raise SystemExit("gen_frames: golden vector block not found in tracked recovery tests")
    golden = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})u8", match.group(1)))
    if len(golden) != RECORD_BYTES:
        raise SystemExit("gen_frames: tracked golden vector is not 104 bytes")
    return golden


def fnv1a(data: bytes) -> int:
    h = FNV_OFFSET
    for b in data:
        h = ((h ^ b) * FNV_PRIME) & 0xFFFFFFFFFFFFFFFF
    return h


def u16(v: int) -> bytes:
    return v.to_bytes(2, "little")


def u32(v: int) -> bytes:
    return v.to_bytes(4, "little")


def u64(v: int) -> bytes:
    return v.to_bytes(8, "little")


def encode(spec: RecordSpec, pair: dict | None = None) -> bytes:
    if pair is None:
        pair = PAIRS[spec.pair]
    if spec.status not in STATUS_CODES:
        raise ValueError(f"unknown status {spec.status}")
    if spec.sequence == 0 or spec.transaction == 0 or spec.idempotency == 0:
        raise ValueError("zero identity")
    if (spec.status in ("Ready", "Committed")) and not spec.verified:
        raise ValueError("unverified terminal status")
    body = b"".join([
        MAGIC,
        u16(VERSION),
        bytes([STATUS_CODES[spec.status]]),
        bytes([1 if spec.verified else 0]),
        u64(spec.sequence),
        u64(spec.transaction),
        u64(spec.idempotency),
        u64(pair["gen_lo"]),
        u64(pair["gen_hi"]),
        u16(pair["schema"][0]),
        u16(pair["schema"][1]),
        u16(spec.min_schema[0]),
        u16(spec.min_schema[1]),
        u16(spec.max_schema[0]),
        u16(spec.max_schema[1]),
        u64(pair["epoch"]),
        u64(pair["digest_lo"]),
        u64(pair["digest_hi"]),
        u64(spec.tick),
        u32(0),
    ])
    assert len(body) == BODY_BYTES
    frame = body + u64(fnv1a(body))
    assert len(frame) == RECORD_BYTES
    return frame


def render_frames_blood(frames: dict[str, bytes]) -> str:
    lines = [
        "/// GENERATED by tools/gen_frames.py; do not hand-edit.",
        "/// Static serialized recovery version-1 frames validated against the authoritative golden",
        "/// vector in components/recovery/recovery_tests.blood. Guest decisions call real recovery",
        "/// and journal sources; this file only supplies bounded fixture bytes.",
        "namespace guest.journal;",
        "",
        f"pub const FRAME_BYTES: u64 = {RECORD_BYTES}u64;",
        "",
    ]
    for name, data in frames.items():
        lines.append(f"pub const {name}: [u8; {RECORD_BYTES}] = [")
        for off in range(0, len(data), 13):
            chunk = data[off:off + 13]
            lines.append("    " + ", ".join(f"0x{b:02x}u8" for b in chunk) + ",")
        lines.append("]")
        lines.append("")
    return "\n".join(lines)


def expected_outputs(root: Path | None = None) -> tuple[str, str]:
    if root is None:
        root = C.find_checkout_root(BASE)
    golden = encode(GOLDEN_RECORD, GOLDEN_PAIR)
    if golden != GOLDEN_BYTES:
        raise SystemExit(
            "gen_frames: embedded golden vector mismatch\n"
            f"got  {golden.hex()}\nwant {GOLDEN_BYTES.hex()}"
        )
    if golden != tracked_golden(root):
        raise SystemExit("gen_frames: tracked recovery golden vector mismatch")
    frames = {name: encode(spec) for name, spec in FRAME_SPECS.items()}
    blood = render_frames_blood(frames)
    manifest = {
        "schema": "bloodos.journal-overlay.frames.v1",
        "record_bytes": RECORD_BYTES,
        "golden_vector_sha256": hashlib.sha256(GOLDEN_BYTES).hexdigest(),
        "frames": {
            name: {
                "spec": {
                    "sequence": spec.sequence,
                    "status": spec.status,
                    "verified": spec.verified,
                    "transaction": spec.transaction,
                    "idempotency": spec.idempotency,
                    "pair": spec.pair,
                    "min_schema": list(spec.min_schema),
                    "max_schema": list(spec.max_schema),
                    "tick": spec.tick,
                },
                "bytes_hex": frames[name].hex(),
                "sha256": hashlib.sha256(frames[name]).hexdigest(),
            }
            for name, spec in FRAME_SPECS.items()
        },
    }
    return blood, json.dumps(manifest, indent=2, sort_keys=True) + "\n"


def main() -> int:
    blood, manifest = expected_outputs()
    if "--check" in sys.argv[1:]:
        ok = True
        for path, want in ((FRAMES_BLOOD, blood), (FRAMES_JSON, manifest)):
            if not path.is_file():
                print(f"gen_frames: missing {path.relative_to(BASE)}")
                ok = False
            elif path.read_text() != want:
                print(f"gen_frames: stale generated file {path.relative_to(BASE)}")
                ok = False
        if not ok:
            return 1
        print("gen_frames: generated fixtures match golden vector and current output")
        return 0
    FRAMES_BLOOD.parent.mkdir(parents=True, exist_ok=True)
    FRAMES_JSON.parent.mkdir(parents=True, exist_ok=True)
    FRAMES_BLOOD.write_text(blood)
    FRAMES_JSON.write_text(manifest)
    print(f"gen_frames: wrote {FRAMES_BLOOD.relative_to(BASE)} and {FRAMES_JSON.relative_to(BASE)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
