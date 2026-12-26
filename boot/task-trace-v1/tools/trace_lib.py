#!/usr/bin/env python3
"""Shared stdlib-only helpers for the boot/task-trace-v1 opt-in overlay.

No compiler, emitter, QEMU, GDB, network, sibling-lane reads/writes, or external
scratch are used by this module when called from fixture tests. It encodes/decodes
the bounded guest trace ABI, verifies both handoff-reserved scratch and trace
windows, parses deterministic GDB capture output, distinguishes raw QEMU
isa-debug-exit codes from guest statuses, and compares the captured trace against
the frozen reference oracle.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LANE = HERE.parent
sys.path.insert(0, str(HERE))
import trace_paths  # noqa: E402

ROOT = trace_paths.find_root(LANE)
ABI_PATH = LANE / "overlay/trace_abi.json"
REL_ORACLE_MODEL = "tools/blood_model.py"
REL_BASELINE_GUEST = "boot/task-guest-v1/overlay/guest/source/guest"
BASELINE_MAIN_SHA256 = (
    "c9c5d3a5f44fdbde8aec03065d534cbdae400da95e0b7b6c3143c0c620a1eb68"
)
REL_ORACLE_TRACE_SHA = "b619c2aa8a8b29defc2881f4f97c881ec48630efe0ad7d4c6c039ab9e66386f8"
MASK64 = (1 << 64) - 1
FNV_OFFSET = 14695981039346656037
FNV_PRIME = 1099511628211
PINNED_QEMU_VERSION_PREFIX = "QEMU emulator version 10.2.1"
EXPECTED_DISJOINT_RANGES = {
    (0x2000000, 0x2001000, "normal stack guard (absent)"),
    (0x2001000, 0x2005000, "normal 4-page stack"),
    (0x2005000, 0x2006000, "handoff page"),
    (0x2006000, 0x2008000, "bitmap backing / slice header slot"),
    (0x2008000, 0x200c000, "handoff-reserved fixed task-guest scratch window"),
    (0x200f000, 0x2010000, "exception stack guard (absent)"),
    (0x2010000, 0x2014000, "IST1 exception stack"),
}
EXPECTED_STACK_LAYOUT = {
    "stack_mapped": (0x2001000, 0x2005000),
    "entry_rsp": 0x2004fe8,
    "rsp0": 0x2004ff0,
    "guard_ranges": {(0x2000000, 0x2001000), (0x200f000, 0x2010000)},
    "reserved_ranges": {
        (0x2005000, 0x2006000), (0x2008000, 0x200c000),
        (0x200c000, 0x200e000), (0x200f000, 0x2014000),
    },
}


def qemu_version_matches(line: str) -> bool:
    """True only for the pinned QEMU 10.2.1 version line (not 10.2.10 et al)."""
    return re.match(r"^QEMU emulator version 10\.2\.1(?:[ (]|$)", str(line).strip()) is not None


class TraceError(AssertionError):
    """Fail-closed trace/capture/exit error with a detection category."""

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind


def require(ok: bool, kind: str, message: str):
    if not ok:
        raise TraceError(kind, message)


def _validate_abi_invariants(abi: dict):
    try:
        rm = abi["reserved_memory"]
        base = _int(rm["base"], "trace base")
        size = int(rm["bytes"])
        words = int(rm["words"])
        hdr = abi["header"]
        rec = abi["record"]
        cap = int(hdr["capacity"])
        expected = int(abi["expected_events"])
        capture = abi["capture"]
        exit_decode = abi["exit_decode"]
        pinned = exit_decode["pinned"]
        failure = abi["failure_status"]
    except (KeyError, TypeError, ValueError) as exc:
        raise TraceError("malformed", f"incomplete trace ABI: {exc}") from exc
    require(base % 0x1000 == 0 and size > 0 and size % 0x1000 == 0
            and size % 8 == 0 and words == size // 8,
            "malformed", "trace ABI region geometry invalid")
    require(int(hdr["words"]) == 8 and int(rec["start_word"]) == 8
            and int(hdr["record_words"]) == int(rec["words"])
            and int(rec["bytes"]) == int(rec["words"]) * 8
            and int(rec["max_used_words"]) == int(hdr["words"]) + cap * int(rec["words"])
            and int(rec["max_used_words"]) <= words,
            "malformed", "trace ABI header/record geometry invalid")
    require(int(hdr["capacity"]) == int(rec["capacity"]) == cap == expected == 50,
            "malformed", "trace ABI capacity/expected events mismatch")
    require(_int(hdr["magic"], "header magic") != _int(rec["magic"], "record magic"),
            "malformed", "trace ABI header/record magic must differ")
    kinds = abi.get("event_kinds")
    decode = abi.get("event_decode")
    subkinds = abi.get("subkinds")
    require(isinstance(kinds, dict) and kinds and isinstance(decode, dict)
            and isinstance(subkinds, dict), "malformed", "trace ABI event tables missing")
    require(set(decode) == set(kinds)
            and set(subkinds).issubset(set(kinds) | {"ERROR"}),
            "malformed", "trace ABI event/subkind tables disagree")
    require(len({int(v) for v in kinds.values()}) == len(kinds),
            "malformed", "trace ABI event kind ids are not distinct")
    # Reservation metadata must describe valid, non-overlapping windows disjoint from trace.
    ranges = rm.get("disjoint_ranges")
    require(isinstance(ranges, list) and ranges, "malformed", "trace ABI disjoint ranges missing")
    parsed = []
    labelled = set()
    for item in ranges:
        require(isinstance(item, list) and len(item) >= 3, "malformed",
                "trace ABI disjoint range malformed")
        lo, hi = _int(item[0], "range start"), _int(item[1], "range end")
        require(isinstance(item[2], str) and item[2], "malformed",
                "trace ABI disjoint range label missing")
        require(0 <= lo < hi and lo % 0x1000 == 0 and hi % 0x1000 == 0,
                "malformed", f"trace ABI disjoint range geometry invalid: {item[:2]!r}")
        require(not (base < hi and lo < base + size), "malformed",
                f"trace region {base:#x}..{base + size:#x} overlaps reserved range "
                f"{lo:#x}..{hi:#x} ({item[2]})")
        parsed.append((lo, hi))
        labelled.add((lo, hi, item[2]))
    for i, (lo, hi) in enumerate(parsed):
        for lo2, hi2 in parsed[i + 1:]:
            require(not (lo < hi2 and lo2 < hi), "malformed",
                    "trace ABI disjoint ranges overlap each other")
    require(len(parsed) == len(EXPECTED_DISJOINT_RANGES)
            and labelled == EXPECTED_DISJOINT_RANGES, "malformed",
            "trace ABI disjoint ranges must be the exact complete reserved set "
            "(guards, stacks, handoff, bitmap, scratch)")
    require(_int(capture["breakpoint_vaddr"], "breakpoint vaddr") == 0x100320,
            "malformed", "capture breakpoint must be fixed 0x100320")
    require(capture.get("qemu_version_prefix") == PINNED_QEMU_VERSION_PREFIX,
            "malformed", "capture QEMU version prefix must be pinned exactly to 10.2.1")
    dump_base = _int(capture["dump_vaddr"], "dump vaddr")
    dump_end = _int(capture["dump_end"], "dump end")
    require(dump_base == base and dump_end == base + size
            and int(capture["dump_bytes"]) == size,
            "malformed", "capture dump range disagrees with reserved trace region")
    require(_int(capture["debug_exit_port"], "debug exit port") == 0x501,
            "malformed", "debug-exit port must be pinned 0x501")
    raw = int(pinned["raw_qemu_exit"])
    status = int(pinned["guest_status"])
    require(raw == 179 and status == 89
            and pinned["raw_exit_token"] == "exit:179",
            "malformed", "pinned raw QEMU exit must be 179 -> guest status 89")
    require(int(pinned["stack_bucket_bytes"]) == 12800
            and list(pinned["stack_measured_bounds"]) == [12289, 12800],
            "malformed", "pinned stack bucket/bounds must be 12800 [12289,12800]")
    guard_encoded = int(exit_decode["guard_encoded_value"])
    guard_raw = int(exit_decode["guard_raw_qemu_exit"])
    require(guard_encoded == 67 and guard_raw == 135
            and guard_raw == ((guard_encoded << 1) | 1),
            "malformed", "guard raw/encoded status must be pinned 135 -> 67")
    fail_status = int(failure["trace_init_or_finish_failure_guest_status"])
    fail_raw = int(failure["trace_failure_raw_qemu_exit"])
    require(fail_status == 64 and fail_raw == 129
            and fail_raw == ((fail_status << 1) | 1) and fail_raw != fail_status,
            "malformed", "trace failure raw/guest status must be pinned 129 -> 64")
    require(fail_status not in range(65, 97) and fail_status != status,
            "malformed", "trace failure status overlaps pass bucket")
    # Reservation integration: the handoff reserved table must include exact entries for
    # both the scratch window [0x2008000,0x200c000) and the bounded trace records region
    # [0x200c000,0x200e000), checked before first scratch/trace use.
    handoff = abi.get("handoff_reservations")
    require(isinstance(handoff, dict), "malformed", "handoff reservation metadata missing")
    try:
        scratch = handoff["scratch"]
        trace_res = handoff["trace"]
        sbase = _int(scratch["base"], "scratch base")
        sbytes = int(scratch["bytes"])
        tbase = _int(trace_res["base"], "trace handoff base")
        tbytes = int(trace_res["bytes"])
        order = handoff["handoff_order"]
    except (KeyError, TypeError, ValueError) as exc:
        raise TraceError("malformed", f"incomplete handoff reservation metadata: {exc}") from exc
    require(sbase == 0x2008000 and sbytes == 0x4000 and int(scratch["pages"]) == 4,
            "malformed", "scratch handoff geometry must be [0x2008000,0x200c000)")
    require(tbase == base == 0x200c000 and tbytes == size == 0x2000
            and int(trace_res["pages"]) == 2,
            "malformed", "trace handoff geometry must equal bounded trace region [0x200c000,0x200e000)")
    require(sbase + sbytes == tbase,
            "malformed", "scratch and trace handoff windows must be contiguous and disjoint")
    require(handoff.get("required_exact_entries") is True
            and handoff.get("guest_check_before_first_scratch_use") is True
            and handoff.get("guest_check_before_first_trace_use") is True,
            "malformed", "handoff exact-entry/guest pre-use checks must all be enabled")
    require(order == ["bitmap", "scratch", "trace", "exception_guard"],
            "malformed", "handoff range order must be bitmap, scratch, trace, exception_guard")
    sfail = int(handoff["failure_guest_status"])
    sraw = int(handoff["failure_raw_qemu_exit"])
    require(sfail == 101 and sraw == ((sfail << 1) | 1) and sfail not in range(65, 97),
            "malformed", "scratch/trace handoff failure status inconsistent")
    named = {}
    for item in ranges:
        lo, hi = _int(item[0], "range start"), _int(item[1], "range end")
        named[(lo, hi)] = str(item[2])
    for lo, hi, label in (
        (0x2006000, 0x2008000, "bitmap backing"),
        (sbase, sbase + sbytes, "handoff scratch"),
        (0x2000000, 0x2001000, "normal stack guard"),
        (0x200f000, 0x2010000, "exception stack guard"),
    ):
        require((lo, hi) in named, "malformed", f"ABI disjoint ranges must include {label}")
        require(not (base < hi and lo < base + size), "malformed",
                f"trace region overlaps {label} {lo:#x}..{hi:#x}")
    require(not (base < sbase + sbytes and sbase < base + size),
            "malformed", "trace region overlaps handoff scratch")
    return abi


def validate_stack_layout(layout: dict, abi: dict) -> dict:
    """Validate overlay stack layout JSON against ABI-reserved/guard windows."""
    require(isinstance(layout, dict), "malformed", "stack layout must be an object")
    require(layout.get("schema") == 1 and layout.get("name") ==
            "bloodos-v3-guest-normal-stack", "malformed", "stack layout schema/name invalid")
    sm = layout.get("stack_mapped")
    require(isinstance(sm, list) and len(sm) == 2, "malformed",
            "stack layout stack_mapped malformed")
    sm_vals = tuple(_int(x, "stack_mapped") for x in sm)
    require(sm_vals == EXPECTED_STACK_LAYOUT["stack_mapped"], "malformed",
            "stack layout stack_mapped must be [0x2001000,0x2005000)")
    require(_int(layout.get("entry_rsp"), "entry_rsp") == EXPECTED_STACK_LAYOUT["entry_rsp"]
            and _int(layout.get("rsp0"), "rsp0") == EXPECTED_STACK_LAYOUT["rsp0"],
            "malformed", "stack layout entry_rsp/rsp0 drift")

    def pairs(key):
        raw = layout.get(key)
        require(isinstance(raw, list), "malformed", f"stack layout {key} missing")
        out = []
        for item in raw:
            require(isinstance(item, list) and len(item) == 2, "malformed",
                    f"stack layout {key} entry malformed")
            lo, hi = _int(item[0], key), _int(item[1], key)
            require(0 <= lo < hi and lo % 0x1000 == 0 and hi % 0x1000 == 0,
                    "malformed", f"stack layout {key} geometry invalid")
            out.append((lo, hi))
        require(len(set(out)) == len(out), "malformed", f"stack layout {key} duplicate")
        return set(out)

    guards = pairs("guard_ranges")
    reserved = pairs("reserved_ranges")
    require(guards == EXPECTED_STACK_LAYOUT["guard_ranges"], "malformed",
            "stack layout guard_ranges must be exactly both absent guards")
    require(reserved == EXPECTED_STACK_LAYOUT["reserved_ranges"], "malformed",
            "stack layout reserved_ranges must exactly cover handoff, scratch, trace, "
            "and exception stack")
    handoff = abi["handoff_reservations"]
    sbase = _int(handoff["scratch"]["base"], "scratch base")
    sbytes = int(handoff["scratch"]["bytes"])
    tbase = _int(handoff["trace"]["base"], "trace base")
    tbytes = int(handoff["trace"]["bytes"])
    require((sbase, sbase + sbytes) in reserved and (tbase, tbase + tbytes) in reserved,
            "malformed", "stack layout reserved_ranges disagree with ABI scratch/trace")
    require(all(not (sm_vals[0] < hi and lo < sm_vals[1]) for lo, hi in reserved | guards),
            "malformed", "stack layout guard/reserved range overlaps mapped stack")
    return {
        "stack_mapped": [hex(sm_vals[0]), hex(sm_vals[1])],
        "guard_ranges": sorted([hex(a), hex(b)] for a, b in guards),
        "reserved_ranges": sorted([hex(a), hex(b)] for a, b in reserved),
        "matches_abi": True,
    }


def load_abi(path: Path = ABI_PATH) -> dict:
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), "malformed", f"missing/symlink ABI {path}")
    try:
        abi = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise TraceError("malformed", f"invalid ABI JSON: {exc}") from exc
    require(abi.get("schema") == 1 and abi.get("type") == "team_task_trace_abi",
            "malformed", "unsupported trace ABI schema/type")
    return _validate_abi_invariants(abi)


def _int(value, label: str) -> int:
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError as exc:
            raise TraceError("malformed", f"bad integer for {label}: {value!r}") from exc
    raise TraceError("malformed", f"bad integer for {label}: {value!r}")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fnv_words(words) -> int:
    h = FNV_OFFSET
    for word in words:
        h = ((h ^ (word & MASK64)) * FNV_PRIME) & MASK64
    return h


class TraceCodec:
    def __init__(self, abi: dict):
        self.abi = abi
        self.base = _int(abi["reserved_memory"]["base"], "trace base")
        self.bytes = int(abi["reserved_memory"]["bytes"])
        self.words_count = self.bytes // 8
        require(self.words_count == int(abi["reserved_memory"]["words"]),
                "malformed", "trace region bytes/words mismatch")
        hdr = abi["header"]
        self.header_words = int(hdr["words"])
        self.header_magic = _int(hdr["magic"], "header magic")
        self.header_version = int(hdr["version"])
        self.header_capacity = int(hdr["capacity"])
        self.header_record_words = int(hdr["record_words"])
        rec = abi["record"]
        self.record_words = int(rec["words"])
        self.record_bytes = int(rec["bytes"])
        self.record_magic = _int(rec["magic"], "record magic")
        self.record_capacity = int(rec["capacity"])
        self.record_start_word = int(rec["start_word"])
        self.max_used_words = int(rec["max_used_words"])
        self.expected_events = int(abi["expected_events"])
        require(self.header_record_words == self.record_words,
                "malformed", "header/record word width mismatch")
        require(self.record_bytes == self.record_words * 8,
                "malformed", "record bytes mismatch")
        require(self.header_words == 8 and self.record_start_word == 8,
                "malformed", "unexpected header/start word")
        require(self.header_capacity == self.record_capacity == self.expected_events,
                "malformed", "trace capacity/expected events disagree")
        require(self.max_used_words == self.header_words
                + self.record_capacity * self.record_words,
                "malformed", "max used words mismatch")
        require(self.max_used_words <= self.words_count,
                "malformed", "trace region too small for bounded records")
        self.kinds = {k: int(v) for k, v in abi["event_kinds"].items()}
        self.kind_names = {v: k for k, v in self.kinds.items()}
        self.subkinds = abi["subkinds"]
        self.error_names = abi["error_names"]
        self.raw_to_events = abi["event_decode"]
        self.exit_pinned = abi["exit_decode"]["pinned"]

    def event_subkind_name(self, kind_name: str, subkind: int) -> str:
        table = self.subkinds.get(kind_name, {})
        for name, value in table.items():
            if int(value) == subkind:
                return name
        return "unknown"

    def encode_event(self, event) -> tuple[int, int, list[int]]:
        """Map one team-task-release oracle event tuple to (kind, subkind, args[7])."""
        e = list(event)
        tag = e[0]
        args = [0] * 7
        if tag == "init":
            sub = self.subkinds["INIT"][e[1]]
            kind = self.kinds["INIT"]
            vals = [int(v) for v in e[2:]]
            if e[1] == "sched":
                require(len(vals) == 4, "malformed", f"bad sched init event {e!r}")
                args = vals + [0, 0, 0]
            else:
                require(len(vals) == 7, "malformed", f"bad ipc init event {e!r}")
                args = vals
            return kind, int(sub), args
        if tag == "spawn":
            kind = self.kinds["SPAWN"]
            args[0], args[1] = int(e[1]), int(e[2])
            return kind, 0, args
        if tag == "pick":
            kind = self.kinds["PICK"]
            args[0], args[1] = int(e[1]), int(e[2])
            return kind, 0, args
        if tag == "create_endpoint":
            kind = self.kinds["CREATE_ENDPOINT"]
            args[0:4] = [int(x) for x in e[1:5]]
            return kind, 0, args
        if tag == "grant":
            kind = self.kinds["GRANT"]
            sub = self.subkinds["GRANT"][e[1]]
            args[0:3] = [int(x) for x in e[2:5]]
            return kind, int(sub), args
        if tag == "tick":
            kind = self.kinds["TICK"]
            sub = self.subkinds["TICK"][e[1]]
            if e[1] == "Idle":
                require(len(e) == 2, "malformed", f"bad idle tick {e!r}")
                return kind, int(sub), args
            args[0], args[1] = int(e[2]), int(e[3])
            return kind, int(sub), args
        if tag == "yield":
            kind = self.kinds["YIELD"]
            args[0] = int(e[1])
            return kind, 0, args
        if tag == "wait":
            kind = self.kinds["WAIT"]
            sub = self.subkinds["WAIT"][e[1]]
            args[0], args[1] = int(e[2]), int(e[3])
            return kind, int(sub), args
        if tag == "wait_status":
            kind = self.kinds["WAIT_STATUS"]
            sub = self.subkinds["WAIT_STATUS"][e[1]]
            return kind, int(sub), args
        if tag == "block":
            kind = self.kinds["BLOCK"]
            args[0], args[1] = int(e[1]), int(e[2])
            return kind, 0, args
        if tag == "send":
            kind = self.kinds["SEND"]
            sub = self.subkinds["SEND"][e[1]]
            args[0], args[1] = int(e[2]), int(e[3])
            args[2] = 1 if bool(e[4]) else 0
            args[3] = int(e[5])
            return kind, int(sub), args
        if tag == "wake":
            kind = self.kinds["WAKE"]
            args[0:3] = [int(x) for x in e[1:4]]
            return kind, 0, args
        if tag == "receive":
            kind = self.kinds["RECEIVE"]
            args[0:4] = [int(x) for x in e[1:5]]
            return kind, 0, args
        if tag == "cancel_wait":
            kind = self.kinds["CANCEL_WAIT"]
            args[0], args[1] = int(e[1]), int(e[2])
            return kind, 0, args
        if tag in ("cancel_wait_error", "send_error", "cancel_error", "pick_error",
                   "close_error"):
            kind = self.kinds[tag.upper()]
            expected = self.error_names[tag.upper()]
            sub = self.subkinds["ERROR"]["expected"] if e[1] == expected else self.subkinds["ERROR"]["unknown"]
            return kind, int(sub), args
        if tag == "exit":
            kind = self.kinds["EXIT"]
            args[0], args[1] = int(e[1]), int(e[2])
            return kind, 0, args
        if tag == "revoke":
            kind = self.kinds["REVOKE"]
            args[0:3] = [int(x) for x in e[1:4]]
            return kind, 0, args
        if tag == "cancel":
            kind = self.kinds["CANCEL"]
            args[0], args[1] = int(e[1]), int(e[2])
            return kind, 0, args
        if tag == "close":
            kind = self.kinds["CLOSE"]
            args[0:4] = [int(x) for x in e[1:5]]
            return kind, 0, args
        if tag == "audit":
            kind = self.kinds["AUDIT"]
            sub = self.subkinds["AUDIT"]["clean"] if e[1] == "clean" else self.subkinds["AUDIT"]["unknown"]
            return kind, int(sub), args
        raise TraceError("malformed", f"unsupported oracle event {e!r}")

    def decode_record(self, kind: int, subkind: int, args: list[int]):
        kind_name = self.kind_names.get(kind)
        if kind_name is None:
            return ["unknown_kind", kind, subkind] + list(args)
        sub_name = self.event_subkind_name(kind_name, subkind)
        if kind_name == "INIT":
            if sub_name == "sched":
                return ["init", "sched"] + args[:4]
            if sub_name == "ipc":
                return ["init", "ipc"] + args[:7]
            return ["init", sub_name] + args[:7]
        if kind_name == "SPAWN":
            return ["spawn", args[0], args[1]]
        if kind_name == "PICK":
            return ["pick", args[0], args[1]]
        if kind_name == "CREATE_ENDPOINT":
            return ["create_endpoint"] + args[:4]
        if kind_name == "GRANT":
            return ["grant", sub_name, args[0], args[1], args[2]]
        if kind_name == "TICK":
            if sub_name == "Idle":
                return ["tick", "Idle"]
            return ["tick", sub_name, args[0], args[1]]
        if kind_name == "YIELD":
            return ["yield", args[0]]
        if kind_name == "WAIT":
            return ["wait", sub_name, args[0], args[1]]
        if kind_name == "WAIT_STATUS":
            return ["wait_status", sub_name]
        if kind_name == "BLOCK":
            return ["block", args[0], args[1]]
        if kind_name == "SEND":
            return ["send", sub_name, args[0], args[1], bool(args[2]), args[3]]
        if kind_name == "WAKE":
            return ["wake", args[0], args[1], args[2]]
        if kind_name == "RECEIVE":
            return ["receive"] + args[:4]
        if kind_name == "CANCEL_WAIT":
            return ["cancel_wait", args[0], args[1]]
        if kind_name in ("CANCEL_WAIT_ERROR", "SEND_ERROR", "CANCEL_ERROR", "PICK_ERROR",
                         "CLOSE_ERROR"):
            expected = self.error_names[kind_name]
            expected_sub = int(self.subkinds["ERROR"]["expected"])
            error = expected if subkind == expected_sub else "Unknown"
            return [kind_name.lower(), error]
        if kind_name == "EXIT":
            return ["exit", args[0], args[1]]
        if kind_name == "REVOKE":
            return ["revoke", args[0], args[1], args[2]]
        if kind_name == "CANCEL":
            return ["cancel", args[0], args[1]]
        if kind_name == "CLOSE":
            return ["close"] + args[:4]
        if kind_name == "AUDIT":
            return ["audit", "clean" if sub_name == "clean" else "unknown"]
        return ["unknown", kind_name, subkind] + list(args)

    def encode_trace(self, events) -> bytes:
        events = list(events)
        require(len(events) <= self.record_capacity, "fabricated",
                f"event count {len(events)} exceeds capacity {self.record_capacity}")
        words = [0] * self.words_count
        words[0] = self.header_magic
        words[1] = self.header_version
        words[2] = self.header_capacity
        words[3] = len(events)
        words[4] = 1
        words[5] = self.record_words
        words[6] = 0
        words[7] = fnv_words(words[0:7])
        for index, event in enumerate(events):
            kind, subkind, args = self.encode_event(event)
            at = self.record_start_word + index * self.record_words
            words[at + 0] = self.record_magic
            words[at + 1] = index + 1
            words[at + 2] = kind
            words[at + 3] = subkind
            for j in range(7):
                words[at + 4 + j] = args[j]
            # words at +11..+14 stay zero (reserved)
            words[at + 15] = fnv_words(words[at:at + 15])
        return struct.pack(f"<{self.words_count}Q", *words)

    def decode_trace(self, blob: bytes) -> dict:
        require(len(blob) == self.bytes, "malformed",
                f"trace blob length {len(blob)} != {self.bytes}")
        words = list(struct.unpack(f"<{self.words_count}Q", blob))
        require(words[0] == self.header_magic, "fabricated",
                f"trace header magic mismatch: {words[0]:#x}")
        require(words[1] == self.header_version, "fabricated",
                f"trace version mismatch: {words[1]}")
        require(words[2] == self.header_capacity, "fabricated",
                f"trace capacity mismatch: {words[2]}")
        require(words[5] == self.record_words, "fabricated",
                f"trace record width mismatch: {words[5]}")
        require(words[4] == 1, "missing",
                "trace not finalized (incomplete/missing runtime capture)")
        require(words[6] == 0, "fabricated", "trace overflow flag set")
        require(words[7] == fnv_words(words[0:7]), "fabricated",
                "trace header checksum mismatch")
        count = words[3]
        require(count <= self.header_capacity, "fabricated",
                f"trace count {count} exceeds capacity")
        records = []
        for index in range(self.header_capacity):
            at = self.record_start_word + index * self.record_words
            rec = words[at:at + self.record_words]
            if index >= count:
                require(all(w == 0 for w in rec), "fabricated",
                    f"fabricated/stale nonzero data in unused trace slot {index}")
                continue
            require(rec[0] == self.record_magic, "fabricated",
                    f"record {index} magic mismatch")
            require(rec[15] == fnv_words(rec[0:15]), "fabricated",
                    f"record {index} checksum mismatch")
            require(all(rec[j] == 0 for j in (11, 12, 13, 14)), "fabricated",
                    f"record {index} reserved words nonzero")
            require(rec[1] != 0, "malformed", f"record {index} sequence zero")
            records.append(rec)
        seqs = [rec[1] for rec in records]
        expected_seqs = list(range(1, count + 1))
        if seqs != expected_seqs:
            if sorted(seqs) == expected_seqs or len(set(seqs)) != len(seqs):
                raise TraceError("reordered",
                    f"record sequence order/duplicate mismatch: {seqs[:8]}... expected 1..{count}")
            if all(1 <= s <= count for s in seqs):
                raise TraceError("missing",
                    f"record sequence gap: {seqs[:8]}... expected 1..{count}")
            raise TraceError("fabricated",
                f"record sequence out of range: {seqs[:8]}... expected 1..{count}")
        events = [self.decode_record(rec[2], rec[3], rec[4:11]) for rec in records]
        require(all(w == 0 for w in words[self.max_used_words:]),
                "fabricated", "nonzero data in reserved trace padding")
        return {
            "count": count,
            "events": events,
            "finalized": True,
            "overflow": False,
            "header_checksum_ok": True,
            "sha256": sha256_bytes(blob),
            "region_bytes": len(blob),
        }

    def compare_events(self, observed, expected) -> dict:
        observed = [list(e) for e in observed]
        expected = [list(e) for e in expected]
        if observed == expected:
            return {
                "match": True,
                "category": "match",
                "observed_events": len(observed),
                "expected_events": len(expected),
            }
        if len(observed) < len(expected):
            raise TraceError("missing",
                f"missing trace records: observed {len(observed)}, expected {len(expected)}")
        if len(observed) > len(expected):
            raise TraceError("fabricated",
                f"extra/fabricated trace records: observed {len(observed)}, expected {len(expected)}")
        # Same length but different content: permutation is reordered; otherwise fabricated.
        if sorted(json.dumps(e, sort_keys=True) for e in observed) == sorted(
                json.dumps(e, sort_keys=True) for e in expected):
            for i, (got, want) in enumerate(zip(observed, expected)):
                if got != want:
                    raise TraceError("reordered",
                        f"reordered trace record at index {i}: expected {want!r} got {got!r}")
        for i, (got, want) in enumerate(zip(observed, expected)):
            if got != want:
                missing = [e for e in expected if e not in observed]
                extra = [e for e in observed if e not in expected]
                if missing and extra:
                    raise TraceError("fabricated",
                        f"fabricated trace record at index {i}: expected {want!r} got {got!r}; "
                        f"missing={missing[:2]!r} extra={extra[:2]!r}")
                raise TraceError("fabricated",
                    f"trace record mismatch at index {i}: expected {want!r} got {got!r}")
        raise TraceError("fabricated", "trace events differ from oracle")


def load_release_oracle(root: Path, pins: dict | None = None) -> dict:
    """Load the vendored portable oracle and baseline guest source read-only."""
    root = Path(root).resolve()
    model_path = LANE / REL_ORACLE_MODEL
    guest_dir = root / REL_BASELINE_GUEST
    require(not model_path.is_symlink() and model_path.is_file(), "oracle",
            f"missing/symlink vendored oracle {REL_ORACLE_MODEL}")
    require(model_path.resolve().is_relative_to(LANE.resolve()), "oracle",
            "vendored oracle escapes portable lane")
    require(guest_dir.is_dir() and not guest_dir.is_symlink(), "oracle",
            f"missing/symlink baseline guest source {REL_BASELINE_GUEST}")
    baseline_main = guest_dir / "main.blood"
    require(baseline_main.is_file() and not baseline_main.is_symlink(), "oracle",
            "missing baseline guest main.blood")
    require(sha256_bytes(baseline_main.read_bytes()) == BASELINE_MAIN_SHA256, "oracle",
            "baseline guest main.blood differs from frozen published source")
    if pins is not None:
        files = pins.get("files", {})
        lane_rel = LANE.resolve().relative_to(root).as_posix()
        for key, path in (
            (f"{lane_rel}/{REL_ORACLE_MODEL}", model_path),
            (f"{REL_BASELINE_GUEST}/main.blood", baseline_main),
        ):
            want = files.get(key)
            require(want is not None, "oracle", f"portable oracle input not pinned: {key}")
            got = sha256_bytes(path.read_bytes())
            require(got == want, "oracle", f"portable oracle input hash mismatch: {key}")
    spec = importlib.util.spec_from_file_location("portable_task_trace_oracle", model_path)
    require(spec is not None and spec.loader is not None, "oracle",
            "cannot load vendored oracle module")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    result = mod.run_actual_sources(root, guest_dir)
    trace = [list(x) for x in result["trace"]]
    require(len(trace) == 50, "oracle", f"oracle trace length {len(trace)} != 50")
    trace_sha = sha256_bytes(json.dumps(trace, sort_keys=True, separators=(",", ":")).encode())
    require(trace_sha == REL_ORACLE_TRACE_SHA, "oracle",
            f"oracle trace hash differs from frozen experiment pin: {trace_sha}")
    return {
        "events": trace,
        "trace_sha256": trace_sha,
        "events_count": len(trace),
        "assertions": result["assertions"] if isinstance(result, dict) else None,
        "oracle_model_sha256": sha256_bytes(model_path.read_bytes()),
        "baseline_guest_main_sha256": BASELINE_MAIN_SHA256,
    }


def decode_qemu_exit(raw_exit: int, *, gdb_rax: int | None = None,
                     gdb_rdx: int | None = None, pinned: dict | None = None,
                     require_pinned: bool = True) -> dict:
    """Decode one raw QEMU process exit (isa-debug-exit) without conflating it with status."""
    require(isinstance(raw_exit, int) and not isinstance(raw_exit, bool)
            and 0 <= raw_exit <= 255, "exit",
            f"raw QEMU exit out of normal range: {raw_exit!r}")
    require((raw_exit & 1) == 1, "exit",
            f"raw QEMU exit {raw_exit} is not an isa-debug-exit encoded odd value")
    guest_status = (raw_exit - 1) // 2
    require(raw_exit != guest_status, "exit",
            f"raw QEMU exit {raw_exit} conflated with guest status {guest_status}")
    result = {
        "raw_qemu_exit": raw_exit,
        "raw_exit_token": f"exit:{raw_exit}",
        "isa_debug_exit_encoded": True,
        "encoding_formula": "(guest_status << 1) | 1",
        "guest_status": guest_status,
        "guest_status_from_raw_exit": guest_status,
        "raw_qemu_exit_is_not_guest_status": True,
        "raw_exit_equals_guest_status": False,
    }
    if 65 <= guest_status <= 96:
        bucket = (guest_status - 64) * 512
        result["stack_bucket_bytes"] = bucket
        result["stack_measured_bounds"] = [bucket - 511, bucket]
    if gdb_rax is not None:
        result["gdb_rax_at_out"] = gdb_rax
        require(gdb_rax == guest_status, "exit",
                f"GDB rax ({gdb_rax}) disagrees with decoded guest status ({guest_status}); "
                "do not treat raw QEMU exit as guest status")
        result["gdb_rax_matches_guest_status"] = True
    if gdb_rdx is not None:
        result["gdb_rdx_at_out"] = gdb_rdx
        require(gdb_rdx == 0x501, "exit", f"unexpected debug-exit port in RDX: {gdb_rdx:#x}")
        result["gdb_rdx_is_debug_exit_port"] = True
    if pinned is not None:
        want_raw = int(pinned["raw_qemu_exit"])
        want_status = int(pinned["guest_status"])
        if require_pinned:
            require(raw_exit == want_raw, "exit",
                    f"raw QEMU exit {raw_exit} != pinned {want_raw}")
            require(guest_status == want_status, "exit",
                    f"guest status {guest_status} != pinned {want_status}")
            require(result.get("stack_bucket_bytes") == int(pinned["stack_bucket_bytes"]),
                    "exit", "decoded stack bucket differs from pinned expectation")
            require(result.get("stack_measured_bounds") == list(pinned["stack_measured_bounds"]),
                    "exit", "decoded stack bounds differ from pinned expectation")
        result["matches_pinned"] = (raw_exit == want_raw and guest_status == want_status)
    return result


def parse_status_token(token: str, *, expected_raw: int | None = None,
                       expected_status: int | None = None) -> dict:
    token = token.strip()
    require(not token.startswith("signal:"), "exit",
            f"signal-style QEMU status refused: {token}")
    require(token != "timeout", "exit", "QEMU timeout is not a normal exit status")
    m = re.fullmatch(r"exit:(\d{1,3})", token)
    require(m is not None, "exit", f"malformed/non-normal QEMU token: {token!r}")
    raw = int(m.group(1))
    decoded = decode_qemu_exit(raw)
    if expected_raw is not None:
        require(decoded["raw_qemu_exit"] == int(expected_raw), "exit",
                f"raw QEMU exit {decoded['raw_qemu_exit']} != expected {expected_raw}")
    if expected_status is not None:
        require(decoded["guest_status"] == int(expected_status), "exit",
                f"decoded guest status {decoded['guest_status']} != expected {expected_status}")
        bucket = (int(expected_status) - 64) * 512 if 65 <= expected_status <= 96 else None
        if bucket is not None:
            require(decoded.get("stack_bucket_bytes") == bucket
                    and decoded.get("stack_measured_bounds") == [bucket - 511, bucket],
                    "exit", "decoded stack bucket/bounds disagree with expected status")
    return decoded


def parse_gdb_capture_log(text: str) -> dict:
    vals = {}
    for line in text.splitlines():
        m = re.fullmatch(r"CAPTURE_(RIP|RAX|RDX|RSP)=([0-9a-fA-Fx]+)", line.strip())
        if m:
            key = m.group(1).lower()
            require(key not in vals, "capture",
                    f"duplicate/ambiguous CAPTURE_{key.upper()} lines in GDB log")
            vals[key] = int(m.group(2), 0)
    for key in ("rip", "rax", "rdx", "rsp"):
        require(key in vals, "capture", f"missing CAPTURE_{key.upper()} in GDB log")
    return vals


def compare_capture(blob: bytes, gdb_log: str, raw_exit_token: str | int,
                    expected_events, abi: dict | None = None) -> dict:
    abi = abi or load_abi()
    codec = TraceCodec(abi)
    gdb = parse_gdb_capture_log(gdb_log)
    require(gdb["rip"] == _int(abi["capture"]["breakpoint_vaddr"], "breakpoint"), "exit",
            f"capture stopped at RIP {gdb['rip']:#x}, not fixed out breakpoint")
    if isinstance(raw_exit_token, int):
        raw = raw_exit_token
    else:
        m = re.fullmatch(r"exit:(\d{1,3})", str(raw_exit_token).strip())
        require(m is not None, "exit", "capture raw exit token is not a normal exit:N")
        raw = int(m.group(1))
    pinned = abi["exit_decode"]["pinned"]
    status = decode_qemu_exit(raw, gdb_rax=gdb["rax"], gdb_rdx=gdb["rdx"],
                              pinned=pinned, require_pinned=True)
    observed = codec.decode_trace(blob)
    require(observed["count"] == len(expected_events) == int(abi["expected_events"]),
            "missing" if observed["count"] < len(expected_events) else "fabricated",
            f"trace record count {observed['count']} != expected {len(expected_events)}")
    comparison = codec.compare_events(observed["events"], expected_events)
    return {
        "status": "PASS",
        "scope": "guest trace capture compared against frozen team-task-release oracle",
        "raw_qemu_exit": status["raw_qemu_exit"],
        "raw_exit_token": status["raw_exit_token"],
        "guest_status": status["guest_status"],
        "raw_vs_guest_status": {
            "raw_qemu_exit": status["raw_qemu_exit"],
            "guest_status": status["guest_status"],
            "distinct": True,
            "raw_exit_is_not_guest_status": True,
            "raw_exit_is_odd_isa_debug_exit_encoding": True,
            "decoded_from_raw_exit": True,
        },
        "exit_decode": status,
        "gdb": {
            "rip": gdb["rip"],
            "rax": gdb["rax"],
            "rdx": gdb["rdx"],
            "rsp": gdb["rsp"],
            "breakpoint_matches_fixed_out": True,
        },
        "trace": {
            "sha256": observed["sha256"],
            "region_bytes": observed["region_bytes"],
            "observed_events": len(observed["events"]),
            "expected_events": len(expected_events),
            "finalized": observed["finalized"],
            "header_checksum_ok": observed["header_checksum_ok"],
            "comparison": comparison,
            "events_sha256": sha256_bytes(
                json.dumps(observed["events"], sort_keys=True, separators=(",", ":")).encode()),
        },
        "oracle": {
            "expected_events": len(expected_events),
            "expected_sha256": sha256_bytes(
                json.dumps([list(e) for e in expected_events], sort_keys=True,
                           separators=(",", ":")).encode()),
        },
    }


def _gdb_filename(path: Path) -> str:
    """Leaf-safe GDB filename quoting (unchanged for normal checkout paths)."""
    text = str(path)
    if re.fullmatch(r"[A-Za-z0-9_./+-]+", text):
        return text
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def build_gdb_script(port: int, dump_path: Path, breakpoint: int = 0x100320,
                     dump_base: int = 0x200c000, dump_end: int = 0x200e000) -> str:
    """Build the deterministic stop/read/dump/detach script in required sequence."""
    return (
        "set pagination off\n"
        "set confirm off\n"
        "set architecture i386:x86-64\n"
        f"target remote 127.0.0.1:{port}\n"
        f"hbreak *{breakpoint:#x}\n"
        "continue\n"
        'printf "CAPTURE_RIP=%#lx\\n", $rip\n'
        'printf "CAPTURE_RAX=%#lx\\n", $rax\n'
        'printf "CAPTURE_RDX=%#lx\\n", $rdx\n'
        'printf "CAPTURE_RSP=%#lx\\n", $rsp\n'
        f"dump binary memory {_gdb_filename(dump_path)} {dump_base:#x} {dump_end:#x}\n"
        "detach\n"
        "quit\n"
    )
