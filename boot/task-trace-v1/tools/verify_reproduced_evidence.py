#!/usr/bin/env python3
"""Independent static verification of archived task-trace reproduced evidence.

Reads only archived evidence bytes and the trace ABI JSON; imports none of the
lane oracle model, compare_oracle, trace_lib, preserve, or source auditors.
Hardcodes the source-derived 50-event observation sequence, fresh artifact
identities, exit decodings, and UNKNOWN stack invariants. No build, QEMU, GDB,
heavy scope, network, external scratch, or Git writes occur.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LANE_DEFAULT = HERE.parent
ROOT_DEFAULT = LANE_DEFAULT.parent.parent
EVIDENCE_REL = "evidence/runtime"
ABI_REL = "overlay/trace_abi.json"

FNV_OFFSET = 14695981039346656037
FNV_PRIME = 1099511628211
MASK64 = (1 << 64) - 1
HEADER_MAGIC = 0x424C4F4454524148
RECORD_MAGIC = 0x424C4F4454524152

TRACE_BLOB_SHA256 = "49d4ffc510f3ebd057c87727ea2c805643ca48a9914a3eb8b6a5d65b871c84d5"
EVENTS_CANONICAL_SHA256 = (
    "b619c2aa8a8b29defc2881f4f97c881ec48630efe0ad7d4c6c039ab9e66386f8")
BASELINE_GUEST_MAIN_SHA256 = (
    "c9c5d3a5f44fdbde8aec03065d534cbdae400da95e0b7b6c3143c0c620a1eb68")
ORACLE_MODEL_SHA256 = (
    "5694aa08350846cc4f521cc9123ed2a133d60654e671efc96ac96b5a913f753f")
REVIEWED_PINS_SHA256 = (
    "b6f4c1e26f21a197c323decc9efdeb3a9453723d383871c7247f4cf1eff652a4")
GUEST_IMAGE_SHA256 = (
    "6708161225f1007793195e42da7d23ef9735f6303bac2931eda2fd767faa5089")
GUEST_PAYLOAD_SHA256 = (
    "9394aeb793c54f258d800afbbb8627778472ecee36cab37a273ceda32abf70b8")
GUARD_IMAGE_SHA256 = (
    "ef67dd72415a29e4ad6ab7ffdb33f7eb08f141ea34a02ff892775f1b38ebe8ff")
GUARD_PAYLOAD_SHA256 = (
    "ff231d094a82bf6e27fe4a3b863990e14619439fff274d7f05a5cd0079f85089")
RESERVATION_PAYLOAD_SHA256 = (
    "0b5dd966976340ab7b51ec93105c27ecb75a0a8bcd9285b097c1dcf526522911")
RESERVATION_IMAGE_SHA256 = (
    "8b70fd80835b0e07dffd5b8aa83a8ffc3d65170e060b3c58cc10549c42f47fcc")
BOOT_EMIT_SHA256 = (
    "f12ce5c42e7ea8ca2c796633501537f11702b614a1a0b80aafd2afd02310380a")
FROZEN_BASELINE_IMAGES = frozenset({
    "027fa9b6d2ef215fa3dd3a872d3dc0a74c858b9b1c7484645b35960d2baab9e8",
    "fea03e95a6f93b74d5ac12062f30287ab2aac576e100b501224b0928c60858fa",
})
BASELINE_GUEST_IMAGE_SHA256 = (
    "027fa9b6d2ef215fa3dd3a872d3dc0a74c858b9b1c7484645b35960d2baab9e8")
BASELINE_GUARD_IMAGE_SHA256 = (
    "fea03e95a6f93b74d5ac12062f30287ab2aac576e100b501224b0928c60858fa")
BASELINE_GUEST_PAYLOAD_SHA256 = (
    "c468ed9f0b171104d018c19fa10944355357dd5ce0b00299e13f55bca5ba5fe2")
FROZEN_QEMU_STATUSES = {
    "guest64a": "exit:179",
    "guest64b": "exit:179",
    "guest128": "exit:179",
    "guard64": "exit:135",
}
FROZEN_STACK_BOUNDS = {
    "available_bytes": 16360,
    "headroom_bytes": 3961,
    "known_allocation_lower_bound_bytes": 12399,
    "max_stack_memory_reference_bytes": 12391,
    "unknown_reachable_count": 5,
}
RUNTIME_EVIDENCE_FILES = frozenset({
    "README.md",
    "capture/capture.json",
    "capture/gdb.cmd",
    "capture/gdb.log",
    "capture/raw-exit.txt",
    "capture/trace.bin",
    "failures/attempt01-cache-env.log",
    "failures/attempt02-unreachable-catch.log",
    "failures/attempt03-unsafe-stack.log",
    "failures/attempt04-preserve-flag.log",
    "failures/first-failure.txt",
    "helper-audit-mutations.json",
    "independent-verify.json",
    "logs/artifact-sha256.txt",
    "logs/boot-emit-build-sha256.txt",
    "logs/capture-verify.log",
    "logs/fresh-preserve.log",
    "logs/qemu-guard64.err",
    "logs/qemu-reservation64.err",
    "logs/qemu-status.txt",
    "logs/reservation-check.log",
    "logs/source-audit.log",
    "logs/stackcheck.log",
    "provenance-check.json",
    "reviewed-corrections.json",
    "run-console.txt",
    "stack.json",
})
GDB_EXPECTED = {"rip": 0x100320, "rax": 89, "rdx": 0x501, "rsp": 0x2004ff0}
RAW_EXIT = 179
GUEST_STATUS = 89
GUARD_RAW_EXIT = 135
GUARD_STATUS = 67
RESERVATION_RAW_EXIT = 201
RESERVATION_STATUS = 100
STACK_MAX_DEPTH = 12623
STACK_MEMORY_REF = 12615
STACK_AVAILABLE = 16360
STACK_HEADROOM = 3737
STACK_UNKNOWN_REACHABLE = 7

# Source-derived 50-event observation sequence from the instrumented guest
# source (init/config helpers, phase_setup, phase_comm, phase_close). No oracle
# model or event JSON is consulted.
EXPECTED_EVENTS = [
    ["init", "sched", 4, 2, 1, 32],
    ["init", "ipc", 2, 8, 4, 4, 12, 2, 3],
    ["spawn", 0, 1], ["spawn", 1, 1], ["spawn", 2, 1],
    ["pick", 0, 1],
    ["create_endpoint", 1, 1, 1, 1],
    ["grant", "send", 2, 1, 0x102],
    ["grant", "receive", 3, 1, 0x103],
    ["tick", "Charged", 0, 1],
    ["yield", 0],
    ["pick", 1, 1],
    ["yield", 1],
    ["pick", 2, 1],
    ["wait", "receive", 1, 1],
    ["wait_status", "Waiting"],
    ["block", 2, 77],
    ["pick", 1, 1],
    ["send", "msg", 1, 1, True, 2],
    ["wait_status", "Ready"],
    ["wake", 2, 1, 77],
    ["yield", 1],
    ["pick", 2, 1],
    ["receive", 0x102, 2, 0x1111, 0x2222],
    ["cancel_wait", 1, 1],
    ["cancel_wait_error", "AlreadyCancelled"],
    ["tick", "Charged", 2, 1],
    ["exit", 2, 1],
    ["pick", 1, 1],
    ["tick", "SliceExpired", 1, 1],
    ["pick", 0, 1],
    ["revoke", 2, 1, 1],
    ["tick", "Charged", 0, 1],
    ["yield", 0],
    ["pick", 1, 1],
    ["send_error", "RevokedHandle"],
    ["block", 1, 88],
    ["pick", 0, 1],
    ["cancel", 1, 1],
    ["cancel_error", "StaleHandle"],
    ["spawn", 1, 2],
    ["cancel_error", "StaleHandle"],
    ["pick_error", "Busy"],
    ["send", "msg", 1, 2, True, 1],
    ["close_error", "TeardownIncomplete"],
    ["close", 1, 1, 2, 0],
    ["exit", 0, 1],
    ["pick", 1, 2],
    ["exit", 1, 2],
    ["audit", "clean"],
]
assert len(EXPECTED_EVENTS) == 50

REVIEWED_FIXED_HASHES = {
    "runner/gated_run.sh":
        "950be3cb8c9c015e6f875ee77ebb65aa44e168238c60345f1a65875cd7010ab9",
    "reservation/guest/main.blood":
        "fcf33f0311eac283fb3d85a031ae24f87107457aa53cd7f0eab370c1559509e9",
    "overlay/guest/source/guest/main.blood":
        "ee7227428aeb7ef681b8789b644f057f1b4d3fbee0cc92052d2a2617aa340004",
    "tools/source_audit.py":
        "cca388184a5a9e2bc1699a5a15d0476e978fbadf0e9573c343d2df870c490ebd",
    "tools/preserve.py":
        "018de7de048b518120079a996d026c8015676c741b885c254c3738726ea7b3e9",
}


class EvidenceError(AssertionError):
    pass


def require(ok, message):
    if not ok:
        raise EvidenceError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fnv_words(words) -> int:
    h = FNV_OFFSET
    for word in words:
        h = ((h ^ (word & MASK64)) * FNV_PRIME) & MASK64
    return h


def decode_exit(raw: int, label: str) -> int:
    require(isinstance(raw, int) and not isinstance(raw, bool)
            and 0 <= raw <= 255 and raw & 1 == 1,
            f"{label}: raw QEMU exit not an odd isa-debug-exit value: {raw!r}")
    status = (raw - 1) // 2
    require(raw != status, f"{label}: raw QEMU exit conflated with guest status")
    return status


def decode_events(abi: dict, blob: bytes):
    require(len(blob) == 8192, f"trace blob length {len(blob)} != 8192")
    words = list(struct.unpack("<1024Q", blob))
    header = abi["header"]
    record = abi["record"]
    require(words[0] == int(header["magic"], 0) == HEADER_MAGIC,
            "trace header magic mismatch")
    require(words[1] == int(header["version"]) == 1, "trace header version mismatch")
    require(words[2] == int(header["capacity"]) == 50, "trace header capacity mismatch")
    require(words[4] == 1, "trace not finalized")
    require(words[5] == int(header["record_words"]) == 16, "trace record width mismatch")
    require(words[6] == 0, "trace overflow flag set")
    require(words[7] == fnv_words(words[0:7]), "trace header checksum mismatch")
    count = words[3]
    require(count == 50, f"trace count {count} != 50")
    require(int(record["start_word"]) == 8, "trace record start mismatch")
    for index in range(50):
        at = 8 + index * 16
        rec = words[at:at + 16]
        require(rec[0] == int(record["magic"], 0) == RECORD_MAGIC,
                f"trace record {index} magic mismatch")
        require(rec[1] == index + 1, f"trace record sequence mismatch at {index}")
        require(rec[15] == fnv_words(rec[0:15]),
                f"trace record {index} checksum mismatch")
        require(rec[11:15] == [0, 0, 0, 0],
                f"trace record {index} reserved words nonzero")
    require(all(word == 0 for word in words[808:]),
            "trace unused slot or padding word nonzero")
    kind_names = {int(v): k for k, v in abi["event_kinds"].items()}
    subkinds = abi["subkinds"]
    error_names = abi["error_names"]
    events = []
    for index in range(50):
        at = 8 + index * 16
        rec = words[at:at + 16]
        kind_num, sub = rec[2], rec[3]
        a = rec[4:11]
        kind = kind_names.get(kind_num)
        require(kind is not None, f"unknown trace event kind {kind_num}")
        def sub_name(table):
            return next(n for n, v in subkinds[table].items() if int(v) == sub)
        if kind == "INIT":
            name = sub_name("INIT")
            events.append(["init", name] + (a[:4] if name == "sched" else a[:7]))
        elif kind == "SPAWN":
            events.append(["spawn", a[0], a[1]])
        elif kind == "PICK":
            events.append(["pick", a[0], a[1]])
        elif kind == "CREATE_ENDPOINT":
            events.append(["create_endpoint"] + a[:4])
        elif kind == "GRANT":
            events.append(["grant", sub_name("GRANT"), a[0], a[1], a[2]])
        elif kind == "TICK":
            name = sub_name("TICK")
            events.append(["tick", name] + ([] if name == "Idle" else [a[0], a[1]]))
        elif kind == "YIELD":
            events.append(["yield", a[0]])
        elif kind == "WAIT":
            events.append(["wait", sub_name("WAIT"), a[0], a[1]])
        elif kind == "WAIT_STATUS":
            events.append(["wait_status", sub_name("WAIT_STATUS")])
        elif kind == "BLOCK":
            events.append(["block", a[0], a[1]])
        elif kind == "SEND":
            events.append(["send", sub_name("SEND"), a[0], a[1], bool(a[2]), a[3]])
        elif kind == "WAKE":
            events.append(["wake", a[0], a[1], a[2]])
        elif kind == "RECEIVE":
            events.append(["receive"] + a[:4])
        elif kind == "CANCEL_WAIT":
            events.append(["cancel_wait", a[0], a[1]])
        elif kind in ("CANCEL_WAIT_ERROR", "SEND_ERROR", "CANCEL_ERROR",
                      "PICK_ERROR", "CLOSE_ERROR"):
            expected_sub = int(subkinds["ERROR"]["expected"])
            expected_name = error_names[kind]
            events.append([kind.lower(),
                           expected_name if sub == expected_sub else "Unknown"])
        elif kind == "EXIT":
            events.append(["exit", a[0], a[1]])
        elif kind == "REVOKE":
            events.append(["revoke", a[0], a[1], a[2]])
        elif kind == "CANCEL":
            events.append(["cancel", a[0], a[1]])
        elif kind == "CLOSE":
            events.append(["close"] + a[:4])
        elif kind == "AUDIT":
            events.append(["audit", "clean" if sub_name("AUDIT") == "clean" else "unknown"])
        else:
            raise EvidenceError(f"unsupported trace event kind {kind}")
    return events, words[7]


def parse_gdb_log(text: str) -> dict:
    vals = {}
    for line in text.splitlines():
        m = re.fullmatch(r"CAPTURE_(RIP|RAX|RDX|RSP)=([0-9a-fA-Fx]+)", line.strip())
        if m:
            key = m.group(1).lower()
            require(key not in vals, f"duplicate CAPTURE_{key.upper()} in GDB log")
            vals[key] = int(m.group(2), 0)
    require(set(vals) == set(GDB_EXPECTED), f"GDB capture markers incomplete: {sorted(vals)}")
    require(vals == GDB_EXPECTED, f"GDB capture values mismatch: {vals}")
    return vals


def parse_hash_lines(text: str, *, label_first: bool = False) -> dict:
    out = {}
    regex = re.compile(r"[0-9a-f]{64}")
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        require(len(parts) == 2, f"malformed hash line: {line!r}")
        label, digest = (parts[0], parts[1]) if label_first else (parts[1], parts[0])
        require(regex.fullmatch(digest) is not None, f"malformed hash digest: {line!r}")
        require(label not in out, f"duplicate hash line: {label}")
        out[label] = digest
    return out


def verify_observation(abi: dict, blob: bytes) -> dict:
    blob_sha = sha256_bytes(blob)
    require(blob_sha == TRACE_BLOB_SHA256,
            f"trace blob identity mismatch: {blob_sha} != {TRACE_BLOB_SHA256}")
    events, header_digest = decode_events(abi, blob)
    require(events == EXPECTED_EVENTS,
            "decoded trace events differ from source-derived expected sequence")
    canonical = sha256_bytes(
        json.dumps(events, sort_keys=True, separators=(",", ":")).encode())
    require(canonical == EVENTS_CANONICAL_SHA256,
            f"canonical observed-event hash mismatch: {canonical}")
    return {
        "events": len(events),
        "trace_blob_sha256": blob_sha,
        "events_canonical_sha256": canonical,
        "header_digest": hex(header_digest),
        "finalized": True,
        "checksums_ok": True,
        "reserved_and_padding_zero": True,
    }


def read_evidence_file(base: Path, rel: str) -> bytes:
    path = base / rel
    require(not path.is_symlink() and path.is_file(),
            f"missing or symlinked evidence file: {rel}")
    return path.read_bytes()


def verify_archive_completeness(evidence_dir: Path) -> None:
    root = Path(evidence_dir)
    actual = set()
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        require(not p.is_symlink(), f"symlinked archive entry refused: {rel}")
        if p.is_dir():
            continue
        require(p.is_file(), f"non-file archive entry refused: {rel}")
        actual.add(rel)
    expected = set(RUNTIME_EVIDENCE_FILES)
    missing = sorted(expected - actual)
    extra = sorted(actual - expected)
    require(not missing and not extra,
            f"archive completeness mismatch: missing={missing} extra={extra}")


def verify_evidence_dir(evidence_dir: Path, abi_path: Path) -> dict:
    evidence_dir = Path(evidence_dir)
    require(evidence_dir.is_dir() and not evidence_dir.is_symlink(),
            "evidence directory missing/symlink")
    verify_archive_completeness(evidence_dir)
    readme = read_evidence_file(evidence_dir, "README.md").decode()
    require("UNKNOWN" in readme and "full_stack_safety_pass=false" in readme,
            "runtime evidence README UNKNOWN non-claim missing")
    abi_path = Path(abi_path)
    require(abi_path.is_file() and not abi_path.is_symlink(), "trace ABI missing/symlink")
    abi = json.loads(abi_path.read_text())

    # ABI pinned identity/exit/observation/reservation invariants.
    require(int(abi["reserved_memory"]["base"], 0) == 0x200c000
            and int(abi["reserved_memory"]["bytes"]) == 8192,
            "ABI trace region geometry drift")
    require(abi["capture"]["breakpoint_vaddr"] == "0x100320"
            and abi["capture"]["debug_exit_port"] == "0x501"
            and abi["capture"]["dump_vaddr"] == "0x200c000"
            and abi["capture"]["dump_end"] == "0x200e000"
            and abi["capture"]["qemu_version_prefix"] == "QEMU emulator version 10.2.1",
            "ABI capture identity drift")
    require(abi["exit_decode"]["pinned"]["raw_qemu_exit"] == RAW_EXIT
            and abi["exit_decode"]["pinned"]["guest_status"] == GUEST_STATUS
            and abi["exit_decode"]["pinned"]["raw_exit_token"] == "exit:179",
            "ABI pinned exit drift")
    require(decode_exit(RAW_EXIT, "guest") == GUEST_STATUS
            and decode_exit(GUARD_RAW_EXIT, "guard") == GUARD_STATUS
            and abi["exit_decode"]["guard_encoded_value"] == GUARD_STATUS
            and abi["exit_decode"]["guard_raw_qemu_exit"] == GUARD_RAW_EXIT,
            "guest/guard exit invariant drift")
    require(decode_exit(RESERVATION_RAW_EXIT, "reservation") == RESERVATION_STATUS
            and abi["failure_status"]["trace_init_or_finish_failure_guest_status"] == 64
            and abi["failure_status"]["trace_failure_raw_qemu_exit"] == 129
            and abi["handoff_reservations"]["failure_guest_status"] == 101
            and abi["handoff_reservations"]["failure_raw_qemu_exit"] == 203
            and decode_exit(129, "trace-failure") == 64
            and decode_exit(203, "handoff-failure") == 101,
            "exit decode/failure invariant drift")
    require(abi["preservation"]["static_stack_status"] == "UNKNOWN"
            and abi["preservation"]["full_stack_safety_pass"] is False
            and abi["preservation"]["runtime_trace_resolves_static_unknown"] is False,
            "ABI static stack must stay UNKNOWN/false")

    # Raw capture observation/identity/exit.
    blob = read_evidence_file(evidence_dir, "capture/trace.bin")
    observation = verify_observation(abi, blob)
    gdb_log = read_evidence_file(evidence_dir, "capture/gdb.log").decode()
    gdb = parse_gdb_log(gdb_log)
    raw_token = read_evidence_file(evidence_dir, "capture/raw-exit.txt").decode().strip()
    require(raw_token == "exit:179", f"raw exit evidence mismatch: {raw_token!r}")
    gdb_cmd = read_evidence_file(evidence_dir, "capture/gdb.cmd").decode()
    require("target remote 127.0.0.1:" in gdb_cmd
            and "hbreak *0x100320" in gdb_cmd
            and gdb_cmd.index("continue") < gdb_cmd.index("CAPTURE_RIP=")
            and gdb_cmd.index("CAPTURE_RSP=") < gdb_cmd.index("dump binary memory ")
            and gdb_cmd.index("dump binary memory ") < gdb_cmd.index("detach")
            and " 0x200c000 0x200e000" in gdb_cmd and "quit" in gdb_cmd,
            "GDB capture script identity/sequence drift")
    capture = json.loads(read_evidence_file(evidence_dir, "capture/capture.json"))
    require(capture["status"] == "PASS" and capture["schema"] == 1
            and capture["type"] == "team_task_trace_comparison"
            and capture.get("qemu_executed") is True and capture.get("gdb_executed") is True
            and capture.get("instrumentation_built") is True,
            "capture status/scope mismatch")
    require(capture["artifact"]["image_sha256"] == GUEST_IMAGE_SHA256
            and capture["artifact"]["basename"] == "guest-tasks-image.elf"
            and capture["artifact_substitution_refused"] is True
            and capture["pins_verified"] is True
            and capture["pins_sha256"] == REVIEWED_PINS_SHA256,
            "capture artifact/pins identity mismatch")
    require(capture["trace"]["sha256"] == TRACE_BLOB_SHA256
            and capture["trace"]["events_sha256"] == EVENTS_CANONICAL_SHA256
            and capture["trace"]["region_bytes"] == 8192
            and capture["trace"]["observed_events"] == 50
            and capture["trace"]["expected_events"] == 50
            and capture["trace"]["finalized"] is True
            and capture["trace"]["header_checksum_ok"] is True
            and capture["trace"]["comparison"]["match"] is True
            and capture["trace"]["comparison"]["category"] == "match"
            and capture["trace"]["comparison"]["expected_events"] == 50
            and capture["trace"]["comparison"]["observed_events"] == 50,
            "capture trace observation mismatch")
    require(capture["oracle"]["events"] == 50
            and capture["oracle"]["expected_events"] == 50
            and capture["oracle"]["expected_sha256"] == EVENTS_CANONICAL_SHA256
            and capture["oracle"]["trace_sha256"] == EVENTS_CANONICAL_SHA256
            and capture["oracle"]["baseline_guest_main_sha256"] == BASELINE_GUEST_MAIN_SHA256
            and capture["oracle"]["oracle_model_sha256"] == ORACLE_MODEL_SHA256,
            "capture oracle identity mismatch (oracle substitution refused)")
    require(capture["raw_qemu_exit"] == RAW_EXIT
            and capture["guest_status"] == GUEST_STATUS
            and capture["raw_exit_token"] == "exit:179",
            "capture raw exit/status mismatch")
    require(capture["gdb"]["rip"] == GDB_EXPECTED["rip"]
            and capture["gdb"]["rax"] == GDB_EXPECTED["rax"]
            and capture["gdb"]["rdx"] == GDB_EXPECTED["rdx"]
            and capture["gdb"]["rsp"] == GDB_EXPECTED["rsp"]
            and capture["gdb"]["breakpoint_matches_fixed_out"] is True,
            "capture GDB identity mismatch")
    ex = capture["exit_decode"]
    require(ex["raw_qemu_exit"] == RAW_EXIT and ex["guest_status"] == GUEST_STATUS
            and ex["raw_exit_token"] == "exit:179"
            and ex["encoding_formula"] == "(guest_status << 1) | 1"
            and ex["raw_exit_equals_guest_status"] is False
            and ex["raw_qemu_exit_is_not_guest_status"] is True
            and ex["gdb_rax_at_out"] == GUEST_STATUS
            and ex["gdb_rax_matches_guest_status"] is True
            and ex["gdb_rdx_at_out"] == 0x501 and ex["gdb_rdx_is_debug_exit_port"] is True
            and ex["guest_status_from_raw_exit"] == GUEST_STATUS
            and ex["isa_debug_exit_encoded"] is True and ex["matches_pinned"] is True
            and ex["stack_bucket_bytes"] == 12800
            and ex["stack_measured_bounds"] == [12289, 12800],
            "capture exit decode mismatch")
    rv = capture["raw_vs_guest_status"]
    require(rv["raw_qemu_exit"] == RAW_EXIT and rv["guest_status"] == GUEST_STATUS
            and rv["distinct"] is True and rv["raw_exit_is_not_guest_status"] is True
            and rv["raw_exit_is_odd_isa_debug_exit_encoding"] is True
            and rv["decoded_from_raw_exit"] is True,
            "capture raw-vs-status distinction mismatch")
    pres = capture["preservation"]
    require(pres["status"] == "PASS" and pres["wx_preserved"] is True
            and pres["guard_pages_preserved_absent"] is True
            and pres["guard_handler_preserved"] is True
            and pres["trace_region_preserved_rw_nx"] is True
            and pres["guest_image"]["image_sha256"] == BASELINE_GUEST_IMAGE_SHA256
            and pres["guest_image"]["payload_sha256"] == BASELINE_GUEST_PAYLOAD_SHA256
            and pres["guest_image"]["wx_ok"] is True
            and pres["guest_image"]["guard_pages_absent"] is True
            and pres["guest_image"]["guard_handler_ok"] is True
            and pres["guest_image"]["trace_region_mapped_rw_nx"] is True
            and pres["guest_image"]["guard_exit_value"] == GUARD_STATUS
            and pres["guard_image"]["image_sha256"] == BASELINE_GUARD_IMAGE_SHA256
            and pres["guard_image"]["payload_sha256"] == GUARD_PAYLOAD_SHA256
            and pres["guard_image"]["wx_ok"] is True
            and pres["guard_image"]["guard_pages_absent"] is True
            and pres["guard_image"]["guard_handler_ok"] is True
            and pres["guard_image"]["trace_region_mapped_rw_nx"] is True
            and pres["guard_image"]["guard_exit_value"] == GUARD_STATUS,
            "capture baseline preservation image mismatch")
    fz = pres["frozen_qemu_evidence"]
    require(re.fullmatch(
                r"qemu_version QEMU emulator version 10\.2\.1(?:[ (]|$).*",
                fz["qemu_version"]) is not None
            and fz["statuses"] == FROZEN_QEMU_STATUSES
            and fz["guest_raw_qemu_exit"] == RAW_EXIT
            and fz["guard_raw_qemu_exit"] == GUARD_RAW_EXIT
            and fz["guest_status"] == GUEST_STATUS
            and fz["guard_encoded_value"] == GUARD_STATUS
            and fz["raw_vs_guest_status_distinct"] is True
            and fz["guest_stack_bucket_bytes"] == 12800
            and fz["guest_stack_measured_bounds"] == [12289, 12800],
            "capture baseline frozen QEMU evidence mismatch")
    ss = pres["static_stack"]
    require(ss["status"] == "UNKNOWN"
            and ss["full_stack_safety_pass"] is False
            and ss["runtime_trace_resolves_static_unknown"] is False
            and ss["reason"] == "unresolved_reachable_stack_or_call_unknown"
            and all(ss[k] == v for k, v in FROZEN_STACK_BOUNDS.items()),
            "capture baseline static stack UNKNOWN/bounds mismatch")
    tr = pres["trace_reservation"]
    require(tr["base"] == "0x200c000" and tr["bytes"] == 8192
            and tr["bitmap_and_guards_named"] is True
            and tr["overlap_free"] is True
            and tr["scratch_and_trace_handoff_reserved"] is True
            and tr["disjoint_ranges_checked"] == 7
            and tr["scratch_handoff_base"] == "0x2008000"
            and tr["scratch_handoff_bytes"] == 16384
            and tr["trace_handoff_base"] == "0x200c000"
            and tr["trace_handoff_bytes"] == 8192,
            "capture baseline trace reservation mismatch")

    # Fresh artifact identity + preserve + stack UNKNOWN.
    fresh = json.loads(read_evidence_file(evidence_dir, "logs/fresh-preserve.log"))
    require(fresh["wx_preserved"] is True
            and fresh["guard_pages_preserved_absent"] is True
            and fresh["guard_handler_preserved"] is True
            and fresh["trace_region_preserved_rw_nx"] is True
            and fresh["guest_image"]["image_sha256"] == GUEST_IMAGE_SHA256
            and fresh["guest_image"]["payload_sha256"] == GUEST_PAYLOAD_SHA256
            and fresh["guest_image"]["wx_ok"] is True
            and fresh["guest_image"]["guard_pages_absent"] is True
            and fresh["guest_image"]["guard_handler_ok"] is True
            and fresh["guest_image"]["trace_region_mapped_rw_nx"] is True
            and fresh["guard_image"]["image_sha256"] == GUARD_IMAGE_SHA256
            and fresh["guard_image"]["payload_sha256"] == GUARD_PAYLOAD_SHA256
            and fresh["guard_image"]["wx_ok"] is True
            and fresh["guard_image"]["guard_pages_absent"] is True
            and fresh["guard_image"]["guard_handler_ok"] is True
            and fresh["guard_image"]["trace_region_mapped_rw_nx"] is True
            and fresh["static_stack"]["status"] == "UNKNOWN"
            and fresh["static_stack"]["full_stack_safety_pass"] is False
            and fresh["static_stack"]["runtime_trace_resolves_static_unknown"] is False,
            "fresh preserve artifact/stack mismatch")
    require(fresh["guest_image"]["image_sha256"] ==
            capture["artifact"]["image_sha256"],
            "mismatched capture/fresh-preserve guest image identity")
    hashes = parse_hash_lines(
        read_evidence_file(evidence_dir, "logs/artifact-sha256.txt").decode())
    require(hashes == {
        "guest-tasks-payload.elf": GUEST_PAYLOAD_SHA256,
        "guest-tasks-image.elf": GUEST_IMAGE_SHA256,
        "guest-guard-payload.elf": GUARD_PAYLOAD_SHA256,
        "guest-guard-image.elf": GUARD_IMAGE_SHA256,
        "reservation-payload.elf": RESERVATION_PAYLOAD_SHA256,
        "reservation-image.elf": RESERVATION_IMAGE_SHA256,
        "boot-emit": BOOT_EMIT_SHA256,
    }, f"fresh artifact hash manifest mismatch: {hashes}")
    builds = parse_hash_lines(
        read_evidence_file(evidence_dir, "logs/boot-emit-build-sha256.txt").decode(),
        label_first=True)
    require(builds == {"build1": BOOT_EMIT_SHA256, "build2": BOOT_EMIT_SHA256},
            "boot-emit deterministic rebuild hash mismatch")
    stack = json.loads(read_evidence_file(evidence_dir, "stack.json"))
    require(stack["status"] == "UNKNOWN"
            and stack.get("full_stack_safety_pass", False) is False
            and stack["reason"] == "unresolved_reachable_stack_or_call_unknown"
            and stack["input"]["sha256"] == GUEST_PAYLOAD_SHA256
            and stack["analysis"]["status"] == "UNKNOWN"
            and stack["analysis"]["max_stack_depth_bytes"] == STACK_MAX_DEPTH
            and stack["analysis"]["max_stack_memory_reference_bytes"] == STACK_MEMORY_REF
            and stack["analysis"]["available_stack_bytes"] == STACK_AVAILABLE
            and stack["analysis"]["headroom_bytes"] == STACK_HEADROOM
            and stack["analysis"]["unknown_reachable_count"] == STACK_UNKNOWN_REACHABLE
            and stack["bounds"]["available_bytes"] == STACK_AVAILABLE
            and stack["bounds"]["headroom_bytes"] == STACK_HEADROOM,
            "static stack JSON UNKNOWN/bounds mismatch")
    stack_log = read_evidence_file(evidence_dir, "logs/stackcheck.log").decode()
    require("stackcheck 1.0.0: UNKNOWN" in stack_log
            and "max_stack_depth=12623 available=16360 headroom=3737" in stack_log
            and "unknowns: reachable=7 unreachable=0" in stack_log
            and GUEST_PAYLOAD_SHA256 in stack_log,
            "stackcheck log identity/UNKNOWN mismatch")

    # Exit evidence: pinned versions, statuses, empty stderr, capture summary.
    qstatus = read_evidence_file(evidence_dir, "logs/qemu-status.txt").decode().splitlines()
    require(len(qstatus) == 3, f"unexpected qemu-status line count: {qstatus}")
    require(re.match(r"^qemu_version QEMU emulator version 10\.2\.1(?:[ (]|$)",
                     qstatus[0]) is not None, "QEMU version identity mismatch")
    require(qstatus[1:] == ["guard64 exit:135", "reservation64 exit:201"],
            f"QEMU exit fixture statuses mismatch: {qstatus[1:]}")
    require(read_evidence_file(evidence_dir, "logs/qemu-guard64.err") == b""
            and read_evidence_file(evidence_dir, "logs/qemu-reservation64.err") == b"",
            "QEMU guard/reservation stderr not empty")
    require(read_evidence_file(evidence_dir, "logs/capture-verify.log").decode().strip()
            == "capture: PASS raw_qemu_exit=179 guest_status=89 events=50/50 stack=UNKNOWN",
            "capture verify log mismatch")
    require("source_audit: PASS helpers=50 trace_base=0x200c000" in
            read_evidence_file(evidence_dir, "logs/source-audit.log").decode(),
            "source audit log mismatch")
    reservation = json.loads(read_evidence_file(evidence_dir, "logs/reservation-check.log"))
    require(reservation["status"] == "PASS"
            and reservation["checks"]["patched_full_window_exclusion"]["guest_reserved_pages"] == 6
            and reservation["checks"]["patched_full_window_exclusion"]["scratch_allocated"] == 0
            and reservation["checks"]["patched_full_window_exclusion"]["trace_allocated"] == 0
            and reservation["checks"]["integrated_guest_gate"]["startup_gate_status"] == 101
            and reservation["checks"]["integrated_guest_gate"]["handoff_check_before_first_scratch_and_trace_use"] is True,
            "reservation check log mismatch")
    require("task-trace-v1: PASS" in
            read_evidence_file(evidence_dir, "run-console.txt").decode()
            and "static_stack=UNKNOWN" in
            read_evidence_file(evidence_dir, "run-console.txt").decode(),
            "run console evidence mismatch")

    # Independent verification, reviewed corrections, and preserved first failures.
    independent = json.loads(read_evidence_file(evidence_dir, "independent-verify.json"))
    require(independent["status"] == "PASS" and independent["independent_of_oracle"] is True
            and independent["events"] == 50
            and independent["blob_sha256"] == TRACE_BLOB_SHA256
            and independent["events_canonical_sha256"] == EVENTS_CANONICAL_SHA256
            and independent["raw_qemu_exit"] == RAW_EXIT
            and independent["guest_status"] == GUEST_STATUS
            and independent["guard_raw_exit"] == GUARD_RAW_EXIT
            and independent["guard_status"] == GUARD_STATUS
            and independent["reservation_raw_exit"] == RESERVATION_RAW_EXIT
            and independent["reservation_status"] == RESERVATION_STATUS
            and independent["stack_status"] == "UNKNOWN"
            and independent["max_stack_depth_bytes"] == STACK_MAX_DEPTH
            and independent["headroom_bytes"] == STACK_HEADROOM
            and independent["gdb"] == GDB_EXPECTED,
            "archived independent verification evidence mismatch")
    reviewed = json.loads(read_evidence_file(evidence_dir, "reviewed-corrections.json"))
    require(reviewed["status"] == "PASS"
            and reviewed["correction1_runner_cache_env"]["fixed_unsets_cache_env"] is True
            and reviewed["correction2_reservation_catch"]["fixed_removes_only_wildcard"] is True
            and reviewed["correction3_main_stack_helpers"]["attempt03_status"] == "UNSAFE"
            and reviewed["correction3_main_stack_helpers"]["attempt03_max_depth_bytes"] == 21967
            and reviewed["correction3_main_stack_helpers"]["attempt03_headroom_bytes"] == -5607
            and reviewed["correction3_main_stack_helpers"]["attempt04_status"] == "UNKNOWN"
            and reviewed["correction3_main_stack_helpers"]["attempt04_max_depth_bytes"] == 12623
            and reviewed["correction3_main_stack_helpers"]["attempt04_headroom_bytes"] == 3737
            and reviewed["correction4_preserve_flag"]["gate_unchanged_strict_is_false"] is True
            and len(reviewed["correction4_preserve_flag"]["cases"]) == 8
            and all(reviewed["fixed_hashes_verified"].get(rel) == digest
                    for rel, digest in REVIEWED_FIXED_HASHES.items()),
            "reviewed corrections evidence mismatch")
    helper_audit = json.loads(read_evidence_file(evidence_dir, "helper-audit-mutations.json"))
    require(helper_audit["status"] == "PASS"
            and len(helper_audit["cases"]) == 9
            and any(case["case"] == "helper_scheduler_literal_config"
                    and case["ok"] is False for case in helper_audit["cases"])
            and any(case["case"] == "baseline_fixed_accepts"
                    and case["ok"] is True for case in helper_audit["cases"]),
            "helper audit mutation evidence mismatch")
    provenance_check = json.loads(read_evidence_file(evidence_dir, "provenance-check.json"))
    require(provenance_check["status"] == "PASS"
            and provenance_check["capture_status"] == "PASS"
            and provenance_check["capture_artifact_binding"] is True
            and provenance_check["emitter_rebuilds_identical"] is True
            and provenance_check["boot_emit_sha256"] == BOOT_EMIT_SHA256
            and provenance_check["guest_image_sha256"] == GUEST_IMAGE_SHA256
            and provenance_check["guard_image_sha256"] == GUARD_IMAGE_SHA256
            and provenance_check["reservation_image_sha256"] == RESERVATION_IMAGE_SHA256
            and provenance_check["pins_sha256"] == REVIEWED_PINS_SHA256
            and provenance_check["raw_suite"] == qstatus,
            "provenance check evidence mismatch")
    first = read_evidence_file(evidence_dir, "failures/first-failure.txt").decode().strip()
    require(first == "first_failure_attempt=1 runner_rc=2 stage=check-emit",
            "earliest failure record mismatch")
    fail_checks = {
        "failures/attempt01-cache-env.log": ["cache directory", "inside checkout"],
        "failures/attempt02-unreachable-catch.log": ["unreachable_catch_arm", "_ => 99u8"],
        "failures/attempt03-unsafe-stack.log": ["UNSAFE", "max_stack_depth=21967",
                                                 "headroom=-5607"],
        "failures/attempt04-preserve-flag.log": ["fresh static stack not UNKNOWN/false"],
    }
    for rel, needles in fail_checks.items():
        text = read_evidence_file(evidence_dir, rel).decode()
        require(all(needle in text for needle in needles),
                f"preserved failure evidence mismatch: {rel}")

    require(GUEST_IMAGE_SHA256 not in FROZEN_BASELINE_IMAGES
            and GUARD_IMAGE_SHA256 not in FROZEN_BASELINE_IMAGES,
            "fresh image identity matches frozen baseline image")
    require(capture["artifact"]["image_sha256"] not in FROZEN_BASELINE_IMAGES,
            "capture image is a frozen published baseline artifact")
    return {
        "status": "PASS",
        "scope": "archived sanitized warm QEMU 10.2.1/GDB reproduced evidence only; "
                 "not this publisher execution, booted-OS, kernel enforcement, security, "
                 "hardware, independent review, or release evidence",
        "observation": observation,
        "identity": {
            "guest_image_sha256": GUEST_IMAGE_SHA256,
            "guest_payload_sha256": GUEST_PAYLOAD_SHA256,
            "guard_image_sha256": GUARD_IMAGE_SHA256,
            "guard_payload_sha256": GUARD_PAYLOAD_SHA256,
            "reservation_payload_sha256": RESERVATION_PAYLOAD_SHA256,
            "reservation_image_sha256": RESERVATION_IMAGE_SHA256,
            "boot_emit_sha256": BOOT_EMIT_SHA256,
            "gdb": gdb,
            "stack_input_sha256": GUEST_PAYLOAD_SHA256,
            "frozen_baseline_images_excluded": True,
        },
        "exit": {
            "raw_qemu_exit": RAW_EXIT,
            "raw_exit_token": "exit:179",
            "guest_status": GUEST_STATUS,
            "raw_not_equal_status": True,
            "guard_raw_qemu_exit": GUARD_RAW_EXIT,
            "guard_status": GUARD_STATUS,
            "reservation_raw_qemu_exit": RESERVATION_RAW_EXIT,
            "reservation_status": RESERVATION_STATUS,
            "handoff_failure_raw_qemu_exit": 203,
            "handoff_failure_guest_status": 101,
            "trace_failure_raw_qemu_exit": 129,
            "trace_failure_guest_status": 64,
            "encoding": "(guest_status << 1) | 1",
        },
        "stack": {
            "status": "UNKNOWN",
            "full_stack_safety_pass": False,
            "runtime_trace_resolves_static_unknown": False,
            "max_stack_depth_bytes": STACK_MAX_DEPTH,
            "max_stack_memory_reference_bytes": STACK_MEMORY_REF,
            "available_stack_bytes": STACK_AVAILABLE,
            "headroom_bytes": STACK_HEADROOM,
            "unknown_reachable_count": STACK_UNKNOWN_REACHABLE,
        },
        "corrections": {
            "reviewed_fixed_hashes": REVIEWED_FIXED_HASHES,
            "preserved_first_failure": first,
            "helper_audit_mutations": 9,
        },
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--evidence-dir", default=None)
    ap.add_argument("--abi", default=None)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    evidence = (Path(args.evidence_dir) if args.evidence_dir
                else ROOT_DEFAULT / "boot/task-trace-v1" / EVIDENCE_REL)
    abi = Path(args.abi) if args.abi else ROOT_DEFAULT / "boot/task-trace-v1" / ABI_REL
    try:
        result = verify_evidence_dir(evidence, abi)
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            print("verify_reproduced_evidence: PASS events=50/50 "
                  "guest_status=89 raw_qemu_exit=179 guard_status=67 "
                  "reservation_status=100 stack=UNKNOWN "
                  f"image_sha256={GUEST_IMAGE_SHA256} "
                  f"trace_sha256={TRACE_BLOB_SHA256}")
        return 0
    except (EvidenceError, OSError, ValueError, KeyError) as exc:
        print(f"verify_reproduced_evidence: FAIL: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
