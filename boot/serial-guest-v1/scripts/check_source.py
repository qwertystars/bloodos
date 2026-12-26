#!/usr/bin/env python3
"""Static consistency check for the serial-guest-v1 standalone overlay sources.

Runs without Blood, builds or QEMU. Verifies the mailbox ABI fixture against protocol/guest/
emitter sources, ordering/port-authority/ack/limit controls, fixed instruction bytes, overlay
mirrors, real published driver binding and dependency expectations.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
ROOT = HERE.parents[2]
OVERLAY = BASE / "overlay"


def read(name: str) -> str:
    return (OVERLAY / name).read_text()


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    proto = read("boot/kernel/protocol.blood")
    guest = read("boot/kernel/serial_guest.blood")
    emit = read("toolchain/boot_emit/port_emit.blood")
    fixture = json.loads((BASE / "fixtures/mailbox_abi.json").read_text())

    # Protocol constants match ABI fixture.
    assert fixture["schema"] == 1 and fixture["status"] == "source-only-unbuilt"
    mb = fixture["mailbox"]
    assert int(mb["vaddr"], 0) == 0x2008000 and mb["page_bytes"] == 4096
    assert int(mb["state_vaddr"], 0) == 0x2008040
    assert mb["header"] == [mb["state_vaddr"], 1]
    for key, want in (
        ("MAILBOX_VADDR", mb["vaddr"]),
        ("MAILBOX_PAGE_BYTES", mb["page_bytes"]),
        ("MAILBOX_STATE_VADDR", mb["state_vaddr"]),
    ):
        m = re.search(rf"pub const {key}: u64 = ([^;]+);", proto)
        assert m, f"missing protocol {key}"
        expr = m.group(1).replace("u64", "").strip()
        if key == "MAILBOX_STATE_VADDR":
            assert expr == "MAILBOX_VADDR + MAILBOX_STATE_OFF", expr
            value = 0x2008000 + 0x40
        else:
            value = int(expr, 0)
        want_i = int(want, 0) if isinstance(want, str) else int(want)
        assert value == want_i, f"protocol {key} drift"

    field_names = []
    for field in fixture["fields"]:
        name = field["name"]
        field_names.append(name)
        m = re.search(rf"pub const FIELD_{name.upper()}_OFF: u64 = (\d+)u64;", proto)
        assert m and int(m.group(1)) == field["offset"], f"offset drift {name}"

    m = re.search(r"@repr\(C\)\s*pub struct GuestState \{(.*?)\n\}", guest, re.S)
    assert m, "missing GuestState"
    fields = [
        line.strip().split(":")[0].removeprefix("pub ")
        for line in m.group(1).splitlines()
        if ":" in line
    ]
    want_fields = field_names + ["readiness", "driver", "line"]
    assert fields == want_fields, f"GuestState field order drift: {fields}"
    assert fixture["mailbox"]["state_prefix_u64_fields"] == len(field_names)
    assert fixture["mailbox"]["state_prefix_bytes"] == len(field_names) * 8
    assert fixture["mailbox"]["handoff_reserved_range"] == ["0x2008000", "0x2009000"]
    assert "pt_load_index" not in fixture["mailbox"]
    assert fixture["mailbox"]["pt_load_ordinal_1based"] == 5
    assert fixture["mailbox"]["pt_load_index_0based"] == 4
    assert fixture["mailbox"]["pt_load_total_fixture_image"] == 7

    kinds = fixture["request_kinds"]
    for name, key in (("NONE", "none"), ("IN_U8", "in_u8"), ("OUT_U8", "out_u8"), ("FATAL", "fatal")):
        assert f"pub const REQUEST_{name}: u64 = {kinds[key]}u64;" in proto
    assert "pub const REQUEST_FATAL: u64 = 3u64;" in proto
    assert "pub const MAX_RPC_REQUESTS: u64 = 25800267u64;" in proto
    assert "pub const INIT_MAX_RPC_REQUESTS: u64 = 100011u64;" in proto
    assert "pub const TX_MAX_RPC_PER_BYTE: u64 = 100001u64;" in proto
    assert "pub const FLUSH_MAX_RPC_REQUESTS: u64 = 100000u64;" in proto
    assert "pub const MAX_RPC_LOOP_BYTES: u64 = 272u64;" in proto
    assert fixture['rpc_cap']['max_requests'] == 25800267
    assert fixture['rpc_cap']['formula'] == '100011 + 256*100001 + 100000 = 25800267'
    assert len(fixture['fields']) == 12 and fixture['fields'][-1]['name'] == 'rpc_limit' 
    assert "pub const COM1_BASE: u16 = 0x3f8u16;" in proto
    assert "pub const COM1_LAST_PORT: u64 = 0x3ffu64;" in proto
    assert "pub const COM1_PORTS: u64 = 8u64;" in proto
    fatal = fixture["fatal_exits"]
    for name, key in (
        ("UNKNOWN_REQUEST_EXIT_VALUE", "unknown_request"),
        ("GUEST_FATAL_EXIT_VALUE", "guest_fatal"),
        ("RPC_LIMIT_EXIT_VALUE", "rpc_limit"),
        ("PORT_WINDOW_EXIT_VALUE", "port_window"),
    ):
        value = fatal[key]["value"]
        qemu_exit = ((value << 1) | 1) & 0xff
        assert fatal[key]["qemu_exit"] == qemu_exit
        assert f"pub const {name}: u32 = 0x{value:02x}u32;" in proto, name
    assert len({v["value"] for v in fatal.values()}) == 4
    assert 85 not in {v["qemu_exit"] for v in fatal.values()}

    # Guest controls: COM1 only, explicit ordering, ack failures, single completion, no forbidden paths.
    assert "std.phys_words_mut_at<GuestState>(serial.rpc.MAILBOX_VADDR)" in guest
    assert "serial.Driver.next(mut states[0].driver)" in guest
    assert "pub fn step() -> bool needs { std.Unsafe }" in guest
    assert "serial.Driver.wrote(mut states[0].driver)" in guest
    assert "serial.Driver.read(mut states[0].driver" in guest
    assert "let _ = serial.Driver.wrote" not in guest and "let _ = serial.Driver.read" not in guest
    assert "if !ok {" in guest and guest.count("return fatal_guest(mut states[0])") >= 6
    assert "priv fn fatal_guest(mut state: GuestState) -> bool" in guest
    assert "state.request_kind = serial.rpc.REQUEST_FATAL" in guest
    assert "priv fn complete_guest(mut state: GuestState) -> bool" in guest
    assert "if state.completed == 0u64 && state.failed == 0u64" in guest
    assert "state.request_kind = serial.rpc.REQUEST_NONE" in guest
    assert "states[0].rpc_limit = serial.rpc.INIT_MAX_RPC_REQUESTS" in guest
    assert "states[0].rpc_limit = states[0].rpc_count" in guest
    assert "n * serial.rpc.TX_MAX_RPC_PER_BYTE" in guest
    assert "states[0].rpc_count >= states[0].rpc_limit" in guest
    assert guest.count("states[0].rpc_count >= states[0].rpc_limit") == 2
    assert "priv fn com1_port_ok(port: u16) -> bool" in guest
    assert "cfg.base() != serial.rpc.COM1_BASE" in guest
    assert "offset.to_u64() >= serial.rpc.COM1_PORTS" in guest
    assert "!com1_port_ok(port)" in guest
    for forbidden in ("std.port_in_u8", "std.port_out_u8", "TestUart", "std.volatile", "Volatile",
                      "@intrinsic(\"port", "extern service", "std.ffi"):
        assert forbidden not in guest, f"guest must not use {forbidden}"
    # Only one physical-memory intrinsic family is imported in the guest.
    assert "std.phys_bytes_from_parts" not in guest and "std.phys_words_mut_at" in guest
    # Only the two request-publication arms use `return false`; the fatal helper ends in `false`.
    false_lines = [line for line in guest.splitlines() if line.strip() == "return false"]
    assert len(false_lines) == 2, f"expected 2 request-false returns, got {len(false_lines)}"
    fatal_body = guest[guest.index("priv fn fatal_guest"):guest.index("/// COM1 authority")]
    assert "\n    false\n}" in fatal_body and "REQUEST_FATAL" in fatal_body

    # Guest publication order in Write and Read arms: operands/inflight before request_kind.
    for arm in (r"\.Write \{ offset, value \} => \{(.*?)\n\s*\},", r"\.Read \{ offset \} => \{(.*?)\n\s*\}\,"):
        m = re.search(arm, guest, re.S)
        assert m, arm
        block = m.group(1)
        pos = {key: block.index(key) for key in
               ("request_port =", "request_value =", "response_value =", "inflight =", "request_kind =")}
        assert pos["request_kind ="] > max(pos[k] for k in ("request_port =", "request_value =", "response_value =", "inflight ="))
    # Emitter: no dead public thunk helper/arbitrary op, fixed port checks before I/O, ordered response/clear.
    assert "emit_typed_port_thunk" not in emit and "PortOpKind" not in emit
    assert "MAX_RPC_LOOP_BYTES: u64 = 272u64" in emit
    assert "COM1_BASE" in emit and "COM1_LAST_PORT" in emit
    for forbidden in ("std.port_in_u8", "std.port_out_u8", "0xecu8, 0xeeu8", "patch payload", "@intrinsic"):
        assert forbidden not in emit, f"emitter must not use {forbidden}"
    in_start = emit.index("// handle_in:")
    out_start = emit.index("// handle_out:")
    fatal_start = emit.index("// Distinct fatal exits")
    in_block = emit[in_start:out_start]
    out_block = emit[out_start:fatal_start]
    for block, io in ((in_block, "in al, dx"), (out_block, "out dx, al")):
        assert "COM1_BASE.to_u32" in block and "COM1_LAST_PORT.to_u32" in block
        check_pos = block.index("COM1_LAST_PORT.to_u32")
        io_pos = block.index(io)
        assert check_pos < io_pos, f"port check must precede {io}"
        assert "emit_jcc_rel32(mut out, 0x82u8)" in block and "emit_jcc_rel32(mut out, 0x87u8)" in block
    assert in_block.index("mov [rdi+24], rax") < in_block.index("clear request_kind")
    assert out_block.index("out dx, al") < out_block.index("clear request_kind after I/O")
    assert "0x48u8, 0x8bu8, 0x47u8, 0x40u8" in emit  # load rpc_count
    assert "0x48u8, 0x89u8, 0x47u8, 0x40u8" in emit  # store rpc_count
    assert "serial.rpc.REQUEST_FATAL.to_u8()" in emit and "serial.rpc.MAX_RPC_REQUESTS.to_u32()" in emit

    # Fixed loop template/order model matching port_emit.blood; verify exact bytes/length and fixture.
    code: list[int] = []
    marks: dict[str, int] = {}

    def b(xs: list[int]) -> None:
        code.extend(xs)

    b([0x48, 0xB8] + [0] * 8); b([0xFF, 0xD0, 0x0F, 0xB6, 0xC0]); b([0x48, 0xBF] + [0] * 8)
    b([0x48, 0x8B, 0x0F, 0x48, 0x85, 0xC9]); marks["jz"] = len(code); b([0x0F, 0x84, 0, 0, 0, 0])
    b([0x48, 0x8B, 0x47, 0x40, 0x48, 0xFF, 0xC0, 0x48, 0x89, 0x47, 0x40, 0x48, 0x3D])
    b(list((25800267).to_bytes(4, 'little')))
    marks["ja_limit"] = len(code); b([0x0F, 0x87, 0, 0, 0, 0])
    b([0x48, 0x83, 0xF9, 1]); marks["je_in"] = len(code); b([0x0F, 0x84, 0, 0, 0, 0])
    b([0x48, 0x83, 0xF9, 2]); marks["je_out"] = len(code); b([0x0F, 0x84, 0, 0, 0, 0])
    b([0x48, 0x83, 0xF9, 3]); marks["je_guest"] = len(code); b([0x0F, 0x84, 0, 0, 0, 0])
    marks["jmp_unknown"] = len(code); b([0xE9, 0, 0, 0, 0])
    marks["handle_in"] = len(code)
    b([0x48, 0x8B, 0x47, 0x08, 0x48, 0x3D, 0, 0, 0, 0]); marks["in_low"] = len(code); b([0x0F, 0x82, 0, 0, 0, 0])
    b([0x48, 0x3D, 0, 0, 0, 0]); marks["in_high"] = len(code); b([0x0F, 0x87, 0, 0, 0, 0])
    marks["in_io"] = len(code)
    b([0x66, 0x89, 0xC2, 0xEC, 0x0F, 0xB6, 0xC0])
    marks["in_response"] = len(code); b([0x48, 0x89, 0x47, 0x18])
    marks["in_clear"] = len(code); b([0x48, 0xC7, 0x07, 0, 0, 0, 0])
    marks["jmp_in"] = len(code); b([0xE9, 0, 0, 0, 0])
    marks["handle_out"] = len(code)
    b([0x48, 0x8B, 0x47, 0x08, 0x48, 0x3D, 0, 0, 0, 0]); marks["out_low"] = len(code); b([0x0F, 0x82, 0, 0, 0, 0])
    b([0x48, 0x3D, 0, 0, 0, 0]); marks["out_high"] = len(code); b([0x0F, 0x87, 0, 0, 0, 0])
    marks["out_io"] = len(code)
    b([0x66, 0x89, 0xC2, 0x8A, 0x47, 0x10, 0xEE])
    marks["out_clear"] = len(code); b([0x48, 0xC7, 0x07, 0, 0, 0, 0])
    marks["jmp_out"] = len(code); b([0xE9, 0, 0, 0, 0])
    for key in ("fatal_limit", "fatal_unknown", "fatal_port", "fatal_guest"):
        marks[key] = len(code); b([0xB8, 0x7E, 0, 0, 0, 0x66, 0xBA, 1, 5, 0xEF, 0xF4, 0xEB, 0xFE])
    marks["final"] = len(code); b([0x85, 0xC0])
    marks["final_zero"] = len(code); b([0x0F, 0x84, 0, 0, 0, 0])
    b([0x66, 0xBA, 1, 5, 0xEF, 0xF4, 0xEB, 0xFE])
    assert len(code) == fixture["rpc_loop"]["template_bytes"] == 261 <= fixture["rpc_loop"]["max_bytes"] <= 4096
    assert marks["in_io"] > marks["in_high"] > marks["in_low"] > marks["handle_in"]
    assert marks["out_io"] > marks["out_high"] > marks["out_low"] > marks["handle_out"]
    assert marks["in_response"] < marks["in_clear"] and marks["out_clear"] > marks["out_io"]
    assert bytes(code[marks["final"]:marks["final_zero"]]).hex(" ") == "85 c0"
    assert bytes(code[marks["final_zero"]:marks["final_zero"] + 2]).hex(" ") == "0f 84"
    assert '// A zero return with no pending request is malformed' in emit
    assert code[marks["in_io"]] == 0x66 and bytes(code[marks["in_io"]:marks["in_io"] + 7]).hex(" ") == "66 89 c2 ec 0f b6 c0"
    assert bytes(code[marks["in_response"]:marks["in_clear"]]).hex(" ") == "48 89 47 18"
    assert bytes(code[marks["in_clear"]:marks["in_clear"] + 7]).hex(" ") == "48 c7 07 00 00 00 00"
    assert bytes(code[marks["out_io"]:marks["out_io"] + 7]).hex(" ") == "66 89 c2 8a 47 10 ee"
    assert bytes(code[marks["out_clear"]:marks["out_clear"] + 7]).hex(" ") == "48 c7 07 00 00 00 00"

    # Overlay mirrors, dependency updates, real driver bindings and QEMU controls.
    driver = ROOT / "components/serial/serial.blood"
    assert driver.is_file() and not driver.is_symlink(), "published serial driver missing"
    assert sha(driver) == "43e226f47fd87f74c4e9f3f9d2aee94ad187dc625dc0eea1b1617a22a7cfc503"
    for rel, src in (
        ("boot/kernel/serial.blood", driver),
        ("boot/kernel/serial_guest.blood", OVERLAY / "boot/kernel/serial_guest.blood"),
        ("boot/kernel/protocol.blood", OVERLAY / "boot/kernel/protocol.blood"),
        ("toolchain/boot_emit/protocol.blood", OVERLAY / "boot/kernel/protocol.blood"),
        ("toolchain/boot_emit/port_emit.blood", OVERLAY / "toolchain/boot_emit/port_emit.blood"),
    ):
        path = OVERLAY / rel
        assert path.is_file() and sha(path) == sha(src), f"overlay mirror drift: {rel}"
    for fixture_name in ("ack-guest", "budget-guest"):
        fdir = BASE / "negative-fixtures" / fixture_name
        assert sha(fdir / "serial.blood") == sha(driver), f"fixture driver mirror drift: {fixture_name}"
        assert sha(fdir / "serial_guest.blood") == sha(OVERLAY / "boot/kernel/serial_guest.blood")
        assert sha(fdir / "protocol.blood") == sha(OVERLAY / "boot/kernel/protocol.blood")
    wx = json.loads((OVERLAY / "boot/hardening-fixtures/wx_permissions.json").read_text())
    rr = [(int(a, 0), int(b, 0)) for a, b in wx["reserved_ranges"]]
    assert (0x2000000, 0x2009000) in rr, "overlay wx reserved ranges missing mailbox"
    assert any(x.get("name") == "serial_mailbox" for x in wx["stack_layout"])
    chk = (OVERLAY / "boot/tests/hardening/check_emitted_wx.py").read_text()
    assert "len(segs) != 7" in chk and "(0x2008000, 0x2009000)" in chk
    vst = (OVERLAY / "verification/boot/v3/verify_static.py").read_text()
    assert "len(segs) == 7" in vst and "(0x2008000, 0x2009000)" in vst
    assert "read(0x100500, 0x105)" in vst and "len(exp) == 261" in vst
    assert "actual 261-byte RPC loop matches independent full encoding/branch model" in vst
    qemu = (OVERLAY / "boot/tests/qemu_serial_readiness.py").read_text()
    assert "EXPECTED_LINE" in qemu and "FATAL_EXITS" in qemu and "out-of-window" in qemu
    boot_test = (OVERLAY / "boot/test.sh").read_text()
    assert "SERIAL_COMPONENT" in boot_test and "qemu_serial_readiness.py" in boot_test
    assert "guest serial.blood is byte-identical" in boot_test
    assert "BLOODOS_BOOT_ARTIFACT_VERSION" in boot_test and "serial-guest-v1" in boot_test
    assert "check_serial_v1_artifact.py" in boot_test
    checker = (OVERLAY / "boot/tests/hardening/check_serial_v1_artifact.py").read_text()
    assert "serial-guest-v1" in checker and "boot/expected-sha256sums.serial-guest-v1" in checker
    assert "boot/out/serial-guest-v1" in checker
    print("PASS source protocol/field/opcode/RPC-template/overlay/dependency static checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
