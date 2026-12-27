#!/usr/bin/env python3
"""Lightweight static contract/fixture/patch/runner audit for boot/vfs-guest-v1.

Not a Blood compiler, type checker, build, QEMU, Git write, or external scratch
tool. Validates source hygiene, preserved published API, read-borrow wrapper
compatibility, in-place root init, actual v3 controls/guards/workspace layout,
denial/atomicity ordering markers, fixtures, patch reproducibility, warm-only
runner contracts, prior-evidence parity, and hardened copy/bitmap/guard checker
markers. Scratch goes only under checkout `.bloodos/work/vfs-guest-v1/`.
"""
from __future__ import annotations

import difflib
import hashlib
import importlib.util
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
ROOT = BASE
while ROOT != Path("/") and not (ROOT / "components/vfs/vfs.blood").is_file():
    ROOT = ROOT.parent
if ROOT == Path("/"):
    raise SystemExit("static_tests: checkout root not found")
SCRATCH = ROOT / ".bloodos/work/vfs-guest-v1"
SRC = BASE / "source"
VFS = SRC / "vfs.blood"
PUB = ROOT / "components/vfs/vfs.blood"
MAIN = SRC / "guest/main.blood"
GPKG = SRC / "guest/package.blood"
FIXX = BASE / "fixtures"
PATCH = BASE / "patches/vfs-inplace.patch"
RUN = BASE / "scripts/run_gated.sh"
CHECK = BASE / "scripts/check_evidence.py"
DIS = BASE / "scripts/check_disassembly.py"
GEN = BASE / "scripts/gen_fixtures.py"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def strip_code(text: str) -> str:
    out = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == '"':
            out.append('"')
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                elif text[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            out.append('"')
            continue
        out.append(c)
        i += 1
    return "".join(out)


def array_length_issues(text: str):
    """Return nonliteral fixed-array lengths/repeat counts in Blood source.

    Blood grammar (`parse/type.blood` ArrayLength and `parse/construct.blood`)
    requires written-out numeric literals for `[T; N]` and `[x; N]`; identifiers
    such as const names are rejected at parse time even when equal at runtime.
    Comments/strings are stripped and nested brackets are paired before the
    top-level semicolon inside each bracket group is inspected.
    """
    code = strip_code(text)
    issues = []
    stack = []
    for idx, ch in enumerate(code):
        if ch == "[":
            stack.append(idx)
        elif ch == "]" and stack:
            open_idx = stack.pop()
            inner = code[open_idx + 1:idx]
            depth = 0
            semi = -1
            for j, c in enumerate(inner):
                if c in "([{":
                    depth += 1
                elif c in ")]}":
                    depth -= 1
                elif c == ";" and depth == 0:
                    semi = j
            if semi >= 0:
                length = inner[semi + 1:].strip()
                if not re.fullmatch(
                        r"(?:0x[0-9A-Fa-f]+|[0-9]+)(?:u32|u64)?", length):
                    line = code[:open_idx].count("\n") + 1
                    issues.append({"line": line, "length": length,
                                   "text": "[" + inner + "]"})
    return issues


def reservation_ordering_issues(text: str):
    """Check phase_reservations snapshots post-collision count before rollback.

    The collision failure must be observed while preserving both assertions:
    post-collision count equals the pre-collision snapshot, and rollback restores
    the mark. Comparing post-rollback ledger.count to before_static_collision
    is the attempt-3 status-63 ordering regression.
    """
    blocks = fn_blocks(text)
    block = blocks.get("phase_reservations")
    if block is None:
        return ["phase_reservations missing"]
    body = block["body"]
    issues = []
    needles = (
        ("pre-collision count snapshot",
         "let before_static_collision = ledger.count"),
        ("static collision reserve match",
         "let ok_static_collision = match (try vfs.ReservationLedger.reserve("),
        ("post-collision count snapshot",
         "let after_static_collision = ledger.count"),
        ("rollback call",
         "let ok_static_rollback = match (try vfs.ReservationLedger.rollback_to(mut ledger, mark))"),
    )
    positions = []
    for label, needle in needles:
        n = body.count(needle)
        if n != 1:
            issues.append(f"{label} missing/duplicated ({n})")
            positions.append(-1)
        else:
            positions.append(body.index(needle))
    if all(p >= 0 for p in positions):
        if not (positions[0] < positions[2] < positions[3]):
            issues.append("pre-collision snapshot must precede post snapshot and rollback")
        if not (positions[1] < positions[2] < positions[3]):
            issues.append("post-collision snapshot must be after collision reserve and before rollback")
    need_pat = (r"need\(ok_static_reserve && ok_static_collision\s*&&\s*"
                r"after_static_collision == before_static_collision\s*&&\s*"
                r"ok_static_rollback && ledger\.count == mark,\s*63u8\)\?")
    if re.search(need_pat, body) is None:
        issues.append("need 63 must compare after_static_collision == "
                      "before_static_collision and preserve rollback/count==mark")
    if "ledger.count == before_static_collision" in body:
        issues.append("forbidden post-rollback ledger.count == before_static_collision comparison")
    if re.search(r"let after_static_collision = ledger\.count\s*\n\s*"
                 r"let ok_static_rollback", body) is None:
        issues.append("after_static_collision snapshot must immediately precede rollback")
    return issues


def workspace_capacity_issues(vfs_text: str, guest_vfs_text: str, main_text: str):
    """Tie workspace-control and ledger-capacity literals to runtime constants."""
    issues = []

    def const(text: str, name: str):
        m = re.search(rf"pub const {name}: u64 = (\d+)u64;", text)
        return int(m.group(1)) if m else None

    workspace_const = None
    capacity_const = None
    for label, text in (("adapted vfs", vfs_text), ("guest vfs", guest_vfs_text)):
        wc = const(text, "VFS_WORKSPACE_CONTROLS")
        cap = const(text, "VFS_RESERVATION_CAPACITY")
        if workspace_const is None:
            workspace_const = wc
        if capacity_const is None:
            capacity_const = cap
        if wc != 8:
            issues.append(f"{label} VFS_WORKSPACE_CONTROLS={wc}, expected 8")
        if cap != 8:
            issues.append(f"{label} VFS_RESERVATION_CAPACITY={cap}, expected 8")
        blocks = fn_blocks(text)
        for fn in ("WorkspaceSpec.validate", "WorkspaceSpec.validate_with_ledger"):
            blk = blocks.get(fn)
            if blk is None:
                issues.append(f"{label} {fn} missing")
                continue
            m = re.search(r"control:\s*\[ReservedRange;\s*(\d+)\]", blk["params"])
            if not m or int(m.group(1)) != wc:
                issues.append(f"{label} {fn} control literal does not match VFS_WORKSPACE_CONTROLS={wc}")
        reserve_body = blocks.get("ReservationLedger.reserve", {}).get("body", "")
        guard = reserve_body.find("if v.count >= VFS_RESERVATION_CAPACITY")
        append = reserve_body.find("v.ranges[v.count] = ReservedRange")
        if guard < 0 or append < 0 or guard >= append:
            issues.append(f"{label} ledger capacity guard must precede array append")
        if "fail ReservationError.Capacity" not in reserve_body:
            issues.append(f"{label} ledger Capacity failure missing")
        if f"pub ranges: [ReservedRange; {cap}]," not in text:
            issues.append(f"{label} ReservationLedger field literal does not match capacity {cap}")
        if cap is None or cap < 2:
            issues.append(f"{label} capacity {cap} below max live ledger count 2")
        if "fail ReservationError.RollbackMismatch" not in \
                blocks.get("ReservationLedger.rollback_to", {}).get("body", ""):
            issues.append(f"{label} rollback mismatch guard missing")
    if workspace_const != capacity_const:
        issues.append("workspace control and reservation capacity constants differ")
    mblocks = fn_blocks(main_text)
    rc = mblocks.get("reserved_controls")
    if rc is None:
        issues.append("guest reserved_controls missing")
    else:
        m = re.search(r"->\s*\[vfs\.ReservedRange;\s*(\d+)\]", rc["sig"])
        if not m or int(m.group(1)) != workspace_const:
            issues.append("guest reserved_controls return literal does not match VFS_WORKSPACE_CONTROLS")
        entries = len(re.findall(r"vfs\.ReservedRange\s*\{", rc["body"]))
        if entries != workspace_const:
            issues.append(f"guest reserved_controls entries={entries}, expected {workspace_const}")
    for fn in ("workspace_ok", "workspace_denied"):
        blk = mblocks.get(fn)
        if blk is None:
            issues.append(f"guest {fn} missing")
            continue
        m = re.search(r"control:\s*\[vfs\.ReservedRange;\s*(\d+)\]", blk["params"])
        if not m or int(m.group(1)) != workspace_const:
            issues.append(f"guest {fn} control literal does not match VFS_WORKSPACE_CONTROLS")
    if "while i < vfs.VFS_WORKSPACE_CONTROLS" not in main_text:
        issues.append("guest workspace control runtime loop constant missing")
    if capacity_const is not None and (
            f"ranges: [vfs.ReservedRange {{ start: 0u64, end: 0u64 }}; {capacity_const}],"
            not in main_text):
        issues.append("guest ledger repeat literal does not match VFS_RESERVATION_CAPACITY")
    return issues


def balanced(text: str) -> bool:
    code = strip_code(text)
    pairs = {")": "(", "]": "[", "}": "{"}
    stack = []
    for ch in code:
        if ch in "([{":
            stack.append(ch)
        elif ch in ")]}":
            if not stack or stack.pop() != pairs[ch]:
                return False
    return not stack


def match_brace(text: str, open_idx: int) -> int:
    depth = 0
    in_str = False
    i = open_idx
    while i < len(text):
        c = text[i]
        if in_str:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
        elif c == "/" and i + 1 < len(text) and text[i + 1] == "/":
            while i < len(text) and text[i] != "\n":
                i += 1
            continue
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ValueError("unbalanced brace")


def fn_blocks(text: str):
    out = {}
    for m in re.finditer(r"(?:pub|priv)\s+fn\s+([A-Za-z_][A-Za-z0-9_.]*)\s*\(", text):
        name = m.group(1)
        p_open = m.end() - 1
        depth = 0
        i = p_open
        while i < len(text):
            if text[i] == "(":
                depth += 1
            elif text[i] == ")":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        p_close = i
        params = text[p_open + 1:p_close]
        j = p_close + 1
        while j < len(text):
            if text[j] == "{":
                before = text[p_close + 1:j].rstrip()
                lw = re.search(r"([A-Za-z_]+)$", before)
                if lw and lw.group(1) in ("fails", "needs"):
                    j = match_brace(text, j) + 1
                    continue
                break
            j += 1
        b_open = j
        b_close = match_brace(text, b_open)
        out[name] = {
            "params": params,
            "body": text[b_open + 1:b_close],
            "full": text[m.start():b_close + 1],
            "sig": text[m.start():b_open],
        }
    return out


def need_codes(text: str):
    code = strip_code(text)
    codes = []
    pos = 0
    while True:
        idx = code.find("need(", pos)
        if idx < 0:
            break
        start = idx + len("need(")
        depth, j = 1, start
        while j < len(code) and depth:
            if code[j] == "(":
                depth += 1
            elif code[j] == ")":
                depth -= 1
            j += 1
        inner = code[start:j - 1]
        pos = j
        m = re.search(r"(\d+)u8\s*$", inner.strip())
        if m:
            codes.append(int(m.group(1)))
    return codes


def validate_ws(ws: dict, controls, metadata=()):
    U64_MAX = 0xFFFFFFFFFFFFFFFF

    def gi(v):
        return int(v, 16) if isinstance(v, str) else int(v)
    b, n, a = gi(ws["base"]), gi(ws["bytes"]), gi(ws["alignment"])
    rs, re_ = gi(ws["reservation"]["start"]), gi(ws["reservation"]["end"])
    if n == 0:
        return "ZeroRange"
    if re_ <= rs:
        return "InvalidReservation"
    if a < 16 or (a & (a - 1)) != 0:
        return "InvalidAlignment"
    if (b & (a - 1)) != 0:
        return "UnalignedBase"
    if n < 0x5000:
        return "TooSmall"
    if n > 0x7000:
        return "TooLarge"
    if b > U64_MAX - n:
        return "Overflow"
    end = b + n
    if b < rs or end > re_:
        return "OutsideReservation"
    for s, e in controls:
        if e <= s:
            return "InvalidReservedRange"
        if b < e and s < end:
            return "OverlapsReserved"
    for s, e in metadata:
        if e <= s:
            return "InvalidReservedRange"
        if b < e and s < end:
            return "OverlapsReserved"
    return None


def load_checker(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    errors = []

    def check(ok, msg):
        print(f"{'PASS' if ok else 'FAIL'} {msg}")
        if not ok:
            errors.append(msg)

    required = [
        "source/published-vfs.sha256", "source/v3-pins.sha256", "source/vfs.blood",
        "source/guest/package.blood", "source/guest/main.blood",
        "source/guest/vfs.blood",
        "source/host/vfs_tests.blood", "source/host/package.blood",
        "source/host/blood-lint.json", "scripts/gen_fixtures.py",
        "scripts/make_patch.py", "scripts/static_tests.py",
        "scripts/check_disassembly.py", "scripts/check_evidence.py",
        "scripts/inspect_generated.py", "scripts/geometry.py",
        "scripts/check_warm_cache.py",
        "scripts/overlay_common.py", "scripts/check_prior_evidence.py",
        "scripts/import_prior_evidence.py", "scripts/stage.py",
        "scripts/write_provenance.py", "scripts/run_all.py",
        "scripts/run_gated.sh", "scripts/verify_lightweight.py",
        "fixtures/workspace-cases.json", "fixtures/layout.json",
        "fixtures/failure-paths.json", "fixtures/MANIFEST.sha256",
        "patches/vfs-inplace.patch",
    ]
    missing = [r for r in required if not (BASE / r).is_file()]
    check(not missing, f"required lane files present (missing={missing})")
    if missing:
        return 1

    pin_line = (SRC / "published-vfs.sha256").read_text(encoding="utf-8").strip()
    m = re.fullmatch(r"([0-9a-f]{64})  components/vfs/vfs\.blood", pin_line)
    check(m is not None and m.group(1) == sha(PUB), "published vfs.blood matches pin")
    for rel, pub_rel in (("source/host/vfs_tests.blood", "components/vfs/vfs_tests.blood"),
                         ("source/host/package.blood", "components/vfs/package.blood"),
                         ("source/host/blood-lint.json", "components/vfs/blood-lint.json")):
        check((BASE / rel).read_bytes() == (ROOT / pub_rel).read_bytes(),
              f"{rel} byte-identical to published")
    v3pins = {}
    for line in (SRC / "v3-pins.sha256").read_text(encoding="utf-8").splitlines():
        if line.strip():
            d, rel = line.split(None, 1)
            v3pins[rel] = d
    check(len(v3pins) >= 9 and all(d == sha(ROOT / r) for r, d in v3pins.items()),
          "v3/toolchain/component pins all match tracked files")

    vfs_text = VFS.read_text(encoding="utf-8")
    pub_text = PUB.read_text(encoding="utf-8")
    check(balanced(vfs_text), "adapted vfs.blood delimiters balanced")
    vcode = strip_code(vfs_text)
    for tok in ("Vec", "Box", "String", "std.", "libc", "unsafe", "extern",
                "syscall", "asm", "malloc", "ffi", "Map", "Set"):
        check(re.search(rf"\b{re.escape(tok)}\b", vcode) is None,
              f"adapted VFS avoids forbidden token {tok!r}")
    check(re.search(r'\[\s*\]', vcode) is None, "adapted VFS has no empty slice literal")
    check(re.search(r'(?m)^test\s+"', vfs_text) is None, "adapted VFS has no host test syntax")

    pub_blocks = fn_blocks(pub_text)
    ad_blocks = fn_blocks(vfs_text)
    pub_vfs = {k for k in pub_blocks if k.startswith("Vfs.")}
    ad_vfs = {k for k in ad_blocks if k.startswith("Vfs.")}
    expected_added = {
        "Vfs.init_in_place", "Vfs.counts_in_place", "Vfs.config_in_place",
        "Vfs.global_root_in_place", "Vfs.resolve_path_in_place",
        "Vfs.handle_info_in_place", "Vfs.audit_in_place",
    }
    check(ad_vfs - pub_vfs == expected_added,
          f"borrowed in-place API additions exact ({sorted(ad_vfs - pub_vfs)})")
    check(pub_vfs <= ad_vfs, "all published VFS public methods preserved")
    check(all(ad_blocks[n]["sig"] == pub_blocks[n]["sig"] for n in pub_vfs),
          "original published VFS method signatures unchanged")
    check(ad_blocks["Vfs.new"]["full"] == pub_blocks["Vfs.new"]["full"],
          "published Vfs.new body preserved byte-identically")

    # Read-only helpers/in-place API must take read borrow; only mutating ops use mut v.
    read_only_helpers = {"require_handle", "require_node", "find_free_node",
                         "find_free_handle", "find_free_mount", "find_child", "trace_path"}
    for name in sorted(read_only_helpers):
        check(re.search(r"(?<!mut )\bv: Vfs", ad_blocks[name]["params"]) is not None
              and "mut v: Vfs" not in ad_blocks[name]["params"],
              f"read-only helper {name} takes read borrow v: Vfs")
    read_only_methods = ["counts_in_place", "config_in_place", "global_root_in_place",
                         "resolve_path_in_place", "handle_info_in_place", "audit_in_place"]
    for name in read_only_methods:
        blk = ad_blocks[f"Vfs.{name}"]
        check("mut v: Vfs" not in blk["params"] and re.search(r"(?<!mut )\bv: Vfs", blk["params"]),
              f"read-only method Vfs.{name} takes read borrow v: Vfs")
    wrappers = {
        "Vfs.counts": "counts_in_place", "Vfs.config": "config_in_place",
        "Vfs.global_root": "global_root_in_place",
        "Vfs.resolve_path": "resolve_path_in_place",
        "Vfs.handle_info": "handle_info_in_place", "Vfs.audit": "audit_in_place",
    }
    for name, target in wrappers.items():
        check(f"v.{target}(" in ad_blocks[name]["body"],
              f"host value wrapper {name} delegates to read-borrow {target}")
    check(re.search(r"\b(require_handle|require_node|find_free_node|find_free_handle|"
                    r"find_free_mount|find_child|trace_path)\(mut v\b", vcode) is None,
          "internal read-only helper calls do not request mut on v")
    for name in ("Vfs.init_in_place", "Vfs.open_path", "Vfs.create_dir",
                 "Vfs.create_file", "Vfs.create_symlink", "Vfs.create_magic_link",
                 "Vfs.mount_dir", "Vfs.grant", "Vfs.close_handle"):
        check("mut v: Vfs" in ad_blocks[name]["params"],
              f"mutating/init method {name} takes mut v: Vfs")

    # In-place init root equivalence and failure ordering.
    init_body = ad_blocks["Vfs.init_in_place"]["body"]
    idx_owner = init_body.find("if owner == 0u64")
    idx_owner_fail = init_body.find("fail VfsError.InvalidPrincipal")
    idx_cfg = init_body.find("if !valid_config(config)")
    idx_cfg_fail = init_body.find("fail VfsError.InvalidConfig")
    idx_first_mut = init_body.find("v.config = config")
    check(0 <= idx_owner < idx_owner_fail < idx_cfg < idx_cfg_fail < idx_first_mut,
          "init_in_place validates owner/config before first workspace mutation")
    check("while i < MAX_NODES" in init_body and "while h < MAX_HANDLES" in init_body
          and "while m < MAX_MOUNTS" in init_body,
          "init_in_place clears fixed tables with bounded loops")
    for tok in ("empty_node()", "empty_handle()", "empty_mount()",
                "v.mounts[0] = MountRecord {", "v.nodes[0] = NodeRecord {",
                "v.handles[0] = HandleRecord {", "holder: owner",
                "rights: Rights.all()", "v.node_count = 1u64",
                "v.handle_count = 1u64", "v.mount_count = 1u64",
                "v.global_root = root_node", "HandleId.from_parts(1u64, 1u64)"):
        check(tok in init_body, f"init_in_place installs token {tok!r}")

    # Denied-operation atomicity ordering: every validation/fail guard precedes
    # the first table/count write in each mutating operation.
    def first_mut_index(body):
        positions = []
        for pat in (r"v\.nodes\[[^\]]+\]\s*=", r"v\.handles\[[^\]]+\]\s*=",
                    r"v\.mounts\[[^\]]+\]\s*=",
                    r"v\.node_count\s*\+=", r"v\.handle_count\s*\+=",
                    r"v\.mount_count\s*\+=", r"v\.handle_count\s*-=",
                    r"v\.handles\[[^\]]+\]\.state\s*="):
            m = re.search(pat, body)
            if m:
                positions.append(m.start())
        return min(positions) if positions else len(body)
    for name in ("Vfs.create_dir", "Vfs.create_file", "Vfs.create_symlink",
                 "Vfs.create_magic_link", "Vfs.mount_dir", "Vfs.grant",
                 "Vfs.open_path", "Vfs.close_handle"):
        body = ad_blocks[name]["body"]
        # wrappers delegate; inspect shared create_entry for create_dir/file/symlink/magic
        if "create_entry(" in body:
            body = ad_blocks["create_entry"]["body"]
        first_mut = first_mut_index(body)
        fails = [m.start() for m in re.finditer(r"\bfail\s+VfsError\.", body)]
        check(fails and max(fails) < first_mut,
              f"{name} fail guards precede first table mutation")
        check("require_handle(v" in body or "create_entry(mut v" in body,
              f"{name} validates held handle before mutation")

    # Workspace validation contract and actual v3 controls.
    for const, val in (("VFS_WORKSPACE_MIN_BYTES", "20480u64"),
                       ("VFS_WORKSPACE_MAX_BYTES", "28672u64"),
                       ("VFS_WORKSPACE_ALIGN", "16u64"),
                       ("VFS_WORKSPACE_CONTROLS", "8u64"),
                       ("VFS_RESERVATION_CAPACITY", "8u64")):
        check(re.search(rf"pub const {const}: u64 = {re.escape(val)};", vfs_text)
              is not None, f"workspace constant {const} = {val}")
    variants = ["ZeroRange", "InvalidReservation", "InvalidAlignment", "UnalignedBase",
                "TooSmall", "TooLarge", "Overflow", "OutsideReservation",
                "InvalidReservedRange", "OverlapsReserved"]
    ws_body = ad_blocks["WorkspaceSpec.validate"]["body"]
    order = [ws_body.find(f"fail WorkspaceError.{v}") for v in variants]
    check(all(x >= 0 for x in order) and order == sorted(order),
          "WorkspaceSpec.validate failure precedence deterministic and complete")
    check("for i in 0..VFS_WORKSPACE_CONTROLS" in ws_body
          and "ws.base < r.end && r.start < end" in ws_body,
          "workspace validates every control range overlap/alias")
    check("ws.base > U64_MAX - ws.bytes" in ws_body
          and "ws.base < ws.reservation.start || end > ws.reservation.end" in ws_body,
          "workspace validates overflow and reservation containment")

    # Reservation ledger contract: bounded fixed array, atomic reserve/rollback,
    # and workspace validation against the ledger after static controls.
    for name in ("ReservationLedger.empty", "ReservationLedger.overlaps",
                 "ReservationLedger.reserve", "ReservationLedger.rollback_to",
                 "WorkspaceSpec.validate_with_ledger"):
        check(name in ad_blocks, f"reservation API {name} present")
    reserve_body = ad_blocks["ReservationLedger.reserve"]["body"]
    check(reserve_body.find("fail ReservationError.InvalidRange")
          < reserve_body.find("fail ReservationError.Capacity")
          < reserve_body.find("fail ReservationError.Overlap")
          < reserve_body.find("v.ranges[v.count] = ReservedRange"),
          "ReservationLedger.reserve validates before append")
    rollback_body = ad_blocks["ReservationLedger.rollback_to"]["body"]
    check("fail ReservationError.RollbackMismatch" in rollback_body
          and "v.count = mark" in rollback_body
          and "v.ranges[i] = ReservedRange { start: 0u64, end: 0u64 }" in rollback_body,
          "ReservationLedger.rollback_to validates mark and clears discarded entries")
    ledger_body = ad_blocks["WorkspaceSpec.validate_with_ledger"]["body"]
    check("WorkspaceSpec.validate(ws, control)?" in ledger_body
          and "ledger.overlaps(ws.base, end)" in ledger_body
          and "fail WorkspaceError.OverlapsReserved" in ledger_body,
          "validate_with_ledger preserves static precedence then checks ledger collision")
    for name in ("ReservationError", "ReservationLedger"):
        check(name in vfs_text, f"reservation type {name} present")

    # Blood grammar requires written-out numeric array lengths/repeat counts.
    # The fixed ledger literal 8 must stay equal to runtime capacity constant.
    guest_vfs_text = (SRC / "guest/vfs.blood").read_text(encoding="utf-8")
    guest_pkg_text = GPKG.read_text(encoding="utf-8")
    main_text = MAIN.read_text(encoding="utf-8")
    source_texts = {
        "adapted vfs": vfs_text,
        "guest vfs": guest_vfs_text,
        "guest main": main_text,
        "guest package": guest_pkg_text,
    }
    for label, text in source_texts.items():
        issues = array_length_issues(text)
        check(not issues,
              f"{label} array lengths/repeats are written-out numeric literals "
              f"(issues={issues[:2]})")
        scode = strip_code(text)
        check(re.search(r"(?<![\w.])(?:Some|None)\b", scode) is None,
              f"{label} avoids bare Some/None outside Option./dot-pattern forms")
        check(re.search(r"\blet\s+mut\b", scode) is None,
              f"{label} uses Blood mutable-let convention without `let mut`")
    for label, text in (("adapted vfs", vfs_text), ("guest vfs", guest_vfs_text)):
        cap_match = re.search(
            r"pub const VFS_RESERVATION_CAPACITY: u64 = (\d+)u64;", text)
        cap = int(cap_match.group(1)) if cap_match else None
        field_match = re.search(
            r"pub struct ReservationLedger \{.*?pub ranges: \[ReservedRange; (\d+)\],",
            text, re.S)
        blocks = fn_blocks(text)
        repeat_match = re.search(
            r"ranges: \[ReservedRange \{ start: 0u64, end: 0u64 \}; (\d+)\]",
            blocks["ReservationLedger.empty"]["body"])
        check(cap == 8 and field_match is not None
              and int(field_match.group(1)) == cap
              and repeat_match is not None
              and int(repeat_match.group(1)) == cap
              and "if v.count >= VFS_RESERVATION_CAPACITY"
              in blocks["ReservationLedger.reserve"]["body"],
              f"{label} literal ReservationLedger array/repeat 8 matches runtime "
              f"VFS_RESERVATION_CAPACITY={cap}")
        check("mut v: ReservationLedger"
              in blocks["ReservationLedger.reserve"]["params"]
              and "mut v: ReservationLedger"
              in blocks["ReservationLedger.rollback_to"]["params"]
              and "mut" not in blocks["ReservationLedger.overlaps"]["params"]
              and "mut" not in blocks["WorkspaceSpec.validate_with_ledger"]["params"],
              f"{label} reservation reserve/rollback use mut borrows while "
              f"overlaps/validate_with_ledger use read borrows")
    main_repeat = re.search(
        r"ranges: \[vfs\.ReservedRange \{ start: 0u64, end: 0u64 \}; (\d+)\]",
        main_text)
    check(main_repeat is not None and int(main_repeat.group(1)) == 8,
          "guest main literal ReservationLedger repeat 8 matches runtime capacity")
    order_issues = reservation_ordering_issues(main_text)
    check(not order_issues,
          f"phase_reservations snapshots post-collision count before rollback and "
          f"preserves collision/rollback assertions (issues={order_issues[:2]})")
    cap_issues = workspace_capacity_issues(vfs_text, guest_vfs_text, main_text)
    check(not cap_issues,
          f"workspace control and ledger capacity literals tied to runtime constants "
          f"(issues={cap_issues[:2]})")

    # Guest source contract.
    check(balanced(main_text), "guest main.blood delimiters balanced")
    gcode = strip_code(main_text)
    g_allowed_std = {"std.Unsafe", "std.phys_words_mut_at",
                     "std.phys_bytes_from_parts", "std.PhysRegion"}
    std_used = set(re.findall(r"\bstd\.[A-Za-z0-9_]+", gcode))
    check(std_used <= g_allowed_std,
          f"guest only audited intrinsics ({sorted(std_used)})")
    for tok in ("Vec", "Box", "String", "Map", "Set", "malloc", "ffi",
                "extern", "libc", "asm"):
        check(re.search(rf"\b{re.escape(tok)}\b", gcode) is None,
              f"guest excludes forbidden token {tok!r}")
    check(re.search(r'(?m)^test\s+"', main_text) is None, "guest has no host test syntax")
    check("GuestCell" not in main_text and "cells[0].vfs" not in main_text,
          "guest uses single-level [vfs.Vfs] cells, no nested field-projection copy")
    check("cells: [vfs.Vfs]" in main_text
          and "std.phys_words_mut_at<vfs.Vfs>" in main_text,
          "guest lends direct Vfs slice from workspace header")
    check("vfs.Vfs.init_in_place(mut cells," in main_text,
          "guest initializes caller-owned Vfs via in-place init")
    check("Vfs.new(" not in gcode, "guest never calls by-value Vfs.new")
    for bad in ("resolve_path(", "audit(", "counts(", "handle_info(",
                "config(", "global_root("):
        check(re.search(r"\." + re.escape(bad), gcode) is None,
              f"guest avoids by-value receiver method {bad}")
    for good in ("resolve_path_in_place(", "audit_in_place(", "counts_in_place(",
                 "handle_info_in_place(", "create_dir(", "create_file(",
                 "create_symlink(", "create_magic_link(", "mount_dir(", "grant(",
                 "close_handle(", "open_path("):
        check(good in gcode, f"guest calls borrowed/atomic operation {good}")
    check("WORKSPACE_BASE: u64 = 0x02020000u64" in main_text
          and "WORKSPACE_END: u64 = 0x02027000u64" in main_text
          and "WORKSPACE_HEADER: u64 = 0x02020000u64" in main_text
          and "CELL_BASE: u64 = 0x02020100u64" in main_text,
          "workspace constants above actual metadata window and exception stack")
    check("METADATA_WINDOW_START: u64 = 0x02014000u64" in main_text
          and "METADATA_WINDOW_END: u64 = 0x02015000u64" in main_text,
          "guest models exact derived QEMU multiboot metadata tail page")
    check("BITMAP_VADDR" not in main_text and "HANDOFF_SLICE_HEADER" not in main_text,
          "guest no longer aliases reserved bitmap/handoff slice headers")
    check("vfs.ReservedRange { start: 0x00400000u64, end: 0x00500000u64 }" in main_text
          and "vfs.ReservedRange { start: 0x00500000u64, end: 0x00600000u64 }" in main_text
          and "0x004012f0u64" not in main_text and "0x00415d09u64" not in main_text,
          "guest reserved_controls cover full payload window independent of image payloads")
    check("write_slice_header(" in main_text
          and "std.phys_words_mut_at<u64>(HEADER_BOOTSTRAP)" in main_text
          and "HEADER_BOOTSTRAP: u64 = 0x2005098u64" in main_text
          and "HEADER_SLICE_BASE: u64 = 0x02014000u64" in main_text,
          "guest bootstraps workspace slice header via read-only handoff pair")
    check("phase_workspace()?" in main_text
          and "phase_reservations()?" in main_text
          and main_text.find("phase_workspace()?") < main_text.find("write_slice_header(WORKSPACE_HEADER")
          and main_text.find("phase_reservations()?") < main_text.find("write_slice_header(WORKSPACE_HEADER"),
          "workspace and reservation validation run before lending storage slice")
    for token in ("ReservationLedger.reserve(", "ReservationLedger.rollback_to(",
                  "WorkspaceSpec.validate_with_ledger(", "ReservationError.Overlap",
                  "ReservationError.RollbackMismatch"):
        check(token in gcode, f"guest exercises reservation token {token!r}")
    codes = need_codes(main_text)
    check(len(codes) == 67 and sorted(codes) == list(range(1, 68)),
          f"guest has unique contiguous 67 need() checks (got {len(codes)})")
    check("64u8 + bucket.to_u8()" in main_text and "bucket > 32u64" in main_text,
          "guest stack canary/pass bucket encoding preserved")

    # Package purity.
    pkg = GPKG.read_text(encoding="utf-8")
    check("caps: []" in pkg and 'entry: "guest.vfs.main"' in pkg
          and 'name: "guest.vfs"' in pkg and "symbols: []" in pkg,
          "guest package pure caps: [] with guest.vfs.main entry")

    # Actual v3 layout derivation + fixtures.
    checker = load_checker(CHECK, "fixed_check_evidence")
    actual = checker.derive_actual_v3(ROOT)
    manifest = {}
    for line in (FIXX / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
        if line.strip():
            d, rel = line.split(None, 1)
            manifest[rel] = d
    for rel in ("workspace-cases.json", "layout.json", "failure-paths.json"):
        check(manifest.get(rel) == sha(FIXX / rel), f"fixture manifest hash {rel}")
    wc = json.loads((FIXX / "workspace-cases.json").read_text(encoding="utf-8"))
    layout = json.loads((FIXX / "layout.json").read_text(encoding="utf-8"))
    fp = json.loads((FIXX / "failure-paths.json").read_text(encoding="utf-8"))
    controls = [(int(c["start"], 16), int(c["end"], 16)) for c in wc["controls"]]
    check(controls == actual["reserved_ranges"],
          "workspace-cases controls equal actual v3 handoff ranges")
    check(controls == [(int(c["start"], 16), int(c["end"], 16))
                      for c in layout["reserved_controls"]],
          "fixtures agree on actual reserved controls")
    metadata = [(int(c["start"], 16), int(c["end"], 16))
                for c in wc["metadata_controls"]]
    check(metadata == [tuple(actual["metadata_window"])]
          == [(0x02014000, 0x02015000)],
          "workspace-cases metadata controls equal derived QEMU metadata tail page")
    check(metadata == [(int(c["start"], 16), int(c["end"], 16))
                       for c in layout["metadata_controls"]],
          "fixtures agree on metadata controls")
    case_ok = True
    for case in wc["cases"]:
        ctrls = controls
        if "controls_override" in case:
            ctrls = [(int(x[0], 16), int(x[1], 16)) for x in case["controls_override"]]
        got = validate_ws(case["spec"], ctrls, metadata)
        exp = case["expected"]
        if (exp["ok"] and got is not None) or (not exp["ok"] and got != exp["error"]):
            case_ok = False
            print(f"INFO fixture case mismatch {case['id']} got={got} exp={exp}")
    check(case_ok, "all workspace fixture cases match independent model")
    check(len(wc["cases"]) >= 32, "workspace fixtures include actual boundary/guard/metadata cases")
    gap_cases = [c for c in wc["cases"]
                 if c["id"] == "guest_source_full_window_payload_gap"]
    check(len(gap_cases) == 1
          and gap_cases[0]["expected"] == {"ok": False, "error": "OverlapsReserved"}
          and gap_cases[0].get("controls_override", [])[6:] ==
          [["0x400000", "0x500000", "guest payload window lower half"],
           ["0x500000", "0x600000", "guest payload window upper half"]],
          "workspace fixture exercises guest full-payload-window gap")
    check("full payload window [0x400000,0x600000)" in fp["aliasing_rules"][0]
          and "payload PT_LOAD ranges" not in fp["aliasing_rules"][0],
          "failure-path aliasing rule distinguishes v3 ranges from guest full payload window")
    ws = layout["workspace"]
    check(int(ws["end"], 16) - int(ws["base"], 16) == ws["bytes"] == 0x7000
          and ws["bytes"] >= ws["min_reserved_vfs_bytes"] >=
          ws["conservative_vfs_upper_bound_bytes"],
          "workspace bounded and >= conservative Vfs upper bound")
    check(int(ws["base"], 16) == 0x02020000 and int(ws["end"], 16) == 0x02027000,
          "workspace moved above actual QEMU multiboot metadata window")
    hdr = ws["slice_header"]
    check(int(hdr["addr"], 16) == int(ws["base"], 16)
          and int(ws["cell_base"], 16) == int(ws["base"], 16) + 0x100
          and not hdr["overlaps_vfs_cell_data"],
          "workspace header/data disjoint and inside caller workspace")
    check(layout["metadata_window"]["start"] == "0x2014000"
          and layout["metadata_window"]["end"] == "0x2015000"
          and layout["metadata_window"]["reserved_by_ledger"] is True
          and layout["metadata_window"]["statically_reserved_by_v3"] is False,
          "layout records actual QEMU multiboot metadata window and ledger reservation")
    check(layout["reservation_ledger"]["capacity"] == 8
          and layout["reservation_ledger"]["workspace_reserved"] is True
          and layout["reservation_ledger"]["collision_error"] == "Overlap"
          and layout["reservation_ledger"]["rollback_error"] == "RollbackMismatch",
          "layout records reservation ledger collision/rollback contract")
    check(layout["guard_pages"] and
          [(int(g["start"], 16), int(g["end"], 16)) for g in layout["guard_pages"]] ==
          actual["guard_pages"],
          "layout guard pages equal actual v3 PT_STACK absent guards")
    check(layout["disassembly_limits"]["max_reachable_stack_sum_bytes"] <= 8192
          and layout["disassembly_limits"]["max_copy_loop_bytes"] == 4096
          and layout["disassembly_limits"]["whole_vfs_copy_min_bytes"] == 17856,
          "disassembly limits reject whole-Vfs copies and bound frames")
    st = layout["stack"]
    rtb = layout["runtime_stack_bucket"]
    check(st["rsp0_span_bytes"] == 16368 and st["usable_entry_bytes"] == 16360
          and st["available_bytes"] == 16360 and st["entry_to_rsp0_bytes"] == 8
          and st["fixed_entry_root_overhead_bytes"] == 8
          and st["fixed_stack_top_extra_bytes"] == 8,
          "stack fixture records reconciled 16360 entry / 16368 RSP0 bases")
    check(rtb["coordinate"] == "rsp0" and rtb["headroom_min_bytes"] == 8176
          and rtb["explicit_usable_minus_rsp0_bucket_upper_bytes"] == 8168
          and rtb["entry_coordinate_bucket_upper_bytes"] == 8184
          and rtb["basis_delta_bytes"] == 8,
          "runtime stack fixture reconciles 16360-8192=8168 with 8176 headroom")
    check(rtb["min_status"] == 74 and rtb["canary_min_status"] == 68
          and rtb["guest_failure_max_status"] == 67
          and rtb["guest_failure_codes"] == list(range(1, 68))
          and rtb["fault_alias_statuses"] == [64, 65, 66, 67, 68, 69, 70, 72, 73]
          and rtb["fault_alias_max_status"] == 73
          and rtb["alias_free_min_status"] == 74,
          "runtime status band 74..80 excludes all guest failure/safe-fault aliases")
    canary_layout = layout["canary"]
    check(canary_layout["low"] == "0x2001000"
          and canary_layout["top"] == "0x2004ff0"
          and canary_layout["end"] == "0x2004800"
          and canary_layout["bytes"] == 14336
          and canary_layout["byte"] == 0xA5,
          "layout canary bounds/byte mirror guest canary source")
    acct = checker.C.stack_accounting(7744, 8192)
    check(acct["static_entry_footprint_bytes"] == 7752
          and acct["static_stack_top_footprint_bytes"] == 7760
          and acct["static_headroom_entry_bytes"] == 8608
          and acct["static_headroom_rsp0_bytes"] == 8608
          and acct["reported_prior_static_headroom_error_bytes"] == 16
          and acct["checker_patch_claimed_static_headroom_bytes"] == 8592
          and acct["checker_patch_static_headroom_error_bytes"] == -16
          and acct["conservative_headroom_bytes"] == 8176,
          "static stack accounting reconciles 7744+8/16 and 8608 headroom")
    check(acct["explicit_usable_minus_rsp0_bucket_bytes"] == 16360 - 8192 == 8168
          and acct["runtime_bucket_upper_entry_bytes"] == 8192 - 8 == 8184
          and acct["runtime_headroom_bytes"] == 16360 - (8192 - 8) == 8176
          and acct["runtime_headroom_rsp0_bytes"] == 16368 - 8192 == 8176,
          "explicit 16360 minus 8192 arithmetic and coordinate reconciliation")
    check(fp["workspace_validation_before_access"] is True
          and len(fp["workspace_failures"]) == 11
          and [x["error"] for x in fp["workspace_failures"]] ==
          wc["precedence"] + ["OverlapsReserved"],
          "failure-path fixture mirrors workspace validation precedence plus metadata alias")
    check(len(fp["reservation_failures"]) == 5
          and [x["error"] for x in fp["reservation_failures"]] ==
          ["InvalidRange", "Overlap", "Overlap", "Capacity", "RollbackMismatch"]
          and all(x["preserves_ledger"] for x in fp["reservation_failures"]),
          "failure-path fixture records atomic reservation failures")
    check(fp["reservation_rollback"]["mark_restores_count"] is True
          and fp["reservation_rollback"]["clears_discarded_entries"] is True
          and fp["reservation_rollback"]["failed_reserve_leaves_ledger_unchanged"] is True,
          "failure-path fixture records reservation rollback contract")
    alias_rules = "\n".join(fp["aliasing_rules"])
    check("actual v3" in alias_rules and "workspace-base 16-byte slice header" in alias_rules
          and "single-level cells" in alias_rules
          and "dynamic multiboot metadata tail page" in alias_rules
          and "reservation ledger" in alias_rules,
          "failure-path aliasing rules record actual v3/header/cell/metadata/ledger fixes")

    # Patch reproducibility + in-lane apply check.
    old = PUB.read_text(encoding="utf-8")
    expected_diff = "".join(difflib.unified_diff(
        old.splitlines(keepends=True), vfs_text.splitlines(keepends=True),
        fromfile="a/components/vfs/vfs.blood", tofile="b/components/vfs/vfs.blood", n=3))
    check(PATCH.read_text(encoding="utf-8") == expected_diff,
          "adaptation patch is exact deterministic diff from published source")
    geometry_text = (BASE / "scripts/geometry.py").read_text(encoding="utf-8")
    check("e_phentsize != 32" in geometry_text and
          '"metadata_tail_page": [metadata_start, write_end]' in geometry_text and
          "handoff_payload_range_mismatch" in geometry_text and
          "segment_paddr_vaddr_mismatch" in geometry_text,
          "geometry.py enforces fixed ELF32 phdr stride, per-image payload handoff, and identity map")
    check('"generator": GEN_REL' in (BASE / "scripts/gen_fixtures.py").read_text(
        encoding="utf-8"),
          "fixture generator records this overlay's owning script")
    SCRATCH.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="patch-check-", dir=str(SCRATCH)))
    try:
        (tmp / "components" / "vfs").mkdir(parents=True)
        (tmp / "components" / "vfs" / "vfs.blood").write_text(old, encoding="utf-8")
        subprocess.run(["patch", "-p1", "--quiet", "-d", str(tmp)],
                       input=PATCH.read_bytes(), check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        check((tmp / "components/vfs/vfs.blood").read_bytes() == VFS.read_bytes(),
              "patch applies cleanly and reproduces adapted VFS exactly")
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)

    # Runner/evidence contracts (standalone warm-only portable runner).
    run_text = RUN.read_text(encoding="utf-8")
    for marker in (
        "BLOODOS_HEAVY_SERIAL", "BLOODOS_BUILD_JOBS",
        'TMPDIR="$TMP" TMP="$TMP" TEMP="$TMP"', 'XDG_CACHE_HOME="$XDG"',
        'BLOOD_STD_STORE="$PATCHED_STD_STORE"',
        "sha256sum -c \"$OVERLAY/source/published-vfs.sha256\"",
        "sha256sum -c \"$OVERLAY/source/v3-pins.sha256\"",
        "check_warm_cache.py", "--print-env", "refusing before staging", "CLANG_BIN=",
        "scripts/write_provenance.py", "--check",
        "scripts/check_prior_evidence.py",
        "scripts/stage.py", "--stage-dir", "--dev guest.vfs.main -o",
        "BLOOD_DEV_STANDALONE=freestanding", "check_disassembly.py",
        "check_emitted_wx.py", "QEMU emulator version 10.2.1",
        "guest64a", "guest64b", "guest96", "guest128", "check_evidence.py",
        "scripts/geometry.py", "inspect_generated=PASS",
        "trap cleanup_transient EXIT", "trap cleanup_transient EXIT",
        "staged emitter main differs from tracked owner",
        "emitter-source-sha256.txt", "test --engine vm",
        "components/vfs/vfs.blood", "fixtures/layout.json",
        "scripts/check_disassembly.py", "inspect_generated.py",
        "--out \"$RUN/evidence/results.json\"", "--pre-final",
        "check-evidence-final.log",
    ):
        check(marker in run_text, f"runner contract marker {marker!r}")
    check('ROOT="$(CDPATH= cd -- "$OVERLAY/../.." && pwd -P)"' in run_text
          and '[ "$SCRIPT_DIR" = "$ROOT/boot/vfs-guest-v1/scripts" ]' in run_text,
          "runner discovers checkout root dynamically and pins overlay location")
    check("git " not in run_text and ".git" not in run_text,
          "runner avoids Git commands/metadata")
    check('export HOME="$HOME_DIR"' in run_text and 'export TMPDIR="$TMP"' in run_text,
          "runner isolates HOME/TMP under lane scratch")
    for label, bad in (
        ("external tmp", "/tmp/"),
        ("external var tmp", "/var/tmp"),
        ("home tilde", "~/. " .strip()),
        ("private subtree", ".bloodos/" + "private"),
        ("sibling runtime lane", "team-vfs" + "-runtime"),
        ("prior storage lane", ".bloodos/work/team-vfs" + "-storage"),
        ("cold provisioner", "provision_patched_toolchain.sh"),
    ):
        check(bad not in run_text, f"runner avoids external/private/cold token {label}")
    check(subprocess.run(["bash", "-n", str(RUN)]).returncode == 0,
          "runner shell syntax bash -n passes")
    for script in (CHECK, DIS, GEN, Path(__file__), BASE / "scripts/inspect_generated.py",
                   BASE / "scripts/check_warm_cache.py", BASE / "scripts/overlay_common.py",
                   BASE / "scripts/check_prior_evidence.py", BASE / "scripts/stage.py"):
        compile(script.read_text(encoding="utf-8"), str(script), "exec")
    check(True, "python scripts compile under lightweight syntax check")
    check_text = CHECK.read_text(encoding="utf-8")
    for marker in ("actual v3 handoff reserved ranges", "workspace overlaps v3 reserved range",
                   "workspace overlaps v3 absent guard", "cyclic call edges skipped",
                   "report schema must be 2", "stage order/set drift",
                   "missing v3/geometry pin entries",
                   "v3/input pin drift", "artifact hash drift",
                   "input key set drift", "staged source parity mismatch",
                   "missing staged input pin", "stale staged input pin",
                   "fixtures/layout.json", "direct bitmap writes",
                   "whole-Vfs-scale copy loop", "published owner",
                   "disassembly report differs from independent ELF recomputation",
                   "pre-QEMU inspection differs from independent recomputation",
                   "W^X static log not PASS", "exact success counters",
                   "canary bucket upper", "frozen source anchor",
                   "16360 - 8192 reconciliation",
                   "boot trampoline does not call main directly",
                   "boot trampoline calls payload entry stub instead of main",
                   "boot trampoline RSP0 drift",
                   "dynamic multiboot metadata window",
                   "reservation ledger", "derive_actual_guest",
                   "actual guest QEMU multiboot metadata tail", "derive_qemu",
                   "validate_inspection_output", "malformed pre-QEMU inspection",
                   "pre-QEMU inspection not pass", "check-evidence.log",
                   "guest ELF fixed handoff reserved ranges differ",
                   "inspection static headroom differs from actual candidate stack accounting",
                   "inspection conservative headroom below layout minimum",
                   "guest_failure_codes",
                   "cannot be accepted",
                   "ambiguous guest status 67",
                   "payload ranges must cover full payload window",
                   "local emitter relaxation patch unexpectedly present",
                   "emitter build source hashes differ from tracked owner",
                   "raw non-instruction 0f05 bytes present despite strict emitter raw scan",
                   "emitter_strict_raw_scan",
                   "verify_live_input_pins",
                   "pinned live input drift",
                   "heavy_gate_pin_record",
                   'result["heavy_gate_pin"]',
                   'result["pinned_live_inputs_verified"]',
                   r"QEMU emulator version 10\.2\.1(?:"):
        check(marker in check_text, f"check_evidence marker {marker!r}")
    inspect_text = (BASE / "scripts/inspect_generated.py").read_text(encoding="utf-8")
    for marker in ("direct_bitmap_writes", "whole_vfs", "reachable copy loop",
                   "workspace overlaps v3 reserved", "workspace overlaps guard",
                   "static_entry_footprint_bytes",
                   "explicit_usable_minus_rsp0_bucket_bytes",
                   "v3_stack_usable_entry_bytes",
                   "geometry.validate_image_layout",
                   "Never leave a stale PASS output",
                   "do not cover full payload window",
                   "workspace_base_header_2014000"):
        if marker == "workspace_base_header_2014000":
            check(marker not in inspect_text,
                  "inspect_generated avoids stale per-lane reference key")
        else:
            check(marker.replace(" ", "") in inspect_text.replace(" ", ""),
                  f"inspect_generated marker {marker!r}")
    dis_text = DIS.read_text(encoding="utf-8")
    for marker in ("decoded syscall", "copy_loops", "analyze_frame", "parse_probe_at",
                   "unresolved indirect transfer", "string-copy instruction",
                   "reachable_stack_sum_upper_bound_bytes", "whole-Vfs copy loop"):
        check(marker in dis_text, f"disassembly checker marker {marker!r}")

    # Disassembly parser positive fixtures (negative mutation suite is separate).
    dis_mod = load_checker(DIS, "fixed_disassembly")
    snippet = "\n".join([
        "  405020:\t55                   \tpush   %rbp",
        "  405021:\t48 89 e5             \tmov    %rsp,%rbp",
        "  405024:\t48 83 ec 70          \tsub    $0x70,%rsp",
        "  405028:\tc3                   \tret",
    ])
    ins = dis_mod.parse_instructions(snippet)
    funcs = dis_mod.split_functions(ins)
    check(len(funcs) == 1 and dis_mod.frame_bytes(funcs[0]["body"]) == 0x70,
          "disassembly parser extracts simple frame size")
    probe = "\n".join([
        "  4053d0:\t55                   \tpush   %rbp",
        "  4053d1:\t48 89 e5             \tmov    %rsp,%rbp",
        "  4053d4:\t49 c7 c3 00 20 00 00 \tmov    $0x2000,%r11",
        "  4053db:\t48 81 ec 00 10 00 00 \tsub    $0x1000,%rsp",
        "  4053e2:\t4c 89 1c 24          \tmov    %r11,(%rsp)",
        "  4053e6:\t49 81 eb 00 10 00 00 \tsub    $0x1000,%r11",
        "  4053ed:\t0f 85 e8 ff ff ff    \tjne    0x4053db",
        "  4053f3:\t48 81 ec b0 05 00 00 \tsub    $0x5b0,%rsp",
        "  4053fa:\t4c 89 1c 24          \tmov    %r11,(%rsp)",
        "  4053fe:\tc3                   \tret",
    ])
    pins = dis_mod.parse_instructions(probe)
    pf = dis_mod.split_functions(pins)
    check(dis_mod.frame_bytes(pf[0]["body"]) == 0x25B0,
          "disassembly parser sums probed 4 KiB loop + remainder frame")
    copy_snip = "\n".join([
        "  40542e:\t49 ba d0 2a 00 00 00 \tmovabs $0x2ad0,%r10",
        "  405435:\t00 00 00             ",
        "  405449:\t48 b9 a0 04 00 00 00 \tmovabs $0x4a0,%rcx",
        "  405450:\t00 00 00             ",
        "  405453:\t4d 8b 11             \tmov    (%r9),%r10",
        "  405456:\t4d 8d 49 08          \tlea    0x8(%r9),%r9",
        "  40545a:\t4d 89 10             \tmov    %r10,(%r8)",
        "  40545d:\t4d 8d 40 08          \tlea    0x8(%r8),%r8",
        "  405461:\t48 8d 49 ff          \tlea    -0x1(%rcx),%rcx",
        "  405465:\t48 85 c9             \ttest   %rcx,%rcx",
        "  405468:\t0f 85 e5 ff ff ff    \tjne    0x405453",
    ])
    ci = dis_mod.parse_instructions(copy_snip)
    loops = dis_mod.copy_loops(ci, 1)
    check(any(l["bytes"] == 0x4A0 * 8 for l in loops),
          "disassembly parser detects constant-count qword copy loop")

    # Regression distinguishing direct main call from bypassed payload entry stub.
    ce_mod = load_checker(CHECK, "fixed_check_evidence")
    def tramp(target):
        return (bytes.fromhex("fcdbe3") + b"\x48\xbc" + struct.pack("<Q", 0x2004FF0)
                + b"\x48\xb8" + struct.pack("<Q", target) + b"\xff\xd0")
    rsp0, target = ce_mod.parse_trampoline_bytes(tramp(0x415570))
    check((rsp0, target) == (0x2004FF0, 0x415570),
          "boot trampoline parser decodes direct main call")
    layout_stub = {"stack": {"rsp0": "0x02004ff0"}}
    dis_stub = {"main": "0x415570", "entry": "0x403000"}
    check(ce_mod.validate_boot_trampoline(rsp0, target, layout_stub, dis_stub)
          ["calls_main_directly"], "direct main trampoline accepted")
    rsp0e, targete = ce_mod.parse_trampoline_bytes(tramp(0x403000))
    try:
        ce_mod.validate_boot_trampoline(rsp0e, targete, layout_stub, dis_stub)
    except AssertionError as exc:
        check("does not call main directly" in str(exc),
              "entry-stub trampoline rejected as not direct main")
    else:
        check(False, "entry-stub trampoline must be rejected")

    if errors:
        print(f"FAIL static checks: {len(errors)} finding(s)")
        return 1
    print("SCOPE lightweight static source/fixture/patch/runner audit only; no compile/build/QEMU")
    print("PASS static checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
