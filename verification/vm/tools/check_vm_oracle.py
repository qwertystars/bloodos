#!/usr/bin/env python3
"""Python self-checks for verification/vm oracle/generator tooling.

No Blood compilation, component execution, payload execution, or guest code runs.
Checks the independent model's expected decisions, generated-source currency, and
no-execution/static-source constraints.
"""
from __future__ import annotations

import ast
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERIF = HERE.parent
ROOT = VERIF.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import vm_oracle as vo  # noqa: E402


def check_oracle_cases() -> None:
    data = vo.build_cases()
    assert len(data["cases"]) >= 20
    assert len(data["errors"]) >= 15
    assert len(data["narrow"]) == 2
    assert len(data["allocate"]) == 13
    ids = [c["id"] for c in data["cases"]] + [e["id"] for e in data["errors"]]
    assert len(ids) == len(set(ids)), "duplicate case ids"
    cats = {c["category"] for c in data["cases"]} | {e["category"] for e in data["errors"]}
    assert cats == {
        "placement_bias", "page_permissions", "unaligned_file_bss", "guards"
    }, cats
    assert vo.GENERATED.read_text(encoding="utf-8") == vo.render(data), (
        "generated Blood tests are not current; run --write"
    )


def check_oracle_semantics() -> None:
    data = vo.build_cases()

    # Placement bias: DSH page vaddr must equal map_start and bias+span_start.
    by_id = {c["id"]: c for c in data["cases"]}
    bias_basic = by_id["dyn_bias_basic"]
    assert bias_basic["mapping"]["bias"] == 0x1000
    assert bias_basic["pages"][0]["vaddr"] == 0x1000 == bias_basic["mapping"]["map_start"]
    assert bias_basic["pages"][0]["vaddr"] != bias_basic["plan"]["span_start"]
    assert by_id["dyn_bias_skip_reservations"]["mapping"]["bias"] == 0x2000
    assert by_id["dyn_bias_align2_blocked"]["mapping"]["bias"] == 0x4000
    assert by_id["dyn_bias_2m"]["mapping"]["bias"] == 0x200000
    assert by_id["exec_fixed_zero_bias"]["mapping"]["bias"] == 0

    # Unaligned file/BSS accounting: exact prefix/file/suffix and page offsets.
    u1 = by_id["unaligned_rx_bss_single_page"]["pages"][0]
    assert (u1["file_offset"], u1["file_bytes"], u1["zero_prefix"], u1["zero_suffix"]) == (
        0x123, 0x100, 0x123, 0xDDD
    )
    assert u1["file_bytes"] + u1["zero_prefix"] + u1["zero_suffix"] == vo.PAGE
    u2 = by_id["unaligned_rx_bss_spill_page"]["pages"]
    assert len(u2) == 2
    assert u2[0]["zero_prefix"] == 0x123 and u2[0]["file_bytes"] == 0x100
    assert u2[1]["file_bytes"] == 0 and u2[1]["zero_prefix"] == 0
    assert u2[1]["zero_suffix"] == 0x1000
    u3 = by_id["unaligned_long_file_cross_page"]["pages"]
    assert len(u3) == 2
    assert (u3[0]["file_offset"], u3[0]["file_bytes"], u3[0]["zero_suffix"]) == (
        0x123, 0xEDD, 0
    )
    assert (u3[1]["file_offset"], u3[1]["file_bytes"], u3[1]["zero_suffix"]) == (
        0x1000, 0x123, 0xEDD
    )
    u6 = by_id["unaligned_bss_only_rw"]["pages"][0]
    assert u6["file_offset"] == 0 and u6["file_bytes"] == 0
    assert u6["zero_prefix"] == 0x123 and u6["zero_suffix"] == 0xEDD
    for c in data["cases"]:
        for p in c["pages"]:
            assert p["file_bytes"] + p["zero_prefix"] + p["zero_suffix"] == vo.PAGE
            assert not (p["permissions"]["write"] and p["permissions"]["execute"])

    # Page permissions: explicit ceiling and W^X refusal coverage.
    err_ids = {e["id"]: e["error"] for e in data["errors"]}
    for cid in (
        "permissions_deny_write", "permissions_deny_exec", "permissions_deny_read",
        "permissions_empty_ceiling",
    ):
        assert err_ids[cid] == "PermissionDenied"
    assert err_ids["permissions_unknown_policy_bit"] == "InvalidPolicy"
    assert err_ids["forged_plan_write_exec"] == "WriteExecDenied"
    assert err_ids["bss_only_executable_refused"] == "ExecutableNotFileBacked"
    perm_pages = by_id["permissions_all_allowed"]["pages"]
    assert [p["permissions"] for p in perm_pages] == [
        {"read": True, "write": False, "execute": False},
        {"read": True, "write": False, "execute": True},
        {"read": True, "write": False, "execute": True},
        {"read": True, "write": True, "execute": False},
        {"read": True, "write": True, "execute": False},
    ]

    # Guards: exact regions, total cap, window/reservation conflicts.
    g = by_id["guards_both_1_2"]
    assert g["mapping"]["guard_count"] == 2
    assert g["guards"] == [
        {"start": 0x3FF000, "end": 0x400000, "page_count": 1},
        {"start": 0x405000, "end": 0x407000, "page_count": 2},
    ]
    assert by_id["guards_both_8_8_total_16"]["mapping"]["guard_count"] == 2
    assert err_ids["guards_limit_before_17"] == "GuardLimitExceeded"
    assert err_ids["guards_limit_after_17"] == "GuardLimitExceeded"
    assert err_ids["guards_limit_total_17"] == "GuardLimitExceeded"
    assert err_ids["guards_before_out_of_window"] == "GuardOutOfWindow"
    assert err_ids["guards_after_out_of_window"] == "GuardOutOfWindow"
    assert err_ids["guards_before_underflow_map_start"] == "GuardOutOfWindow"
    assert err_ids["guards_reservation_conflict_before"] == "GuardConflict"
    assert err_ids["guards_reservation_conflict_after"] == "GuardConflict"
    assert err_ids["guards_reservation_image_conflict"] == "ReservationConflict"
    assert data["narrow"][0]["error"] == "GuardBufferTooSmall"
    assert data["narrow"][1]["error"] == "OutputTooSmall"

    # Rollback cases: partial allocation at every k plus cross-word bitmap.
    alloc = {a["id"]: a for a in data["allocate"]}
    for k in range(5):
        a = alloc[f"rollback_partial_after_{k}_frames"]
        assert a["operation"] == "rollback"
        assert a["corrupt_words"] == [sum(1 << (2 * i) for i in range(k))]
        assert a["expected_error"] == "OutOfMemory"
    cross = alloc["rollback_cross_word_bitmap"]
    assert cross["frames"] == 40 and cross["state_words"] == 2
    assert cross["corrupt_words"] == [0x1, 0x1]
    assert cross["expected_error"] == "OutOfMemory"
    assert alloc["alloc_success_exact_frames"]["expected_frames"] == [0, 1, 2, 3, 4]

    # Real DASH fixture test case is present in generated source.
    source = vo.GENERATED.read_text(encoding="utf-8")
    assert 'test "vm oracle placement_bias: real_dash_fixture"' in source
    assert "elf.fixtures.DASH_METADATA" in source
    assert source.count('test "') >= 40


def check_static_source_constraints() -> None:
    forbidden_imports = {"subprocess", "os", "ctypes", "pty", "shutil"}
    forbidden_names = {"eval", "exec", "compile", "__import__", "system", "popen"}
    forbidden_attrs = {"extractall", "system", "popen", "fork", "spawn"}
    for path in (HERE / "vm_oracle.py", HERE / "check_vm_oracle.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in forbidden_imports, (path, alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    assert node.module.split(".")[0] not in forbidden_imports, (path, node.module)
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in forbidden_names, (path, node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    assert node.func.attr not in forbidden_attrs, (path, node.func.attr)
    for name in ("vm_oracle_generated_tests.blood", "vm_adversarial_tests.blood"):
        source = (VERIF / "tests" / name).read_text(encoding="utf-8")
        assert "std." not in source, name
        assert "compatibility/" not in source, name
        assert "elf.LoadPlan.validate" in source, name
        assert "elf.placement.Placement.place" in source, name
        assert "vm.MappingPlan.prepare" in source, name
    generated = (VERIF / "tests" / "vm_oracle_generated_tests.blood").read_text(encoding="utf-8")
    assert "memory.Allocator" in generated
    assert ".allocate(" in generated
    # Component owners are read-only for verification/vm; no mirror exists here.
    for rel in ("elf.blood", "placement.blood", "memory.blood"):
        assert not (VERIF / rel).exists(), rel
    for rel in (
        "components/elf/elf.blood",
        "components/elf/placement.blood",
        "components/elf/fixtures/ubuntu_fixtures.blood",
        "components/memory/memory.blood",
        "components/vm/vm.blood",
    ):
        assert (ROOT / rel).is_file(), rel
    run_sh = VERIF / "run.sh"
    if run_sh.exists():
        text = run_sh.read_text(encoding="utf-8")
        for forbidden in ("dpkg-deb", "apt ", "sudo ", "qemu-system", "dpkg "):
            assert forbidden not in text, forbidden


def main() -> int:
    try:
        check_oracle_cases()
        check_oracle_semantics()
        check_static_source_constraints()
    except AssertionError as exc:
        print(f"vm oracle check failed: {exc}", file=sys.stderr)
        return 1
    print("vm oracle check ok: generator current, semantics and static constraints verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
