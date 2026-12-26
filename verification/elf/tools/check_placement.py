#!/usr/bin/env python3
"""Self-checks for the independent placement oracle and generated conformance files.

No package payloads, maintainer scripts, or guest binaries are executed. This is host
tooling for verification/elf only.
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

import placement_oracle as po  # noqa: E402


def check_oracle_cases() -> None:
    green, gaps, observations = po.build_all()
    assert len(green) >= 1500, len(green)
    assert len(gaps) == 9, len(gaps)
    assert len(observations) == 2, len(observations)
    groups = {}
    for c in green:
        groups[c["group"]] = groups.get(c["group"], 0) + 1
    # 6-page universe: 21 single intervals; 21*21 ordered pairs per shape for two
    # shapes = 882; plus sampled align2/offset-align pairs.
    assert groups["reservations_pairs"] >= 882, groups
    assert groups["reservations_single"] >= 21, groups
    assert groups["windows"] >= 300, groups
    assert groups["real"] >= 38, groups
    assert groups["forged_local_controls"] == 19, groups
    assert {g["id"] for g in gaps} == {
        "f_overlap_same_page_wx",
        "f_overlap_same_page_rx_r",
        "f_entry_in_nonexec",
        "f_entry_in_bss",
        "f_exec_entry_zero_has",
        "f_dyn_interp_no_entry",
        "f_stale_entry_false",
        "f_entry_outside_span",
        "f_placeholder_nonzero",
    }
    for g in gaps:
        assert g["expected_error"] == "InvalidPlan", g
    assert {o["id"] for o in observations} == {"f_osabi_invalid", "f_interp_meta_inconsistent"}

    # Generated Blood files must match the oracle render output byte-for-byte.
    expected_green = po.render_generated(green, [])
    assert (VERIF / "tests" / "placement_generated_tests.blood").read_text(encoding="utf-8") == expected_green
    assert (VERIF / "tests" / "placement_counterexamples.blood").read_text(encoding="utf-8") == po.render_counterexamples(gaps)
    assert (VERIF / "tests" / "placement_observations.blood").read_text(encoding="utf-8") == po.render_observations(observations)


def check_oracle_semantics() -> None:
    shapes = po.valid_shapes()
    a = shapes["a_min"]
    # Unordered overlapping reservations covering [P,6P) leave no candidate.
    err, placed = po.place_oracle(
        a, 0x100, (0, 0x6000), (0x100, 0x1000, "RequireFileBacked"),
        [(0x4000, 0x5000), (0x1000, 0x4000), (0x2000, 0x6000)],
    )
    assert err == "NoFeasibleBias" and placed is None
    # Reversed reservations covering [0,5P) leave candidate 5P.
    err, placed = po.place_oracle(
        a, 0x100, (0, 0x6000), (0x100, 0x1000, "RequireFileBacked"),
        [(0x4000, 0x5000), (0x0, 0x2000), (0x1000, 0x4000)],
    )
    assert err is None and placed["bias"] == 0x5000
    # Half-open boundary: reservation [0x1000,0x2000) blocks bias 0x1000 but not
    # bias 0x2000 (whose mapped span starts exactly at reservation end 0x2000).
    err, placed = po.place_oracle(
        a, 0x100, (0, 0x6000), (0x100, 0x1000, "RequireFileBacked"),
        [(0x1000, 0x2000)],
    )
    assert err is None and placed["bias"] == 0x2000 and placed["map_start"] == 0x2000
    # Alignment 2 pages skips a blocked first aligned candidate.
    big = po.valid_shapes()["d_align2"]
    err, placed = po.place_oracle(
        big, 0x100, (0, 0x8000), (0x100, 0x1000, "RequireFileBacked"),
        [(0x2000, 0x3000)],
    )
    assert err is None and placed["alignment"] == 0x2000 and placed["bias"] == 0x4000
    # 2 MiB alignment chooses the first 2 MiB-aligned bias in a bounded window.
    big2m = po.make_plan("Dyn", [po.seg(0, 0, 0x100, 0x100, 0x200000, 5)])
    err, placed = po.place_oracle(
        big2m, 0x100, (0, 0x500000), (0x100, 0x1000, "RequireFileBacked"), []
    )
    assert err is None and placed["alignment"] == 0x200000 and placed["bias"] == 0x200000
    # 2^63 alignment is unplaceable in the 47-bit window.
    huge = po.make_plan("Dyn", [po.seg(0, 0, 0x100, 0x100, 0x8000000000000000, 5)])
    err, placed = po.place_oracle(huge, 0x100, (0, po.USER_LIMIT), (0x100, 0x1000, "RequireFileBacked"), [])
    assert err == "UnplaceableAlignment" and placed is None
    # Exact top-of-window placement does not overflow.
    top_plan = po.make_plan("Dyn", [po.seg(0, 0, 0x100, 0x100, po.PAGE, 5)])
    err, placed = po.place_oracle(
        top_plan, 0x100, (po.USER_LIMIT - po.PAGE, po.USER_LIMIT), (0x100, 0x1000, "RequireFileBacked"), []
    )
    assert err is None and placed["bias"] == po.USER_LIMIT - po.PAGE and placed["map_end"] == po.USER_LIMIT
    # Budgets inclusive for file length and both content/mapped memory.
    err, placed = po.place_oracle(a, 0x100, (0, 0x6000), (0x100, 0x1000, "RequireFileBacked"), [])
    assert err is None and placed["mapped_bytes"] == 0x1000
    assert po.place_oracle(a, 0x100, (0, 0x6000), (0xff, 0x1000, "RequireFileBacked"), [])[0] == "FileBudgetExceeded"
    assert po.place_oracle(a, 0x100, (0, 0x6000), (0x100, 0xfff, "RequireFileBacked"), [])[0] == "MemoryBudgetExceeded"
    # Strict forged plan overlap is rejected by oracle while local checks pass.
    overlap = next(g for g in po.build_all()[1] if g["id"] == "f_overlap_same_page_wx")
    assert overlap["expected_error"] == "InvalidPlan"
    # Real pinned plans are present and independently placeable.
    green = po.build_all()[0]
    real_ok = [c for c in green if c["group"] == "real" and c["error"] is None]
    assert len(real_ok) == 19, len(real_ok)
    names = {c["id"] for c in real_ok}
    for required in (
        "real_dash", "real_bash", "real_zlib1g", "real_libstdcxx6", "real_libc_full"
    ):
        assert required in names, required


def check_no_execution_primitives() -> None:
    forbidden_imports = {"subprocess", "os", "ctypes", "pty", "shutil"}
    forbidden_names = {"eval", "exec", "compile", "__import__", "system", "popen"}
    forbidden_attrs = {"extractall", "system", "popen", "fork", "spawn", "run"}
    for path in (HERE / "placement_oracle.py", HERE / "check_placement.py"):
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
            elif isinstance(node, ast.Attribute):
                assert node.attr not in forbidden_attrs, (path, node.attr)
    run_sh = VERIF / "run_placement.sh"
    if run_sh.exists():
        text = run_sh.read_text(encoding="utf-8")
        for forbidden in ("dpkg-deb", "apt ", "sudo ", "qemu-system", "systemctl ", "dpkg "):
            assert forbidden not in text, forbidden
    for name in (
        "placement_generated_tests.blood",
        "placement_adversarial_tests.blood",
        "placement_counterexamples.blood",
        "placement_observations.blood",
    ):
        source = (VERIF / "tests" / name).read_text(encoding="utf-8")
        assert "std." not in source, name
        assert "compatibility/" not in source, name


def main() -> int:
    try:
        check_oracle_cases()
        check_oracle_semantics()
        check_no_execution_primitives()
    except AssertionError as exc:
        print(f"placement check failed: {exc}", file=sys.stderr)
        return 1
    green, gaps, observations = po.build_all()
    print(
        f"placement oracle check ok: {len(green)} green cases, "
        f"{len(gaps)} strict gaps, {len(observations)} observations; "
        "generated Blood files current; no package execution primitives"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
