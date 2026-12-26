#!/usr/bin/env python3
"""Static source/interface audit for components/vm (no compiler or test execution).

Checks that:
- the lane package declares no capabilities or FFI;
- core/demo code stays in the no-heap/no-std subset;
- the real upstream elf/placement/memory interfaces referenced by vm.blood exist;
- the lane contains no copied upstream source files or reimplemented core symbols;
- adversarial test coverage symbols are present in vm_tests.blood;
- prints deterministic SHA-256 pins for the lane files and consumed upstream inputs.

This is deliberately a lightweight, read-only static check. It does not compile,
run Blood VM tests, run the standalone demo, boot QEMU, or claim runtime results.
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
LANE = REPO / "components" / "vm"

UPSTREAM = {
    "components/elf/elf.blood": [
        "pub struct LoadPlan",
        "pub const PAGE_SIZE",
        "pub const USER_ADDR_LIMIT",
        "pub const MAX_LOAD_SEGMENTS",
        "pub const PF_R",
        "pub const PF_W",
        "pub const PF_X",
        "pub fn LoadPlan.validate",
        "pub fn page_down",
        "pub fn page_up",
        "pub fn is_power_of_two",
        "pub fn ranges_overlap",
        "pub fn entry_in_exec_file_segment",
        "pub fn valid_osabi",
        "pub fn segment_flags_supported",
        "pub fn segment_flags_write_exec",
        "pub fn Interpreter.metadata_consistent",
        "pub fn LoadSegment.is_zero",
    ],
    "components/elf/placement.blood": [
        "pub struct AddressWindow",
        "pub struct Reservation",
        "pub struct PlacementPolicy",
        "pub struct Placement",
        "pub const MAX_RESERVATIONS",
        "pub enum ExecutablePolicy",
        "pub fn Placement.place",
    ],
    "components/memory/memory.blood": [
        "pub const PAGE_SIZE",
        "pub struct Allocator",
        "pub enum FrameState",
        "pub struct MmapEntry",
        "pub fn Allocator.empty",
        "pub fn Allocator.is_initialized",
        "pub fn Allocator.free_count",
        "pub fn Allocator.allocate_frame",
        "pub fn Allocator.free_frame",
        "pub fn Allocator.frame_state",
        "pub fn Allocator.init_from_entries",
    ],
}

CORE_REFERENCES = [
    "elf.LoadPlan",
    "elf.placement.Placement",
    "elf.placement.AddressWindow",
    "elf.placement.Reservation",
    "elf.placement.MAX_RESERVATIONS",
    "memory.Allocator",
    "memory.PAGE_SIZE",
    "alloc.is_initialized()",
    "alloc.free_count()",
    "alloc.allocate_frame(",
    "alloc.free_frame(",
    "elf.segment_flags_supported",
    "elf.segment_flags_write_exec",
    "elf.ranges_overlap",
    "elf.page_down",
    "elf.page_up",
    "elf.valid_osabi",
    "elf.Interpreter.metadata_consistent",
    "elf.LoadSegment.is_zero",
    "elf.entry_in_exec_file_segment",
    "elf.is_power_of_two",
    "elf.USER_ADDR_LIMIT",
    "elf.MAX_LOAD_SEGMENTS",
]

FORBIDDEN_CORE = [
    r"\bstd\b",
    r"\bVec\b",
    r"\bBox\b",
    r"\bMap\b",
    r"\bSet\b",
    r"\bmalloc\b",
    r"\bffi\b",
    r"\basm\b",
    r"\bsyscall\b",
    r"\bextern\b",
    r"\bunsafe\b",
    r"\blibc\b",
    r"@c_",
]

TEST_REFERENCES = [
    "elf.LoadPlan.validate",
    "elf.placement.Placement.place",
    "memory.Allocator",
    "vm.MappingPlan.prepare",
    ".allocate(",
    "elf.fixtures.DASH_METADATA",
    "memory.MmapEntry",
    ".init_from_entries(",
    ".frame_state(",
]

TEST_ADVERSARIAL = [
    "WriteExecDenied",
    "ExecutableNotFileBacked",
    "PermissionDenied",
    "GuardConflict",
    "GuardOutOfWindow",
    "GuardBufferTooSmall",
    "GuardLimitExceeded",
    "OutputTooSmall",
    "ReservationConflict",
    "PlacementMismatch",
    "InvalidWindow",
    "InvalidReservation",
    "PageBudgetExceeded",
    "ArithmeticOverflow",
    "InvalidPlan",
    "OutOfMemory",
    "AlreadyMapped",
    "AllocatorUninitialized",
    "zero_prefix",
    "zero_suffix",
    "forged",
    "rolls back",
]

LANE_HASH_FILES = [
    "components/elf/elf.blood",
    "components/elf/placement.blood",
    "components/elf/fixtures/ubuntu_fixtures.blood",
    "components/memory/memory.blood",
    "components/vm/package.blood",
    "components/vm/blood-lint.json",
    "components/vm/vm.blood",
    "components/vm/vm_tests.blood",
    "components/vm/demo.blood",
    "components/vm/test.sh",
    "components/vm/scripts/static_contract_check.py",
    "components/vm/README.md",
    "components/vm/AGENTS.md",
    "components/vm/HANDOFF.md",
    "components/vm/evidence/README.md",
]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def strip_comments(text: str) -> str:
    out = []
    for line in text.splitlines():
        out.append(line.split("//", 1)[0])
    return "\n".join(out)


def main() -> int:
    failures: list[str] = []

    def require(ok: bool, message: str) -> None:
        if not ok:
            failures.append(message)

    for rel in LANE_HASH_FILES:
        require((REPO / rel).is_file(), f"missing file: {rel}")

    if failures:
        for item in failures:
            print(f"FAIL: {item}")
        print("RESULT: FAIL (static source/interface audit)")
        return 1

    package = (LANE / "package.blood").read_text(encoding="utf-8")
    require(re.search(r'name:\s*"vm"', package) is not None, "package name must be vm")
    require(re.search(r'src:\s*"\."', package) is not None, "package src must be .")
    require(re.search(r'entry:\s*"vm\.demo\.main"', package) is not None, "package entry must be vm.demo.main")
    require(re.search(r"caps:\s*\[\s*\]", package) is not None, "package caps must be empty")
    require("ffi:" not in strip_comments(package), "package must not declare ffi")

    for rel in ["components/vm/elf.blood", "components/vm/placement.blood", "components/vm/memory.blood"]:
        require(not (REPO / rel).exists(), f"must not copy upstream source: {rel}")

    core_raw = (LANE / "vm.blood").read_text(encoding="utf-8")
    demo_raw = (LANE / "demo.blood").read_text(encoding="utf-8")
    tests_raw = (LANE / "vm_tests.blood").read_text(encoding="utf-8")
    core = strip_comments(core_raw)
    demo = strip_comments(demo_raw)

    for label, text in [("vm.blood", core), ("demo.blood", demo)]:
        for pattern in FORBIDDEN_CORE:
            m = re.search(pattern, text)
            require(m is None, f"{label} contains forbidden no-heap/no-std token: {pattern}")

    require(re.search(r"\[\s*\]", demo) is None, "demo.blood must not contain an empty slice literal")
    require("test \"" not in demo, "demo.blood must not use test syntax")

    for rel, patterns in UPSTREAM.items():
        text = (REPO / rel).read_text(encoding="utf-8")
        for pattern in patterns:
            require(pattern in text, f"upstream interface missing: {rel}: {pattern}")

    for ref in CORE_REFERENCES:
        require(ref in core, f"vm.blood does not consume expected real interface: {ref}")

    replica_symbols = [
        "pub struct LoadPlan",
        "pub fn LoadPlan.validate",
        "pub fn Placement.place",
        "pub struct Allocator",
        "pub fn Allocator.allocate_frame",
        "pub fn Allocator.free_frame",
    ]
    for symbol in replica_symbols:
        require(symbol not in core, f"vm.blood must not reimplement upstream symbol: {symbol}")

    for ref in TEST_REFERENCES:
        require(ref in tests_raw, f"vm_tests.blood missing real interface use: {ref}")
    for ref in TEST_ADVERSARIAL:
        require(ref in tests_raw, f"vm_tests.blood missing adversarial coverage symbol: {ref}")
    tests_count = len(re.findall(r"(?m)^test \"", tests_raw))
    require(tests_count >= 6, f"expected at least 6 VM test blocks, found {tests_count}")
    require("caps: []" in package, "package caps: [] must be present")

    print("scope=static source/interface audit only")
    print("execution=no compiler, Blood VM test, standalone build, QEMU, or heavy job was run")
    print("compilation_deferred=single-slot")
    print("real_interfaces=consumed; no lane-local elf/memory source copies")
    print(f"vm_test_blocks={tests_count}")
    print(f"checks={'PASS' if not failures else 'FAIL'}")
    print("sha256 pins:")
    for rel in LANE_HASH_FILES:
        print(f"  {sha256(REPO / rel)}  {rel}")
    if failures:
        for item in failures:
            print(f"FAIL: {item}")
        print("RESULT: FAIL (static source/interface audit)")
        return 1
    print("RESULT: PASS (static source/interface audit only)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
