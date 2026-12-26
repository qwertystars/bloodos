#!/usr/bin/env python3
"""Lightweight read-only static review of the vm-guest-v1 guest overlay.

Checks source purity/boundedness/interface consumption, upstream symbols and
non-mirroring, staged-v3 pins/layout expectations, provenance/containment and
portable script syntax sanity, and exit-code disjointness from pinned
v3/fault/early-map controls. No compiler, build, QEMU, Git write, network, or
heavy job is performed.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from overlay_paths import (  # noqa: E402
    GUEST_FILES,
    OVERLAY_PINNED_FILES,
    OVERLAY_REL,
    ROLLBACK_MARKERS,
    UPSTREAM_PINS,
    V3_PINS,
    base_from_script,
    find_repo_root,
    sha256_file,
)

SCRIPT = Path(__file__).resolve()
BASE = base_from_script(SCRIPT)
REPO = find_repo_root(BASE)
GUEST = BASE / "source" / "guest"
HOST_HOME_PREFIX = "/" + "home/"
HOST_HOME_RE = re.compile(re.escape(HOST_HOME_PREFIX) + r"[A-Za-z0-9._-]+")

UPSTREAM = {
    "components/vm/vm.blood": [
        "pub struct MapPage",
        "pub struct GuardRegion",
        "pub struct MappingPolicy",
        "pub struct MappingPlan",
        "pub enum VmError",
        "pub fn MappingPlan.prepare",
        "pub fn MappingPlan.allocate",
        "pub fn Permissions.from_flags",
    ],
    "components/elf/elf.blood": [
        "pub struct LoadPlan",
        "pub const PAGE_SIZE",
        "pub const USER_ADDR_LIMIT",
        "pub const MAX_LOAD_SEGMENTS",
        "pub const PF_R",
        "pub const PF_W",
        "pub const PF_X",
        "pub fn LoadPlan.validate",
        "pub fn segment_flags_supported",
        "pub fn segment_flags_write_exec",
        "pub fn entry_in_exec_file_segment",
    ],
    "components/elf/placement.blood": [
        "pub struct AddressWindow",
        "pub struct Reservation",
        "pub struct PlacementPolicy",
        "pub struct Placement",
        "pub enum ExecutablePolicy",
        "pub fn Placement.place",
    ],
    "components/memory/memory.blood": [
        "pub const PAGE_SIZE",
        "pub struct Allocator",
        "pub struct MmapEntry",
        "pub enum FrameState",
        "pub fn Allocator.empty",
        "pub fn Allocator.init_from_entries",
        "pub fn Allocator.allocate_frame",
        "pub fn Allocator.free_frame",
        "pub fn Allocator.frame_state",
        "pub fn Allocator.free_count",
        "pub fn Allocator.allocated_count",
    ],
}

CORE_REFERENCES = [
    "elf.LoadPlan.validate",
    "elf.placement.Placement.place",
    "vm.MappingPlan.prepare",
    ".allocate(",
    "memory.Allocator",
    ".init_from_entries(",
    ".allocate_frame(",
    ".free_frame(",
    ".frame_state(",
    "elf.PF_R",
    "elf.PF_X",
    "memory.PAGE_SIZE",
]

ERROR_COVERAGE = [
    "PermissionDenied",
    "WriteExecDenied",
    "ExecutableNotFileBacked",
    "InvalidPolicy",
    "InvalidPlan",
    "OutputTooSmall",
    "GuardBufferTooSmall",
    "GuardLimitExceeded",
    "GuardOutOfWindow",
    "GuardConflict",
    "ReservationConflict",
    "PageBudgetExceeded",
    "PlacementMismatch",
    "ArithmeticOverflow",
    "AlreadyMapped",
    "OutOfMemory",
    "AllocatorUninitialized",
    "zero_prefix",
    "zero_suffix",
    "is_write_exec",
    "covers_page",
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
    r"@c_",
]

V3_SOURCE_EXPECT = [
    ("toolchain/boot_emit/main.blood", "priv const STACK_PAGES: u64 = 4u64;"),
    ("toolchain/boot_emit/main.blood", "priv const STACK_LOW_VADDR: u64 = 0x2001000u64;"),
    ("toolchain/boot_emit/main.blood", "priv const STACK_GUARD_VADDR: u64 = 0x2000000u64;"),
    ("toolchain/boot_emit/main.blood", "priv const PT_STACK_VADDR: u64 = 0x1003000u64;"),
    ("toolchain/boot_emit/main.blood", "priv const EXC_GUARD_VADDR: u64 = 0x200f000u64;"),
    ("toolchain/boot_emit/package.blood", 'name: "boot.emit"'),
    ("boot/kernel/package.blood", 'name: "boot.kernel"'),
]

TOP_FILES = list(OVERLAY_PINNED_FILES) + ["PROVENANCE.json"]
INCLUDED_OVERLAY_HASHES = set(OVERLAY_PINNED_FILES)
EXPECTED_PASS_GUEST = 100
EXPECTED_FAIL_BASE_GUEST = 100
EXPECTED_FAILURE_CODES = 26
EXPECTED_CLAMP_GUEST = 126
EXPECTED_PASS_QEMU = (EXPECTED_PASS_GUEST << 1) | 1
EXPECTED_FAIL_QEMU = {
    ((EXPECTED_FAIL_BASE_GUEST + code) << 1) | 1
    for code in range(1, EXPECTED_FAILURE_CODES + 1)
}


def strip_comments(text: str) -> str:
    return "\n".join(line.split("//", 1)[0] for line in text.splitlines())


def collect_int_keys(obj, keys, out):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in keys and isinstance(v, int):
                out.add(v)
            else:
                collect_int_keys(v, keys, out)
    elif isinstance(obj, list):
        for v in obj:
            collect_int_keys(v, keys, out)


def evaluate_exit_mapping(main_core: str, reserved: set[int]):
    """Parse main.blood's actual u8->isa-debug-exit mapping and reject collisions.

    Returns (errors, pass_qemu_exit, fail_qemu_exit_set). ``reserved`` contains
    existing fixture/control exits plus shell signal statuses (128+1..128+64).
    """
    errors: list[str] = []
    if len(re.findall(r"\breturn\b", main_core)) != 2:
        errors.append("main.blood must contain exactly two explicit return statements")
    m_pass = re.search(r"if\s+rc\s*==\s*0u8\s*\{\s*return\s+(\d+)u8\s*\}", main_core)
    m_clamp = re.search(
        r"if\s+rc\s*>\s*(\d+)u8\s*\{\s*return\s+(\d+)u8\s*\}", main_core)
    m_add = re.search(r"\b(\d+)u8\s*\+\s*rc\b", main_core)
    if not m_pass:
        errors.append("main.blood missing rc==0 pass return")
    if not m_clamp:
        errors.append("main.blood missing over-range failure clamp")
    if not m_add:
        errors.append("main.blood missing 100+rc failure return")
    if errors:
        return errors, None, set()
    pass_val = int(m_pass.group(1))
    clamp_gt = int(m_clamp.group(1))
    clamp_val = int(m_clamp.group(2))
    base_val = int(m_add.group(1))
    if pass_val != EXPECTED_PASS_GUEST:
        errors.append(f"main.blood pass value {pass_val} != {EXPECTED_PASS_GUEST}")
    if base_val != EXPECTED_FAIL_BASE_GUEST:
        errors.append(f"main.blood failure base {base_val} != {EXPECTED_FAIL_BASE_GUEST}")
    if clamp_gt != EXPECTED_FAILURE_CODES:
        errors.append(f"main.blood failure clamp threshold {clamp_gt} != {EXPECTED_FAILURE_CODES}")
    if clamp_val != EXPECTED_CLAMP_GUEST:
        errors.append(f"main.blood failure clamp value {clamp_val} != {EXPECTED_CLAMP_GUEST}")
    for label, val in (("pass", pass_val), ("base", base_val),
                       ("clamp", clamp_val)):
        if not 0 <= val <= 255:
            errors.append(f"main.blood {label} value out of u8 range: {val}")
    # Every returned u8 must be <=127 so isa-debug-exit (val<<1)|1 fits 0..255.
    guest_values: set[int] = {pass_val, clamp_val}
    for code in range(1, clamp_gt + 1):
        guest_values.add((base_val + code) & 0xFF)
    for val in sorted(guest_values):
        if val > 127:
            errors.append(f"guest return {val} overflows isa-debug-exit byte")
    qemu = lambda val: (val << 1) | 1
    pass_exit = qemu(pass_val) if pass_val <= 127 else None
    fail_vals = {(base_val + code) & 0xFF for code in range(1, clamp_gt + 1)}
    fail_vals.add(clamp_val & 0xFF)
    fail_exits = {qemu(v) for v in fail_vals if v <= 127}
    if len(fail_exits) != EXPECTED_FAILURE_CODES:
        errors.append(f"failure exit count {len(fail_exits)} != {EXPECTED_FAILURE_CODES}")
    if pass_exit is not None and pass_exit != EXPECTED_PASS_QEMU:
        errors.append(f"pass exit {pass_exit} != {EXPECTED_PASS_QEMU}")
    if fail_exits != EXPECTED_FAIL_QEMU:
        errors.append("failure exits do not match independent expectation range")
    if pass_exit is not None and pass_exit in reserved:
        errors.append(f"pass exit {pass_exit} collides with reserved/signal exit")
    if pass_exit is not None and pass_exit in fail_exits:
        errors.append("pass exit collides with failure exit")
    collisions = sorted(fail_exits & reserved)
    if collisions:
        errors.append(f"failure exits collide with reserved/signal exits: {collisions}")
    if 255 in fail_exits:
        errors.append("failure exits collide with #UD exit 255")
    return errors, pass_exit, fail_exits


def main() -> int:
    failures: list[str] = []

    def require(ok: bool, msg: str) -> None:
        if not ok:
            failures.append(msg)

    for rel in TOP_FILES:
        require((BASE / rel).is_file(), f"missing overlay file: {rel}")

    guest_dir = BASE / "source" / "guest"
    if guest_dir.is_dir():
        entries = sorted(p.name for p in guest_dir.iterdir())
        require(entries == sorted(GUEST_FILES),
                f"guest directory must contain exactly tracked guest files, got {entries}")
    package = (GUEST / "package.blood").read_text(encoding="utf-8") if (GUEST / "package.blood").is_file() else ""
    require(re.search(r'name:\s*"guest\.map"', package) is not None, "package name must be guest.map")
    require(re.search(r'entry:\s*"guest\.map\.main"', package) is not None, "package entry must be guest.map.main")
    require(re.search(r"caps:\s*\[\s*\]", package) is not None, "package caps must be empty")
    require("ffi:" not in strip_comments(package), "package must not declare ffi")

    core_raw = (GUEST / "vm_guest.blood").read_text(encoding="utf-8") if (GUEST / "vm_guest.blood").is_file() else ""
    main_raw = (GUEST / "main.blood").read_text(encoding="utf-8") if (GUEST / "main.blood").is_file() else ""
    tests_raw = (GUEST / "vm_guest_tests.blood").read_text(encoding="utf-8") if (GUEST / "vm_guest_tests.blood").is_file() else ""
    core = strip_comments(core_raw)
    main_core = strip_comments(main_raw)
    tests_core = strip_comments(tests_raw)

    for name in ("elf.blood", "placement.blood", "memory.blood", "vm.blood"):
        require(not (BASE / "source" / name).exists(), f"must not mirror upstream source: {name}")
        require(not (BASE / name).exists(), f"must not mirror upstream source at root: {name}")
        require(not (GUEST / name).exists(), f"must not mirror upstream source in guest: {name}")

    for label, text in (("vm_guest.blood", core), ("main.blood", main_core), ("vm_guest_tests.blood", tests_core)):
        for pattern in FORBIDDEN_CORE:
            require(re.search(pattern, text) is None, f"{label} contains forbidden token: {pattern}")
        require(re.search(r"\[\s*\]", text) is None, f"{label} contains an empty slice literal")

    for rel, patterns in UPSTREAM.items():
        p = REPO / rel
        require(p.is_file() and not p.is_symlink(), f"missing upstream source {rel}")
        if p.is_file():
            text = p.read_text(encoding="utf-8")
            for sym in patterns:
                require(sym in text, f"upstream interface missing: {rel}: {sym}")
    for rel, want in UPSTREAM_PINS.items():
        p = REPO / rel
        require(p.is_file() and not p.is_symlink(), f"missing pinned upstream source {rel}")
        if p.is_file():
            require(sha256_file(p) == want, f"upstream source pin mismatch: {rel}")

    for ref in CORE_REFERENCES:
        require(ref in core, f"vm_guest.blood missing real interface use: {ref}")
    for ref in ERROR_COVERAGE:
        require(ref in core_raw, f"vm_guest.blood missing control/error coverage: {ref}")

    require(re.search(r"let pages = \[vm\.MapPage\.empty\(\); 4\]", core) is not None,
            "page output buffer must be bounded caller-owned [MapPage; 4]")
    require(re.search(r"let guards = \[vm\.GuardRegion\.empty\(\); 2\]", core) is not None,
            "guard output buffer must be bounded caller-owned [GuardRegion; 2]")
    require(re.search(r"state3\[0\] = state3\[0\] & \(U64_MAX \^ 0x3fcu64\)", core) is not None,
            "corrupted bitmap rollback scenario missing")
    require("free_count() == FRAME_COUNT" in core and "allocated_count() == 0u64" in core,
            "rollback accounting checks missing")
    require("state_w = [0u64; 2]" in core and "state_w[0] == corrupted_w0 && state_w[1] == corrupted_w1" in core,
            "cross-word bitmap rollback fixture missing")
    for needle in ROLLBACK_MARKERS:
        require(needle in core,
                f"rollback poststate assertion missing: {needle}")
    require("with_bias(dyn_placed, 0u64)" in core and "dyn_pages[0].vaddr == 0x301000u64" in core,
            "ET_DYN positive/forged bias fixture missing")
    require("after_res" in core and "0x3f8000u64" in core, "after-guard/boundary guard fixtures missing")
    require("forged_file_overflow_plan" in core and "forged_span_placement" in core
            and "forged_span_plan(), forged_span_placement(), 0x100u64, window" in core,
            "checked overflow fixtures missing")
    require("make_unaligned_exec" in core and "make_crosspage_exec" in core,
            "unaligned/cross-page zero-fill fixtures missing")
    for zero_needle in (
        "u_pages[0].file_offset == 0x123u64",
        "u_pages[0].zero_prefix == 0x123u64",
        "u_pages[0].zero_suffix == 0xdddu64",
        "c_pages[0].file_offset == 0x100u64",
        "c_pages[1].file_bytes == 0x300u64",
        "c_pages[1].zero_suffix == 0xd00u64",
        "c_pages[2].zero_suffix == elf.PAGE_SIZE",
    ):
        require(zero_needle in core, f"zero-fill accounting assertion missing: {zero_needle}")
    require("make_rx_rw_exec" in core and "mapping_policy(0u32, 0u64, 0u64, 4u64)" in core,
            "mixed RX+RW permission denial fixture missing")
    require("sentinel_page" in core and "sentinel_guard" in core
            and "need_page_sentinel" in core and "need_guard_sentinel" in core,
            "atomic sentinel poststate assertions missing")
    for sentinel_call in (
        "need_page_sentinel(bad_dyn_pages[0], 14u8)?",
        "need_guard_sentinel(bad_dyn_guards[0], 14u8)?",
        "need_page_sentinel(o_pages[0], 15u8)?",
        "need_guard_sentinel(o_guards[0], 15u8)?",
        "need_page_sentinel(guard_pages[0], 18u8)?",
        "need_page_sentinel(g17_pages[0], 20u8)?",
        "need_page_sentinel(gow_pages[0], 20u8)?",
        "need_page_sentinel(low_pages[0], 20u8)?",
        "need_page_sentinel(deny_pages[0], 25u8)?",
        "need_guard_sentinel(deny_guards[0], 25u8)?",
    ):
        require(sentinel_call in core, f"missing sentinel poststate call: {sentinel_call}")
    require("three_pages[3].paddr == 0u64" in core
            and "three_pages[1].vaddr == IMAGE_MAP_START + elf.PAGE_SIZE" in core,
            "cross-word rollback full-output poststate assertions missing")
    require("with_kind" in core and "with_map_end(dyn_placed, 0x303000u64)" in core
            and "with_bias(dyn_placed, 0x301001u64)" in core,
            "forged ET_DYN kind/map_end/alignment bias fixtures missing")
    require("sum_pages[1].vaddr == IMAGE_MAP_START + elf.PAGE_SIZE" in core
            and "g16_guards[0].page_count == 8u64" in core,
            "overflow/guard poststate assertions missing")
    require("low_window" in core and "low_placed.bias == 0x1000u64" in core
            and "GuardOutOfWindow" in core
            and "g16_guards[0].start == 0x3f8000u64" in core,
            "after-guard window underflow fixture missing")
    require("u_pages[0].paddr == 0u64 && u_pages[0].permissions.read" in core
            and "cpg.paddr == 0u64 && cpg.permissions.read" in core
            and "rw_pages[1].zero_suffix == 0xf00u64" in core,
            "zero-fill/permission success poststate assertions missing")
    require("0x64" not in main_core and "100u8" in main_core, "main pass status must be 100")
    require(len(re.findall(r'(?m)^test "', tests_raw)) >= 6,
            "expected at least 6 host-process Blood test blocks")

    for rel, want in V3_PINS.items():
        p = REPO / rel
        require(p.is_file() and not p.is_symlink(), f"missing pinned v3/upstream file {rel}")
        if p.is_file():
            require(sha256_file(p) == want, f"pinned hash mismatch: {rel}")
    for rel, needle in V3_SOURCE_EXPECT:
        p = REPO / rel
        require(p.is_file() and needle in p.read_text(encoding="utf-8"),
                f"v3 source expectation missing: {rel}: {needle}")

    # Provenance pins and self-contained overlay closure.
    prov_path = BASE / "PROVENANCE.json"
    if prov_path.is_file():
        try:
            prov = json.loads(prov_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as err:
            prov = {}
            failures.append(f"PROVENANCE.json invalid JSON: {err}")
        require(prov.get("namespace") == "vm-guest-v1", "provenance namespace mismatch")
        require(prov.get("status") == "planning-only-runtime-pending",
                "provenance must label planning-only/runtime pending")
        require(prov.get("runtime", {}).get("state") == "pending",
                "provenance runtime state must remain pending")
        require(prov.get("runtime", {}).get("artifacts_published") is False,
                "provenance artifacts must not be claimed published")
        require(prov.get("runtime", {}).get("artifact_namespace") is None,
                "provenance artifact_namespace must remain null")
        require(prov.get("runtime", {}).get("independent_review") == "pending",
                "provenance independent review must remain pending")
        ov_files = prov.get("overlay_files", {})
        require(set(ov_files) == INCLUDED_OVERLAY_HASHES,
                "provenance overlay file set mismatch")
        for rel in sorted(INCLUDED_OVERLAY_HASHES):
            p = BASE / rel
            if p.is_file():
                require(ov_files.get(rel) == sha256_file(p),
                        f"provenance hash mismatch for {rel}")
        require(prov.get("v3_pins") == {k: V3_PINS[k] for k in V3_PINS},
                "provenance v3 pins mismatch")
        require(prov.get("upstream_pins") == UPSTREAM_PINS,
                "provenance upstream pins mismatch")
        require(prov.get("source_origin", {}).get("integrated_guest_sha256") == {
            "package.blood": "f1b133ebed172d969fd8ce339215f1003f5a79738702bb02c42868132253b8f1",
            "main.blood": "57fba90e261fb96e51bc6e0fdda356908e7ebd63dcee0cb1edf7ac38e32865fb",
            "vm_guest.blood": "667404a7e44740a5a9c279f0a4feee240ae7008729676dcab0d1cd896454fba6",
            "vm_guest_tests.blood": "92669c03313d3e5dba8ff1f71f3f9ccce8ca352a9f16cd88529e993145ee1702",
        }, "provenance integrated guest hashes mismatch")
        for name in GUEST_FILES:
            require(prov.get("overlay_files", {}).get(f"source/guest/{name}") ==
                    sha256_file(GUEST / name), f"guest provenance mismatch {name}")

    # Exit-code disjointness against tracked v3 probe/fault/early-map fixtures.
    existing: set[int] = set()
    for rel in ("boot/hardening-fixtures/fault_abi.json", "boot/hardening-fixtures/early_map_cases.json"):
        p = REPO / rel
        if p.is_file():
            collect_int_keys(json.loads(p.read_text(encoding="utf-8")), {"exit", "success_exit"}, existing)
    reserved = set(existing) | set(range(129, 193)) | {1, 2, 124, 255}
    exit_errors, pass_exit, fail_exits = evaluate_exit_mapping(main_core, reserved)
    for item in exit_errors:
        failures.append(f"guest exit mapping: {item}")
    require(pass_exit == EXPECTED_PASS_QEMU, f"guest pass exit must be {EXPECTED_PASS_QEMU}")
    require(pass_exit is not None and pass_exit not in existing,
            "guest pass exit 201 collides with existing fixtures")
    require(len(fail_exits) == EXPECTED_FAILURE_CODES and not (fail_exits & existing),
            "guest failure exit range collides")
    require(fail_exits.isdisjoint({255}), "guest failure exits must not collide with #UD 255")

    # Portable discovery/syntax sanity for every discovered Python/shell script.
    scripts = sorted((BASE / "scripts").glob("*.py")) if (BASE / "scripts").is_dir() else []
    require(len(scripts) >= 10, "scripts discovery found too few Python scripts")
    for p in scripts:
        if p.is_symlink():
            failures.append(f"script must not be symlink: {p.name}")
            continue
        try:
            compile(p.read_text(encoding="utf-8"), str(p), "exec")
        except SyntaxError as err:
            failures.append(f"python syntax error in scripts/{p.name}: {err}")
        text = p.read_text(encoding="utf-8")
        require(HOST_HOME_RE.search(text) is None and str(REPO) not in text,
                f"script contains host/checkout path: scripts/{p.name}")
    gated = BASE / "scripts" / "gated_acceptance.sh"
    if gated.is_file():
        text = gated.read_text(encoding="utf-8")
        require(text.startswith("#!/bin/bash"), "gated_acceptance.sh must be a bash script")
        require("BLOODOS_HEAVY_SERIAL" in text, "gated_acceptance.sh must require heavy-job serial env")
    run_sh = BASE / "run.sh"
    if run_sh.is_file():
        text = run_sh.read_text(encoding="utf-8")
        require(text.startswith("#!/bin/bash"), "run.sh must be a bash script")
        require("BLOODOS_HEAVY_SERIAL" in text, "run.sh must require heavy-job serial env")
        require("team-vm-evidence-fix" in text, "run.sh must pin checkout-local scratch root")

    # No host-private paths inside the self-contained tracked overlay.
    for p in sorted(BASE.rglob("*")):
        if not p.is_file():
            continue
        if "evidence" in p.relative_to(BASE).parts:
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        require(HOST_HOME_RE.search(text) is None,
                f"host-private path in {p.relative_to(BASE)}")
        require(str(REPO) not in text, f"absolute checkout path in {p.relative_to(BASE)}")

    print("scope=static source/interface/pin/provenance review only")
    print("execution=no Blood compiler, build, QEMU, mapping, Git write, or heavy job")
    print(f"guest_core_lines={len(core_raw.splitlines())}")
    print(f"existing_fixture_exits={sorted(existing)}")
    print(f"guest_pass_exit={pass_exit} guest_fail_exit_min={min(fail_exits) if fail_exits else None} guest_fail_exit_max={max(fail_exits) if fail_exits else None}")
    print(f"checks={'PASS' if not failures else 'FAIL'}")
    print("sha256 pins:")
    pin_files = list(TOP_FILES) + list(UPSTREAM_PINS) + [
        "boot/out/v3/boot-image.elf",
        "boot/out/v3/kernel-payload.elf",
    ]
    for rel in pin_files:
        p = BASE / rel if (BASE / rel).is_file() else REPO / rel
        if p.is_file():
            print(f"  {sha256_file(p)}  {rel}")
    if failures:
        for item in failures:
            print(f"FAIL: {item}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
