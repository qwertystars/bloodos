#!/usr/bin/env python3
"""Portable clean-checkout verifier for bounded stack-safety analysis.

Host-only, offline, stdlib-only, read-only on public inputs. It uses only
checked-out public artifacts and lane-local pinned fixtures/layout; it never
reads private scratch or external paths. Host GNU objdump is required for
disassembly. No build, Blood VM execution, QEMU launch, heavy scope, network,
or Git write is performed.

The verifier preserves dynamic indexed stack-derived memory references as
static UNKNOWN, distinguishes separate stack allocation vs memory-reference
bounds, and keeps recorded QEMU runtime canary exit-status evidence separate
from static memory reach: canaries never resolve static UNKNOWN.

Usage:
  python3 -B verification/boot/stack-analysis/verify.py [--root REPO]
      [--objdump OBJDUMP] [--json PATH|-]

Exit codes: 0 all expected checks hold (including preserved UNKNOWN), 3 ERROR.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True

LANE = Path(__file__).resolve().parent
DEFAULT_ROOT = LANE.parents[2]

sys.path.insert(0, str(LANE))
import stackcheck  # noqa: E402

VERIFIER_TOOL = "stack-analysis-verifier"
VERIFIER_VERSION = "1.0.0"

LAYOUT_REL = "layouts/v3-guest.json"
PINS_REL = "pins/public-artifacts.json"
FIXTURES_REL = "fixtures"
FIXTURE_MANIFEST_REL = "fixtures/manifest.json"
FIXTURE_GENERATOR_REL = "fixtures/make_fixtures.py"
STACKCHECK_REL = "stackcheck.py"

EXPECTED_LAYOUT_SHA256 = "0b87eea45e3fd7ed0aa15c41e4ee45ae9885a4e50a71d8386e3f5349881b10a8"
EXPECTED_PINS_SHA256 = "3515d4cbca8723d3e1ab910a2b95d80a26e187dbfca442bfa2d85ddca4177bf5"
EXPECTED_FIXTURE_MANIFEST_SHA256 = "c5d109399296ac8ba25bb43da30270c8483799fd799fa5c3871b6ca3062d3272"
EXPECTED_FIXTURE_GENERATOR_SHA256 = "905ab52898122f015906eb1c9fd4afa85e9270202832937f63aa09a4191faa39"
EXPECTED_STACKCHECK_SHA256 = "b03eddce32078bb628304c47959d3ade5a9ea26689494fbad19a709bc788e175"
EXPECTED_FIXTURE_COUNT = 97
EXPECTED_GUEST_TASKS_UNKNOWN_COUNT = 662
EXPECTED_GUEST_TASKS_UNKNOWN_UNIQUE_ADDRESS_COUNT = 659
EXPECTED_GUEST_TASKS_UNKNOWN_MULTI_REASON_SITES = {0x421435, 0x4331D9, 0x433511}

GUEST_TASKS_UNKNOWN_SITES = {
    0x405020, 0x4055B9, 0x4055BC, 0x405643, 0x405646, 0x40576B, 0x40576E, 0x405DD0,
    0x406050, 0x406170, 0x4062A6, 0x4062A9, 0x406542, 0x406545, 0x4065BF, 0x4065C2,
    0x406A9B, 0x406A9E, 0x406B17, 0x406B1A, 0x406DB3, 0x406DB6, 0x406E39, 0x406E43,
    0x406E56, 0x406E59, 0x4070C3, 0x4070C6, 0x407128, 0x40712B, 0x40724C, 0x40724F,
    0x4072B1, 0x4072B4, 0x40741E, 0x407421, 0x40749B, 0x40749E, 0x407977, 0x40797A,
    0x4079E3, 0x4079E6, 0x407BEB, 0x407BEE, 0x407C67, 0x407C6A, 0x407F6F, 0x407F72,
    0x407FF5, 0x407FFF, 0x4085D4, 0x4085D7, 0x408651, 0x408654, 0x40886D, 0x408870,
    0x4088EA, 0x4088ED, 0x408A0D, 0x408A10, 0x408A79, 0x408A7C, 0x408BD2, 0x408BD5,
    0x408C4E, 0x408C51, 0x408F5C, 0x408F5F, 0x408FC8, 0x408FCB, 0x4090DA, 0x4090DD,
    0x409157, 0x40915A, 0x40927A, 0x40927D, 0x4092E6, 0x4092E9, 0x40943F, 0x409442,
    0x4094AB, 0x4094AE, 0x4095BA, 0x4095BD, 0x409626, 0x409629, 0x4096B0, 0x4096B3,
    0x40971C, 0x40971F, 0x40989E, 0x4098A1, 0x40990A, 0x40990D, 0x409A6C, 0x409A6F,
    0x409AD8, 0x409ADB, 0x40A07A, 0x40A07D, 0x40A0F7, 0x40A0FA, 0x40A4A4, 0x40A4A7,
    0x40A510, 0x40A513, 0x40A61F, 0x40A622, 0x40A68B, 0x40A68E, 0x40A718, 0x40A71B,
    0x40A784, 0x40A787, 0x40A906, 0x40A909, 0x40A972, 0x40A975, 0x40AF14, 0x40AF17,
    0x40AF80, 0x40AF83, 0x40B5AE, 0x40B5B1, 0x40B61A, 0x40B61D, 0x40B6B8, 0x40B6BB,
    0x40B71D, 0x40B720, 0x40B88A, 0x40B88D, 0x40B910, 0x40B91A, 0x40BB48, 0x40BB4B,
    0x40BBAD, 0x40BBB0, 0x40BCD1, 0x40BCD4, 0x40BD36, 0x40BD39, 0x40BEA4, 0x40BEA7,
    0x40BF09, 0x40BF13, 0x40BF26, 0x40BF29, 0x40BF81, 0x40BF84, 0x40C007, 0x40C011,
    0x40C024, 0x40C027, 0x40C744, 0x40C747, 0x40C7A9, 0x40C7AC, 0x40C861, 0x40C864,
    0x40C8C6, 0x40C8C9, 0x40C95C, 0x40C95F, 0x40C9C1, 0x40C9C4, 0x40CA57, 0x40CA5A,
    0x40CABC, 0x40CABF, 0x40CC29, 0x40CC2C, 0x40CCAF, 0x40CCB9, 0x40CCCC, 0x40CCCF,
    0x40D23E, 0x40D241, 0x40D2A3, 0x40D2A6, 0x40D5F7, 0x40D5FA, 0x40D65C, 0x40D65F,
    0x40D7F4, 0x40D7F7, 0x40D860, 0x40D863, 0x40DAD4, 0x40DAD7, 0x40DB40, 0x40DB43,
    0x40DC4F, 0x40DC52, 0x40DCBB, 0x40DCBE, 0x40DE7A, 0x40DE7D, 0x40DEF6, 0x40DEF9,
    0x40E207, 0x40E20A, 0x40E273, 0x40E276, 0x40E4EA, 0x40E4ED, 0x40E556, 0x40E559,
    0x40E665, 0x40E668, 0x40E6D1, 0x40E6D4, 0x40E890, 0x40E893, 0x40E8FC, 0x40E8FF,
    0x40EA06, 0x40EA09, 0x40EA6B, 0x40EA6E, 0x40EE3C, 0x40EE3F, 0x40F1E1, 0x40F1E4,
    0x40F760, 0x40F8D7, 0x40F8DA, 0x40FB81, 0x40FB84, 0x40FC07, 0x40FC11, 0x40FE57,
    0x40FE5A, 0x40FEBC, 0x40FEBF, 0x40FFE7, 0x40FFEA, 0x41004C, 0x41004F, 0x4101BA,
    0x4101BD, 0x410240, 0x410243, 0x4105A1, 0x4105A4, 0x41061E, 0x410621, 0x410AB6,
    0x410AB9, 0x410B33, 0x410B36, 0x410C5F, 0x410C62, 0x410CCB, 0x410CCE, 0x410FDB,
    0x410FDE, 0x411047, 0x41104A, 0x411256, 0x411259, 0x4112D2, 0x4112D5, 0x4115EF,
    0x4115F2, 0x411675, 0x41167F, 0x411692, 0x411695, 0x411BD5, 0x411BD8, 0x411C3A,
    0x411C3D, 0x411D65, 0x411D68, 0x411DCA, 0x411DCD, 0x411F38, 0x411F3B, 0x411F9D,
    0x411FA0, 0x41213D, 0x412140, 0x4121C3, 0x4121C6, 0x412524, 0x412527, 0x4125AA,
    0x4125AD, 0x412669, 0x41266C, 0x4126CE, 0x4126D1, 0x41286E, 0x412871, 0x4128F4,
    0x4128F7, 0x412C55, 0x412C58, 0x412CDB, 0x412CDE, 0x413238, 0x41323B, 0x4132B5,
    0x4132B8, 0x413740, 0x413743, 0x4137AC, 0x4137AF, 0x4139BB, 0x4139BE, 0x413A27,
    0x413A2A, 0x413B66, 0x413B69, 0x413BD2, 0x413BD5, 0x413D91, 0x413D94, 0x413DFD,
    0x413E00, 0x4141FE, 0x414201, 0x414680, 0x41474F, 0x414752, 0x414845, 0x414848,
    0x4148AA, 0x4148AD, 0x414A95, 0x414A98, 0x414B12, 0x414B15, 0x414CAD, 0x414CB0,
    0x414D2A, 0x414D2D, 0x414EC5, 0x414EC8, 0x414F42, 0x414F45, 0x415794, 0x415797,
    0x415800, 0x415803, 0x4159D7, 0x4159DA, 0x415A53, 0x415A56, 0x415E54, 0x415E57,
    0x415EEB, 0x415EEE, 0x41613C, 0x41613F, 0x4162F0, 0x4162F3, 0x4164A1, 0x4164A4,
    0x416506, 0x416509, 0x4166F1, 0x4166F4, 0x416756, 0x416759, 0x416942, 0x416945,
    0x4169A7, 0x4169AA, 0x416B1E, 0x416B21, 0x416B83, 0x416B86, 0x416CF1, 0x416CF4,
    0x416D56, 0x416D59, 0x416F41, 0x416F44, 0x416FA6, 0x416FA9, 0x41765E, 0x417661,
    0x4176DB, 0x4176DE, 0x417C4A, 0x417C4D, 0x417CC6, 0x417CC9, 0x4182A4, 0x4182A7,
    0x418310, 0x418313, 0x41862A, 0x41862D, 0x418696, 0x418699, 0x418936, 0x418939,
    0x4189B2, 0x4189B5, 0x418DB9, 0x418DBC, 0x418E25, 0x418E28, 0x41913F, 0x419142,
    0x4191BB, 0x4191BE, 0x4195C2, 0x4195C5, 0x419674, 0x419677, 0x4199D8, 0x4199DB,
    0x419A5E, 0x419A61, 0x419EA6, 0x419EA9, 0x419F23, 0x419F26, 0x41A192, 0x41A195,
    0x41A20F, 0x41A212, 0x41A385, 0x41A388, 0x41A3F1, 0x41A3F4, 0x41A54A, 0x41A54D,
    0x41A5B6, 0x41A5B9, 0x41AAE8, 0x41AAEB, 0x41AB54, 0x41AB57, 0x41B13C, 0x41B13F,
    0x41B2DA, 0x41B2DD, 0x41D080, 0x421030, 0x4211B7, 0x4211BE, 0x4211C6, 0x4211CE,
    0x4211D6, 0x4211DE, 0x4211E6, 0x421435, 0x421435, 0x421670, 0x421937, 0x421941,
    0x42194C, 0x421957, 0x421962, 0x42196D, 0x421978, 0x421983, 0x421B13, 0x421CCD,
    0x422E02, 0x422EE6, 0x422F5A, 0x422FCE, 0x423340, 0x42408A, 0x424224, 0x4246B7,
    0x4246BE, 0x4246C6, 0x4246CE, 0x4246D6, 0x4248B7, 0x4248BE, 0x424940, 0x424C0B,
    0x424C15, 0x424C20, 0x424C2B, 0x424C36, 0x424C41, 0x424C4C, 0x424C57, 0x424D5D,
    0x424E18, 0x425533, 0x426B30, 0x426D7F, 0x426D89, 0x426D94, 0x426D9F, 0x426DAA,
    0x426DB5, 0x426DC0, 0x426DCB, 0x426F28, 0x4270B7, 0x427194, 0x427601, 0x427655,
    0x427840, 0x4279F9, 0x427A03, 0x427A0E, 0x427A19, 0x427A24, 0x427A2F, 0x427A3A,
    0x427A42, 0x4280B1, 0x428255, 0x4285D0, 0x4287C9, 0x428A20, 0x428A2A, 0x428A35,
    0x428A40, 0x428A4B, 0x428A56, 0x428A61, 0x428A6C, 0x428BC1, 0x428C47, 0x428C51,
    0x428C5C, 0x428C67, 0x428C72, 0x428D65, 0x428E2D, 0x4297A7, 0x42988C, 0x429896,
    0x4298A1, 0x4298AC, 0x4298B7, 0x4299A6, 0x429A01, 0x429A55, 0x429B70, 0x429E81,
    0x429E8B, 0x429E96, 0x429EA1, 0x429EAC, 0x429EB7, 0x429EC2, 0x429ECD, 0x42A029,
    0x42A164, 0x42A882, 0x42AB50, 0x42AD60, 0x42AD6A, 0x42AD75, 0x42AD80, 0x42AD8B,
    0x42AD96, 0x42ADA1, 0x42BB40, 0x42C2F0, 0x42CCD0, 0x42D150, 0x42DDC0, 0x42DEE0,
    0x42DF0C, 0x42DF75, 0x42E020, 0x42E0FA, 0x42E2E0, 0x42E46C, 0x42E473, 0x42E47B,
    0x42E483, 0x42E48B, 0x42E660, 0x42F570, 0x42F59C, 0x42F605, 0x42F6DC, 0x42F7B6,
    0x42FB30, 0x42FB80, 0x42FFC0, 0x42FFEC, 0x42FFF3, 0x430B77, 0x430C40, 0x430DB6,
    0x430DC0, 0x430DCB, 0x430DD6, 0x430DE1, 0x430DEC, 0x430DF7, 0x430E02, 0x4313C0,
    0x431570, 0x431BC8, 0x431BCF, 0x431BD7, 0x431BDF, 0x431BE7, 0x431BEF, 0x431BF7,
    0x431ECD, 0x431ED4, 0x431EDC, 0x431EE4, 0x431EEC, 0x432470, 0x43276C, 0x432807,
    0x432914, 0x43291B, 0x432970, 0x4329C4, 0x432A15, 0x4331D9, 0x4331D9, 0x433242,
    0x433249, 0x43329E, 0x4333A0, 0x433511, 0x433511, 0x43357A, 0x433581, 0x4335D6,
    0x4336DA, 0x436750, 0x437110, 0x43723A, 0x4375BD, 0x4378B0, 0x437B57, 0x437C8D,
    0x437D90, 0x4380DD, 0x438146, 0x43859D, 0x438679, 0x4386E2, 0x4386E9, 0x43873E,
    0x438D5A, 0x438E60, 0x439270, 0x43955F, 0x4395F7, 0x4396F1, 0x4396F8, 0x43974D,
    0x4397A1, 0x4397F2, 0x43ACC7, 0x43BAA0, 0x43BAD0, 0x43BB30,
}

V3_KERNEL_UNKNOWN_SITES = {
    0x402020, 0x402110, 0x4080AD, 0x4080B7, 0x40ACE0, 0x40B000, 0x40C4C0, 0x40C9F0,
    0x40D220, 0x40DDB0, 0x40E010, 0x40E7FD, 0x40E846, 0x40E8F2, 0x40ECBC, 0x40ED46,
    0x40F5E0, 0x40FD9E, 0x40FDE1, 0x40FE42, 0x40FFBD, 0x410044, 0x4100C0, 0x410BF0,
    0x411230, 0x411B4A, 0x411CB3, 0x411D3A, 0x412050, 0x4126B0, 0x412769, 0x412771,
    0x412779, 0x412A60, 0x412D40, 0x412D87, 0x412DDA, 0x412E65, 0x412EF0, 0x4130E0,
    0x413870, 0x414000, 0x4141F0, 0x414680, 0x4146E0, 0x414A6B, 0x415C80,
}

PUBLIC_UNKNOWN_REASONS = {
    "context_propagation_limit",
    "unknown_stack_pointer_memory_reference",
    "unknown_stack_pointer_spilled_to_memory",
}

GUEST_TASKS_RESULTS_REL = "boot/task-guest-v1/overlay/guest/evidence/results.json"
GUEST_TASKS_PROVENANCE_REL = "boot/task-guest-v1/evidence/runtime/provenance.json"
GUEST_TASKS_STACK_REL = "boot/task-guest-v1/evidence/runtime/stack.json"
PUBLIC_LAYOUT_REL = "boot/task-guest-v1/overlay/stack/v3-guest.json"

PUBLIC_ARTIFACT_SPECS = {
    "guest-tasks-payload": {
        "path": "boot/task-guest-v1/overlay/guest/artifacts/guest-tasks-payload.elf",
        "sha256": "c468ed9f0b171104d018c19fa10944355357dd5ce0b00299e13f55bca5ba5fe2",
    },
    "guest-guard-payload": {
        "path": "boot/task-guest-v1/overlay/guest/artifacts/guest-guard-payload.elf",
        "sha256": "ff231d094a82bf6e27fe4a3b863990e14619439fff274d7f05a5cd0079f85089",
    },
    "v3-kernel-payload": {
        "path": "boot/out/v3/kernel-payload.elf",
        "sha256": "67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6",
    },
}

STATUS_EXIT = {
    "PASS": stackcheck.EXIT_PASS,
    "UNSAFE": stackcheck.EXIT_UNSAFE,
    "UNKNOWN": stackcheck.EXIT_UNKNOWN,
}

RUNTIME_CANARY_EXPECTED = {
    "qemu_status": {
        "guest64a": "exit:179",
        "guest64b": "exit:179",
        "guest128": "exit:179",
        "guard64": "exit:135",
    },
    "guest_status": 89,
    "stack_bucket_bytes": 12800,
    "stack_measured_bounds": [12289, 12800],
    "stack_headroom_upper_bound_bytes": 3568,
}


class VerifyError(AssertionError):
    """Fail-closed verification error (missing/tampered/contradictory input)."""


def require(ok, msg):
    if not ok:
        raise VerifyError(msg)


def sha_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_file(base: Path, rel: str, label: str = "input") -> Path:
    rel = str(rel)
    p = Path(rel)
    require(rel and not p.is_absolute() and ".." not in p.parts and "\\" not in rel,
            f"unsafe {label} path: {rel!r}")
    full = base / p
    require(not full.is_symlink(), f"symlink refused for {label}: {rel}")
    require(full.is_file(), f"missing {label}: {rel}")
    require(full.resolve().is_relative_to(base.resolve()),
            f"{label} escapes base: {rel}")
    return full


def load_json(path: Path, label: str):
    try:
        return json.loads(path.read_text())
    except Exception as exc:
        raise VerifyError(f"malformed JSON for {label}: {exc}") from exc


def check_lane_inputs():
    """Verify lane-local anchors, fixture manifest, pins, and layout."""
    stackcheck_path = safe_file(LANE, STACKCHECK_REL, "lane file")
    require(sha_file(stackcheck_path) == EXPECTED_STACKCHECK_SHA256,
            f"lane checker hash mismatch: {STACKCHECK_REL}")
    require(stackcheck.TOOL_VERSION == "1.3.4",
            f"unexpected stackcheck version: {stackcheck.TOOL_VERSION}")

    generator_path = safe_file(LANE, FIXTURE_GENERATOR_REL, "lane file")
    require(sha_file(generator_path) == EXPECTED_FIXTURE_GENERATOR_SHA256,
            f"fixture generator hash mismatch: {FIXTURE_GENERATOR_REL}")

    layout_path = safe_file(LANE, LAYOUT_REL, "layout")
    layout_sha = sha_file(layout_path)
    require(layout_sha == EXPECTED_LAYOUT_SHA256, "lane layout hash mismatch")

    pins_path = safe_file(LANE, PINS_REL, "pins")
    require(sha_file(pins_path) == EXPECTED_PINS_SHA256, "lane pins hash mismatch")

    manifest_path = safe_file(LANE, FIXTURE_MANIFEST_REL, "fixture manifest")
    require(sha_file(manifest_path) == EXPECTED_FIXTURE_MANIFEST_SHA256,
            "fixture manifest hash mismatch")
    manifest = load_json(manifest_path, "fixture manifest")
    require(isinstance(manifest, dict) and manifest.get("schema") == 1,
            "fixture manifest schema mismatch")
    cases = manifest.get("cases")
    require(isinstance(cases, list) and len(cases) == EXPECTED_FIXTURE_COUNT,
            f"fixture manifest must have {EXPECTED_FIXTURE_COUNT} cases")
    fixtures_dir = LANE / FIXTURES_REL
    case_names = set()
    for case in cases:
        name = case.get("name")
        require(isinstance(name, str) and name not in case_names,
                f"malformed/duplicate fixture name: {name!r}")
        case_names.add(name)
        elf = safe_file(fixtures_dir, case["path"], "fixture")
        require(sha_file(elf) == case["sha256"], f"fixture hash mismatch: {case['path']}")
        require(elf.stat().st_size == case["size"], f"fixture size mismatch: {case['path']}")
        layout_rel = case["layout_path"]
        lay = (fixtures_dir / layout_rel)
        require(not lay.is_symlink() and lay.is_file(),
                f"missing fixture layout: {layout_rel}")
        require(lay.resolve().is_relative_to(LANE.resolve()),
                f"fixture layout escapes lane: {layout_rel}")
    layouts = manifest.get("layouts")
    require(isinstance(layouts, dict) and set(layouts) == {
        "invalid_guard_overlap", "invalid_no_guard_below", "small_stack"},
        "fixture manifest layouts mismatch")
    for rel in layouts.values():
        safe_file(fixtures_dir, rel, "fixture layout")
    invalid_inputs = manifest.get("invalid_inputs")
    require(isinstance(invalid_inputs, list) and len(invalid_inputs) == 2,
            "fixture manifest invalid_inputs mismatch")
    for item in invalid_inputs:
        safe_file(fixtures_dir, item["path"], "invalid input fixture")
        require(item.get("expect_exit") == stackcheck.EXIT_ERROR,
                f"invalid input must expect exit 3: {item['path']}")

    pin_data = load_json(pins_path, "pins")
    require(pin_data.get("schema") == 1 and isinstance(pin_data.get("artifacts"), list),
            "pins schema mismatch")
    pin_entries = pin_data["artifacts"]
    require(len(pin_entries) > 0, "pins list empty")
    required_pin_paths = {
        "boot/out/v3/SHA256SUMS",
        "boot/expected-sha256sums.v3",
        "boot/out/v3/boot-image.elf",
        "boot/out/v3/kernel-payload.elf",
        "boot/task-guest-v1/overlay/guest/artifacts/guest-tasks-payload.elf",
        "boot/task-guest-v1/overlay/guest/artifacts/guest-tasks-image.elf",
        "boot/task-guest-v1/overlay/guest/artifacts/guest-guard-payload.elf",
        "boot/task-guest-v1/overlay/guest/artifacts/guest-guard-image.elf",
        GUEST_TASKS_RESULTS_REL,
        GUEST_TASKS_PROVENANCE_REL,
        GUEST_TASKS_STACK_REL,
        PUBLIC_LAYOUT_REL,
    }
    pin_paths = set()
    for entry in pin_entries:
        rel = entry.get("path")
        expected = entry.get("sha256")
        require(isinstance(rel, str) and rel not in pin_paths,
                f"duplicate/malformed pin path: {rel!r}")
        pin_paths.add(rel)
        require(isinstance(expected, str) and len(expected) == 64,
                f"malformed pin hash: {rel}")
        rp = Path(rel)
        require(not rp.is_absolute() and ".." not in rp.parts and "\\" not in rel,
                f"unsafe pin path: {rel!r}")
    require(required_pin_paths.issubset(pin_paths),
            f"pins missing required public inputs: {sorted(required_pin_paths - pin_paths)}")
    return layout_path, layout_sha, manifest, pin_entries, pins_path


def verify_public_pins(root: Path, pin_entries):
    results = []
    for entry in pin_entries:
        rel = entry["path"]
        expected = entry["sha256"]
        p = safe_file(root, rel, "public input")
        actual = sha_file(p)
        require(actual == expected,
                f"public artifact pin mismatch: {rel} (expected {expected}, got {actual})")
        results.append({
            "path": rel,
            "expected": expected,
            "actual": actual,
            "status": "OK",
            "role": entry.get("role", ""),
        })
    public_layout = safe_file(root, PUBLIC_LAYOUT_REL, "public layout")
    lane_layout = safe_file(LANE, LAYOUT_REL, "layout")
    require(public_layout.read_bytes() == lane_layout.read_bytes(),
            "lane layout differs from public boot/task-guest-v1 layout")
    return results


def check_public_canary_evidence(root: Path):
    results_path = safe_file(root, GUEST_TASKS_RESULTS_REL, "canary results")
    prov_path = safe_file(root, GUEST_TASKS_PROVENANCE_REL, "canary provenance")
    stack_path = safe_file(root, GUEST_TASKS_STACK_REL, "recorded static stack")
    results = load_json(results_path, "canary results")
    prov = load_json(prov_path, "canary provenance")
    recorded_stack = load_json(stack_path, "recorded static stack")
    expected = RUNTIME_CANARY_EXPECTED

    for key in ("qemu_status", "guest_status", "stack_bucket_bytes",
                "stack_measured_bounds", "stack_headroom_upper_bound_bytes"):
        require(results.get(key) == expected[key],
                f"recorded runtime canary field mismatch: {key}")
    gs = results["guest_status"]
    derived_bucket = (gs - 64) * 512
    derived_bounds = [derived_bucket - 511, derived_bucket]
    require(derived_bucket == expected["stack_bucket_bytes"]
            and derived_bounds == expected["stack_measured_bounds"],
            "runtime canary bucket arithmetic mismatch")

    se = prov.get("stack_evidence")
    require(isinstance(se, dict), "provenance stack_evidence missing")
    rc = se.get("runtime_canaries")
    require(isinstance(rc, dict), "provenance runtime_canaries missing")
    for key in ("qemu_status", "guest_status", "stack_bucket_bytes",
                "stack_measured_bounds", "stack_headroom_upper_bound_bytes"):
        require(rc.get(key) == expected[key],
                f"provenance runtime canary mismatch: {key}")
    require(rc.get("separate_from_static_bounds") is True,
            "provenance must mark runtime canaries separate from static bounds")
    sep = se.get("separation")
    require(isinstance(sep, dict), "provenance separation missing")
    require(sep.get("runtime_canary_resolves_static_unknowns") is False,
            "runtime canary must not resolve static unknowns")
    require(sep.get("static_status") == "UNKNOWN",
            "recorded static status must remain UNKNOWN")
    require(sep.get("known_allocation_bound_within_runtime_bucket") is True,
            "recorded known allocation bound must remain within runtime bucket")
    require(sep.get("runtime_canary_within_static_available_stack") is True,
            "recorded runtime bucket must remain within static available stack")
    recorded_static = se.get("static")
    require(isinstance(recorded_static, dict), "provenance static summary missing")
    require(recorded_static.get("status") == "UNKNOWN"
            and recorded_static.get("full_stack_safety_pass") is False
            and recorded_static.get("reason") == "unresolved_reachable_stack_or_call_unknown",
            "provenance static UNKNOWN/full_stack_safety_pass mismatch")
    require(recorded_static.get("known_allocation_lower_bound_bytes") == 12399
            and recorded_static.get("max_stack_memory_reference_bytes") == 12391
            and recorded_static.get("available_bytes") == 16360
            and recorded_static.get("headroom_bytes") == 3961,
            "provenance static allocation/memory-reference bounds mismatch")
    require(recorded_static.get("unknown_reachable_count") == 5,
            "provenance recorded historical unknown count mismatch")

    require(recorded_stack.get("status") == "UNKNOWN"
            and recorded_stack.get("reason") == "unresolved_reachable_stack_or_call_unknown",
            "recorded stack.json status must remain UNKNOWN")
    rec_analysis = recorded_stack.get("analysis", {})
    require(rec_analysis.get("max_stack_allocation_bytes") == 12399
            and rec_analysis.get("max_stack_memory_reference_bytes") == 12391
            and rec_analysis.get("unknown_reachable_count") == 5,
            "recorded stack.json allocation/memory-reference/unknown count mismatch")
    rec_sites = sorted(f"{u['address']:#x}" for u in rec_analysis.get("reachable_unknowns", []))
    require(rec_sites == ["0x411a4b", "0x411abd", "0x4280b1", "0x428255", "0x43a4f9"],
            f"recorded stack.json unknown sites mismatch: {rec_sites}")

    return {
        "source_paths": [GUEST_TASKS_RESULTS_REL, GUEST_TASKS_PROVENANCE_REL, GUEST_TASKS_STACK_REL],
        "runtime_canary": {
            "qemu_status": dict(expected["qemu_status"]),
            "guest_status": gs,
            "stack_bucket_bytes": derived_bucket,
            "stack_measured_bounds_bytes": derived_bounds,
            "stack_headroom_upper_bound_bytes": expected["stack_headroom_upper_bound_bytes"],
            "scope": "recorded QEMU exit-status runtime canary measurement only; not static stack proof",
        },
        "recorded_separation": {
            "separate_from_static_bounds": True,
            "runtime_canary_resolves_static_unknowns": False,
            "static_status": "UNKNOWN",
            "full_stack_safety_pass": False,
            "known_allocation_bound_within_runtime_bucket": True,
            "runtime_canary_within_static_available_stack": True,
            "static_known_allocation_lower_bound_bytes": 12399,
            "static_max_stack_memory_reference_bytes": 12391,
            "static_available_bytes": 16360,
            "static_headroom_bytes": 3961,
            "recorded_historical_reachable_unknown_count": 5,
            "recorded_historical_reachable_unknown_sites": rec_sites,
        },
    }


def analyze_public_artifact(name: str, root: Path, layout: dict, objdump: str):
    spec = PUBLIC_ARTIFACT_SPECS[name]
    path = safe_file(root, spec["path"], "public artifact")
    actual = sha_file(path)
    require(actual == spec["sha256"],
            f"public artifact hash mismatch: {spec['path']}")
    try:
        res = stackcheck.analyze_elf(path, layout, objdump, spec["sha256"])
    except stackcheck.AnalysisError as exc:
        raise VerifyError(f"{name} analysis error: {exc}") from exc
    require(res["input"]["sha256"] == spec["sha256"], f"{name} input sha mismatch")
    validate_artifact_expectations(name, res)
    a = res["analysis"]
    b = res["bounds"]
    return {
        "path": spec["path"],
        "sha256": actual,
        "status": res["status"],
        "reason": res["reason"],
        "max_stack_depth_bytes": a["max_stack_depth_bytes"],
        "max_stack_depth_effect": a["max_stack_depth_effect"],
        "max_stack_allocation_bytes": a["max_stack_allocation_bytes"],
        "max_stack_memory_reference_bytes": a["max_stack_memory_reference_bytes"],
        "available_bytes": b["available_bytes"],
        "headroom_bytes": a["headroom_bytes"],
        "lowest_stack_address": hex(b["lowest_stack_address"]),
        "guard_page_bytes": b.get("guard_page_bytes"),
        "fits_mapped_stack": b.get("fits_mapped_stack"),
        "unknown_reachable_count": a["unknown_reachable_count"],
        "unknown_reachable_unique_address_count": len({
            u.get("address") for u in a["reachable_unknowns"]
        }),
        "unknown_unreachable_count": a["unknown_unreachable_count"],
        "reachable_unknowns": a["reachable_unknowns"],
        "call_graph_cyclic": a["call_graph_cyclic"],
        "discovered_function_count": a["discovered_function_count"],
        "prologue_function_count": a["prologue_function_count"],
        "reachable_function_count": a["reachable_function_count"],
        "call_edges_direct": a["call_edges_direct"],
        "call_edges_got_resolved": a["call_edges_got_resolved"],
        "max_stack_path_functions": [hex(n["function"]) for n in a["max_stack_path"]],
        "accounting": a["accounting"],
        "probe_pattern_count": len(a["probe_patterns"]),
        "guard_address_literals": sorted({hex(g["value"]) for g in a["guard_address_literals"]}),
    }


def validate_artifact_expectations(name: str, res: dict):
    """Enforce conservative expectations; a forged PASS/removed UNKNOWN fails."""
    a = res.get("analysis", {})
    b = res.get("bounds", {})
    require(res.get("input", {}).get("sha256") ==
            PUBLIC_ARTIFACT_SPECS[name]["sha256"],
            f"{name}: input sha missing/unrecognized")
    if name == "guest-tasks-payload":
        require(res.get("status") == "UNKNOWN"
                and res.get("reason") == "unresolved_reachable_stack_or_call_unknown",
                "guest-tasks-payload must remain UNKNOWN (unresolved_reachable_stack_or_call_unknown)")
        require(a.get("max_stack_depth_bytes") == 12399
                and a.get("max_stack_depth_effect") == "allocation"
                and a.get("max_stack_allocation_bytes") == 12399
                and a.get("max_stack_memory_reference_bytes") == 12391,
                "guest-tasks static allocation/memory-reference bounds mismatch")
        require(a.get("available_stack_bytes") == 16360
                and a.get("headroom_bytes") == 3961
                and b.get("available_bytes") == 16360
                and b.get("headroom_bytes") == 3961,
                "guest-tasks available/headroom mismatch")
        require(b.get("lowest_stack_address") == 0x2001F79
                and b.get("guard_page_bytes") == 4096
                and b.get("fits_mapped_stack") is True,
                "guest-tasks bounds geometry mismatch")
        require(a.get("discovered_function_count") == 111
                and a.get("prologue_function_count") == 105
                and a.get("reachable_function_count") == 91
                and a.get("call_edges_direct") == 1
                and a.get("call_edges_got_resolved") == 645
                and a.get("call_graph_cyclic") is False,
                "guest-tasks call graph metadata mismatch")
        require(a.get("unknown_reachable_count") == EXPECTED_GUEST_TASKS_UNKNOWN_COUNT
                and a.get("unknown_unreachable_count") == 0,
                "guest-tasks reachable unknown count mismatch")
        unknowns = a.get("reachable_unknowns", [])
        addresses = {u.get("address") for u in unknowns}
        by_address = {}
        triples = set()
        for u in unknowns:
            addr = u.get("address")
            reason = u.get("reason")
            triple = (u.get("function"), addr, reason)
            require(triple not in triples,
                    f"guest-tasks duplicate unknown diagnostic: {triple!r}")
            triples.add(triple)
            by_address.setdefault(addr, set()).add(reason)
        require(len(unknowns) == EXPECTED_GUEST_TASKS_UNKNOWN_COUNT
                and len(addresses) ==
                EXPECTED_GUEST_TASKS_UNKNOWN_UNIQUE_ADDRESS_COUNT
                and a.get("unknown_reachable_unique_address_count") ==
                EXPECTED_GUEST_TASKS_UNKNOWN_UNIQUE_ADDRESS_COUNT,
                "guest-tasks unknown entry/unique-address contract mismatch")
        require(addresses == GUEST_TASKS_UNKNOWN_SITES,
                "guest-tasks unresolved sites mismatch")
        require({0x4280B1, 0x428255, 0x430B77}.issubset(addresses),
                "guest-tasks original unresolved sites must remain")
        multi_reason = {addr for addr, reasons in by_address.items()
                        if len(reasons) > 1}
        require(multi_reason == EXPECTED_GUEST_TASKS_UNKNOWN_MULTI_REASON_SITES,
                "guest-tasks multi-reason address contract mismatch")
        for addr in multi_reason:
            require(by_address[addr] == {
                "unknown_stack_pointer_memory_reference",
                "unknown_stack_pointer_spilled_to_memory",
            }, f"guest-tasks multi-reason pair mismatch at {addr:#x}")
        require({u.get("reason") for u in unknowns} ==
                PUBLIC_UNKNOWN_REASONS,
                "guest-tasks unknown reason mismatch")
        require(not ({0x411A4B, 0x411ABD, 0x43A4F9} &
                     {u.get("address") for u in unknowns}),
                "refined bounded guest-tasks sites must stay resolved")
        require([n.get("function") for n in a.get("max_stack_path", [])] == [
            0x405000, 0x405900, 0x41BAA0, 0x406170, 0x421670,
            0x430C40, 0x42FFC0, 0x42E660, 0x42DEE0],
            "guest-tasks max stack path mismatch")
        require(len(a.get("probe_patterns", {})) == 4,
                "guest-tasks stack probe count mismatch")
        require(a.get("guard_address_literals") == [],
                "guest-tasks guard literal sighting unexpected")
        acct = a.get("accounting", {})
        require(acct.get("max_stack_path_call_depth_edges") == 8
                and acct.get("path_frame_sub_rsp_sum_bytes") == 12128
                and acct.get("path_saved_rbp_sum_bytes") == 64
                and acct.get("path_dynamic_call_area_sum_bytes") == 143
                and acct.get("path_call_return_addresses_bytes") == 64
                and acct.get("path_total_depth_bytes") == 12399
                and acct.get("path_local_final_extra_bytes") == 0,
                "guest-tasks accounting mismatch")
    elif name == "guest-guard-payload":
        require(res.get("status") == "PASS"
                and res.get("reason") == "bounded_known_call_graph_within_stack_layout",
                "guest-guard-payload must remain PASS")
        require(a.get("max_stack_depth_bytes") == 151
                and a.get("max_stack_depth_effect") == "allocation"
                and a.get("max_stack_allocation_bytes") == 151
                and a.get("max_stack_memory_reference_bytes") == 151
                and a.get("headroom_bytes") == 16209
                and a.get("unknown_reachable_count") == 0
                and a.get("unknown_reachable_unique_address_count") == 0
                and a.get("unknown_unreachable_count") == 0,
                "guest-guard depth/unknown mismatch")
        require([n.get("function") for n in a.get("max_stack_path", [])] ==
                [0x401000, 0x401020],
                "guest-guard max stack path mismatch")
        require(0x2000000 in {g.get("value") for g in a.get("guard_address_literals", [])},
                "guest-guard absent-guard literal missing")
    elif name == "v3-kernel-payload":
        require(res.get("status") == "UNKNOWN"
                and res.get("reason") == "unresolved_reachable_stack_or_call_unknown",
                "v3-kernel-payload must remain UNKNOWN (unresolved_reachable_stack_or_call_unknown)")
        require(a.get("max_stack_depth_bytes") == 2551
                and a.get("max_stack_depth_effect") == "allocation"
                and a.get("max_stack_allocation_bytes") == 2551
                and a.get("max_stack_memory_reference_bytes") == 2551
                and a.get("headroom_bytes") == 13809
                and a.get("available_stack_bytes") == 16360,
                "v3-kernel depth/available/headroom mismatch")
        require(b.get("lowest_stack_address") == 0x20045F1
                and b.get("guard_page_bytes") == 4096
                and b.get("fits_mapped_stack") is True,
                "v3-kernel bounds geometry mismatch")
        require(a.get("discovered_function_count") == 52
                and a.get("prologue_function_count") == 47
                and a.get("call_graph_cyclic") is False
                and a.get("unknown_reachable_count") == len(V3_KERNEL_UNKNOWN_SITES)
                and a.get("unknown_unreachable_count") == 0,
                "v3-kernel call graph/unknown count mismatch")
        unknowns = a.get("reachable_unknowns", [])
        addresses = {u.get("address") for u in unknowns}
        triples = {(u.get("function"), u.get("address"), u.get("reason"))
                   for u in unknowns}
        require(len(unknowns) == len(V3_KERNEL_UNKNOWN_SITES)
                and len(addresses) == len(V3_KERNEL_UNKNOWN_SITES)
                and a.get("unknown_reachable_unique_address_count") ==
                len(V3_KERNEL_UNKNOWN_SITES)
                and len(triples) == len(unknowns),
                "v3-kernel unknown entry/unique-address contract mismatch")
        require(addresses == V3_KERNEL_UNKNOWN_SITES,
                "v3-kernel unresolved sites mismatch")
        require({0x4080AD, 0x4080B7}.issubset(addresses),
                "v3-kernel original unresolved sites must remain")
        require({u.get("reason") for u in unknowns} ==
                PUBLIC_UNKNOWN_REASONS,
                "v3-kernel unknown reason mismatch")
        vals = {g.get("value") for g in a.get("guard_address_literals", [])}
        require({0x2000000, 0x200F000}.issubset(vals),
                "v3-kernel guard literals missing")
    else:
        raise VerifyError(f"unknown public artifact expectation: {name}")


def check_case(res: dict, case: dict):
    """Apply a fixture manifest case's checks to an analysis result."""
    a = res["analysis"]
    b = res["bounds"]
    checks = case.get("checks", {})
    for key, want in checks.items():
        if key == "probe_function":
            continue
        if key == "probe_total_bytes":
            entry = a["probe_patterns"][hex(checks["probe_function"])][0]
            require(entry["total_bytes"] == want, f"{case['name']}.{key}")
        elif key == "probe_iterations":
            entry = a["probe_patterns"][hex(checks["probe_function"])][0]
            require(entry["iterations"] == want, f"{case['name']}.{key}")
        elif key == "unknown_reason":
            require(want in [u["reason"] for u in a["reachable_unknowns"]],
                    f"{case['name']}.{key}")
        elif key in ("overflow_bytes", "fits_mapped_stack", "lowest_stack_address",
                     "available_bytes", "guard_page_bytes"):
            require(b.get(key) == want, f"{case['name']}.{key}")
        elif key == "guard_touched":
            require(bool(b.get("guard_ranges_touched")) == want,
                    f"{case['name']}.{key}")
        elif key == "path_function_count":
            require(len(a["max_stack_path"]) == want, f"{case['name']}.{key}")
        elif key in ("path_frame_sub_rsp_sum_bytes",
                     "path_saved_rbp_sum_bytes",
                     "path_dynamic_call_area_sum_bytes",
                     "path_call_return_addresses_bytes",
                     "max_stack_path_call_depth_edges"):
            require(a["accounting"].get(key) == want, f"{case['name']}.{key}")
        elif key in ("local_peak_kind", "local_peak_instruction_contains",
                     "local_peak_base", "local_peak_provenance"):
            terminals = [n for n in a["max_stack_path"]
                         if n.get("termination") == "local_peak"]
            require(bool(terminals), f"{case['name']}: no local_peak terminal")
            detail = terminals[-1]["local_peak_detail"]
            if key == "local_peak_kind":
                require(detail.get("kind") == want, f"{case['name']}.{key}")
            elif key == "local_peak_instruction_contains":
                require(want in detail.get("instruction", ""), f"{case['name']}.{key}")
            elif key == "local_peak_base":
                require(detail.get("base") == want, f"{case['name']}.{key}")
            else:
                require(detail.get("provenance") == want, f"{case['name']}.{key}")
        else:
            require(a.get(key) == want, f"{case['name']}.{key}")


def check_fixtures(manifest: dict, layout: dict, objdump: str):
    fixtures_dir = LANE / FIXTURES_REL
    fixture_results = []
    for case in manifest["cases"]:
        elf = safe_file(fixtures_dir, case["path"], "fixture")
        lay_path = (fixtures_dir / case["layout_path"]).resolve()
        require(lay_path.is_file() and lay_path.is_relative_to(LANE.resolve()),
                f"missing fixture layout: {case['layout_path']}")
        try:
            fixture_layout = stackcheck.load_layout(lay_path)
            res = stackcheck.analyze_elf(elf, fixture_layout, objdump)
        except stackcheck.AnalysisError as exc:
            raise VerifyError(f"fixture {case['name']} error: {exc}") from exc
        require(res["input"]["sha256"] == case["sha256"],
                f"fixture {case['name']} input sha mismatch")
        expected_exit = case["expect_exit"]
        actual_exit = STATUS_EXIT.get(res["status"])
        require(actual_exit == expected_exit,
                f"fixture {case['name']} status/exit mismatch: {res['status']} vs exit {expected_exit}")
        require(res["status"] == case["expect_status"],
                f"fixture {case['name']} status mismatch: {res['status']} != {case['expect_status']}")
        check_case(res, case)
        a = res["analysis"]
        fixture_results.append({
            "name": case["name"],
            "path": f"fixtures/{case['path']}",
            "layout": case["layout"],
            "expected_status": case["expect_status"],
            "actual_status": res["status"],
            "expected_exit": expected_exit,
            "actual_exit": actual_exit,
            "matches_expectation": True,
            "max_stack_depth_bytes": a["max_stack_depth_bytes"],
            "max_stack_depth_effect": a["max_stack_depth_effect"],
            "max_stack_allocation_bytes": a["max_stack_allocation_bytes"],
            "max_stack_memory_reference_bytes": a["max_stack_memory_reference_bytes"],
            "available_bytes": res["bounds"]["available_bytes"],
            "headroom_bytes": a["headroom_bytes"],
            "unknown_reachable_count": a["unknown_reachable_count"],
            "call_graph_cyclic": a["call_graph_cyclic"],
            "reason": res["reason"],
            "sha256": case["sha256"],
        })

    invalid_results = []
    for item in manifest["invalid_inputs"]:
        bad = safe_file(fixtures_dir, item["path"], "invalid fixture")
        try:
            stackcheck.analyze_elf(bad, layout, objdump)
            raise VerifyError(f"invalid input unexpectedly accepted: {item['path']}")
        except stackcheck.AnalysisError as exc:
            invalid_results.append({
                "path": f"fixtures/{item['path']}",
                "expect_exit": item["expect_exit"],
                "status": "ERROR_FAIL_CLOSED",
                "exit_code": stackcheck.EXIT_ERROR,
                "detail": str(exc),
            })
    needles = {
        "invalid_guard_overlap.json": "overlaps stack_mapped",
        "invalid_no_guard_below.json": "no guard range ending at stack_mapped start",
    }
    for name, needle in needles.items():
        bad_layout = safe_file(fixtures_dir, manifest["layouts"][name[:-5]], "invalid layout")
        try:
            stackcheck.load_layout(bad_layout)
            raise VerifyError(f"invalid layout unexpectedly accepted: {name}")
        except stackcheck.AnalysisError as exc:
            require(needle in str(exc),
                    f"invalid layout {name} error missing {needle!r}: {exc}")
            invalid_results.append({
                "path": f"fixtures/layouts/{name}",
                "expect_exit": stackcheck.EXIT_ERROR,
                "status": "ERROR_FAIL_CLOSED",
                "exit_code": stackcheck.EXIT_ERROR,
                "detail": str(exc),
            })
    return fixture_results, invalid_results


def run_verification(root: Path, objdump: str = "objdump"):
    layout_path, layout_sha, manifest, pin_entries, _pins_path = check_lane_inputs()
    pin_checks = verify_public_pins(root, pin_entries)
    try:
        layout = stackcheck.load_layout(layout_path)
    except stackcheck.AnalysisError as exc:
        raise VerifyError(f"layout error: {exc}") from exc
    require(layout["stack_mapped"] == [0x2001000, 0x2005000]
            and layout["entry_rsp"] == 0x2004FE8
            and layout["rsp0"] == 0x2004FF0
            and layout["available_bytes"] == 16360
            and layout["guard_below"] == (0x2000000, 0x2001000),
            "v3 layout geometry mismatch")
    canary = check_public_canary_evidence(root)

    artifacts = {}
    for name in ("guest-tasks-payload", "guest-guard-payload", "v3-kernel-payload"):
        artifacts[name] = analyze_public_artifact(name, root, layout, objdump)

    fixture_results, invalid_results = check_fixtures(manifest, layout, objdump)

    guest = artifacts["guest-tasks-payload"]
    kernel = artifacts["v3-kernel-payload"]
    guard = artifacts["guest-guard-payload"]
    require(guest["status"] == "UNKNOWN"
            and guest["unknown_reachable_count"] == EXPECTED_GUEST_TASKS_UNKNOWN_COUNT,
            "guest-tasks must remain static UNKNOWN with expected unresolved sites")
    require(kernel["status"] == "UNKNOWN"
            and kernel["unknown_reachable_count"] == len(V3_KERNEL_UNKNOWN_SITES),
            "v3-kernel must remain static UNKNOWN with expected unresolved sites")
    require(guard["status"] == "PASS", "guest-guard expected PASS")
    require(canary["recorded_separation"]["runtime_canary_resolves_static_unknowns"] is False,
            "runtime canary must not resolve static UNKNOWN")

    result = {
        "schema": 1,
        "tool": VERIFIER_TOOL,
        "verifier_version": VERIFIER_VERSION,
        "scope": "host static/offline stack-analysis verification of public artifacts and deterministic fixtures only; no build, compiler, QEMU, booted-OS, security, or release claim",
        "root_inputs": {
            "layout": {
                "path": LAYOUT_REL,
                "sha256": layout_sha,
                "name": layout["name"],
                "stack_mapped": [hex(x) for x in layout["stack_mapped"]],
                "entry_rsp": hex(layout["entry_rsp"]),
                "rsp0": hex(layout["rsp0"]),
                "available_bytes": layout["available_bytes"],
                "guard_below": [hex(x) for x in layout["guard_below"]],
            },
            "pins": {
                "path": PINS_REL,
                "sha256": EXPECTED_PINS_SHA256,
                "ok": True,
                "artifacts": pin_checks,
            },
            "fixtures": {
                "manifest_path": FIXTURE_MANIFEST_REL,
                "manifest_sha256": EXPECTED_FIXTURE_MANIFEST_SHA256,
                "generator_path": FIXTURE_GENERATOR_REL,
                "generator_sha256": EXPECTED_FIXTURE_GENERATOR_SHA256,
                "checker_path": STACKCHECK_REL,
                "checker_version": stackcheck.TOOL_VERSION,
                "checker_sha256": EXPECTED_STACKCHECK_SHA256,
                "count": len(fixture_results),
            },
        },
        "public_artifacts": artifacts,
        "runtime_canary_evidence": canary["runtime_canary"],
        "static_vs_canary": {
            "runtime_canary_sources": canary["source_paths"],
            "recorded_separation": canary["recorded_separation"],
            "static_analysis": {
                "guest_tasks": {
                    "status": guest["status"],
                    "full_stack_safety_pass": False,
                    "reason": guest["reason"],
                    "known_allocation_lower_bound_bytes": guest["max_stack_allocation_bytes"],
                    "max_stack_memory_reference_bytes": guest["max_stack_memory_reference_bytes"],
                    "reachable_unknown_count": guest["unknown_reachable_count"],
                    "reachable_unknown_unique_address_count": guest[
                        "unknown_reachable_unique_address_count"],
                    "reachable_unknown_multi_reason_sites": sorted(
                        hex(a) for a in EXPECTED_GUEST_TASKS_UNKNOWN_MULTI_REASON_SITES),
                    "reachable_unknown_sites": [hex(u["address"]) for u in guest["reachable_unknowns"]],
                    "refined_from_recorded_historical_5_sites": True,
                },
                "v3_kernel": {
                    "status": kernel["status"],
                    "full_stack_safety_pass": False,
                    "reason": kernel["reason"],
                    "known_allocation_lower_bound_bytes": kernel["max_stack_allocation_bytes"],
                    "max_stack_memory_reference_bytes": kernel["max_stack_memory_reference_bytes"],
                    "reachable_unknown_count": kernel["unknown_reachable_count"],
                    "reachable_unknown_unique_address_count": kernel[
                        "unknown_reachable_unique_address_count"],
                    "reachable_unknown_sites": [hex(u["address"]) for u in kernel["reachable_unknowns"]],
                },
            },
            "canary_resolves_static_unknowns": False,
            "runtime_canary_is_measurement_only": True,
            "allocation_and_memory_reference_accounting": "separate static bounds; both contribute to stack footprint; runtime canary bucket 12289..12800 is not static proof",
        },
        "fixtures": {
            "manifest_sha256": EXPECTED_FIXTURE_MANIFEST_SHA256,
            "count": len(fixture_results),
            "all_matched": all(f["matches_expectation"] for f in fixture_results),
            "results": fixture_results,
        },
        "invalid_checks": invalid_results,
        "summary": {
            "inputs_ok": True,
            "public_artifacts_pass_count": sum(1 for r in artifacts.values() if r["status"] == "PASS"),
            "public_artifacts_unknown_count": sum(1 for r in artifacts.values() if r["status"] == "UNKNOWN"),
            "public_artifacts_reachable_unknown_sites": sum(r["unknown_reachable_count"] for r in artifacts.values()),
            "public_artifacts_reachable_unknown_unique_address_sites": sum(
                r["unknown_reachable_unique_address_count"] for r in artifacts.values()),
            "fixtures_all_matched": all(f["matches_expectation"] for f in fixture_results),
            "invalid_all_fail_closed": all(i["status"] == "ERROR_FAIL_CLOSED" for i in invalid_results),
            "canary_static_separated": True,
            "full_stack_safety_pass": False,
            "non_claims": [
                "recorded QEMU canary exit status is not re-executed here and does not resolve static UNKNOWN",
                "dynamic indexed stack-derived memory references remain UNKNOWN (guest-tasks 3 sites, v3 kernel 2 sites)",
                "no build, compiler, QEMU, booted-OS, kernel enforcement, security, hardware, or release claim",
            ],
        },
    }
    require(result["fixtures"]["all_matched"], "fixture expectations not all matched")
    require(result["summary"]["invalid_all_fail_closed"], "invalid checks did not fail closed")
    return result


def print_summary(result: dict):
    ri = result["root_inputs"]
    print(f"OK lane anchors: checker={ri['fixtures']['checker_path']} v{ri['fixtures']['checker_version']} "
          f"layout={ri['layout']['sha256'][:12]}.. pins={ri['pins']['sha256'][:12]}.. "
          f"fixture_manifest={ri['fixtures']['manifest_sha256'][:12]}..")
    print(f"OK public pins: {len(ri['pins']['artifacts'])} tracked artifacts verified")
    for name, r in result["public_artifacts"].items():
        sites = ", ".join(hex(u["address"]) for u in r["reachable_unknowns"]) or "none"
        print(f"{r['status']} {name}: depth={r['max_stack_depth_bytes']} effect={r['max_stack_depth_effect']} "
              f"alloc={r['max_stack_allocation_bytes']} memref={r['max_stack_memory_reference_bytes']} "
              f"unknown_entries={r['unknown_reachable_count']} "
              f"unknown_unique_addresses={r['unknown_reachable_unique_address_count']} "
              f"({sites})")
    sep = result["static_vs_canary"]["recorded_separation"]
    canary = result["runtime_canary_evidence"]
    print(f"OK canary/static separation: canary={canary['stack_measured_bounds_bytes'][0]}.."
          f"{canary['stack_measured_bounds_bytes'][1]} B (runtime measurement only), "
          f"static UNKNOWN allocation={sep['static_known_allocation_lower_bound_bytes']} "
          f"memory_reference={sep['static_max_stack_memory_reference_bytes']} "
          f"canary_resolves={sep['runtime_canary_resolves_static_unknowns']}")
    print(f"OK adversarial fixtures: {result['fixtures']['count']}/{result['fixtures']['count']} matched")
    print(f"OK invalid input/layout fail-closed: {len(result['invalid_checks'])}/{len(result['invalid_checks'])}")
    print("VERIFY OK: expected static UNKNOWN preserved "
          f"({result['summary']['public_artifacts_unknown_count']} artifacts / "
          f"{result['summary']['public_artifacts_reachable_unknown_sites']} reachable entries / "
          f"{result['summary']['public_artifacts_reachable_unknown_unique_address_sites']} unique "
          "artifact-address sites); host static/offline only, not stack-safety/booted-OS/security/release proof")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=str(DEFAULT_ROOT),
                    help="clean checkout root containing public pinned inputs (default: inferred checkout root)")
    ap.add_argument("--objdump", default="objdump", help="host GNU objdump executable")
    ap.add_argument("--json", dest="json_path", default=None,
                    help="write result JSON to this path (use - for stdout)")
    args = ap.parse_args(argv)
    try:
        root = Path(args.root)
        if not root.is_absolute():
            root = Path.cwd() / root
        root = root.resolve()
        require(root.is_dir(), f"checkout root missing: {args.root}")
        result = run_verification(root, args.objdump)
        if args.json_path:
            text = json.dumps(result, indent=2, sort_keys=True) + "\n"
            if args.json_path == "-":
                sys.stdout.write(text)
            else:
                out = Path(args.json_path)
                out.write_text(text)
        if args.json_path != "-":
            print_summary(result)
        return 0
    except (VerifyError, stackcheck.AnalysisError, OSError,
            json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        print(f"{VERIFIER_TOOL}: ERROR: {exc}", file=sys.stderr)
        return stackcheck.EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
