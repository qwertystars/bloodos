#!/usr/bin/env python3
"""Permanent per-image geometry, reservation, and checker negative controls.

Host-side only; reads tracked frozen inputs read-only and uses overlay scratch
under checkout `.bloodos/work/vfs-guest-v1/` (cleaned in cleanup). No compiler,
build, QEMU, heavy scope, network, Git write, or delegation. These controls
derive actual ELF/QEMU bounds and verify fail-closed invariants; they do not
claim candidate runtime success.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / "scripts"))
import overlay_common as C  # noqa: E402

ROOT = C.find_checkout_root(BASE)
SCRATCH = ROOT / C.SCRATCH_REL
PY = sys.executable
V3_IMAGE = ROOT / "boot/out/v3/boot-image.elf"
V3_IMAGE_SHA = "bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988"
PRIOR_MANIFEST_SHA = "7d15a04b878429d60d9e1321ddd799d82dfb8e85cf226a6af9177be70d57109f"
CANDIDATE_MAIN_SHA = "d83f309c2603dfb5b60640bca8da8d7526ec9e13545eb2fd30c6d54fb3eeb192"
HISTORICAL_MAIN_SHA = "2717b5bdeeff95231737aed94d58b0aeb7a11fcd6c371c7df8a5fbcb36b22906"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_module(rel: str, name: str):
    spec = importlib.util.spec_from_file_location(name, BASE / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def add_pt_load(image: bytes, paddr: int, filesz: int = 0x100,
                memsz: int | None = None, flags: int = 6) -> bytes:
    data = bytearray(image)
    phoff = struct.unpack_from("<I", data, 28)[0]
    phent, phnum = struct.unpack_from("<HH", data, 42)
    assert phent == 32 and phoff + (phnum + 1) * phent <= 0x1000
    if memsz is None:
        memsz = filesz
    struct.pack_into("<H", data, 44, phnum + 1)
    struct.pack_into("<IIIIIIII", data, phoff + phnum * phent,
                     1, 0, paddr, paddr, filesz, memsz, flags, 0x1000)
    return bytes(data)


def independent_qemu_geom(data: bytes) -> dict:
    """Independent QEMU 10.2.1 load_elf + load_multiboot model."""
    assert data[:4] == b"\x7fELF" and data[4] == 1 and data[5] == 1
    _, phoff = struct.unpack_from("<II", data, 24)
    phent, phnum = struct.unpack_from("<HH", data, 42)
    assert phent == 32
    loads = []
    for i in range(phnum):
        p_type, _off, _va, paddr, filesz, memsz, _flags, _al = \
            struct.unpack_from("<IIIIIIII", data, phoff + i * 32)
        if p_type == 1:
            loads.append({"paddr": paddr, "filesz": filesz, "memsz": memsz})
    effective = []
    for i, s in enumerate(loads):
        mem = s["memsz"]
        if mem > s["filesz"]:
            zlo, zhi = s["paddr"] + s["filesz"], s["paddr"] + s["memsz"]
            for j, o in enumerate(loads):
                if i == j:
                    continue
                if not (o["paddr"] >= zhi or zlo >= o["paddr"] + o["memsz"]):
                    mem = s["filesz"]
                    break
        effective.append(mem)
    low = min(s["paddr"] for s in loads)
    high = max(s["paddr"] + m for s, m in zip(loads, effective))
    aligned = ((high - low + 0xFFF) // 0x1000) * 0x1000
    return {
        "elf_low": low,
        "elf_high": high,
        "metadata_start": low + aligned,
        "metadata_tail_page": [low + aligned, low + aligned + 0x1000],
    }


class GeometryIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree_before = {
            p.relative_to(BASE).as_posix(): sha(p)
            for p in sorted(BASE.rglob("*")) if p.is_file()
        }
        cls.geom = load_module("scripts/geometry.py", "gi_geometry")
        cls.check = load_module("scripts/check_evidence.py", "gi_check_evidence")
        cls.guest_text = (BASE / "source/guest/main.blood").read_text(encoding="utf-8")
        cls.layout = json.loads((BASE / "fixtures/layout.json").read_text(encoding="utf-8"))
        cls.actual = cls.check.derive_actual_v3(ROOT)

    @classmethod
    def tearDownClass(cls):
        after = {
            p.relative_to(BASE).as_posix(): sha(p)
            for p in sorted(BASE.rglob("*")) if p.is_file()
        }
        if after != cls.tree_before:
            raise AssertionError("audited overlay tree changed during geometry tests")

    def setUp(self):
        SCRATCH.mkdir(parents=True, exist_ok=True)
        self.tmp = Path(tempfile.mkdtemp(prefix=f"geom-{os.getpid()}-", dir=str(SCRATCH)))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_actual_image_bounds_and_workspace_reservation_invariants(self):
        self.assertEqual(sha(V3_IMAGE), V3_IMAGE_SHA)
        data = V3_IMAGE.read_bytes()
        ind = independent_qemu_geom(data)
        got = self.geom.derive_qemu(data)
        for key in ("elf_low", "elf_high", "metadata_start", "metadata_tail_page"):
            self.assertEqual(got[key], ind[key], key)
        self.assertEqual((got["elf_low"], got["elf_high"]),
                         (0x00100000, 0x02014000))
        self.assertEqual(got["metadata_start"], 0x02014000)
        self.assertEqual(got["metadata_tail_page"], [0x02014000, 0x02015000])
        # Filename boundary: <=4089 one page, 4090 spills to two pages.
        for flen in (1, 100, 4088, 4089):
            d = self.geom.derive_qemu(data, kernel_filename_len=flen)
            self.assertEqual(d["metadata_tail"], [0x02014000, 0x02015000])
            self.assertEqual(d["metadata_tail_page"], [0x02014000, 0x02015000])
            self.assertEqual(d["metadata_tail_pages"], 1)
            self.assertEqual(d["content_end"], 0x02014000 + flen + 7)
        d = self.geom.derive_qemu(data, kernel_filename_len=4090)
        self.assertEqual(d["metadata_tail_page"], [0x02014000, 0x02016000])
        self.assertEqual(d["metadata_tail_pages"], 2)
        # Source constants and candidate workspace are disjoint from derived tail.
        consts = self.geom.parse_guest_source_constants(self.guest_text)
        self.assertEqual((consts["METADATA_WINDOW_START"],
                          consts["METADATA_WINDOW_END"]),
                         (0x02014000, 0x02015000))
        self.assertEqual((consts["WORKSPACE_BASE"], consts["WORKSPACE_END"]),
                         (0x02020000, 0x02027000))
        self.assertEqual((consts["HEADER_BOOTSTRAP"], consts["HEADER_SLICE_BASE"]),
                         (0x02005098, 0x02014000))
        self.assertEqual(consts["CELL_BASE"], 0x02020100)
        res = self.geom.validate_image_layout(data, consts, kernel_filename_len=64)
        self.assertTrue(res["ok"], res["problems"])
        self.assertEqual((consts["WORKSPACE_HEADER"], consts["CELL_BASE"]),
                         (0x02020000, 0x02020100))
        # Stale documented window is free; fixed [0x14000,0x1b000) aliases metadata.
        meta = (0x02014000, 0x02015000)
        self.assertFalse(self.geom.overlaps((0x02008000, 0x0200F000), meta))
        self.assertTrue(self.geom.overlaps((0x02014000, 0x0201B000), meta))
        self.assertFalse(self.geom.overlaps(
            (consts["WORKSPACE_BASE"], consts["WORKSPACE_END"]), meta))
        # Reservation ledger tokens and ordering in candidate source.
        for token in ("ReservationLedger.reserve(", "ReservationLedger.rollback_to(",
                      "WorkspaceSpec.validate_with_ledger(",
                      "ReservationError.Overlap", "ReservationError.RollbackMismatch"):
            self.assertIn(token, self.guest_text)
        self.assertLess(self.guest_text.index("phase_workspace()?"),
                        self.guest_text.index("phase_reservations()?"))
        self.assertLess(self.guest_text.index("phase_reservations()?"),
                        self.guest_text.index("write_slice_header(WORKSPACE_HEADER"))
        # Fixture invariants mirror derived values.
        self.assertEqual(self.layout["metadata_window"]["start"], "0x2014000")
        self.assertEqual(self.layout["metadata_window"]["end"], "0x2015000")
        self.assertEqual(self.layout["workspace"]["base"], "0x2020000")
        self.assertEqual(self.layout["workspace"]["end"], "0x2027000")
        self.assertEqual(self.layout["reservation_ledger"]["capacity"], 8)
        self.assertIs(self.layout["metadata_window"]["statically_reserved_by_v3"], False)
        self.assertIs(self.layout["metadata_window"]["reserved_by_ledger"], True)

    def test_changed_image_extent_and_malformed_elf_fail_closed(self):
        data = V3_IMAGE.read_bytes()
        consts = self.geom.parse_guest_source_constants(self.guest_text)
        for paddr in (0x0201C000, 0x02020000, 0x02024000):
            changed = add_pt_load(data, paddr)
            geom = self.geom.derive_qemu(changed)
            self.assertNotEqual(geom["metadata_start"], 0x02014000)
            res = self.geom.validate_image_layout(changed, consts)
            self.assertFalse(res["ok"])
            kinds = {p["kind"] for p in res["problems"]}
            self.assertIn("metadata_start_drift", kinds)
            if paddr in (0x02020000, 0x02024000):
                self.assertIn("workspace_overlaps_metadata", kinds)
        # QEMU effective_memsz: overlapping zero-fill truncates to filesz.
        extend = add_pt_load(data, 0x02014000, filesz=0x100, memsz=0x3000)
        self.assertEqual(self.geom.derive_qemu(extend)["elf_high"], 0x02017000)
        trunc = add_pt_load(data, 0x02010000, filesz=0x100, memsz=0x5000)
        g = self.geom.derive_qemu(trunc)
        self.assertEqual((g["elf_high"], g["metadata_start"]),
                         (0x02014000, 0x02014000))
        # Unaligned low shifts placement; truncation and malformed phdr stride fail.
        unaligned = add_pt_load(data, 0x000FFFF0, filesz=0x20, memsz=0x20)
        g = self.geom.derive_qemu(unaligned)
        self.assertEqual(g["elf_low"], 0x000FFFF0)
        self.assertFalse(g["metadata_start_page_aligned"])
        self.assertFalse(self.geom.validate_image_layout(unaligned, consts)["ok"])
        with self.assertRaisesRegex(ValueError, "file range outside image"):
            self.geom.parse_elf32(data[:0x1800])
        malformed = bytearray(data)
        struct.pack_into("<H", malformed, 42, 40)
        with self.assertRaisesRegex(ValueError, "program-header table"):
            self.geom.parse_elf32(bytes(malformed))
        # Even adapted source constants fail closed against pinned v3 bounds.
        changed = add_pt_load(data, 0x0201C000)
        path = self.tmp / "guest-vfs-image.elf"
        path.write_bytes(changed)
        g = self.geom.derive_qemu(changed, kernel_filename_len=len(str(path.resolve())))
        adapted = self.guest_text.replace(
            "priv const METADATA_WINDOW_START: u64 = 0x02014000u64;",
            f"priv const METADATA_WINDOW_START: u64 = {g['metadata_start']:#010x}u64;",
            1).replace(
            "priv const METADATA_WINDOW_END: u64 = 0x02015000u64;",
            f"priv const METADATA_WINDOW_END: u64 = {g['metadata_tail'][1]:#010x}u64;",
            1)
        guest_actual = self.check.derive_actual_guest(ROOT, path, adapted)
        self.assertNotEqual(guest_actual["metadata_tail"], [0x02014000, 0x02015000])
        with self.assertRaisesRegex(AssertionError, "metadata bounds differ"):
            self.check.validate_layout(self.layout, self.actual, adapted, guest_actual)

    def test_missing_or_stale_geometry_pins_fail_closed(self):
        geo = BASE / "scripts/geometry.py"
        src = BASE / "source/vfs.blood"
        expected = {f"lane/scripts/geometry.py": geo, f"lane/source/vfs.blood": src}
        digest_of = lambda _key, p: sha(p)
        inputs = {k: sha(v) for k, v in expected.items()}
        self.check.validate_input_pins(inputs, expected, digest_of)
        missing = dict(inputs)
        missing.pop("lane/scripts/geometry.py")
        with self.assertRaisesRegex(AssertionError, "missing staged input pin.*geometry.py"):
            self.check.validate_input_pins(missing, expected, digest_of)
        stale = dict(inputs)
        stale["lane/scripts/geometry.py"] = "0" * 64
        with self.assertRaisesRegex(AssertionError, "stale staged input pin.*geometry.py"):
            self.check.validate_input_pins(stale, expected, digest_of)
        no_geo_expected = {"lane/source/vfs.blood": src}
        with self.assertRaisesRegex(AssertionError, "missing scripts/geometry.py"):
            self.check.validate_input_pins(
                {"lane/source/vfs.blood": sha(src)}, no_geo_expected, digest_of)
        p = self.tmp / "pins.sha256"
        p.write_text(f"{'a' * 64}  scripts/geometry.py\n"
                     f"{'b' * 64}  scripts/geometry.py\n", encoding="utf-8")
        with self.assertRaisesRegex(AssertionError, "duplicate pin name"):
            self.check.parse_sha_lines(p)
        p.write_text("not-a-digest  scripts/geometry.py\n", encoding="utf-8")
        with self.assertRaisesRegex(AssertionError, "malformed pin digest"):
            self.check.parse_sha_lines(p)
        pins = self.check.parse_sha_lines(BASE / "source/v3-pins.sha256")
        self.check.validate_required_pins(
            pins, self.check.REQUIRED_V3_PIN_RELS,
            lambda rel: sha(ROOT / rel))
        missing_v3 = dict(pins)
        missing_v3.pop("boot/out/v3/boot-image.elf")
        with self.assertRaisesRegex(AssertionError, "missing v3/geometry pin entries"):
            self.check.validate_required_pins(
                missing_v3, self.check.REQUIRED_V3_PIN_RELS,
                lambda rel: sha(ROOT / rel))
        with self.assertRaisesRegex(AssertionError, "empty v3 pins"):
            self.check.validate_required_pins(
                {}, self.check.REQUIRED_V3_PIN_RELS,
                lambda rel: sha(ROOT / rel))
        stale_v3 = dict(pins)
        stale_v3["boot/out/v3/boot-image.elf"] = "f" * 64
        with self.assertRaisesRegex(AssertionError, "v3/input pin drift"):
            self.check.validate_required_pins(
                stale_v3, self.check.REQUIRED_V3_PIN_RELS,
                lambda rel: sha(ROOT / rel))
        # Runner/checker/staging pin geometry.py and require inspection stage.
        runner = (BASE / "scripts/run_gated.sh").read_text(encoding="utf-8")
        self.assertIn("scripts/geometry.py", runner)
        self.assertIn("inspect_generated=PASS", runner)
        self.assertIn("guest96", runner)
        manifest = (BASE / "staging/MANIFEST.sha256").read_text(encoding="utf-8")
        self.assertIn("  scripts/geometry.py  ", manifest)

    def test_stage_markers_and_malformed_inspection_output_rejected(self):
        stages = list(self.check.REQUIRED_STAGES)
        self.assertIn("inspect_generated", stages)
        good = "\n".join(f"{s}=PASS" for s in stages if s != "check_evidence") + "\n"
        markers = self.check.validate_stage_markers(good)
        self.assertEqual(markers["inspect_generated"], "PASS")
        missing = "\n".join(f"{s}=PASS" for s in stages
                            if s not in ("inspect_generated", "check_evidence")) + "\n"
        with self.assertRaisesRegex(AssertionError, "stage order/set drift"):
            self.check.validate_stage_markers(missing)
        with self.assertRaisesRegex(AssertionError, "duplicate stage marker"):
            self.check.validate_stage_markers(good + "qemu=PASS\n")
        failed = good.replace("inspect_generated=PASS", "inspect_generated=FAIL")
        with self.assertRaisesRegex(AssertionError, "missing PASS marker"):
            self.check.validate_stage_markers(failed)
        # Portable pre-final/final marker checks also require inspection stage.
        pre = [s for s in stages if s != "check_evidence"]
        self.assertEqual(
            self.check.parse_stage_markers(good, pre_final=True)["qemu"], "PASS")
        with self.assertRaises(AssertionError):
            self.check.parse_stage_markers(good, pre_final=False)
        full = good + "check_evidence=PASS\n"
        self.assertEqual(self.check.parse_stage_markers(full)["check_evidence"], "PASS")

        guest_actual = self.check.derive_actual_guest(ROOT, V3_IMAGE, self.guest_text)
        image_sha = sha(V3_IMAGE)
        payload_sha = sha(BASE / "evidence/prior-attempt-20/disassembly.json")
        dis_sha = "d" * 64
        good_insp = {
            "schema": 1,
            "pass": True,
            "image_sha256": image_sha,
            "payload_sha256": payload_sha,
            "disassembly_sha256": dis_sha,
            "decoded_syscall_instructions": 0,
            "generated_copies": {"whole_vfs_scale_reachable": []},
            "workspace_reservations": {
                "workspace": [hex(x) for x in guest_actual["workspace"]],
                "header": [hex(x) for x in guest_actual["header"]],
                "metadata_window": [hex(x) for x in guest_actual["metadata_tail"]],
                "metadata_tail_page": [hex(x) for x in guest_actual["metadata_tail_page"]],
                "guest_reserved_ranges": [
                    [hex(a), hex(b)] for a, b in guest_actual["handoff_ranges"]],
                "metadata_window_statically_reserved": False,
                "workspace_overlaps_reserved": False,
                "workspace_overlaps_guards": False,
                "workspace_overlaps_metadata_window": False,
                "guest_controls_equal_actual": True,
                "metadata_geometry": {
                    "guest_elf_low": hex(guest_actual["elf_low"]),
                    "guest_elf_high": hex(guest_actual["elf_high"]),
                    "guest_metadata_tail": [
                        hex(x) for x in guest_actual["metadata_tail"]],
                    "qemu_kernel_filename_len": guest_actual["qemu_kernel_filename_len"],
                },
                "reservation_ledger": {
                    "capacity": 8,
                    "collision_error": "Overlap",
                    "rollback_error": "RollbackMismatch",
                    "workspace_collision_error": "OverlapsReserved",
                },
            },
        }
        summary = self.check.validate_inspection_output(
            good_insp, image_sha, payload_sha, dis_sha, guest_actual)
        self.assertTrue(summary["pass"])
        with self.assertRaisesRegex(AssertionError, "malformed pre-QEMU inspection JSON"):
            self.check.parse_inspection_json("{not-json")
        mutations = []

        def mutate(label, fn):
            obj = json.loads(json.dumps(good_insp))
            fn(obj)
            mutations.append((label, obj))

        mutations.append(("non_object", [good_insp]))
        mutate("bool_schema", lambda o: o.__setitem__("schema", True))
        mutate("wrong_schema", lambda o: o.__setitem__("schema", 2))
        mutate("pass_false", lambda o: o.__setitem__("pass", False))
        mutate("missing_image_sha", lambda o: o.pop("image_sha256"))
        mutate("stale_image_sha", lambda o: o.__setitem__("image_sha256", "0" * 64))
        mutate("malformed_payload_sha", lambda o: o.__setitem__("payload_sha256", "xyz"))
        mutate("missing_dis_sha", lambda o: o.pop("disassembly_sha256"))
        mutate("bool_syscalls", lambda o: o.__setitem__(
            "decoded_syscall_instructions", False))
        mutate("nonzero_syscalls", lambda o: o.__setitem__(
            "decoded_syscall_instructions", 1))
        mutate("missing_copies", lambda o: o.pop("generated_copies"))
        mutate("whole_vfs_copy", lambda o: o["generated_copies"].__setitem__(
            "whole_vfs_scale_reachable", [{"function": "f", "bytes": 20000}]))
        mutate("missing_wr", lambda o: o.pop("workspace_reservations"))
        mutate("stale_metadata", lambda o: o["workspace_reservations"].__setitem__(
            "metadata_window", ["0x2014000", "0x2016000"]))
        mutate("stale_workspace", lambda o: o["workspace_reservations"].__setitem__(
            "workspace", ["0x2014000", "0x201b000"]))
        mutate("reserved_true", lambda o: o["workspace_reservations"].__setitem__(
            "metadata_window_statically_reserved", True))
        mutate("overlap_true", lambda o: o["workspace_reservations"].__setitem__(
            "workspace_overlaps_metadata_window", True))
        mutate("controls_false", lambda o: o["workspace_reservations"].__setitem__(
            "guest_controls_equal_actual", False))
        mutate("missing_mg", lambda o: o["workspace_reservations"].pop(
            "metadata_geometry"))
        mutate("stale_elf_high", lambda o: o["workspace_reservations"][
            "metadata_geometry"].__setitem__("guest_elf_high", "0x2015000"))
        mutate("bool_filename_len", lambda o: o["workspace_reservations"][
            "metadata_geometry"].__setitem__("qemu_kernel_filename_len", True))
        mutate("missing_ledger", lambda o: o["workspace_reservations"].pop(
            "reservation_ledger"))
        for label, bad in mutations:
            with self.subTest(label=label):
                with self.assertRaises(AssertionError):
                    self.check.validate_inspection_output(
                        bad, image_sha, payload_sha, dis_sha, guest_actual)
        # Failed pre-QEMU inspection clears stale PASS output and writes nothing.
        art = self.tmp / "art"
        art.mkdir()
        stale = art / "inspection-before-qemu.json"
        stale.write_text('{"schema": 1, "pass": true}\n', encoding="utf-8")
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [PY, "-B", str(BASE / "scripts/inspect_generated.py"),
             str(BASE), str(art), str(self.tmp / "missing-payload.elf"),
             str(V3_IMAGE),
             str(BASE / "evidence/prior-attempt-20/disassembly.json")],
            capture_output=True, text=True, env=env, check=False)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("inspect_generated: FAIL", proc.stderr)
        self.assertFalse(stale.exists())
        self.assertFalse((art / ".inspection-before-qemu.json.tmp").exists())

    def test_earliest_failures_and_frozen_boundary_preserved(self):
        # Stale doc root cause and historical/fixed runtime chains remain distinct.
        doc_lines = (ROOT / "boot/MEMORY-HANDOFF.md").read_text(encoding="utf-8").splitlines()
        self.assertIn("0x02008000", doc_lines[38])
        self.assertLess(self.guest_text.index("fill_canary()"),
                        self.guest_text.index("run_scenario()?"))
        # Frozen prior attempt-20 evidence is byte-unchanged and prior-run only.
        ev = BASE / "evidence/prior-attempt-20"
        self.assertEqual(sha(ev / "MANIFEST.json"), PRIOR_MANIFEST_SHA)
        manifest = json.loads((ev / "MANIFEST.json").read_text(encoding="utf-8"))
        for rel, digest in manifest["files"].items():
            self.assertEqual(sha(ev / rel), digest, rel)
        results = json.loads((ev / "results.json").read_text(encoding="utf-8"))
        self.assertEqual(results["workspace"]["base"], "0x2008000")
        self.assertEqual(results["workspace"]["end"], "0x200f000")
        self.assertEqual(results["check_evidence"], "PASS")
        self.assertEqual(manifest["status"],
                         "prior-implementation-run-not-independent-reproduction")
        self.assertEqual(manifest["labels"]["independent_reproduction"], "pending")
        # Candidate source has new anchors and is NOT historical attempt-20.
        self.assertEqual(sha(BASE / "source/guest/main.blood"), CANDIDATE_MAIN_SHA)
        self.assertNotEqual(CANDIDATE_MAIN_SHA, HISTORICAL_MAIN_SHA)
        self.assertEqual(sha(BASE / "source/guest/main.blood"),
                         C.FROZEN_SOURCE_ANCHORS["source/guest/main.blood"])
        self.assertEqual(C.HISTORICAL_ATTEMPT20_SOURCE_ANCHORS[
            "source/guest/main.blood"], HISTORICAL_MAIN_SHA)
        prov = json.loads((BASE / "PROVENANCE.json").read_text(encoding="utf-8"))
        self.assertEqual(prov["runtime"]["fresh_gated_reproduction"], "pending")
        self.assertEqual(prov["runtime"]["independent_review"], "pending")
        self.assertEqual(prov["runtime"]["publication"], "pending")
        self.assertIs(prov["runtime"]["booted_os_claim"], False)
        self.assertIs(prov["runtime"]["artifacts_published"], False)
        self.assertIs(prov["source_parity"][
            "historical_results_transferred_to_candidate"], False)
        self.assertEqual(prov["evidence"]["prior_attempt_manifest_sha256"],
                         PRIOR_MANIFEST_SHA)
        # Earlier review-corrected defects remain fixed in current tracked source.
        check_text = (BASE / "scripts/check_evidence.py").read_text(encoding="utf-8")
        self.assertNotIn("geometry.sha(", check_text)
        self.assertIn("derive_actual_guest", check_text)
        self.assertIn("validate_inspection_output", check_text)
        self.assertIn("validate_input_pins", check_text)
        self.assertIn("validate_required_pins", check_text)
        inspect_text = (BASE / "scripts/inspect_generated.py").read_text(encoding="utf-8")
        self.assertIn("Never leave a stale PASS output", inspect_text)
        self.assertNotIn("workspace_base_header_2014000", inspect_text)
        geometry_text = (BASE / "scripts/geometry.py").read_text(encoding="utf-8")
        self.assertIn('"metadata_tail_page": [metadata_start, write_end]', geometry_text)


if __name__ == "__main__":
    unittest.main()
