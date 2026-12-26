#!/usr/bin/env python3
"""Deterministic independent-oracle and mutation tests for map-guest-v1.

No compiler, build, QEMU, host scope, Git write, network, or external scratch.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
BASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BASE / "scripts"))
import overlay_common as C  # noqa: E402

ROOT = C.find_checkout_root(BASE)
SCRATCH = ROOT / ".bloodos" / "work" / "team-map-final"
FIXTURES = BASE / "hardening-fixtures"


def load_oracle():
    spec = importlib.util.spec_from_file_location("map_guest_oracle", BASE / "oracle.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


oracle = load_oracle()


def temp_dir(case, prefix: str) -> Path:
    SCRATCH.mkdir(parents=True, exist_ok=True)
    d = Path(tempfile.mkdtemp(prefix=prefix, dir=SCRATCH))
    case.addCleanup(shutil.rmtree, d, True)
    return d


def copy_overlay(dst: Path) -> Path:
    shutil.copytree(BASE, dst, symlinks=False)
    return dst


class OracleMutationTests(unittest.TestCase):
    def test_contract_bijection_unique_exits_and_live_control(self):
        data = json.loads((FIXTURES / "early_map_cases.json").read_text())
        oracle.verify_contract_values(data)
        values = data["values"]
        self.assertEqual(len(values), 17)
        self.assertEqual(values["SUCCESS"], {"value": 0x30, "exit": 97})
        reject = sorted(v["exit"] for k, v in values.items() if k != "SUCCESS")
        self.assertEqual(reject, sorted((v << 1) | 1 for v in range(0x50, 0x60)))
        self.assertEqual(oracle.LIVE_CONTROL_EXIT, 85)
        self.assertNotIn(85, reject)
        self.assertEqual({oracle.marker_exit(0x60), oracle.marker_exit(0x61)}, {193, 195})
        self.assertFalse({193, 195} & set(reject))
        # 21 cases / 20 QEMU fixtures / 1 offline-only case.
        self.assertEqual(len(data["cases"]), 21)
        excluded = [c["id"] for c in data["cases"]
                    if c.get("qemu_fixture", True) is False]
        self.assertEqual(excluded, ["info_above_window_but_mapped"])
        offline = next(c for c in data["cases"] if c["id"] == excluded[0])
        self.assertGreater(int(offline["info"]["addr"], 0) + 116, 64 * 1024 * 1024)
        manifest_rows = [ln for ln in (FIXTURES / "early_guest" / "manifest.tsv")
                         .read_text().splitlines() if ln]
        self.assertEqual(len(manifest_rows), 20)
        self.assertNotIn("info_above_window_but_mapped",
                         {row.split("\t")[0] for row in manifest_rows})
        self.assertTrue((FIXTURES / "early_guest" / "info_above_window_but_mapped.bin").is_file())
        self.assertTrue((BASE / "tests/early_map/case_info_above_window_but_mapped.blood").is_file())

    def test_full_reconciliation_present_guards_and_live_control(self):
        report = oracle.audit(FIXTURES, ROOT)
        self.assertEqual(report["cases"], 21)
        self.assertEqual(report["qemu"], 20)
        self.assertEqual(report["excluded"], ["info_above_window_but_mapped"])
        self.assertEqual(report["missing_reachable"], [])
        self.assertEqual(len(report["reject_classes"]), 15)
        self.assertEqual(len(report["results"]), 21)
        for cid in ("present_map_overlap", "handoff_bitmap_mismatch",
                    "reservation_count_invalid", "info_crosses_absent"):
            self.assertEqual(report["results"][cid]["raw_reads"], 0, cid)
        self.assertEqual(report["results"]["mmap_crosses_absent"]["raw_reads"], 1)
        self.assertEqual(report["results"]["mmap_limit_end"]["raw_reads"], 1)
        self.assertEqual(report["results"]["module_image_unmapped"]["raw_reads"], 3)
        self.assertEqual(report["results"]["valid_minimal"]["status"], "SUCCESS")
        self.assertEqual(report["results"]["valid_minimal"]["exit"], 97)
        self.assertFalse(report["results"]["info_above_window_but_mapped"]["qemu"])
        self.assertEqual(oracle.audit(FIXTURES, ROOT), report)

    def test_deterministic_blob_mutations_change_or_detect_outcome(self):
        data = json.loads((FIXTURES / "early_map_cases.json").read_text())
        cases = {c["id"]: c for c in data["cases"]}
        raw = (FIXTURES / "early_guest" / "valid_minimal.bin").read_bytes()
        segs, _, _ = oracle.parse_blob(raw)
        cursor = 16 + len(segs) * 16 + len(cases["valid_minimal"]["present_ranges"]) * 16
        info_off = None
        for addr, length, _ in segs:
            cursor += length
            if addr == 0x2100000:
                info_off = cursor - length
        self.assertIsNotNone(info_off)
        mutated = bytearray(raw)
        mutated[info_off:info_off + 4] = b"\x00\x00\x00\x00"
        sim = oracle.Sim(cases["valid_minimal"], bytes(mutated))
        self.assertEqual(sim.validate(), "EARLY_NO_MMAP")
        self.assertEqual(sim.raw_reads, [(0x2100000, 116)])

        raw2 = (FIXTURES / "early_guest" / "cstring_no_nul_present.bin").read_bytes()
        segs2, _, _ = oracle.parse_blob(raw2)
        cursor = 16 + len(segs2) * 16 + len(cases["cstring_no_nul_present"]["present_ranges"]) * 16
        str_off = None
        want_byte = 0x2102000 + 4095
        for addr, length, _ in segs2:
            seg_off = cursor
            cursor += length
            if addr <= want_byte < addr + length:
                str_off = seg_off + (want_byte - addr)
        self.assertIsNotNone(str_off)
        mutated2 = bytearray(raw2)
        mutated2[str_off] = 0
        sim2 = oracle.Sim(cases["cstring_no_nul_present"], bytes(mutated2))
        self.assertEqual(sim2.validate(), "SUCCESS")

        for bad in (raw + b"\x00", raw[:-1]):
            with self.assertRaises(AssertionError):
                oracle.parse_blob(bad)

    def test_json_marker_and_manifest_mutations_detected(self):
        data = json.loads((FIXTURES / "early_map_cases.json").read_text())
        bad = copy.deepcopy(data)
        bad["values"]["EARLY_INFO_UNMAPPED"]["exit"] = 97
        with self.assertRaises(AssertionError):
            oracle.verify_contract_values(bad)
        bad = copy.deepcopy(data)
        bad["values"]["SUCCESS"]["value"] = 0x31
        with self.assertRaises(AssertionError):
            oracle.verify_contract_values(bad)
        # Un-excluding the offline-only case must fail manifest reconciliation.
        tmp = temp_dir(self, ".tmp-json-")
        fx = tmp / "fx"
        shutil.copytree(FIXTURES, fx)
        bad = copy.deepcopy(data)
        for case in bad["cases"]:
            if case["id"] == "info_above_window_but_mapped":
                case.pop("qemu_fixture", None)
        (fx / "early_map_cases.json").write_text(json.dumps(bad, sort_keys=True))
        with self.assertRaises(AssertionError):
            oracle.audit(fx, None)
        # Mutate one manifest exit.
        tmp2 = temp_dir(self, ".tmp-man-")
        fx2 = tmp2 / "fx"
        shutil.copytree(FIXTURES, fx2)
        man = fx2 / "early_guest" / "manifest.tsv"
        man.write_text(man.read_text().replace("module_image_unmapped\t179\t",
                                               "module_image_unmapped\t99\t", 1))
        with self.assertRaises(AssertionError):
            oracle.audit(fx2, None)

    def test_source_validator_and_runner_mutations_detected(self):
        tmp = temp_dir(self, ".tmp-mut-")

        def fresh() -> Path:
            dst = tmp / "overlay"
            if dst.exists():
                shutil.rmtree(dst)
            return copy_overlay(dst)

        # Mutate synthetic present map literal in generated source.
        ov = fresh()
        p = ov / "tests/early_map/case_valid_minimal.blood"
        p.write_text(p.read_text().replace("0x2103000u64", "0x2104000u64", 1))
        with self.assertRaises(AssertionError):
            oracle.audit(ov / "hardening-fixtures", ov)

        # Inject direct unsafe raw access into generated source.
        ov = fresh()
        p = ov / "tests/early_map/case_valid_minimal.blood"
        p.write_text(p.read_text().replace(
            "let outcome = early.validate_early_core(",
            "let raw = std.PhysRegion { addr: 0x2100000u64, bytes: 4u64 }\n"
            "        let outcome = early.validate_early_core(", 1))
        with self.assertRaises(AssertionError):
            oracle.audit(ov / "hardening-fixtures", ov)

        # Remove info present guard in validator.
        ov = fresh()
        p = ov / "kernel/early.blood"
        p.write_text(p.read_text().replace(
            "if !present_read(map, mbi_addr, MULTIBOOT_INFO_SIZE) {", "if true {", 1))
        with self.assertRaises((AssertionError, ValueError)):
            oracle.audit(ov / "hardening-fixtures", ov)

        # Fabricate unreachable InfoInvalid producer.
        ov = fresh()
        p = ov / "kernel/early.blood"
        p.write_text(p.read_text().replace(
            "if !present_map_valid(map) {",
            "if false { return fail(EarlyStatus.InfoInvalid, 90u8) }\n"
            "    if !present_map_valid(map) {", 1))
        with self.assertRaises(AssertionError):
            oracle.audit(ov / "hardening-fixtures", ov)

        # Remove one live multiboot RAM size from the runner.
        ov = fresh()
        p = ov / "scripts/gated_acceptance.sh"
        p.write_text(p.read_text().replace("for mem in 64M 96M 128M; do",
                                           "for mem in 64M; do", 1))
        with self.assertRaises(AssertionError):
            oracle.audit(ov / "hardening-fixtures", ov)

        # Remove fixture emit option from runner.
        ov = fresh()
        p = ov / "scripts/gated_acceptance.sh"
        p.write_text(p.read_text().replace("--early-fixture", "--bad-mode", 1))
        with self.assertRaises(AssertionError):
            oracle.audit(ov / "hardening-fixtures", ov)

        # Remove signal-safe QEMU status wrapper from runner.
        ov = fresh()
        p = ov / "scripts/gated_acceptance.sh"
        p.write_text(p.read_text().replace("qemu_status.py", "raw-qemu.py", 1))
        with self.assertRaises(AssertionError):
            oracle.audit(ov / "hardening-fixtures", ov)

        # Reintroduce a write to preserved v3 output path.
        ov = fresh()
        p = ov / "scripts/gated_acceptance.sh"
        p.write_text(p.read_text() + '\ncp "$S/boot-image.elf" "$ROOT/boot/out/v3/boot-image.elf"\n')
        with self.assertRaises(AssertionError):
            oracle.audit(ov / "hardening-fixtures", ov)

        # Tamper the tracked early_map_cases.json contract? Oracle does not read
        # tracked v3 JSON directly; fixture JSON mutation is covered above via the oracle.

    def test_live_multiboot_control_and_offline_case_source_checks(self):
        main = (BASE / "kernel/main.blood").read_text()
        self.assertIn("early.live_probe()", main)
        self.assertIn("sum_to(5u64)", main)
        self.assertIn("mix(total - 2u64, 3u64)", main)
        self.assertEqual(((oracle.LIVE_PAYLOAD_RESULT << 1) | 1) & 0xff, 85)
        runner = (BASE / "scripts/gated_acceptance.sh").read_text()
        self.assertIn("for mem in 64M 96M 128M; do", runner)
        self.assertIn('expect_status "map-guest-v1 live positive memory-handoff QEMU boot (-m $mem)" "$got" 85', runner)
        self.assertNotIn("info_above_window_but_mapped", (FIXTURES / "early_guest" / "manifest.tsv").read_text())


if __name__ == "__main__":
    unittest.main(verbosity=2)
