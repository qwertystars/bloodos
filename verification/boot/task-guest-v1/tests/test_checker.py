#!/usr/bin/env python3
"""Tamper and negative-control fixtures for check_public_package.py.

All mutable scratch stays under the owned checkout path
`.bloodos/work/team-task-public-review/tmp/` and is removed. No builds, QEMU,
heavy scopes, external scratch, network, or Git writes.
"""
from __future__ import annotations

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

HERE = Path(__file__).resolve().parent
REVIEW = HERE.parent
ROOT = REVIEW.parents[2]
SCRATCH = ROOT / ".bloodos/work/team-task-public-review/tmp"
CHECKER = REVIEW / "check_public_package.py"
LANE_REL = "boot/task-guest-v1"


def load_checker():
    spec = importlib.util.spec_from_file_location("task_public_checker", CHECKER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TaskPublicReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        SCRATCH.mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(SCRATCH, ignore_errors=True)

    def setUp(self):
        self._td = tempfile.TemporaryDirectory(dir=SCRATCH, prefix="tamper-")
        self.td = Path(self._td.name)
        self.root = self.td / "checkout"
        self.root.mkdir()
        self.copy_inputs()

    def tearDown(self):
        self._td.cleanup()

    def copy_inputs(self):
        mod = load_checker()
        srclane = ROOT / LANE_REL
        dstone = self.root / LANE_REL
        shutil.copytree(srclane, dstone)
        # Published, preserved, and guest-decoder-v1 inputs used by the checker.
        rels = set(mod.PUBLISHED_FILES) | set(mod.PRESERVED_FILES)
        rels |= {"toolchain/guest-decoder-v1/" + r
                 for r in mod.GUEST_DECODER_OVERLAY}
        for rel in sorted(rels):
            src = ROOT / rel
            dst = self.root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
        self.lane = dstone
        self.mod = mod

    def run_checker(self):
        return subprocess.run(
            [sys.executable, "-B", str(CHECKER), "--root", str(self.root),
             "--lane", str(self.lane)],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=120,
        )

    def assert_rejected(self, needle=None):
        cp = self.run_checker()
        self.assertNotEqual(cp.returncode, 0, cp.stdout)
        self.assertIn("task_public_check: FAIL:", cp.stdout)
        if needle is not None:
            self.assertIn(needle.lower(), cp.stdout.lower(), cp.stdout)

    def replace_text(self, rel: str, old: str, new: str):
        p = self.lane / rel
        text = p.read_text()
        self.assertIn(old, text, f"mutation anchor absent in {rel}")
        p.write_text(text.replace(old, new, 1))

    # --- baseline ---
    def test_published_870f4bd_package_passes(self):
        cp = self.run_checker()
        self.assertEqual(cp.returncode, 0, cp.stdout)
        self.assertIn("task_public_check: PASS", cp.stdout)
        self.assertIn('"static_stack": "UNKNOWN"', cp.stdout)
        self.assertIn('"commit_context": "870f4bd"', cp.stdout)
        self.assertIn('"scratch_bytes": 16384', cp.stdout)
        self.assertIn('"wx_images_ok": 2', cp.stdout)
        self.assertIn('"oracle_status": "PASS"', cp.stdout)

    # --- strict emitter lineage / patches / guest parity ---
    def test_tampered_emitter_source_and_relaxed_marker_rejected(self):
        self.replace_text("overlay/toolchain/boot_emit/main.blood",
                          "x86.scan_segment", "x86.removed_scan_segment")
        self.assert_rejected("overlay input drifted")

    def test_tampered_relaxed_marker_rejected(self):
        p = self.lane / "overlay/toolchain/boot_emit/main.blood"
        p.write_text(p.read_text() + "\n// Local experiment: raw 0f05 byte scan disabled\n")
        self.assert_rejected("overlay input drifted")

    def test_tampered_startup_tail_4u64_rejected(self):
        self.replace_text("overlay/toolchain/boot_emit/x86_decode_tests.blood",
                          "assert scan_tail.instructions == 3u64",
                          "assert scan_tail.instructions == 4u64")
        self.assert_rejected("overlay input drifted")

    def test_tampered_canonical_0004_patch_rejected(self):
        self.replace_text("overlay/patches/0004-startup-tail-instruction-count.patch",
                          "+    assert scan_tail.instructions == 3u64",
                          "+    assert scan_tail.instructions == 4u64")
        self.assert_rejected("overlay input drifted")

    def test_tampered_guest_decoder_lineage_rejected(self):
        p = self.root / "toolchain/guest-decoder-v1/overlay/toolchain/boot_emit/x86.blood"
        p.write_text(p.read_text() + "\n// drift\n")
        self.assert_rejected("guest-decoder-v1 source mismatch")

    def test_tampered_guest_source_parity_rejected(self):
        p = self.lane / "overlay/guest/source/guest/main.blood"
        p.write_text(p.read_text() + "\n// drift\n")
        self.assert_rejected("overlay input drifted")

    def test_tampered_integration_patch_rejected(self):
        p = self.lane / "overlay/guest/integration.patch"
        p.write_text(p.read_text().replace("+namespace guest.tasks;",
                                           "+namespace guest.drift;", 1))
        self.assert_rejected("overlay input drifted")

    # --- artifacts, W^X, guards, scratch layout ---
    def test_tampered_artifact_rejected(self):
        with (self.lane / "overlay/guest/artifacts/guest-tasks-payload.elf").open("ab") as f:
            f.write(b"\x00")
        self.assert_rejected("overlay input drifted")

    def test_independent_wx_checker_rejects_raw_wx_page(self):
        mod = self.mod
        img_path = self.lane / "overlay/guest/artifacts/guest-tasks-image.elf"
        pay_path = self.lane / "overlay/guest/artifacts/guest-tasks-payload.elf"
        mod.check_image_pair(img_path, pay_path)  # baseline valid
        img, segs = mod.parse_elf32_image(img_path)
        table_va = 0x1004000
        seg = next(s for s in segs if s[0] <= table_va < s[0] + s[2])
        off = seg[1] + (table_va - seg[0])
        buf = bytearray(img)
        entry = int.from_bytes(buf[off:off + 8], "little")
        entry = (entry | 2) & ~(1 << 63)
        buf[off:off + 8] = entry.to_bytes(8, "little")
        bad = self.td / "bad-wx-image.elf"
        bad.write_bytes(buf)
        with self.assertRaises(mod.CheckError):
            mod.check_image_pair(bad, pay_path)

    def test_independent_present_guard_page_rejected(self):
        mod = self.mod
        img_path = self.lane / "overlay/guest/artifacts/guest-guard-image.elf"
        pay_path = self.lane / "overlay/guest/artifacts/guest-guard-payload.elf"
        img, segs = mod.parse_elf32_image(img_path)
        table_va = 0x1003000
        seg = next(s for s in segs if s[0] <= table_va < s[0] + s[2])
        off = seg[1] + (table_va - seg[0])
        buf = bytearray(img)
        buf[off:off + 8] = (0x2000000 | 3).to_bytes(8, "little")
        bad = self.td / "present-guard-image.elf"
        bad.write_bytes(buf)
        with self.assertRaises(mod.CheckError):
            mod.check_image_pair(bad, pay_path)

    def test_independent_scratch_page_allows_wx_rejected(self):
        mod = self.mod
        img_path = self.lane / "overlay/guest/artifacts/guest-tasks-image.elf"
        pay_path = self.lane / "overlay/guest/artifacts/guest-tasks-payload.elf"
        img, segs = mod.parse_elf32_image(img_path)
        table_va = 0x1003000
        seg = next(s for s in segs if s[0] <= table_va < s[0] + s[2])
        off = seg[1] + (table_va - seg[0]) + 8 * 8
        buf = bytearray(img)
        entry = int.from_bytes(buf[off:off + 8], "little")
        entry = (entry | 2) & ~(1 << 63)
        buf[off:off + 8] = entry.to_bytes(8, "little")
        bad = self.td / "scratch-wx-image.elf"
        bad.write_bytes(buf)
        with self.assertRaises(mod.CheckError):
            mod.check_image_pair(bad, pay_path)

    def test_scratch_window_reservation_and_clash_checks(self):
        mod = self.mod
        main = (self.lane / "overlay/guest/source/guest/main.blood").read_text()
        layout = json.loads((self.lane / "overlay/stack/v3-guest.json").read_text())
        res = mod.check_scratch_layout(main, layout)
        self.assertEqual(res["scratch_range"], ["0x2008000", "0x200c000"])
        self.assertEqual(res["clashes"], [])
        self.assertFalse(res["reserved_in_frozen_handoff"])
        # Clash: reserve a range overlapping the fixed scratch window.
        bad = json.loads(json.dumps(layout))
        bad["reserved_ranges"].append(["0x02008000", "0x02009000"])
        with self.assertRaises(mod.CheckError):
            mod.check_scratch_layout(main, bad)
        # Source drift: guest constant not matching fixed 16 KiB window.
        with self.assertRaises(mod.CheckError):
            mod.check_scratch_layout(
                main.replace("GUEST_BUF_ADDR: u64 = 0x2008000u64",
                             "GUEST_BUF_ADDR: u64 = 0x2009000u64"), layout)

    def test_tampered_wx_log_rejected(self):
        p = self.lane / "overlay/guest/evidence/logs/wx-check.log"
        lines = p.read_text().splitlines()
        p.write_text("\n".join(lines[:1]) + "\n")
        self.assert_rejected("overlay input drifted")

    # --- QEMU tokens, stderr, oracle/observed separation ---
    def test_qemu_signal_timeout_and_nonpinned_version_rejected(self):
        mod = self.mod
        good = ("qemu_version QEMU emulator version 10.2.1 (test)\n"
                "guest64a exit:179\nguest64b exit:179\n"
                "guest128 exit:179\nguard64 exit:135\n")
        mod.parse_qemu_status_text(good)
        for bad in (
            good.replace("guest64a exit:179", "guest64a signal:11"),
            good.replace("guest64a exit:179", "guest64a timeout"),
            good.replace("guest64a exit:179", "guest64a exit:1"),
            good.replace("guard64 exit:135", "guard64 exit:133"),
            good.replace("guest64b exit:179", "guest64b exit:177"),
            good.replace("QEMU emulator version 10.2.1", "QEMU emulator version 9.9.9"),
        ):
            with self.assertRaises(mod.CheckError):
                mod.parse_qemu_status_text(bad)

    def test_tampered_qemu_guard_token_rejected(self):
        self.replace_text("evidence/runtime/logs/qemu-status.txt",
                          "guard64 exit:135", "guard64 exit:1")
        self.assert_rejected("runtime evidence hash mismatch")

    def test_tampered_qemu_guest_status_rejected(self):
        self.replace_text("overlay/guest/evidence/logs/qemu-status.txt",
                          "guest64a exit:179", "guest64a exit:177")
        self.assert_rejected("overlay input drifted")

    def test_tampered_qemu_stderr_rejected(self):
        (self.lane / "overlay/guest/evidence/logs/qemu-guest64a.err").write_text("boom\n")
        self.assert_rejected("overlay input drifted")

    def test_tampered_runtime_qemu_signal_rejected(self):
        self.replace_text("evidence/runtime/logs/qemu-status.txt",
                          "guest64a exit:179", "guest64a signal:11")
        self.assert_rejected("runtime evidence hash mismatch")

    # --- canary vs static UNKNOWN, oracle host-static ---
    def test_forged_static_stack_pass_rejected(self):
        mod = self.mod
        stack = json.loads((self.lane / "evidence/runtime/stack.json").read_text())
        payload_sha = mod.ARTIFACTS["guest-tasks-payload.elf"]
        size = mod.EXPECTED_GEOMETRY["guest"]["payload_bytes"]
        mod.verify_stack_unknown_json(stack, payload_sha, size)
        bad = json.loads(json.dumps(stack))
        bad["status"] = "PASS"
        bad["full_stack_safety_pass"] = True
        with self.assertRaises(mod.CheckError):
            mod.verify_stack_unknown_json(bad, payload_sha, size)
        bad2 = json.loads(json.dumps(stack))
        bad2["analysis"]["unknown_reachable_count"] = 0
        with self.assertRaises(mod.CheckError):
            mod.verify_stack_unknown_json(bad2, payload_sha, size)

    def test_forged_static_stack_pass_file_rejected(self):
        self.replace_text("evidence/runtime/stack.json",
                          '"status": "UNKNOWN"', '"status": "PASS"')
        self.assert_rejected("runtime evidence hash mismatch")

    def test_tampered_oracle_and_log_rejected(self):
        self.replace_text("evidence/runtime/oracle.json",
                          '"qemu_reexecuted_here": false',
                          '"qemu_reexecuted_here": true')
        self.assert_rejected("runtime evidence hash mismatch")

    def test_tampered_oracle_event_count_rejected(self):
        self.replace_text("evidence/runtime/oracle.json",
                          '"events": 50', '"events": 49')
        self.assert_rejected("runtime evidence hash mismatch")

    def test_tampered_recorded_overlay_results_rejected(self):
        p = self.lane / "overlay/guest/evidence/results.json"
        data = json.loads(p.read_text())
        data["stack_bucket_bytes"] = 13312
        p.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
        self.assert_rejected("overlay input drifted")

    def test_tampered_artifact_log_emitter_swap_rejected(self):
        mod = self.mod
        p = self.lane / "overlay/guest/evidence/logs/artifact-sha256.txt"
        text = p.read_text().replace(mod.EXPECTED_RECORDED_BOOT_EMIT, mod.EXPECTED_BOOT_EMIT)
        p.write_text(text)
        self.assert_rejected("overlay input drifted")

    # --- public inputs clean / tamper refusal ---
    def test_private_path_leak_rejected(self):
        p = self.lane / "README.md"
        p.write_text(p.read_text() + "\n/home/private-user/workspace\n")
        self.assert_rejected("private host path")

    def test_sibling_scratch_reference_rejected(self):
        p = self.lane / "run.sh"
        p.write_text(p.read_text() + "\n# .bloodos/work/team-other/leak\n")
        self.assert_rejected("sibling scratch")

    def test_extra_unlisted_lane_file_rejected(self):
        (self.lane / "extra.unlisted").write_text("x\n")
        self.assert_rejected("lane file set mismatch")

    def test_symlink_in_lane_rejected(self):
        os.symlink(self.lane / "README.md", self.lane / "evidence/extra-link")
        self.assert_rejected("symlink refused")

    def test_preserved_v3_pin_drift_rejected(self):
        p = self.root / "boot/expected-sha256sums.v3"
        p.write_bytes(p.read_bytes() + b"\n")
        self.assert_rejected("preserved version file changed")

    def test_published_source_drift_rejected(self):
        p = self.root / "components/ipc/ipc.blood"
        p.write_text(p.read_text() + "\n// drift\n")
        self.assert_rejected("published input drifted")

    def test_runtime_input_log_hash_drift_rejected(self):
        self.replace_text("evidence/runtime/logs/input-sha256.txt",
                          "e5dcd94bda76d579a75458087ebf25fda55abae3482c61a825588fb40866dbe1",
                          "0" * 64)
        self.assert_rejected("runtime input log hash mismatch")

    def test_provenance_strict_hash_tamper_rejected(self):
        self.replace_text("evidence/runtime/provenance.json",
                          self.mod.EXPECTED_BOOT_EMIT,
                          self.mod.EXPECTED_RECORDED_BOOT_EMIT)
        self.assert_rejected("runtime evidence hash mismatch")


if __name__ == "__main__":
    unittest.main(verbosity=2)
