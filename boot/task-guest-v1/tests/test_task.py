#!/usr/bin/env python3
"""Lightweight clean-staging, parity, mutation, tamper, and provenance tests
for boot/task-guest-v1.

All scratch lives under checkout `.bloodos/work/team-task-integration/tmp` and
is removed. No compiler/emitter build, QEMU, network, heavy gate, sibling-lane
reads, or Git writes.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "tools"))

import task_lib as tl  # noqa: E402
import blood_model  # noqa: E402
import elf_audit  # noqa: E402

WORK_REF = re.compile(r"\.bloodos/work/([A-Za-z0-9_.-]+)")
TEST_SCRATCH = ROOT / tl.SCRATCH_REL / "tmp"


def make_elf64(code: bytes) -> bytes:
    import struct
    ehdr = bytearray(64)
    ehdr[0:16] = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16,
                     2, 62, 1, 0x400000, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    ph = struct.pack("<IIQQQQQQ", 1, 5, 0x1000, 0x400000, 0x400000,
                     len(code), len(code), 4096)
    blob = bytearray(0x1000 + len(code))
    blob[0:64] = ehdr
    blob[64:64 + len(ph)] = ph
    blob[0x1000:0x1000 + len(code)] = code
    return bytes(blob)


class TaskTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        TEST_SCRATCH.mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(TEST_SCRATCH, ignore_errors=True)

    def tempdir(self):
        return tempfile.TemporaryDirectory(dir=TEST_SCRATCH, prefix="test-")

    def copy_checkout(self, td: Path):
        checkout = Path(td) / "checkout"
        lane = checkout / tl.WORK_REL
        for rel in tl.PUBLISHED_FILES:
            src = ROOT / rel
            dst = checkout / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
        for rel in tl.PRESERVED_FILES:
            src = ROOT / rel
            dst = checkout / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)

        def ignore(dirpath, names):
            rel = Path(dirpath).resolve().relative_to(HERE)
            skip = {"__pycache__", "tmp", "cache"}
            if rel == Path("."):
                skip |= {"stage"}
            return [name for name in names if name in skip]

        shutil.copytree(HERE, lane, ignore=ignore)
        scratch = checkout / ".bloodos/work/team-task-integration"
        (scratch / "tmp").mkdir(parents=True, exist_ok=True)
        (scratch / "cache").mkdir(parents=True, exist_ok=True)
        env = dict(os.environ)
        env.update({
            "TMPDIR": str(scratch / "tmp"), "TMP": str(scratch / "tmp"),
            "TEMP": str(scratch / "tmp"), "XDG_CACHE_HOME": str(scratch / "cache"),
            "PYTHONDONTWRITEBYTECODE": "1",
        })
        env.pop("BLOOD_CACHE_DIR", None)
        env.pop("BLOOD_PKG_CACHE", None)
        return checkout, lane, env

    def run_script(self, checkout: Path, lane: Path, env: dict, script: str, *args: str):
        cmd = [sys.executable, "-B", str(lane / script),
               "--root", str(checkout), "--lane", str(lane), *args]
        return subprocess.run(cmd, cwd=checkout, env=env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def assert_ok(self, proc, label):
        self.assertEqual(proc.returncode, 0, f"{label} failed:\n{proc.stdout}")

    def assert_fail(self, proc, label, needle=None):
        self.assertNotEqual(proc.returncode, 0, f"{label} unexpectedly passed:\n{proc.stdout}")
        if needle:
            self.assertIn(needle.lower(), proc.stdout.lower(),
                          f"{label} wrong failure:\n{proc.stdout}")

    def prepare(self, checkout, lane, env, *, regen_pins=False, expect_exp=0):
        if regen_pins:
            self.assert_ok(self.run_script(checkout, lane, env, "make_pins.py"), "make_pins")
        self.assert_ok(self.run_script(checkout, lane, env, "make_pins.py", "--check"),
                       "make_pins --check")
        self.assert_ok(self.run_script(checkout, lane, env, "stage.py"), "stage")
        self.assert_ok(self.run_script(checkout, lane, env, "stage.py", "--verify-only"),
                       "stage verify")
        proc = self.run_script(checkout, lane, env, "experiment.py",
                               "--out", "evidence/test-experiment.json")
        if expect_exp == 0:
            self.assert_ok(proc, "experiment")
        else:
            self.assert_fail(proc, "experiment")
        return proc

    def test_clean_portable_staging_parity_provenance_and_no_sibling_dependency(self):
        with self.tempdir() as td:
            checkout, lane, env = self.copy_checkout(Path(td))
            proc = self.prepare(checkout, lane, env)
            self.assertIn("experiment: PASS", proc.stdout)
            result = json.loads((lane / "evidence/test-experiment.json").read_text())
            self.assertEqual(result["status"], "PASS")
            self.assertEqual(result["semantic_model"]["events"], 50)
            self.assertEqual(result["semantic_model"]["assertions"], 78)
            self.assertFalse(result["semantic_model"]["qemu_observable"])
            self.assertIn("not QEMU runtime", result["semantic_model"]["scope"])
            strict = result["inputs"]["strict_sources"]
            self.assertEqual(strict["startup_tail_instructions"], 3)
            self.assertTrue(strict["strict_scan_present"])
            self.assertTrue(strict["relaxed_marker_absent"])
            self.assertTrue(strict["raw_scan_absent"])
            self.assertTrue(strict["canonical_0004_patch_present"])
            self.assertEqual(strict["fixed_decoder_tests_sha256"], tl.FIXED_DECODER_TESTS)
            self.assertEqual(strict["patch_0001_sha256"], tl.RUNTIME_PATCH_0001)
            self.assertEqual(strict["patch_0004_sha256"], tl.RUNTIME_PATCH_0004)
            self.assertEqual(strict["integrated_patch_sha256"], tl.INTEGRATED_PATCH_SHA)

            self.assertEqual(result["inputs"]["preserved_files"], tl.PRESERVED_FILES)
            pv = result["inputs"]["counts"]["preserved_versions"]
            self.assertTrue(pv["verified"])
            self.assertEqual(pv["v3_pin_manifest_sha256"],
                             tl.PRESERVED_FILES["boot/expected-sha256sums.v3"])
            self.assertEqual((checkout / "boot/expected-sha256sums.v3").read_bytes(),
                             (checkout / "boot/out/v3/SHA256SUMS").read_bytes())

            p = result["parity"]
            self.assertTrue(p["startup_tail"]["decoder_tests_match_runtime"])
            self.assertEqual(p["startup_tail"]["fixed_x86_decode_tests_sha256"],
                             tl.FIXED_DECODER_TESTS)
            self.assertEqual(p["startup_tail"]["pre_fix_x86_decode_tests_sha256"],
                             tl.PRE_FIX_DECODER_TESTS)
            self.assertEqual(p["startup_tail"]["patches"], {
                "0001-fix-startup-tail-instruction-count.patch": tl.RUNTIME_PATCH_0001,
                "0004-startup-tail-instruction-count.patch": tl.RUNTIME_PATCH_0004,
                "00-04-integrated.patch": tl.INTEGRATED_PATCH_SHA,
            })
            self.assertTrue(p["emitter"]["sources_match_runtime"])
            self.assertEqual(p["emitter"]["runtime_strict_boot_emit_sha256"],
                             tl.RUNTIME_STRICT_BOOT_EMIT)
            self.assertEqual(p["emitter"]["recorded_overlay_relaxed_boot_emit_sha256"],
                             tl.RECORDED_OVERLAY_BOOT_EMIT)
            self.assertTrue(p["emitter"]["old_relaxed_handle_rejected"])
            self.assertTrue(p["guest_sources"]["match_runtime_input_log"])
            self.assertEqual(p["guest_sources"]["count"], 12)
            self.assertTrue(p["guest_artifacts"]["match_runtime_artifact_log"])
            self.assertEqual(p["guest_artifacts"]["runtime_strict_boot_emit_sha256"],
                             tl.RUNTIME_STRICT_BOOT_EMIT)

            r = result["runtime_evidence"]
            self.assertFalse(r["qemu_reexecuted_here"])
            self.assertFalse(r["model"]["qemu_reexecuted_by_oracle"])
            self.assertEqual(r["strict_boot_emit_sha256"], tl.RUNTIME_STRICT_BOOT_EMIT)
            self.assertEqual(r["model"]["events"], 50)
            self.assertEqual(r["model"]["assertions"], 78)
            self.assertTrue(r["canary_does_not_resolve_static_unknown"])

            c = result["recorded_overlay_canary_evidence"]
            self.assertEqual(c["statuses"], {
                "guest64a": "exit:179", "guest64b": "exit:179",
                "guest128": "exit:179", "guard64": "exit:135"})
            self.assertEqual(c["recorded_boot_emit_sha256"], tl.RECORDED_OVERLAY_BOOT_EMIT)
            self.assertTrue(c["recorded_only"])
            self.assertFalse(c["qemu_reexecuted"])

            q = result["qemu_observable_evidence"]
            self.assertEqual(q["strict_boot_emit_sha256"], tl.RUNTIME_STRICT_BOOT_EMIT)
            self.assertEqual(q["recorded_overlay_relaxed_boot_emit_sha256"],
                             tl.RECORDED_OVERLAY_BOOT_EMIT)
            self.assertEqual(q["guest_status"], 89)
            self.assertEqual(q["stack_bucket_bytes"], 12800)
            self.assertEqual(q["stack_measured_bounds"], [12289, 12800])
            self.assertIsNone(q["qemu_event_trace"])
            self.assertEqual(q["model_events_not_qemu_observable"]["events"], 50)
            self.assertIn("scheduler/IPC event trace", q["does_not_observe"])
            self.assertIn("model_vs_qemu", result["separation"])
            self.assertIn("canary_vs_static_stack", result["separation"])

            self.assertEqual(result["static_stack"]["status"], "UNKNOWN")
            self.assertFalse(result["static_stack"]["full_stack_safety_pass"])
            self.assertEqual(result["static_stack"]["known_allocation_lower_bound_bytes"], 12399)
            self.assertEqual(result["static_stack"]["unknown_reachable_count"], 5)
            self.assertEqual(result["static_stack"]["headroom_bytes"], 3961)
            self.assertFalse(result["static_stack"]["runtime_canary_resolves_static_unknown"])

            self.assertEqual(result["inputs"]["pins_sha256"], tl.sha256(lane / "pins.json"))
            self.assertEqual(result["inputs"]["stage_manifest_sha256"],
                             tl.sha256(lane / "stage/MANIFEST.sha256"))
            self.assertEqual(result["inputs"]["runtime_manifest_sha256"],
                             tl.sha256(lane / "evidence/runtime/MANIFEST.json"))
            self.assertFalse((checkout / ".bloodos/work/team-task-integration/tmp").exists()
                             and any((checkout / ".bloodos/work/team-task-integration/tmp").iterdir()))

        # Live executable/docs/pins must refer only to the allowed task scratch
        # path, never to sibling scratch lanes; no private host paths anywhere.
        scanned = 0
        for sub in ("", "tools", "tests"):
            d = HERE / sub if sub else HERE
            for path in d.iterdir():
                if not path.is_file() or path.suffix not in (
                        ".py", ".sh", ".json", ".md"):
                    continue
                if path.name == "pins.json" or path.suffix in (".py", ".sh", ".md"):
                    text = path.read_text()
                    scanned += 1
                    for match in WORK_REF.finditer(text):
                        self.assertEqual(
                            ".bloodos/work/" + match.group(1), tl.SCRATCH_REL,
                            f"scratch sibling work reference in {path.relative_to(HERE)}")
        self.assertGreater(scanned, 0)
        for path in HERE.rglob("*"):
            if not path.is_file() or path.suffix not in (
                    ".py", ".sh", ".json", ".md", ".txt", ".blood", ".patch"):
                continue
            text = path.read_text(errors="ignore")
            self.assertIsNone(tl.PRIVATE_PATH_RE.search(text),
                              f"private host path leaked in {path.relative_to(HERE)}")

    def test_clean_stage_tamper_unlisted_overlay_and_runtime_evidence_rejected(self):
        with self.tempdir() as td:
            checkout, lane, env = self.copy_checkout(Path(td))
            self.assert_ok(self.run_script(checkout, lane, env, "make_pins.py"), "make_pins")
            self.assert_ok(self.run_script(checkout, lane, env, "stage.py"), "stage")
            self.assert_ok(self.run_script(checkout, lane, env, "stage.py", "--verify-only"),
                           "stage verify clean")

            staged = lane / "stage/workspace/overlay/guest/source/guest/main.blood"
            with staged.open("a") as fh:
                fh.write("\n// staged tamper\n")
            self.assert_fail(self.run_script(checkout, lane, env, "stage.py", "--verify-only"),
                             "tampered staged file", "stale/tampered")

            self.assert_ok(self.run_script(checkout, lane, env, "stage.py"), "stage rebuild")
            (lane / "stage/workspace/extra.unlisted").write_text("x\n")
            self.assert_fail(self.run_script(checkout, lane, env, "stage.py", "--verify-only"),
                             "extra staged file", "missing/extra")

            (lane / "overlay/extra.unlisted").write_text("x\n")
            self.assert_fail(self.run_script(checkout, lane, env, "stage.py"),
                             "extra overlay file", "overlay file set mismatch")
            (lane / "overlay/extra.unlisted").unlink()

            # Runtime evidence tamper/extra/unlisted files fail closed.
            with (lane / "evidence/runtime/logs/check-emit.log").open("a") as fh:
                fh.write("tamper\n")
            self.assert_fail(self.run_script(checkout, lane, env, "make_pins.py", "--check"),
                             "tampered runtime evidence", "stale")
            self.assert_ok(self.run_script(checkout, lane, env, "make_pins.py"),
                           "coherent runtime evidence regen")
            self.assert_fail(self.run_script(checkout, lane, env, "experiment.py"),
                             "coherent runtime tamper experiment", "check logs mismatch")

            (lane / "evidence/runtime/logs/extra.log").write_text("x\n")
            self.assert_fail(self.run_script(checkout, lane, env, "make_pins.py"),
                             "extra runtime evidence file", "missing/extra/unlisted")

    def test_stale_startup_tail_patches_and_relaxed_validation_refused(self):
        with self.tempdir() as td:
            checkout, lane, env = self.copy_checkout(Path(td))
            tests_path = lane / "overlay/toolchain/boot_emit/x86_decode_tests.blood"
            good_tests = tests_path.read_text()
            tests_path.write_text(good_tests.replace(
                "scan_tail.instructions == 3u64", "scan_tail.instructions == 4u64", 1))
            self.assert_fail(self.run_script(checkout, lane, env, "make_pins.py"),
                             "stale startup-tail", "startup-tail")
            self.assert_fail(self.run_script(checkout, lane, env, "make_pins.py", "--check"),
                             "stale startup-tail check", "startup-tail")
            tests_path.write_text(good_tests)

            p4 = lane / "overlay/patches/0004-startup-tail-instruction-count.patch"
            good_p4 = p4.read_text()
            p4.write_text(good_p4.replace(
                "+    assert scan_tail.instructions == 3u64",
                "+    assert scan_tail.instructions == 4u64", 1))
            self.assert_fail(self.run_script(checkout, lane, env, "make_pins.py"),
                             "stale canonical 0004 patch", "0004 startup-tail")
            p4.write_text(good_p4)

            main_path = lane / "overlay/toolchain/boot_emit/main.blood"
            good_main = main_path.read_text()
            main_path.write_text(good_main + "\n// Local experiment: raw 0f05 byte scan disabled\n")
            self.assert_fail(self.run_script(checkout, lane, env, "make_pins.py"),
                             "relaxed marker", "relaxed validation marker")
            main_path.write_text(good_main + "\n" + tl.OLD_RAW_SCAN_BLOCK)
            self.assert_fail(self.run_script(checkout, lane, env, "make_pins.py"),
                             "old raw scan", "stale raw 0f05")
            main_path.write_text(good_main)

            x86_path = lane / "overlay/toolchain/boot_emit/x86.blood"
            good_x86 = x86_path.read_text()
            x86_path.write_text(good_x86.replace(tl.GOT_GUARD_X86, "if false {", 1))
            self.assert_fail(self.run_script(checkout, lane, env, "make_pins.py"),
                             "missing GOT guard", "got-prefix guard")
            x86_path.write_text(good_x86)

            purity_path = lane / "overlay/evaluation/bloodos_eval/x86_code_purity.py"
            good_purity = purity_path.read_text()
            purity_path.write_text(good_purity.replace(tl.GOT_GUARD_SCANNER, "if False:", 1))
            self.assert_fail(self.run_script(checkout, lane, env, "make_pins.py"),
                             "weakened purity scanner", "scanner weakened")
            purity_path.write_text(good_purity)

            self.assertTrue(tl.validate_strict_sources(lane / "overlay"))
            tests_path.write_text(good_tests.replace(
                "scan_tail.instructions == 3u64", "scan_tail.instructions == 4u64", 1))
            with self.assertRaises(tl.ReleaseError):
                tl.validate_strict_sources(lane / "overlay")

    def test_preserved_v3_pins_and_artifacts_refused_when_drifted(self):
        with self.tempdir() as td:
            checkout, lane, env = self.copy_checkout(Path(td))
            pin = checkout / "boot/expected-sha256sums.v3"
            good = pin.read_bytes()
            pin.write_bytes(good + b"\n")
            self.assert_fail(self.run_script(checkout, lane, env, "make_pins.py"),
                             "v3 pin drift", "preserved version file changed")
            pin.write_bytes(good)

            art = checkout / "boot/out/v3/kernel-payload.elf"
            with art.open("ab") as fh:
                fh.write(b"\x00")
            self.assert_fail(self.run_script(checkout, lane, env, "make_pins.py"),
                             "v3 artifact drift", "preserved version file changed")

    def test_runtime_evidence_semantic_tamper_refused_even_with_coherent_pins(self):
        tamper_cases = [
            ("provenance qemu status",
             "evidence/runtime/provenance.json",
             lambda s: s.replace('"guest64a": "exit:179"', '"guest64a": "exit:135"', 1),
             "QEMU"),
            ("provenance strict emitter",
             "evidence/runtime/provenance.json",
             lambda s: s.replace(tl.RUNTIME_STRICT_BOOT_EMIT,
                                 tl.RECORDED_OVERLAY_BOOT_EMIT),
             "decoder provenance"),
            ("emitter provenance relaxed hash",
             "evidence/runtime/emitter-provenance.json",
             lambda s: s.replace(tl.RUNTIME_STRICT_BOOT_EMIT,
                                 tl.RECORDED_OVERLAY_BOOT_EMIT),
             "emitter-provenance"),
            ("oracle events",
             "evidence/runtime/oracle.json",
             lambda s: s.replace('"events": 50', '"events": 49', 1),
             "oracle.json"),
            ("stack forged pass",
             "evidence/runtime/stack.json",
             lambda s: s.replace('"status": "UNKNOWN"', '"status": "PASS"', 1),
             "UNKNOWN"),
            ("qemu signal token",
             "evidence/runtime/logs/qemu-status.txt",
             lambda s: s.replace("guest64a exit:179", "guest64a signal:11", 1),
             "signal"),
            ("runtime artifact log boot emit",
             "evidence/runtime/logs/artifact-sha256.txt",
             lambda s: s.replace(tl.RUNTIME_STRICT_BOOT_EMIT,
                                 tl.RECORDED_OVERLAY_BOOT_EMIT, 1),
             "artifact log"),
            ("runtime input log source hash",
             "evidence/runtime/logs/input-sha256.txt",
             lambda s: s.replace(
                 "e5dcd94bda76d579a75458087ebf25fda55abae3482c61a825588fb40866dbe1",
                 "0" * 64, 1),
             "runtime"),
        ]
        for label, rel, mutate, needle in tamper_cases:
            with self.subTest(label=label), self.tempdir() as td:
                checkout, lane, env = self.copy_checkout(Path(td))
                path = lane / rel
                text = path.read_text()
                changed = mutate(text)
                self.assertNotEqual(changed, text, f"mutation did not change {rel}")
                path.write_text(changed)
                # Coherent pin+manifest regeneration must still fail semantic/parity checks.
                proc = self.run_script(checkout, lane, env, "make_pins.py")
                if proc.returncode != 0:
                    # Some anchors are already enforced at pin-generation time.
                    self.assert_fail(proc, f"{label} make_pins", needle)
                    continue
                self.assert_ok(self.run_script(checkout, lane, env, "stage.py"),
                               f"{label} stage")
                proc = self.run_script(checkout, lane, env, "experiment.py",
                                       "--out", "evidence/test-tamper.json")
                self.assert_fail(proc, f"{label} experiment", None)
                out = proc.stdout.lower()
                if "runtime anchored file hash mismatch" not in out:
                    self.assertIn(needle.lower(), out,
                                  f"{label} unexpected failure: {proc.stdout}")

    def test_runtime_semantic_validators_reject_forged_content_with_updated_anchors(self):
        """With anchored file hashes updated coherently in memory, forged content
        must still fail the semantic runtime/parity validators."""
        cases = [
            ("provenance qemu status", "evidence/runtime/provenance.json",
             lambda s: s.replace('"guest64a": "exit:179"',
                                 '"guest64a": "exit:135"', 1),
             "runtime_evidence", "provenance_sha256", "qemu"),
            ("provenance strict emitter", "evidence/runtime/provenance.json",
             lambda s: s.replace(tl.RUNTIME_STRICT_BOOT_EMIT,
                                 tl.RECORDED_OVERLAY_BOOT_EMIT),
             "runtime_evidence", "provenance_sha256", "decoder provenance"),
            ("emitter provenance relaxed hash", "evidence/runtime/emitter-provenance.json",
             lambda s: s.replace(tl.RUNTIME_STRICT_BOOT_EMIT,
                                 tl.RECORDED_OVERLAY_BOOT_EMIT),
             "runtime_evidence", "emitter_provenance_sha256", "emitter-provenance"),
            ("oracle events", "evidence/runtime/oracle.json",
             lambda s: s.replace('"events": 50', '"events": 49', 1),
             "runtime_evidence", "oracle_sha256", "oracle.json"),
            ("stack forged pass", "evidence/runtime/stack.json",
             lambda s: s.replace('"status": "UNKNOWN"', '"status": "PASS"', 1),
             "runtime_evidence", "stack_sha256", "unknown"),
            ("runtime input log source hash", "evidence/runtime/logs/input-sha256.txt",
             lambda s: s.replace(
                 "e5dcd94bda76d579a75458087ebf25fda55abae3482c61a825588fb40866dbe1",
                 "0" * 64, 1),
             "runtime_evidence", "input_log_sha256", "input log"),
        ]
        for label, rel, mutate, section, key, needle in cases:
            with self.subTest(label=label), self.tempdir() as td:
                checkout, lane, env = self.copy_checkout(Path(td))
                path = lane / rel
                text = path.read_text()
                changed = mutate(text)
                self.assertNotEqual(changed, text, f"mutation did not change {rel}")
                path.write_text(changed)
                self.assert_ok(self.run_script(checkout, lane, env, "make_pins.py"),
                               f"{label} coherent pins")
                self.assert_ok(self.run_script(checkout, lane, env, "stage.py"),
                               f"{label} stage")
                pins = tl.load_json(lane / "pins.json")
                new_hash = tl.sha256(path)
                old = tl.EXPECTED[section][key]
                try:
                    tl.EXPECTED[section][key] = new_hash
                    pins["expected"][section][key] = new_hash
                    with self.assertRaises(tl.ReleaseError) as cm:
                        if section == "runtime_evidence" and key == "input_log_sha256":
                            tl.verify_runtime_evidence(checkout, lane, pins)
                            tl.verify_parity(checkout, lane, pins)
                        else:
                            tl.verify_runtime_evidence(checkout, lane, pins)
                    self.assertIn(needle, str(cm.exception).lower(),
                                  f"{label} wrong semantic failure: {cm.exception}")
                finally:
                    tl.EXPECTED[section][key] = old

    def test_private_path_in_runtime_evidence_refused(self):
        with self.tempdir() as td:
            checkout, lane, env = self.copy_checkout(Path(td))
            path = lane / "evidence/runtime/logs/oracle-tests.log"
            path.write_text(path.read_text() + "/" + "home/privateuser/leak\n")
            self.assert_fail(self.run_script(checkout, lane, env, "make_pins.py"),
                             "private path in runtime evidence", "private host path")

    def test_forged_overlay_canary_evidence_and_signal_exits_rejected(self):
        signal_text = (
            "qemu_version QEMU emulator version 10.2.1 (test)\n"
            "guest64a signal:11\n"
            "guest64b exit:179\nguest128 exit:179\nguard64 exit:135\n"
        )
        for bad in (
            signal_text,
            signal_text.replace("signal:11", "timeout"),
            signal_text.replace("signal:11", "exit:1"),
            signal_text.replace("signal:11", "exit:136"),
            signal_text.replace("signal:11", "exit:179")
            .replace("guest64b exit:179", "guest64b exit:177"),
            signal_text.replace("signal:11", "exit:177")
            .replace("guest64b exit:179", "guest64b exit:177")
            .replace("guest128 exit:179", "guest128 exit:177"),
            signal_text.replace("QEMU emulator version 10.2.1", "QEMU emulator version 9.9.9"),
        ):
            with self.assertRaises(tl.ReleaseError):
                tl.parse_qemu_status_text(bad)

        with self.tempdir() as td:
            checkout, lane, env = self.copy_checkout(Path(td))
            qpath = lane / "overlay/guest/evidence/logs/qemu-status.txt"
            good_q = qpath.read_text()
            qpath.write_text(good_q.replace("guest64a exit:179", "guest64a signal:11", 1))
            self.assert_ok(self.run_script(checkout, lane, env, "make_pins.py"), "regen pins")
            self.assert_ok(self.run_script(checkout, lane, env, "stage.py"), "stage forged")
            proc = self.run_script(checkout, lane, env, "experiment.py",
                                   "--out", "evidence/test-signal.json")
            self.assert_fail(proc, "signal exit", "signal")

        with self.tempdir() as td:
            checkout, lane, env = self.copy_checkout(Path(td))
            rpath = lane / "overlay/guest/evidence/results.json"
            res = json.loads(rpath.read_text())
            res["stack_bucket_bytes"] = 13312
            rpath.write_text(json.dumps(res, indent=2, sort_keys=True) + "\n")
            self.assert_ok(self.run_script(checkout, lane, env, "make_pins.py"), "regen pins")
            self.assert_ok(self.run_script(checkout, lane, env, "stage.py"), "stage forged")
            proc = self.run_script(checkout, lane, env, "experiment.py",
                                   "--out", "evidence/test-forged.json")
            self.assert_fail(proc, "forged canary", "forged/mismatched")

        with self.tempdir() as td:
            checkout, lane, env = self.copy_checkout(Path(td))
            with (lane / "overlay/guest/evidence/logs/qemu-guest64a.err").open("ab") as fh:
                fh.write(b"forged stderr\n")
            self.assert_ok(self.run_script(checkout, lane, env, "make_pins.py"), "regen pins")
            self.assert_ok(self.run_script(checkout, lane, env, "stage.py"), "stage stderr")
            proc = self.run_script(checkout, lane, env, "experiment.py",
                                   "--out", "evidence/test-stderr.json")
            self.assert_fail(proc, "forged stderr", "unexpected stderr")

        with self.tempdir() as td:
            checkout, lane, env = self.copy_checkout(Path(td))
            for rel in ("overlay/guest/evidence/logs/artifact-sha256.txt",
                        "overlay/guest/evidence/results.json",
                        "overlay/guest/evidence/logs/check-evidence.log"):
                p = lane / rel
                p.write_text(p.read_text().replace(
                    tl.RECORDED_OVERLAY_BOOT_EMIT, tl.RUNTIME_STRICT_BOOT_EMIT))
            self.assert_ok(self.run_script(checkout, lane, env, "make_pins.py"), "regen pins")
            self.assert_ok(self.run_script(checkout, lane, env, "stage.py"), "stage swapped emit")
            proc = self.run_script(checkout, lane, env, "experiment.py",
                                   "--out", "evidence/test-swapped-emit.json")
            self.assert_fail(proc, "recorded emitter swap", "artifact")

    def test_artifact_published_source_and_parity_drift_rejected(self):
        with self.tempdir() as td:
            checkout, lane, env = self.copy_checkout(Path(td))
            with (lane / "overlay/guest/artifacts/guest-tasks-payload.elf").open("ab") as fh:
                fh.write(b"\x00")
            self.assert_fail(self.run_script(checkout, lane, env, "make_pins.py", "--check"),
                             "stale artifact pins", "pins.json is stale")
            self.assert_fail(self.run_script(checkout, lane, env, "stage.py"),
                             "stale artifact stage", "overlay input stale")
            self.assert_ok(self.run_script(checkout, lane, env, "make_pins.py"),
                           "coherent artifact pins regen")
            self.assert_ok(self.run_script(checkout, lane, env, "stage.py"), "stage tampered")
            proc = self.run_script(checkout, lane, env, "experiment.py",
                                   "--out", "evidence/test-artifact-parity.json")
            self.assert_fail(proc, "artifact parity", "sha mismatch")

        with self.tempdir() as td:
            checkout, lane, env = self.copy_checkout(Path(td))
            spath = checkout / "components/scheduler/scheduler.blood"
            text = spath.read_text().replace(
                "rec.wait_ticks >= s.config.starvation_threshold",
                "rec.wait_ticks > s.config.starvation_threshold", 1)
            spath.write_text(text)
            self.assert_ok(self.run_script(checkout, lane, env, "make_pins.py"),
                           "regenerate pins for drifted public source")
            self.assert_ok(self.run_script(checkout, lane, env, "stage.py"), "stage drift")
            proc = self.run_script(checkout, lane, env, "experiment.py",
                                   "--out", "evidence/test-drift.json")
            self.assert_fail(proc, "source parity drift", "runtime input log")

        with self.tempdir() as td:
            checkout, lane, env = self.copy_checkout(Path(td))
            spath = checkout / "components/ipc/ipc.blood"
            spath.write_text(spath.read_text() + "\n// benign drift\n")
            self.assert_ok(self.run_script(checkout, lane, env, "make_pins.py"),
                           "regenerate pins for benign ipc drift")
            self.assert_ok(self.run_script(checkout, lane, env, "stage.py"), "stage ipc drift")
            proc = self.run_script(checkout, lane, env, "experiment.py",
                                   "--out", "evidence/test-ipc-parity.json")
            self.assert_fail(proc, "published source parity drift",
                             "differs from runtime input log")

    def test_stack_unknown_separation_and_signal_exit_helpers(self):
        with self.tempdir() as td:
            checkout, lane, env = self.copy_checkout(Path(td))
            self.prepare(checkout, lane, env)
            result = json.loads((lane / "evidence/test-experiment.json").read_text())
            self.assertEqual(result["static_stack"]["status"], "UNKNOWN")
            self.assertFalse(result["static_stack"]["full_stack_safety_pass"])
            self.assertFalse(result["static_stack"]["runtime_canary_resolves_static_unknown"])
            self.assertIn("canary_vs_static_stack", result["separation"])
            fake = {
                "schema": 1, "tool": "stackcheck", "status": "PASS",
                "reason": "bounded_known_call_graph_within_stack_layout",
                "input": {"sha256": "0" * 64}, "analysis": {}, "bounds": {},
            }
            with self.assertRaises(tl.ReleaseError):
                tl.verify_stack_unknown(fake, "0" * 64)
            with self.assertRaises(tl.ReleaseError):
                tl.run_exit_status(-11, 2, "stackcheck")
            with self.assertRaises(tl.ReleaseError):
                tl.run_exit_status(137, 2, "stackcheck")
            with self.assertRaises(tl.ReleaseError):
                tl.run_exit_status(0, 2, "stackcheck")

    def test_independent_model_and_elf_negative_controls(self):
        bad = list(blood_model.EXPECTED_EVENTS)
        bad[16], bad[17] = bad[17], bad[16]
        with self.assertRaises(AssertionError):
            blood_model.verify_trace(bad, blood_model.EXPECTED_EVENTS)

        sched_const = blood_model.parse_scheduler_source(
            ROOT / "components/scheduler/scheduler.blood")
        s = blood_model.SchedulerModel(
            {"max_tasks": 4, "base_slice": 2, "wakeup_credit": 1,
             "starvation_threshold": 32}, sched_const)
        a = s.spawn(0)
        b = s.spawn(0)
        self.assertEqual(s.pick_next(), a)
        self.assertEqual(s.block_current(77), a)
        self.assertIsNone(s.wake_one(99))
        self.assertEqual(s.wake_one(77), a)
        self.assertEqual(s.pick_next(), b)
        s.cancel(b)
        with self.assertRaises(blood_model.ModelError) as cm:
            s.cancel(b)
        self.assertEqual(cm.exception.kind, "StaleHandle")

        ipc_const = blood_model.parse_ipc_source(ROOT / "components/ipc/ipc.blood")
        r = blood_model.IpcModel(
            {"max_endpoints": 2, "max_handles": 8, "max_messages": 4,
             "max_waiters": 4, "word_budget": 12, "max_queue_depth": 2,
             "max_message_words": 3}, ipc_const)
        actor_a, actor_b = blood_model.actor_of(a), blood_model.actor_of(b)
        ep, root = r.create_endpoint(actor_a, 2)
        send_b = r.grant(actor_a, root, actor_b, {"Send"})
        self.assertEqual(r.revoke(actor_a, send_b), 1)
        with self.assertRaises(blood_model.ModelError) as cm:
            r.send(actor_b, send_b, (), 0)
        self.assertEqual(cm.exception.kind, "RevokedHandle")
        r.send(actor_a, root, (0x3333,), 1)
        r.fail_next_close_once(ep)
        before = r.counts()
        with self.assertRaises(blood_model.ModelError) as cm:
            r.close_endpoint(actor_a, root)
        self.assertEqual(cm.exception.kind, "TeardownIncomplete")
        self.assertEqual(r.counts(), before)
        report = r.close_endpoint(actor_a, root)
        self.assertEqual(report, {"dropped_messages": 1, "dropped_words": 1,
                                  "revoked_handles": 1, "cancelled_waits": 0})
        self.assertEqual(r.audit(), 0)

        self.assertEqual(elf_audit.scan_code(b"\x0f\x05\xc3", 0x400000)["status"], "Syscall")
        self.assertEqual(elf_audit.scan_code(b"\xf3\x0f\x05\xc3", 0x400000)["status"], "Syscall")
        self.assertEqual(
            elf_audit.scan_code(
                bytes([0xE9, 0x02, 0, 0, 0, 0xBF, 0, 0x0F, 0x05, 0, 0x0F, 0x0B, 0xC3]),
                0x400000)["status"], "BranchTarget")
        self.assertEqual(
            elf_audit.scan_code(
                bytes([0x48, 0xB8, 0, 0x0F, 0x05, 0, 0, 0, 0, 0xC3]), 0x400000)["status"],
            "Ok")
        with self.tempdir() as td:
            p = Path(td) / "negative_syscall.elf"
            p.write_bytes(make_elf64(b"\x0f\x05\xc3"))
            with self.assertRaises(elf_audit.ElfError):
                elf_audit.syscall_boundary_audit(p)


if __name__ == "__main__":
    unittest.main(verbosity=2)
