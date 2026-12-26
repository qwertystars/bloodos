#!/usr/bin/env python3
"""Portable regression tests for independent trace audit and archive findings.

Covers the previously accepted source/ABI/path/capture mutations plus archive
completeness, capture baseline preservation/exit/comparison, and stage metadata/
manifest tampering: comment and string-blind provenance, ordering/bounds
spoofing, incomplete reservation/ABI pins, symlinked scratch roots,
stale/invalid capture inputs, non-loopback port detection, and GDB dump path
quoting.

Lightweight/static only; no compiler, build, QEMU, GDB, heavy scope, external
scratch, network, Git write, delegation, or real wait. Scratch stays under
checkout `.bloodos/work/team-trace-integration/` and is removed.
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
TOOLS = LANE / "tools"
sys.path.insert(0, str(TOOLS))
sys.path.insert(0, str(LANE))
import trace_paths  # noqa: E402

ROOT = trace_paths.find_root(LANE)
import capture_trace  # noqa: E402
import compare_oracle  # noqa: E402
import preserve  # noqa: E402
import source_audit  # noqa: E402
import stage as stage_mod  # noqa: E402
import trace_lib  # noqa: E402
import verify_reproduced_evidence as reproduced  # noqa: E402


class TraceRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env_tmp = os.environ.get("TMPDIR")
        base = Path(env_tmp) if env_tmp else (trace_paths.scratch_root(ROOT) / "tmp")
        base.mkdir(parents=True, exist_ok=True)
        cls.tmp_root = base
        cls.created_tmp = env_tmp is None
        cls.pins = json.loads((LANE / "pins.json").read_text())
        cls.abi = trace_lib.load_abi()
        cls.oracle = trace_lib.load_release_oracle(ROOT, cls.pins)
        cls.codec = trace_lib.TraceCodec(cls.abi)
        cls.blob = cls.codec.encode_trace(cls.oracle["events"])
        cls.gdb_log = (
            "CAPTURE_RIP=0x100320\n"
            "CAPTURE_RAX=0x59\n"
            "CAPTURE_RDX=0x501\n"
            "CAPTURE_RSP=0x2004ff0\n"
        )

    @classmethod
    def tearDownClass(cls):
        if cls.created_tmp:
            shutil.rmtree(cls.tmp_root, ignore_errors=True)
        for p in (LANE / "__pycache__", LANE / "tools/__pycache__",
                  LANE / "tests/__pycache__"):
            shutil.rmtree(p, ignore_errors=True)

    def setUp(self):
        self._td = tempfile.TemporaryDirectory(dir=self.tmp_root, prefix="regression-")
        self.td = Path(self._td.name)

    def tearDown(self):
        self._td.cleanup()

    # ---------- helpers ----------
    def _source_mutation(self, rel: str, transform):
        original = (LANE / rel).read_text()
        mutated = transform(original)
        self.assertNotEqual(mutated, original, f"mutation did not change {rel}")
        orig_verify = source_audit._verify_pinned

        def fake_verify(root, pins, target_rel, label):
            if target_rel == f"{trace_paths.LANE_REL}/{rel}":
                return mutated.encode("utf-8")
            return orig_verify(root, pins, target_rel, label)

        source_audit._verify_pinned = fake_verify
        try:
            with self.assertRaises((AssertionError, ValueError, KeyError)):
                source_audit.audit_integrated_sources(
                    ROOT, self.pins, self.abi, self.oracle["events"])
        finally:
            source_audit._verify_pinned = orig_verify

    def _abi_mutation(self, transform):
        abi = copy.deepcopy(self.abi)
        transform(abi)
        with self.assertRaises((AssertionError, ValueError, KeyError)):
            trace_lib._validate_abi_invariants(abi)
            preserve.validate_abi_reservations(abi)

    def _runtime_probe_error(self, fn):
        with self.assertRaises((AssertionError, ValueError, KeyError)) as cm:
            fn()
        return cm.exception

    # ---------- 12 source provenance/order/comment fixtures ----------
    def test_comment_out_spawn_event_refused(self):
        def mutate(text):
            return text.replace(
                "    guest.trace.spawn(a.slot, a.generation)",
                "    // guest.trace.spawn(a.slot, a.generation)", 1)
        self._source_mutation("overlay/guest/source/guest/main.blood", mutate)

    def test_comment_out_init_refused(self):
        def mutate(text):
            return text.replace(
                "    need(guest.trace.init(), 64u8)?",
                "    // need(guest.trace.init(), 64u8)?", 1)
        self._source_mutation("overlay/guest/source/guest/main.blood", mutate)

    def test_comment_out_finish_refused(self):
        def mutate(text):
            return text.replace(
                "    need(guest.trace.finish(), 64u8)?",
                "    // need(guest.trace.finish(), 64u8)?", 1)
        self._source_mutation("overlay/guest/source/guest/main.blood", mutate)

    def test_finish_before_phases_refused(self):
        def mutate(text):
            old = (
                "    let st = phase_setup(mut cells)?\n"
                "    phase_comm(mut cells, st)?\n"
                "    phase_close(mut cells, st)?\n"
                "    need(guest.trace.finish(), 64u8)?")
            new = (
                "    need(guest.trace.finish(), 64u8)?\n"
                "    let st = phase_setup(mut cells)?\n"
                "    phase_comm(mut cells, st)?\n"
                "    phase_close(mut cells, st)?")
            return text.replace(old, new, 1)
        self._source_mutation("overlay/guest/source/guest/main.blood", mutate)

    def test_comment_spoofed_wait_key_refused(self):
        def mutate(text):
            old = "    let wait_key_c = blocked_wait_key(cells[0].sched, c, 32u8)?"
            new = ("    // let wait_key_c = blocked_wait_key(\n"
                   "    let wait_key_c = 77u64")
            return text.replace(old, new, 1)
        self._source_mutation("overlay/guest/source/guest/main.blood", mutate)

    def test_shadowed_wait_key_refused(self):
        def mutate(text):
            old = "    let wait_key_c = blocked_wait_key(cells[0].sched, c, 32u8)?"
            new = old + "\n    let wait_key_c = 77u64"
            return text.replace(old, new, 1)
        self._source_mutation("overlay/guest/source/guest/main.blood", mutate)

    def test_notguest_prefix_refused(self):
        def mutate(text):
            return text.replace(
                "    guest.trace.spawn(a.slot, a.generation)",
                "    notguest.trace.spawn(a.slot, a.generation)", 1)
        self._source_mutation("overlay/guest/source/guest/main.blood", mutate)

    def test_weakened_partial_overlap_branch_refused(self):
        def mutate(text):
            old = (
                "        } else if start < SCRATCH_END && SCRATCH_VADDR < end {\n"
                "            return false\n"
                "        }")
            new = (
                "        } else if start < SCRATCH_END && SCRATCH_VADDR < end {\n"
                "        }")
            return text.replace(old, new, 1)
        self._source_mutation("overlay/guest/source/guest/main.blood", mutate)

    def test_trace_write_bound_refused(self):
        def mutate(text):
            return text.replace(
                "    if count >= MAX_RECORDS {",
                "    if count > MAX_RECORDS {", 1)
        self._source_mutation("overlay/guest/source/guest/trace.blood", mutate)

    def test_emitter_comment_order_spoof_refused(self):
        def mutate(text):
            bitmap = ("    ranges.push(Segment { file_off: 0u64, vaddr: BITMAP_VADDR, "
                      "size: BITMAP_BYTES, flags: 0u32 });\n")
            scratch = ("    ranges.push(Segment { file_off: 0u64, vaddr: GUEST_SCRATCH_VADDR, "
                       "size: GUEST_SCRATCH_BYTES, flags: 0u32 });\n")
            new = scratch + bitmap
            text = text.replace(bitmap + scratch, new, 1)
            anchor = "    let ranges: Vec<Segment> = Vec.new();"
            return text.replace(anchor, "    // vaddr: BITMAP_VADDR\n" + anchor, 1)
        self._source_mutation("overlay/toolchain/boot_emit/main.blood", mutate)

    def test_emitter_extra_overlap_range_refused(self):
        def mutate(text):
            anchor = ("    ranges.push(Segment { file_off: 0u64, vaddr: EXC_GUARD_VADDR, "
                      "size: (EXC_STACK_PAGES + 1u64) * PAGE_SIZE, flags: 0u32 });")
            extra = ("    ranges.push(Segment { file_off: 0u64, vaddr: GUEST_TRACE_VADDR, "
                     "size: GUEST_TRACE_BYTES, flags: 0u32 });\n")
            return text.replace(anchor, extra + anchor, 1)
        self._source_mutation("overlay/toolchain/boot_emit/main.blood", mutate)

    def test_stack_layout_missing_trace_range_refused(self):
        def mutate(text):
            layout = json.loads(text)
            layout["reserved_ranges"] = [
                x for x in layout["reserved_ranges"]
                if x != ["0x0200c000", "0x0200e000"]]
            return json.dumps(layout, indent=2, sort_keys=True) + "\n"
        self._source_mutation("overlay/stack/v3-guest.json", mutate)

    # ---------- 6 ABI reservation/status pin fixtures ----------
    def test_abi_missing_normal_stack_range_refused(self):
        def mutate(abi):
            abi["reserved_memory"]["disjoint_ranges"] = [
                x for x in abi["reserved_memory"]["disjoint_ranges"]
                if x[2] != "normal 4-page stack"]
        self._abi_mutation(mutate)

    def test_abi_renamed_guard_label_refused(self):
        def mutate(abi):
            abi["reserved_memory"]["disjoint_ranges"][0][2] = "renamed guard label"
        self._abi_mutation(mutate)

    def test_abi_changed_breakpoint_refused(self):
        def mutate(abi):
            abi["capture"]["breakpoint_vaddr"] = "0x100000"
        self._abi_mutation(mutate)

    def test_abi_weakened_qemu_prefix_refused(self):
        def mutate(abi):
            abi["capture"]["qemu_version_prefix"] = "QEMU emulator version"
        self._abi_mutation(mutate)

    def test_abi_changed_guard_pin_refused(self):
        def mutate(abi):
            abi["exit_decode"]["guard_encoded_value"] = 0
            abi["exit_decode"]["guard_raw_qemu_exit"] = 1
        self._abi_mutation(mutate)

    def test_abi_changed_failure_status_refused(self):
        def mutate(abi):
            abi["failure_status"]["trace_init_or_finish_failure_guest_status"] = 63
            abi["failure_status"]["trace_failure_raw_qemu_exit"] = 127
        self._abi_mutation(mutate)

    # ---------- 2 path-containment fixtures ----------
    def test_symlinked_scratch_dir_refused(self):
        root = self.td / "symlink-scratch-root"
        (root / ".bloodos/work").mkdir(parents=True)
        (root / "redirect").mkdir()
        (root / ".bloodos/work/team-trace-integration").symlink_to(root / "redirect")
        with self.assertRaises(ValueError) as cm:
            trace_paths.validate_scratch_root(root)
        self.assertIn("symlink", str(cm.exception).lower())

    def test_symlinked_work_dir_refused(self):
        root = self.td / "symlink-work-root"
        (root / ".bloodos").mkdir(parents=True)
        (root / "worktarget/team-trace-integration").mkdir(parents=True)
        (root / ".bloodos/work").symlink_to(root / "worktarget")
        with self.assertRaises(ValueError) as cm:
            trace_paths.validate_scratch_root(root)
        self.assertIn("symlink", str(cm.exception).lower())

    # ---------- 8 capture/stale-image/GDB fixtures ----------
    def test_qemu_10_2_10_status_refused(self):
        path = self.td / "qemu-status-10.2.10.txt"
        path.write_text(
            "qemu_version QEMU emulator version 10.2.10 test\n"
            "guest64a exit:179\nguest64b exit:179\nguest128 exit:179\n"
            "guard64 exit:135\n")
        self._runtime_probe_error(lambda: preserve.parse_qemu_status_file(path))

    def test_preserved_stale_image_refused(self):
        exc = self._runtime_probe_error(
            lambda: capture_trace.validate_capture_image(
                ROOT / "boot/out/v3/boot-image.elf"))
        self.assertIn("artifact substitution refused", str(exc))

    def test_compare_frozen_archived_image_refused(self):
        sha = hashlib.sha256(
            (ROOT / "boot/out/v3/boot-image.elf").read_bytes()).hexdigest()
        exc = self._runtime_probe_error(lambda: compare_oracle.run_comparison(
            ROOT, self.pins, self.blob, self.gdb_log, "exit:179",
            scope="synthetic stale archived-image fixture",
            qemu_executed=False, gdb_executed=False,
            instrumentation_built=False,
            artifact={"image_sha256": sha, "basename": "boot-image.elf"}))
        self.assertIn("artifact substitution refused", str(exc))

    def test_capture_qemu_10_2_10_refused(self):
        image = self.td / "fixture-image.elf"
        image.write_bytes(b"fresh fixture image\n")
        out = self.td / "version-out"
        fake_ver = subprocess.CompletedProcess(
            ["qemu"], 0, stdout="QEMU emulator version 10.2.10 test\n", stderr="")
        with mock.patch.object(capture_trace.subprocess, "run",
                               return_value=fake_ver), \
                mock.patch.object(capture_trace.shutil, "which",
                                  return_value="/bin/gdb"), \
                mock.patch.object(capture_trace.subprocess, "Popen",
                                  side_effect=AssertionError("Popen must not run")):
            exc = self._runtime_probe_error(lambda: capture_trace.run_capture(
                ROOT, LANE / "pins.json", image, out, gdb="/bin/gdb"))
        self.assertIn("QEMU not pinned 10.2.1", str(exc))

    def test_capture_cli_requires_fresh_image_binding(self):
        image = self.td / "cli-image.elf"
        image.write_bytes(b"fresh cli fixture image\n")
        out = self.td / "cli-out"
        stderr = io.StringIO()
        with mock.patch.object(capture_trace.subprocess, "Popen",
                               side_effect=AssertionError("Popen must not run")), \
                redirect_stderr(stderr):
            rc = capture_trace.main([
                "capture", "--root", str(ROOT), "--pins", str(LANE / "pins.json"),
                "--image", str(image), "--out-dir", str(out), "--gdb", "/bin/gdb",
            ])
        self.assertEqual(rc, 1)
        self.assertIn("--expect-image-sha256 is required", stderr.getvalue())

    def test_nonloopback_listener_not_mistaken_for_gdbstub(self):
        def fake_read(self, *a, **kw):
            if str(self) == "/proc/net/tcp":
                return (
                    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt\n"
                    "   0: 0A000001:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000\n")
            raise OSError("no tcp6 fixture")

        def fake_read_loop(self, *a, **kw):
            if str(self) == "/proc/net/tcp":
                return (
                    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt\n"
                    "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000\n")
            raise OSError("no tcp6 fixture")

        with mock.patch.object(Path, "read_text", fake_read):
            self.assertFalse(capture_trace._port_is_listening(8080))
        with mock.patch.object(Path, "read_text", fake_read_loop):
            self.assertTrue(capture_trace._port_is_listening(8080))

    def test_gdb_dump_path_with_space_quoted(self):
        script = trace_lib.build_gdb_script(
            45561, Path("/lane with space/trace.bin"))
        line = next(x for x in script.splitlines()
                    if x.startswith("dump binary memory "))
        self.assertEqual(
            line,
            'dump binary memory "/lane with space/trace.bin" 0x200c000 0x200e000')

    # ---------- archived reproduced evidence: observation/identity/exit ----------
    def _evidence_copy(self, label: str) -> Path:
        dst = self.td / f"evidence-{label}"
        shutil.copytree(LANE / "evidence/runtime", dst)
        return dst

    @staticmethod
    def _rewrite_json(path: Path, transform) -> None:
        data = json.loads(path.read_text())
        transform(data)
        path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")

    def test_reproduced_evidence_observation_identity_exit_and_oracle_substitution(self):
        abi_path = LANE / "overlay/trace_abi.json"
        good = reproduced.verify_evidence_dir(self._evidence_copy("good"), abi_path)
        self.assertEqual(good["status"], "PASS")
        self.assertEqual(good["observation"]["events"], 50)
        self.assertEqual(good["observation"]["trace_blob_sha256"],
                         "49d4ffc510f3ebd057c87727ea2c805643ca48a9914a3eb8b6a5d65b871c84d5")
        self.assertEqual(good["exit"]["raw_qemu_exit"], 179)
        self.assertEqual(good["exit"]["guest_status"], 89)
        self.assertEqual(good["stack"]["status"], "UNKNOWN")

        # Substituted oracle assertion/trace hash in otherwise intact evidence.
        oracle_dir = self._evidence_copy("oracle-sub")
        self._rewrite_json(
            oracle_dir / "capture/capture.json",
            lambda c: c["oracle"].__setitem__("expected_sha256", "0" * 64))
        with self.assertRaises(reproduced.EvidenceError) as cm:
            reproduced.verify_evidence_dir(oracle_dir, abi_path)
        self.assertIn("oracle", str(cm.exception).lower())

        # A checksum-valid substituted trace blob plus self-consistent rewritten
        # capture/independent hashes still cannot override the fixed source-derived
        # observation identity.
        trace_dir = self._evidence_copy("trace-sub")
        blob = bytearray((trace_dir / "capture/trace.bin").read_bytes())
        words = list(struct.unpack("<1024Q", blob))
        at = 8 + 2 * 16
        words[at + 4] = 9
        words[at + 15] = reproduced.fnv_words(words[at:at + 15])
        new_blob = struct.pack("<1024Q", *words)
        new_events, _ = reproduced.decode_events(self.abi, new_blob)
        self.assertNotEqual(new_events, reproduced.EXPECTED_EVENTS)
        new_sha = hashlib.sha256(new_blob).hexdigest()
        new_canonical = hashlib.sha256(json.dumps(
            new_events, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        (trace_dir / "capture/trace.bin").write_bytes(new_blob)

        def rewrite_capture(c):
            c["trace"]["sha256"] = new_sha
            c["trace"]["events_sha256"] = new_canonical
            c["oracle"]["expected_sha256"] = new_canonical
            c["oracle"]["trace_sha256"] = new_canonical

        self._rewrite_json(trace_dir / "capture/capture.json", rewrite_capture)
        self._rewrite_json(
            trace_dir / "independent-verify.json",
            lambda d: d.update({"blob_sha256": new_sha,
                                "events_canonical_sha256": new_canonical}))
        with self.assertRaises(reproduced.EvidenceError) as cm:
            reproduced.verify_evidence_dir(trace_dir, abi_path)
        self.assertIn("trace blob identity mismatch", str(cm.exception))

    def test_reproduced_evidence_mismatched_artifacts_rejected(self):
        abi_path = LANE / "overlay/trace_abi.json"

        def rejected(label: str, mutate, needle: str):
            evidence = self._evidence_copy(label)
            mutate(evidence)
            with self.assertRaises(reproduced.EvidenceError) as cm:
                reproduced.verify_evidence_dir(evidence, abi_path)
            self.assertIn(needle, str(cm.exception))

        rejected(
            "bad-capture-image",
            lambda e: self._rewrite_json(
                e / "capture/capture.json",
                lambda c: c["artifact"].__setitem__("image_sha256", "1" * 64)),
            "capture artifact/pins identity mismatch")
        rejected(
            "bad-frozen-image",
            lambda e: self._rewrite_json(
                e / "capture/capture.json",
                lambda c: c["artifact"].__setitem__(
                    "image_sha256",
                    "027fa9b6d2ef215fa3dd3a872d3dc0a74c858b9b1c7484645b35960d2baab9e8")),
            "capture artifact/pins identity mismatch")
        rejected(
            "bad-fresh-image",
            lambda e: self._rewrite_json(
                e / "logs/fresh-preserve.log",
                lambda d: d["guest_image"].__setitem__("image_sha256", "2" * 64)),
            "fresh preserve artifact/stack mismatch")
        rejected(
            "bad-trace-hash",
            lambda e: self._rewrite_json(
                e / "capture/capture.json",
                lambda c: c["trace"].__setitem__("sha256", "3" * 64)),
            "capture trace observation mismatch")
        rejected(
            "bad-gdb",
            lambda e: self._rewrite_json(
                e / "capture/capture.json",
                lambda c: c["gdb"].__setitem__("rax", 90)),
            "capture GDB identity mismatch")
        rejected(
            "bad-qemu",
            lambda e: (e / "logs/qemu-status.txt").write_text(
                (e / "logs/qemu-status.txt").read_text().replace(
                    "guard64 exit:135", "guard64 exit:137")),
            "QEMU exit fixture statuses mismatch")
        rejected(
            "bad-stack",
            lambda e: self._rewrite_json(
                e / "stack.json",
                lambda s: s["analysis"].__setitem__("max_stack_depth_bytes", 12624)),
            "static stack JSON UNKNOWN/bounds mismatch")
        rejected(
            "bad-artifact-hash",
            lambda e: (e / "logs/artifact-sha256.txt").write_text(
                (e / "logs/artifact-sha256.txt").read_text().replace(
                    "6708161225f1007793195e42da7d23ef9735f6303bac2931eda2fd767faa5089",
                    "4" * 64)),
            "fresh artifact hash manifest mismatch")

    def test_reproduced_evidence_capture_preservation_and_comparison_rejected(self):
        abi_path = LANE / "overlay/trace_abi.json"
        cases = [
            ("capture-baseline-guest-payload",
             lambda e: self._rewrite_json(
                 e / "capture/capture.json",
                 lambda c: c["preservation"]["guest_image"].__setitem__(
                     "payload_sha256", "0" * 64)),
             "capture baseline preservation image mismatch"),
            ("capture-baseline-guard-payload",
             lambda e: self._rewrite_json(
                 e / "capture/capture.json",
                 lambda c: c["preservation"]["guard_image"].__setitem__(
                     "payload_sha256", "0" * 64)),
             "capture baseline preservation image mismatch"),
            ("capture-baseline-frozen-status",
             lambda e: self._rewrite_json(
                 e / "capture/capture.json",
                 lambda c: c["preservation"]["frozen_qemu_evidence"]["statuses"].__setitem__(
                     "guest64a", "exit:1")),
             "capture baseline frozen QEMU evidence mismatch"),
            ("capture-baseline-reservation-bytes",
             lambda e: self._rewrite_json(
                 e / "capture/capture.json",
                 lambda c: c["preservation"]["trace_reservation"].__setitem__(
                     "trace_handoff_bytes", 1)),
             "capture baseline trace reservation mismatch"),
            ("capture-baseline-stack-headroom",
             lambda e: self._rewrite_json(
                 e / "capture/capture.json",
                 lambda c: c["preservation"]["static_stack"].__setitem__(
                     "headroom_bytes", 0)),
             "capture baseline static stack UNKNOWN/bounds mismatch"),
            ("capture-exit-formula",
             lambda e: self._rewrite_json(
                 e / "capture/capture.json",
                 lambda c: c["exit_decode"].__setitem__(
                     "encoding_formula", "wrong")),
             "capture exit decode mismatch"),
            ("capture-comparison-count",
             lambda e: self._rewrite_json(
                 e / "capture/capture.json",
                 lambda c: c["trace"]["comparison"].__setitem__(
                     "observed_events", 49)),
             "capture trace observation mismatch"),
        ]
        for label, mutate, needle in cases:
            with self.subTest(case=label):
                evidence = self._evidence_copy(label)
                mutate(evidence)
                with self.assertRaises(reproduced.EvidenceError) as cm:
                    reproduced.verify_evidence_dir(evidence, abi_path)
                self.assertIn(needle, str(cm.exception))

    def test_reproduced_evidence_archive_completeness_and_readme_rejected(self):
        abi_path = LANE / "overlay/trace_abi.json"

        def rejected(label: str, mutate, needle: str):
            evidence = self._evidence_copy(label)
            mutate(evidence)
            with self.assertRaises(reproduced.EvidenceError) as cm:
                reproduced.verify_evidence_dir(evidence, abi_path)
            self.assertIn(needle, str(cm.exception))

        rejected(
            "missing-archive-readme",
            lambda e: (e / "README.md").unlink(),
            "archive completeness mismatch: missing=['README.md']")
        rejected(
            "extra-archive-file",
            lambda e: (e / "extra.txt").write_text("x\n"),
            "archive completeness mismatch: missing=[] extra=['extra.txt']")
        rejected(
            "symlinked-archive-entry",
            lambda e: ((e / "run-console.txt").unlink(),
                       (e / "run-console.txt").symlink_to(e / "README.md")),
            "symlinked archive entry refused")
        rejected(
            "readme-unknown-nonclaim-missing",
            lambda e: (e / "README.md").write_text("runtime evidence only\n"),
            "runtime evidence README UNKNOWN non-claim missing")

    def test_stage_metadata_and_manifest_tampering_rejected(self):
        stage_dir = self.td / "stage-gated"
        info = stage_mod.build(ROOT, LANE, stage_dir)
        self.assertEqual(info["entries"], 19)
        self.assertEqual(stage_mod.verify_stage(ROOT, LANE, stage_dir)["entries"], 19)
        stage_json = stage_dir / "stage.json"
        manifest = stage_dir / "MANIFEST.sha256"
        orig_stage = stage_json.read_text()
        orig_manifest = manifest.read_text()
        mutations = [
            ("stage-metadata-scope", lambda d: d.__setitem__("scope", "released")),
            ("stage-metadata-copy-map",
             lambda d: d["copy_map"].__setitem__("guest/main.blood", ["root", "x"])),
            ("stage-metadata-source-provenance",
             lambda d: d["source_provenance"]["guest/main.blood"].__setitem__(
                 "origin", "root")),
            ("stage-metadata-staged-hash",
             lambda d: d["staged_files"].__setitem__("guest/main.blood", "0" * 64)),
        ]
        for label, transform in mutations:
            with self.subTest(case=label):
                data = json.loads(orig_stage)
                transform(data)
                stage_json.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
                try:
                    with self.assertRaises(AssertionError) as cm:
                        stage_mod.verify_stage(ROOT, LANE, stage_dir)
                    self.assertIn("stage.json stale or tampered metadata mismatch",
                                  str(cm.exception))
                finally:
                    stage_json.write_text(orig_stage)
        manifest.write_text(orig_manifest + "\n")
        try:
            with self.assertRaises(AssertionError) as cm:
                stage_mod.verify_stage(ROOT, LANE, stage_dir)
            self.assertIn("stage manifest content/order mismatch", str(cm.exception))
        finally:
            manifest.write_text(orig_manifest)


if __name__ == "__main__":
    raise SystemExit(unittest.main())
