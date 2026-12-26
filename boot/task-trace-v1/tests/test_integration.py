#!/usr/bin/env python3
"""Integration, strict-provenance, isolated-root, and negative-fixture tests for
boot/task-trace-v1.

No compiler, build, QEMU, GDB, heavy scope, external scratch, network, Git write,
delegation, or wait. Scratch stays under checkout
`.bloodos/work/team-trace-integration/` and is removed.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
TOOLS = LANE / "tools"
sys.path.insert(0, str(TOOLS))
sys.path.insert(0, str(LANE))
import make_pins  # noqa: E402
import source_audit  # noqa: E402
import stage as stage_mod  # noqa: E402
import trace_paths  # noqa: E402

ROOT = trace_paths.find_root(LANE)


class IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env_tmp = os.environ.get("TMPDIR")
        scratch = trace_paths.scratch_root(ROOT)
        base = Path(env_tmp) if env_tmp else (scratch / "tmp")
        base.mkdir(parents=True, exist_ok=True)
        cls.tmp_root = base
        cls.created_tmp = env_tmp is None

    @classmethod
    def tearDownClass(cls):
        if cls.created_tmp:
            shutil.rmtree(cls.tmp_root, ignore_errors=True)
        for p in (LANE / "__pycache__", LANE / "tools/__pycache__",
                  LANE / "tests/__pycache__"):
            shutil.rmtree(p, ignore_errors=True)

    def tempdir(self):
        return tempfile.TemporaryDirectory(dir=self.tmp_root, prefix="integration-")

    def copy_isolated_checkout(self, td: Path):
        checkout = td / "checkout"
        isolated_extra = [
            "boot/task-guest-v1/overlay/toolchain/boot_emit/main.blood",
        ]
        for rel in (list(make_pins.PUBLISHED_FIXED)
                    + list(make_pins.PRESERVED_ARCHIVE) + isolated_extra):
            src = ROOT / rel
            dst = checkout / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
        lane_dst = checkout / trace_paths.LANE_REL

        def ignore(dirpath, names):
            rel = Path(dirpath).resolve().relative_to(LANE)
            skip = {"__pycache__", "tmp", "cache"}
            if rel == Path("."):
                skip |= {"stage"}
            if rel == Path("evidence"):
                skip |= {"lightweight.txt"}
            return [name for name in names if name in skip]

        shutil.copytree(LANE, lane_dst, ignore=ignore)
        scratch = checkout / trace_paths.SCRATCH_REL
        scratch.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ)
        env.update({
            "TMPDIR": str(scratch / "tmp"), "TMP": str(scratch / "tmp"),
            "TEMP": str(scratch / "tmp"), "PYTHONDONTWRITEBYTECODE": "1",
        })
        env.pop("BLOOD_CACHE_DIR", None)
        env.pop("BLOOD_PKG_CACHE", None)
        return checkout, lane_dst, env

    def run_py(self, checkout: Path, lane: Path, env: dict, script: str, *args: str,
               cwd: Path | None = None):
        cmd = [sys.executable, "-B", str(lane / script), "--root", str(checkout),
               "--lane", str(lane), *args]
        if script in ("tools/source_audit.py",):
            cmd = [sys.executable, "-B", str(lane / script), "--root", str(checkout),
                   "--pins", str(lane / "pins.json"), *args]
        elif script == "tools/preserve.py":
            cmd = [sys.executable, "-B", str(lane / script), "--root", str(checkout), *args]
        elif script == "tools/compare_oracle.py":
            cmd = [sys.executable, "-B", str(lane / script), "--root", str(checkout),
                   "--pins", str(lane / "pins.json"), *args]
        elif script == "tools/reservation_check.py":
            cmd = [sys.executable, "-B", str(lane / script), *args]
        return subprocess.run(cmd, cwd=str(cwd or self.tmp_root), env=env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def assert_ok(self, proc, label):
        self.assertEqual(proc.returncode, 0, f"{label} failed:\n{proc.stdout}")

    def assert_fail(self, proc, label, needle=None):
        self.assertNotEqual(proc.returncode, 0,
                            f"{label} unexpectedly passed:\n{proc.stdout}")
        if needle:
            self.assertIn(needle.lower(), proc.stdout.lower(),
                          f"{label} wrong failure:\n{proc.stdout}")

    def test_strict_provenance_historical_evidence_and_negative_fixtures(self):
        pins = make_pins.build(ROOT, LANE)
        pins_text = json.dumps(pins, indent=2, sort_keys=True) + "\n"
        self.assertEqual(pins["type"], "task_trace_v1_pins")
        self.assertEqual(pins_text, (LANE / "pins.json").read_text())
        provenance = make_pins.build_provenance(ROOT, LANE, pins, pins_text)
        self.assertEqual(json.dumps(provenance, indent=2, sort_keys=True) + "\n",
                         (LANE / "PROVENANCE.json").read_text())
        self.assertEqual(provenance["type"], "task_trace_v1_provenance")
        self.assertEqual(
            provenance["status"],
            "lightweight-static-plus-reproduced-warm-qemu-gdb-evidence",
        )
        self.assertEqual(
            provenance["runtime"]["state"],
            "reproduced-warm-qemu-gdb-evidence-integrated",
        )
        self.assertFalse(provenance["runtime"]["artifacts_published"])
        self.assertIsNone(provenance["runtime"]["artifact_namespace"])
        self.assertEqual(provenance["runtime"]["independent_review"], "pending")
        self.assertFalse(provenance["runtime"]["qemu_executed_here"])
        self.assertFalse(provenance["runtime"]["gdb_executed_here"])
        self.assertFalse(provenance["runtime"]["compiler_or_emitter_built_here"])
        self.assertEqual(provenance["runtime"]["static_stack_status"], "UNKNOWN")
        self.assertFalse(provenance["runtime"]["runtime_trace_resolves_static_unknown"])
        evidence = provenance["runtime_evidence"]
        self.assertEqual(evidence["directory"], "evidence/runtime")
        self.assertEqual(set(evidence["files"]),
                         {f"evidence/runtime/{rel}" for rel in make_pins.RUNTIME_EVIDENCE})
        for rel, bound in evidence["files"].items():
            path = LANE / rel
            self.assertTrue(path.is_file(), rel)
            self.assertEqual(path.stat().st_size, bound["bytes"], rel)
            self.assertEqual(make_pins.sha_file(path), bound["sha256"], rel)
        reproduced = provenance["expectations"]["reproduced_runtime"]
        self.assertEqual(reproduced["guest_image_sha256"],
                         "6708161225f1007793195e42da7d23ef9735f6303bac2931eda2fd767faa5089")
        self.assertEqual(reproduced["trace_blob_sha256"],
                         "49d4ffc510f3ebd057c87727ea2c805643ca48a9914a3eb8b6a5d65b871c84d5")
        self.assertEqual(reproduced["stack_max_depth_bytes"], 12623)
        self.assertEqual(reproduced["stack_headroom_bytes"], 3737)
        frozen = provenance["source_origin"]["frozen_team_trace_public"]
        self.assertEqual(set(frozen["files"]), set(make_pins.FROZEN_TEAM_TRACE_PUBLIC))
        self.assertEqual(set(frozen["preserved_historical_evidence_files"]),
                         set(make_pins.HISTORICAL_EVIDENCE))
        for rel, want in make_pins.FROZEN_UNCHANGED_SOURCE.items():
            self.assertEqual(make_pins.sha_file(LANE / rel), want)
        self.assertTrue(any("UNKNOWN" in c for c in provenance["non_claims"]))

        # Negative: tampered historical evidence, unchanged frozen source, published base,
        # stale pins/provenance all fail closed in an isolated clean checkout.
        with self.tempdir() as td:
            checkout, lane, env = self.copy_isolated_checkout(Path(td))
            self.assert_ok(self.run_py(checkout, lane, env, "make_pins.py", "--check"),
                           "isolated make_pins check")
            self.assert_ok(self.run_py(checkout, lane, env, "stage.py"), "isolated stage")
            self.assert_ok(self.run_py(checkout, lane, env, "stage.py", "--verify-only"),
                           "isolated stage verify")
            for script, args, label in (
                ("tools/source_audit.py", (), "isolated source audit"),
                ("tools/reservation_check.py", (), "isolated reservation check"),
                ("tools/preserve.py", (), "isolated preserve"),
                ("tools/compare_oracle.py", (), "isolated oracle"),
            ):
                proc = self.run_py(checkout, lane, env, script, *args)
                self.assert_ok(proc, label)

            hist = lane / "evidence/frozen-team-trace-public/lightweight.txt"
            hist_bytes = hist.read_bytes()
            hist.write_bytes(hist_bytes + b"tamper\n")
            self.assert_fail(
                self.run_py(checkout, lane, env, "make_pins.py", "--check"),
                "tampered historical evidence", "frozen historical evidence")
            hist.write_bytes(hist_bytes)

            runtime_readme = lane / "evidence/runtime/README.md"
            runtime_bytes = runtime_readme.read_bytes()
            runtime_readme.write_bytes(runtime_bytes + b"\ntamper\n")
            self.assert_fail(
                self.run_py(checkout, lane, env, "make_pins.py", "--check"),
                "tampered runtime evidence", "runtime evidence stale/substituted")
            runtime_readme.write_bytes(runtime_bytes)

            capture_json = lane / "evidence/runtime/capture/capture.json"
            capture_bytes = capture_json.read_bytes()
            capture_json.write_bytes(capture_bytes.replace(
                b'"image_sha256": "6708161225f1007793195e42da7d23ef9735f6303bac2931eda2fd767faa5089"',
                b'"image_sha256": "' + b"1" * 64 + b'"', 1))
            self.assert_fail(
                self.run_py(checkout, lane, env, "make_pins.py", "--check"),
                "substituted capture artifact evidence", "runtime evidence stale/substituted")
            capture_json.write_bytes(capture_bytes)

            trace = lane / "overlay/guest/source/guest/trace.blood"
            trace_bytes = trace.read_bytes()
            trace.write_bytes(trace_bytes + b"\n// substituted\n")
            self.assert_fail(
                self.run_py(checkout, lane, env, "make_pins.py", "--check"),
                "frozen unchanged source drift", "frozen unchanged overlay source")
            trace.write_bytes(trace_bytes)

            main = lane / "overlay/guest/source/guest/main.blood"
            main_bytes = main.read_bytes()
            main.write_bytes(main_bytes + b"\n// substituted\n")
            self.assert_fail(
                self.run_py(checkout, lane, env, "make_pins.py", "--check"),
                "corrected frozen source drift", "corrected frozen source drifted")
            main.write_bytes(main_bytes)

            base_main = checkout / "boot/task-guest-v1/overlay/guest/source/guest/main.blood"
            base_bytes = base_main.read_bytes()
            base_main.write_bytes(base_bytes + b"\n// substituted\n")
            self.assert_fail(
                self.run_py(checkout, lane, env, "make_pins.py", "--check"),
                "published base substitution", "stale or substituted")
            base_main.write_bytes(base_bytes)

            decoder_manifest = checkout / "toolchain/guest-decoder-v1/manifest.json"
            manifest_bytes = decoder_manifest.read_bytes()
            decoder_manifest.unlink()
            self.assert_fail(
                self.run_py(checkout, lane, env, "make_pins.py", "--check"),
                "missing published decoder input", "missing source")
            decoder_manifest.write_bytes(manifest_bytes)

            pins_file = lane / "pins.json"
            good_pins = pins_file.read_text()
            pins_file.write_text(good_pins.replace("task_trace_v1_pins", "stale_pins", 1))
            self.assert_fail(
                self.run_py(checkout, lane, env, "make_pins.py", "--check"),
                "stale pins", "pins.json is stale")
            pins_file.write_text(good_pins)

            prov_file = lane / "PROVENANCE.json"
            good_prov = prov_file.read_text()
            prov_file.write_text(good_prov.replace(
                '"compiler_or_emitter_built_here": false',
                '"compiler_or_emitter_built_here": true', 1))
            self.assert_fail(
                self.run_py(checkout, lane, env, "make_pins.py", "--check"),
                "stale provenance", "PROVENANCE.json is stale")
            prov_file.write_text(good_prov)

            # Stage destinations outside lane/allowed scratch and symlinks are refused.
            outside = checkout / "outside-stage"
            outside.mkdir()
            with self.assertRaises(AssertionError):
                stage_mod.build(checkout, lane, outside)
            self.assertFalse((outside / "stage.json").exists())
            (checkout / ".bloodos" / "work").mkdir(parents=True, exist_ok=True)
            wrong_scratch = checkout / ".bloodos" / "work" / ("other-" + "lane")
            with self.assertRaises(AssertionError):
                stage_mod.build(checkout, lane, wrong_scratch / "stage")
            self.assertFalse(wrong_scratch.exists())

        # Path containment helper refusals (no writes).
        for bad in (
            ROOT / "boot/outside-task-trace",
            ROOT / ".bloodos/private/task-trace",
            ROOT / "task-trace-external",
        ):
            with self.assertRaises(ValueError):
                trace_paths.ensure_owned_output(bad, ROOT, LANE)

        # Actual fixed handoff range ordering must stay bitmap -> scratch -> trace -> guard.
        emitter = (LANE / "overlay/toolchain/boot_emit/main.blood").read_text()
        scratch_line = ("    ranges.push(Segment { file_off: 0u64, vaddr: "
                        "GUEST_SCRATCH_VADDR, size: GUEST_SCRATCH_BYTES, flags: 0u32 });\n")
        bitmap_line = ("    ranges.push(Segment { file_off: 0u64, vaddr: BITMAP_VADDR, "
                       "size: BITMAP_BYTES, flags: 0u32 });\n")
        abi = json.loads((LANE / "overlay/trace_abi.json").read_text())
        reordered = emitter.replace(bitmap_line + scratch_line, scratch_line + bitmap_line)
        self.assertNotEqual(reordered, emitter)
        with self.assertRaises(source_audit.AuditError):
            source_audit.audit_emitter_reservation(reordered, abi)

    def test_runner_warm_only_preflight_order_and_docs_handoff(self):
        runner = (LANE / "runner/gated_run.sh").read_text()
        self.assertNotIn("provision_patched_toolchain.sh", runner)
        self.assertIn('WORK_REL=".bloodos/work/team-trace-integration"', runner)
        self.assertIn("BASE_REL=\"boot/task-trace-v1\"", runner)
        self.assertIn('SCR="$WORK/run-$LABEL"', runner)
        self.assertIn('EVID="$WORK/evidence/$LABEL"', runner)
        self.assertLess(runner.index("make_pins.py"), runner.index('rm -rf "$SCR" "$EVID"'))
        self.assertLess(runner.index("warm_preflight.py"),
                        runner.index('rm -rf "$SCR" "$EVID"'))
        self.assertIn("capture_trace.py\" capture", runner)
        status = (LANE / "STATUS.md").read_text()
        self.assertIn("**UNKNOWN**", status)
        self.assertIn("reproduced warm", status.lower())
        self.assertIn("not executed in this integration pass", status.lower())
        self.assertTrue((LANE / "PROVENANCE.json").is_file())
        self.assertFalse((LANE / "PROVENANCE.json").is_symlink())
        readme = (LANE / "README.md").read_text()
        self.assertIn("boot/task-trace-v1", readme)
        self.assertIn("opt-in", readme)


if __name__ == "__main__":
    unittest.main()
