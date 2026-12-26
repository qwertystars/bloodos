#!/usr/bin/env python3
"""Lightweight contract tests for verification/ipc/waitset."""
from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
LANE = Path(__file__).resolve().parents[1]
ROOT = LANE.parents[2]
SCRIPTS = LANE / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
import candidate_lib as cl  # noqa: E402
import check_gated as cg  # noqa: E402
import fix_models as fm  # noqa: E402
import historical_failures as hf  # noqa: E402
BINARY_SHA256 = "b58162740c32efd4d8aba4c86b354129368467ceb0167551177c408a4e3ce030"
HOME_PATH_RE = re.compile(r"/(?:home|Users)/[A-Za-z0-9._-]+")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")


class WaitsetReadyTests(unittest.TestCase):
    def test_reviewed_source_identity_preserved(self):
        self.assertEqual(cl.audit_lane(LANE), [])
        self.assertEqual(cl.sha_path(LANE / "waitset.blood"),
                         cl.REVIEWED_LANE_SOURCES["waitset.blood"])
        self.assertEqual(cl.sha_path(LANE / "waitset_tests.blood"),
                         cl.REVIEWED_LANE_SOURCES["waitset_tests.blood"])
        for name, digest in cl.PUBLISHED_INPUTS.items():
            self.assertEqual(cl.sha_path(ROOT / name), digest, name)

    def test_stage_exact_dependencies_and_manifest(self):
        audit = cl.audit_stage(ROOT, LANE)
        self.assertEqual(audit["errors"], [])
        info = json.loads((LANE / "stage" / "stage.json").read_text(encoding="utf-8"))
        self.assertEqual(info["read_only_sources"], cl.STAGE_DEPENDENCIES)
        self.assertEqual(sorted(info["files"]), sorted(
            list(cl.REVIEWED_LANE_SOURCES) + list(cl.STAGE_DEPENDENCIES)))
        entries = sorted(p.name for p in (LANE / "stage").iterdir())
        self.assertEqual(entries, sorted(list(cl.STAGE_DEPENDENCIES)
                                         + list(cl.REVIEWED_LANE_SOURCES)
                                         + ["MANIFEST.sha256", "stage.json"]))
        for name in ("scheduler_guest.blood", "ipc_guest.blood",
                     "scheduler.blood", "ipc.blood"):
            exists = (LANE / "stage" / name).exists()
            if name.endswith("_guest.blood"):
                self.assertFalse(exists, name)
            else:
                self.assertTrue(exists, name)

    def test_source_exact_namespaces_no_forbidden_dependencies(self):
        source = (LANE / "waitset.blood").read_text(encoding="utf-8")
        cleaned = cl.strip_comments(source)
        self.assertEqual(cl.scan_namespaces(source), ["waitset"])
        for pattern, label in cl.FORBIDDEN_SOURCE_PATTERNS:
            self.assertIsNone(__import__("re").search(pattern, cleaned), label)
        for pattern, label in cl.FORBIDDEN_NAMESPACE_PATTERNS:
            self.assertIsNone(__import__("re").search(pattern, cleaned), label)
        self.assertNotIn("init_guest", cleaned)
        self.assertNotIn("next_order", cleaned)
        pkg = (LANE / "package.blood").read_text(encoding="utf-8")
        self.assertIn("caps: []", pkg)
        self.assertIn('entry: "waitset.demo.main"', pkg)
        self.assertIn("Ffi { symbols: [] }", pkg)

    def test_exact_test_discovery_thirteen_names(self):
        found = cl.scan_test_declarations((LANE / "waitset_tests.blood").read_text(encoding="utf-8"))
        self.assertEqual(found, cl.EXPECTED_TEST_NAMES)
        self.assertEqual(len(found), 13)
        self.assertEqual(len(set(found)), 13)
        for name in ("waitset.blood", "demo.blood", "package.blood",
                     "scheduler.blood", "ipc.blood"):
            text = (LANE / "stage" / name).read_text(encoding="utf-8")
            self.assertEqual(cl.scan_test_declarations(text), [], name)

    def test_wake_obligation_invariants_pass(self):
        source = (LANE / "waitset.blood").read_text(encoding="utf-8")
        checks = cl.audit_wake_obligations(source)
        failed = [(name, detail) for name, ok, detail in checks if not ok]
        self.assertEqual(failed, [])
        self.assertGreater(len(checks), 30)

    def test_multi_failure_direct_try_rejected(self):
        stage_sources = {
            name: (LANE / "stage" / name).read_text(encoding="utf-8")
            for name in list(cl.REVIEWED_LANE_SOURCES) + list(cl.STAGE_DEPENDENCIES)
        }
        self.assertEqual(cl.audit_multi_failure_try(stage_sources), [])
        # Negative control: preserved frozen-ready sources carry the direct
        # multi-failure `try` form rejected by the earliest gated Blood check.
        pre = LANE / "evidence" / "pre_correction"
        frozen = {
            "demo.blood": (pre / "demo.blood").read_text(encoding="utf-8"),
            "waitset_tests.blood": (pre / "waitset_tests.blood").read_text(encoding="utf-8"),
            "waitset.blood": stage_sources["waitset.blood"],
            "package.blood": stage_sources["package.blood"],
        }
        errors = cl.audit_multi_failure_try(frozen)
        for expected in (
            "multi_failure_direct_try:demo.blood:run",
            "multi_failure_direct_try:waitset_tests.blood:w.resolve",
            "multi_failure_direct_try:waitset_tests.blood:w.arm",
            "multi_failure_direct_try:waitset_tests.blood:w.notify",
            "multi_failure_direct_try:waitset_tests.blood:w.cancel",
        ):
            self.assertIn(expected, errors)
        self.assertGreaterEqual(len(errors), 14)
        allowed = {
            "a.blood": (
                "pub fn F() -> u64 fails { E1, E2 } { 0u64 }\n"
                "fn G() -> u64 {\n"
                "    try {\n        F()?\n        0u64\n"
                "    } catch {\n        _ => ?,\n    }\n"
                "}\n"
            )
        }
        self.assertEqual(cl.audit_multi_failure_try(allowed), [])

    def test_scoped_lint_and_standalone_demo_contracts(self):
        lint = json.loads((LANE / "blood-lint.json").read_text(encoding="utf-8"))
        self.assertEqual(lint, {"allow": ["large_copy_struct", "unwired_export"]})
        info = json.loads((LANE / "stage" / "stage.json").read_text(encoding="utf-8"))
        self.assertEqual(info["files"]["blood-lint.json"],
                         cl.REVIEWED_LANE_SOURCES["blood-lint.json"])
        waitset = (LANE / "waitset.blood").read_text(encoding="utf-8")
        self.assertIn(") -> Resolution fails { WaitsetError, ipc.Failure } {", waitset)
        self.assertNotIn("Resolution fails { WaitsetError, scheduler.SchedulerError, ipc.Failure }",
                         waitset)
        demo = (LANE / "demo.blood").read_text(encoding="utf-8")
        self.assertIn("pub fn main() -> u8 {", demo)
        self.assertNotIn("pub fn main() -> u8 fails", demo)
        self.assertIn("priv fn same_task(", demo)
        for old in ("pick_one(mut s)? == a", "pick_one(mut s)? == b",
                    "s.yield_current()? == b", "s.exit_current()? == a",
                    "s.exit_current()? == b"):
            self.assertNotIn(old, demo, old)
        main = demo[demo.index("pub fn main() -> u8 {"):]
        self.assertNotIn("_ =>", main)
        self.assertIn("try {", main)
        self.assertIn("run()?", main)
        self.assertIn("ipc.Failure.TeardownIncomplete => 1u8", main)

    def test_recoverable_wrong_owner_vs_terminal_exhaustion(self):
        # Corrected model passes all three scenarios, including terminal retry
        # failing CounterOverflow without token leak or dropped obligation.
        for name, fn in hf.SCENARIOS:
            with self.subTest(corrected=name):
                fn(fm.MODELS["corrected"])
        for model in ("baseline", "review-patch"):
            failures = []
            for name, fn in hf.SCENARIOS:
                try:
                    fn(fm.MODELS[model])
                except Exception:
                    failures.append(name)
            self.assertEqual(len(failures), 3, (model, failures))
        text = (LANE / "scripts" / "regressions.py").read_text(encoding="utf-8")
        self.assertIn("sched.next_order = saved", text)
        source = (LANE / "waitset.blood").read_text(encoding="utf-8")
        self.assertNotIn("next_order", cl.strip_comments(source))

    def test_negative_controls_missing_tests_stale_dependency_source_drift(self):
        with tempfile.TemporaryDirectory(prefix=".tmp-test-", dir=LANE) as td:
            base = Path(td)
            # Clean stage passes.
            self.assertEqual(cl.audit_stage(ROOT, LANE)["errors"], [])
            # Missing test rejected.
            stage = base / "missing"
            shutil.copytree(LANE / "stage", stage)
            p = stage / "waitset_tests.blood"
            text = p.read_text(encoding="utf-8")
            dropped = cl.drop_test_block(text, 0)
            self.assertTrue(cl.balanced(dropped)[0])
            p.write_text(dropped, encoding="utf-8")
            errs = cl.audit_stage(ROOT, LANE, stage)["errors"]
            self.assertTrue(any(e.startswith("test_discovery") for e in errs), errs)
            # Stale dependency rejected.
            stage = base / "stale"
            shutil.copytree(LANE / "stage", stage)
            with (stage / "scheduler.blood").open("a", encoding="utf-8") as fh:
                fh.write("\n// stale\n")
            errs = cl.audit_stage(ROOT, LANE, stage)["errors"]
            self.assertTrue(any(e.startswith("stale_dependency") for e in errs), errs)
            # Staged accidental source drift rejected.
            stage = base / "drift"
            shutil.copytree(LANE / "stage", stage)
            with (stage / "waitset.blood").open("a", encoding="utf-8") as fh:
                fh.write("\n// drift\n")
            errs = cl.audit_stage(ROOT, LANE, stage)["errors"]
            self.assertTrue(any(e.startswith(("source_drift", "stage_source")) for e in errs), errs)
            # Reviewed lane source drift rejected.
            lane_copy = base / "lane"
            lane_copy.mkdir()
            for name in cl.REVIEWED_LANE_SOURCES:
                shutil.copyfile(LANE / name, lane_copy / name)
            with (lane_copy / "waitset.blood").open("a", encoding="utf-8") as fh:
                fh.write("\n// drift\n")
            errs = cl.audit_lane(lane_copy)
            self.assertTrue(any(e.startswith("reviewed_identity") for e in errs), errs)

    def test_no_sibling_lane_runtime_dependency_paths(self):
        prefix = ".bloodos/work/"
        banned = [
            prefix + "team-waitset-fix",
            prefix + "team-waitset-review",
            prefix + "team-waitset-retry-review",
            prefix + "team-waitset/",
            prefix + "team-waitset\"",
        ]
        for folder in ("scripts", "tests"):
            for path in sorted((LANE / folder).glob("*.py")):
                text = path.read_text(encoding="utf-8")
                for needle in banned:
                    self.assertNotIn(needle, text, f"{path.name}: {needle}")

    def test_docs_record_derived_invariants_and_gated_handoff(self):
        inv = (LANE / "INVARIANTS.md").read_text(encoding="utf-8")
        for needle in ("exact dependency", "test discovery", "wake obligation",
                       "WrongOwner", "CounterOverflow", "terminal",
                       "multi-failure", "blood-lint", "standalone"):
            self.assertIn(needle.lower(), inv.lower(), needle)
        handoff = (LANE / "HANDOFF.md").read_text(encoding="utf-8")
        for needle in ("heavy_job.py preflight", "heavy_job.py run --",
                       "run_gated.sh", "gated/repro2", "released"):
            self.assertIn(needle, handoff, needle)
        status = (LANE / "STATUS.md").read_text(encoding="utf-8")
        for needle in ("PASS", "repro2", "released", "Non-claims"):
            self.assertIn(needle, status, needle)
        self.assertIsNone(HOME_PATH_RE.search(status))

    def test_earliest_failures_preserved_and_no_checks_suppressed(self):
        base = LANE / "evidence" / "earliest_gated_failures"
        for run in range(1, 7):
            rdir = base / f"run{run}"
            self.assertTrue((rdir / "run.txt").is_file(), run)
            self.assertTrue((rdir / "status.txt").is_file(), run)
        for run, step in ((1, "check"), (2, "lint"), (3, "check"),
                          (4, "build"), (5, "build")):
            status = (base / f"run{run}" / "status.txt").read_text(encoding="utf-8")
            self.assertIn(f"earliest_failure_step={step}", status, run)
        self.assertIn("status=PASS", (base / "run6" / "status.txt").read_text(encoding="utf-8"))
        self.assertIn("type_mismatch", (base / "run1" / "check.log").read_text(encoding="utf-8"))
        self.assertIn("silent_catch", (base / "run2" / "lint.log").read_text(encoding="utf-8"))
        self.assertIn("unhandled_failure", (base / "run3" / "check.log").read_text(encoding="utf-8"))
        self.assertIn("main signature", (base / "run4" / "build.log").read_text(encoding="utf-8"))
        self.assertIn("Eq_for_u64", (base / "run5" / "build.log").read_text(encoding="utf-8"))
        # Independent reproduction: repro1 failed only in the lane's own
        # order-sensitive test-list criteria checker; repro2 passed after the
        # checker compared exact identity sets (Blood lists names sorted).
        repro1 = (LANE / "evidence" / "gated" / "repro1" / "status.txt").read_text(encoding="utf-8")
        self.assertIn("earliest_failure_step=test-list-criteria", repro1)
        repro2 = (LANE / "evidence" / "gated" / "repro2" / "status.txt").read_text(encoding="utf-8")
        self.assertIn("status=PASS", repro2)
        self.assertIn("vm_tests=13/13", repro2)
        self.assertIn("standalone_demo_exit=0", repro2)
        lint = json.loads((LANE / "blood-lint.json").read_text(encoding="utf-8"))
        self.assertEqual(sorted(lint["allow"]), ["large_copy_struct", "unwired_export"])
        for forbidden in ("silent_catch", "unused_fails", "unused_local"):
            self.assertNotIn(forbidden, lint["allow"])
        demo = (LANE / "demo.blood").read_text(encoding="utf-8")
        main = demo[demo.index("pub fn main() -> u8 {"):]
        self.assertNotIn("_ =>", main)
        tests = (LANE / "waitset_tests.blood").read_text(encoding="utf-8")
        self.assertNotIn("_ => {}", tests)
        self.assertNotIn("_ => ()", tests)
        self.assertIn("_ => ?", tests)

    def test_checker_order_regression_sorted_output_and_identity_sets(self):
        # Blood `test --list` emits sorted names; declaration order differs.
        self.assertNotEqual(sorted(cl.EXPECTED_TEST_NAMES), cl.EXPECTED_TEST_NAMES)
        summary = "ok listed=13 picked=13 executed=0 passed=0 failed=0 skipped=0 refused=0"

        def log_text(names, summary_line=summary):
            lines = ["query-v2 test scope=reaching"]
            lines += [f"waitset.tests.{n} (depth 0, Direct) native" for n in names]
            lines.append(summary_line)
            return "\n".join(lines) + "\n"

        with tempfile.TemporaryDirectory(prefix=".tmp-checker-", dir=LANE) as td:
            ev = Path(td)
            # Positive: sorted order (the exact repro1 failure shape) accepted.
            (ev / "test-list.log").write_text(
                log_text(sorted(cl.EXPECTED_TEST_NAMES)), encoding="utf-8")
            self.assertEqual(cg.check_step(ev, "test-list"), [])
            # Positive: declaration order is also accepted by identity-set check.
            (ev / "test-list.log").write_text(
                log_text(cl.EXPECTED_TEST_NAMES), encoding="utf-8")
            self.assertEqual(cg.check_step(ev, "test-list"), [])
            # Negative: missing identity rejected.
            (ev / "test-list.log").write_text(
                log_text(sorted(cl.EXPECTED_TEST_NAMES)[:-1]), encoding="utf-8")
            self.assertTrue(cg.check_step(ev, "test-list"))
            # Negative: duplicate identity with count=13 rejected.
            dup = sorted(cl.EXPECTED_TEST_NAMES)
            dup[-1] = dup[0]
            (ev / "test-list.log").write_text(log_text(dup), encoding="utf-8")
            self.assertTrue(cg.check_step(ev, "test-list"))
            # Negative: extra unknown identity rejected.
            extra = sorted(cl.EXPECTED_TEST_NAMES)
            extra[0] = "unknown test"
            (ev / "test-list.log").write_text(log_text(extra), encoding="utf-8")
            self.assertTrue(cg.check_step(ev, "test-list"))
            # Negative: wrong summary rejected even with exact names.
            (ev / "test-list.log").write_text(
                log_text(sorted(cl.EXPECTED_TEST_NAMES), summary.replace("listed=13", "listed=12")),
                encoding="utf-8")
            self.assertTrue(cg.check_step(ev, "test-list"))

    def test_independent_reproduction_evidence_binding(self):
        ev = LANE / "evidence" / "gated" / "repro2"
        for step in ("check", "lint", "test-list", "test-vm", "build", "demo-run", "status"):
            self.assertEqual(cg.check_step(ev, step), [], step)
        run_text = (ev / "run.txt").read_text(encoding="utf-8")
        manifest_sha = cl.sha_path(LANE / "stage" / "MANIFEST.sha256")
        self.assertIn(f"stage_manifest_sha256={manifest_sha}", run_text)
        self.assertIn("vm_tests=separate-from-standalone-demo", run_text)
        pkg = {}
        for line in (ev / "pkg-sha256.txt").read_text(encoding="utf-8").splitlines():
            digest, name = line.split()
            pkg[name] = digest
        expected = {name: digest for name, digest in cl.REVIEWED_LANE_SOURCES.items()
                    if name.endswith(".blood")}
        for name, rel in cl.STAGE_DEPENDENCIES.items():
            expected[name] = cl.PUBLISHED_INPUTS[rel]
        self.assertEqual(pkg, expected)
        binary = (ev / "binary.txt").read_text(encoding="utf-8")
        self.assertRegex(binary, rf"(?m)^{BINARY_SHA256}  \S+$")
        self.assertIn("There is no dynamic section", binary)
        self.assertIn("statically linked", binary)
        status = (ev / "status.txt").read_text(encoding="utf-8")
        self.assertIn("vm_tests=13/13", status)
        self.assertIn("standalone_demo_exit=0", status)
        pre = LANE / "evidence" / "pre_correction"
        for name, digest in cl.FROZEN_READY_LANE_SOURCES.items():
            self.assertEqual(cl.sha_path(pre / name), digest, name)
        repro1 = (LANE / "evidence" / "gated" / "repro1" / "status.txt").read_text(encoding="utf-8")
        self.assertIn("earliest_failure_step=test-list-criteria", repro1)

    def test_privacy_no_host_identity_or_private_markers(self):
        for path in sorted(LANE.rglob("*")):
            if path.is_file():
                text = path.read_text(encoding="utf-8", errors="replace")
                self.assertIsNone(HOME_PATH_RE.search(text), str(path))
                self.assertIsNone(PRIVATE_KEY_RE.search(text), str(path))

    def test_no_symlinks_or_generated_clutter(self):
        for path in LANE.rglob("*"):
            self.assertFalse(path.is_symlink(), str(path))
            if path.is_dir():
                self.assertNotEqual(path.name, "__pycache__", str(path))
                self.assertFalse(path.name.startswith(".tmp-"), str(path))
            if path.is_file():
                self.assertNotIn(path.suffix, {".o", ".so", ".a", ".elf", ".pyc"})


if __name__ == "__main__":
    unittest.main()
