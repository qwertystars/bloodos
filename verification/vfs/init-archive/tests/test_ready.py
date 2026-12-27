#!/usr/bin/env python3
"""Public-candidate contract tests for consolidation, findings, provenance,
privacy, regeneration, native discovery, runtime binding, and path portability.

Host static/lightweight only; no compiler, build, QEMU, extraction, device,
external scratch, or delegation. Temp copies stay under package tmp and are
removed before each test exits.
"""
from __future__ import annotations

import copy
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
from root import find_checkout_root  # noqa: E402

LANE = Path(__file__).resolve().parents[1]
ROOT = find_checkout_root(LANE)
EVIDENCE = LANE / "evidence"
SRC = LANE / "source"
STAGE = LANE / "stage"
sys.path.insert(0, str(LANE / "scripts"))
import privacy_scan  # noqa: E402

EXPECTED_SOURCE_HASHES = {
    "blood-lint.json":
        "03cca215e8ce26c60ee33d4105cbe6fb9f88e47dacc3d64033a74702eafc073f",
    "demo.blood":
        "32a79cfadd37d60e2e7a624f3fb7a988851a7501c3cc171523dafab2f6c0372c",
    "init_vfs.blood":
        "2e8a8ad0b1cfb89c55ba11b3c5a64aef1d46d6da5fdca4c9f223158d5cd17e29",
    "init_vfs_fixtures.blood":
        "017f0e6b934c2c2971e013377837eccb72007ad4ca3bc97297f830438b50c6e8",
    "init_vfs_tests.blood":
        "6693023a5b61044dff559b1c2d627558c9f4a04a37462294ef4866dbcf5191fd",
    "package.blood":
        "d296ce7bb33df1fc4f1e7091abb7d9c51341ce981902032b67369b96d44f799e",
}
EXPECTED_DEP_HASHES = {
    "init_archive":
        "1ce749c83f07d08fb09621b2d3fb10209b1d3ca7904bfafeab091ec65eae7764",
    "vfs":
        "5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184",
}
PRESERVED_EXPECTED = {
    "team-init-vfs-REVIEW.md":
        "59d4de5f132fc479bd684f49222a2519325a0929c6a2a8dea37f7c733310811c",
    "team-init-vfs-fix-REVIEW.md":
        "fba12008a34bae8afe2b1dfa6b29eb3d942250a99fc554295045fef8281d592d",
    "fix-reproduction.json":
        "d9da9d4edcf324d0f1244a8a4af66afc6f353faeed01ed432dcb8be3b8385410",
    "fix-reproduction.txt":
        "a14d33da1a8868e1a9cf85780eb69fd0c7f60d5ddc66dd91479579557b7230bd",
    "final-review-differential.json":
        "b8c8df502df5aaa08c55cfab30c436b8b976176ea10692514dcc33fcbe147fa4",
    "final-review-differential-run.txt":
        "2a24fc098061822d6317c794f22f67c260772d626041250e84305cdd3c252318",
    "runtime-lightweight-run1.txt":
        "e038c2f523fae7ab81fcd018b1ca66c0080a793ae46d29d55e941bf051692437",
}


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_script(name: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-B", str(LANE / "scripts" / name)],
        cwd=LANE, capture_output=True, text=True, timeout=120,
    )


class TestReadyConsolidation(unittest.TestCase):
    def test_source_and_fixtures_match_runtime_verified_identities(self):
        for name, expected in EXPECTED_SOURCE_HASHES.items():
            self.assertEqual(sha(SRC / name), expected, name)
        pins = json.loads((SRC / "pins.json").read_text(encoding="utf-8"))
        for name, expected in EXPECTED_DEP_HASHES.items():
            pin = pins["dependencies"][name]
            self.assertEqual(pin["sha256"], expected, name)
            self.assertEqual(sha(LANE / pin["source"]), expected, name)
        pkg = {}
        for line in (EVIDENCE / "runtime-run2" / "pkg-sha256.txt").read_text(
                encoding="utf-8").splitlines():
            digest, name = line.split()
            pkg[name] = digest
        expected_pkg = dict(EXPECTED_SOURCE_HASHES)
        expected_pkg["init_archive.blood"] = EXPECTED_DEP_HASHES["init_archive"]
        expected_pkg["vfs.blood"] = EXPECTED_DEP_HASHES["vfs"]
        self.assertEqual(pkg, expected_pkg)

    def test_fixed_array_demo_delta_shape(self):
        demo = (SRC / "demo.blood").read_text(encoding="utf-8")
        self.assertIn('priv const DEMO_PATH: [u8; 5] = b"a/b/f";', demo)
        self.assertIn("vfs.Path.from_bytes(DEMO_PATH)", demo)
        code = "\n".join(line for line in demo.splitlines()
                         if not line.lstrip().startswith("///"))
        self.assertNotRegex(code, r'from_bytes\(\s*b"')
        exprs = [line for line in code.splitlines()
                 if 'b"' in line and "priv const" not in line]
        self.assertEqual(exprs, [])
        pins = json.loads((LANE / "pins.json").read_text(encoding="utf-8"))
        self.assertTrue(pins["demo_delta"]["matches_runtime_run2"])
        self.assertTrue(pins["demo_delta"]["fixed_array_marker"])
        self.assertEqual(pins["demo_delta"]["source_demo_sha256"],
                         EXPECTED_SOURCE_HASHES["demo.blood"])

    def test_provenance_preserves_unknown_authorship_and_exact_evidence(self):
        prov = (LANE / "PROVENANCE.md").read_text(encoding="utf-8")
        self.assertIn("UNKNOWN", prov)
        self.assertIn("authorship", prov)
        self.assertIn("not established", prov)
        findings = json.loads((EVIDENCE / "findings.json").read_text())
        self.assertIn("UNKNOWN", findings["embedded_review_authorship"])
        self.assertFalse(findings["embedded_review_authorship"].lower().startswith(
            "authored by"))
        for name, expected in PRESERVED_EXPECTED.items():
            preserved = EVIDENCE / "preserved" / name
            self.assertEqual(sha(preserved), expected, name)
        for item in findings["preserved_failure_evidence"]:
            self.assertTrue(item["byte_identical"], item["preserved_file"])

    def test_parser_rules_derive_precedence_and_trailer_from_actual_parser(self):
        run = run_script("parser_rules.py")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        data = json.loads((EVIDENCE / "parser-rules.json").read_text())
        self.assertEqual(data["result"], "PASS")
        pins = json.loads((SRC / "pins.json").read_text())
        self.assertEqual(
            data["pinned_parser"]["sha256"],
            pins["dependencies"]["init_archive"]["sha256"],
        )
        prec = data["path_error_precedence"]
        self.assertTrue(prec["derived_order_ok"])
        self.assertTrue(
            prec["invalid_byte_checked_before_component_increment_and_NameTooLong"])
        self.assertTrue(prec["dot_component_is_InvalidPath"])
        self.assertTrue(prec["dotdot_component_is_PathTraversal"])
        codes = [x["code"] for x in prec["validate_path_failures_in_source_order"]]
        self.assertEqual(codes, [
            "EmptyPath", "PathTooLong", "AbsolutePath",
            "InvalidPath", "InvalidPath", "NameTooLong", "InvalidPath",
        ])
        self.assertEqual(
            [x["code"] for x in prec["validate_component_failures_in_source_order"]],
            ["InvalidPath", "PathTraversal"],
        )
        trailer = data["trailer_content_rules"]
        self.assertTrue(trailer["all_derived_rules_ok"])
        self.assertEqual(trailer["magic"], "070701")
        self.assertEqual(trailer["trailer_name"], "TRAILER!!!")
        self.assertEqual(trailer["header_field_offsets"]["checksum"], 102)
        self.assertEqual(trailer["header_field_offsets"]["file_size"], 54)
        self.assertEqual(trailer["header_field_offsets"]["name_size"], 94)
        self.assertTrue(trailer["checksum_must_be_zero"])
        self.assertTrue(trailer["trailer_file_size_must_be_zero"])
        self.assertTrue(trailer["trailer_trailing_bytes_must_be_zero"])
        self.assertEqual(data["model_checks"]["unsound_accept_count"], 0)
        self.assertTrue(data["source_mirror_ok"])

    def test_three_findings_reproduced_with_source_harness_classification(self):
        run = run_script("reproduce_findings.py")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        data = json.loads((EVIDENCE / "findings.json").read_text())
        self.assertEqual(data["result"], "PASS")
        summary = data["classification_summary"]
        self.assertEqual(len(summary["source_or_model_issues"]), 2)
        self.assertEqual(len(summary["harness_issues"]), 1)
        f1, f2, f3 = data["findings"]
        self.assertTrue(f1["reproduced"])
        self.assertEqual(f1["classification"], "source-or-model-defect")
        self.assertEqual(f1["cases"][0]["baseline_fix_model"]["code"],
                         "NameTooLong")
        self.assertEqual(f1["cases"][0]["corrected_ready_model"]["code"],
                         "InvalidPath")
        self.assertTrue(f2["reproduced"])
        self.assertEqual(f2["classification"], "source-or-model-defect")
        self.assertFalse(f2["baseline_fix_source_has_trailer_matches"])
        self.assertTrue(f2["corrected_ready_source_has_trailer_matches"])
        self.assertEqual(
            f2["mutation_matrix"]["baseline_fix_accepted_count"], 368)
        self.assertEqual(
            f2["mutation_matrix"]["corrected_ready_rejected_invalid_record_count"],
            368,
        )
        self.assertTrue(f3["reproduced"])
        self.assertEqual(f3["classification"], "harness-or-gate-script-defect")
        self.assertEqual(f3["baseline_grep_returncode"], 0)
        self.assertEqual(f3["baseline_gate_would_exit"], 2)
        self.assertTrue(f3["corrected_accepts_legitimate_fix_stage"])
        self.assertTrue(f3["baseline_grep_exact_stdout"].startswith(
            "stage/stage.json:6:"))
        self.assertNotIn(str(ROOT), json.dumps(data))

    def test_native_test_discovery_exactly_nine_ordered_blocks(self):
        run = run_script("native_test_discovery.py")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        data = json.loads((EVIDENCE / "native-test-discovery.json").read_text())
        self.assertEqual(data["result"], "PASS")
        self.assertEqual(data["discovered_count"], 9)
        names = data["discovered_names_ordered"]
        self.assertEqual(len(names), len(set(names)))
        self.assertIn(
            "canonical record alias rejections leave destination unchanged and "
            "retry succeeds", names)
        self.assertIn(
            "extent trailer and target snapshot regressions leave destination "
            "unchanged and retry succeeds", names)
        self.assertTrue(all(data["markers"].values()))
        pins = json.loads((LANE / "pins.json").read_text(encoding="utf-8"))
        self.assertEqual(pins["test_identities"]["ordered"], names)
        self.assertEqual(pins["test_identities"]["count"], 9)

    def test_runtime_run2_binding_and_original_failure_provenance(self):
        binding = json.loads(
            (EVIDENCE / "runtime-binding.json").read_text(encoding="utf-8"))
        self.assertFalse(binding["independent_runtime_reproduction"])
        self.assertEqual(binding["runtime_run2"]["status"], "PASS")
        self.assertTrue(binding["runtime_run2"]["matches_candidate_package"])
        self.assertEqual(binding["runtime_run2"]["demo_sha256"],
                         EXPECTED_SOURCE_HASHES["demo.blood"])
        self.assertEqual(binding["runtime_run1"]["status"], "FAIL")
        self.assertEqual(binding["runtime_run1"]["earliest_failure_step"],
                         "build")
        self.assertIn("requires LLVM-generated type glue",
                      binding["runtime_run1"]["build_error"])
        self.assertIn("packaging",
                      binding["first_failure_classification"]["kind"])
        self.assertEqual((EVIDENCE / "runtime-run2" / "status.txt").read_text()
                         .splitlines()[0], "status=PASS")
        self.assertIn("earliest_failure_step=build",
                      (EVIDENCE / "runtime-run1" / "status.txt").read_text())
        self.assertIn("requires LLVM-generated type glue",
                      (EVIDENCE / "runtime-run1" / "build.log").read_text())

    def test_clean_regeneration_is_byte_identical(self):
        run = run_script("regenerate.py")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        data = json.loads((EVIDENCE / "regeneration.json").read_text())
        self.assertEqual(data["result"], "PASS")
        self.assertEqual(data["changed_paths"], [])
        self.assertEqual(data["before_sha256"], data["after_sha256"])
        self.assertGreaterEqual(data["generated_file_count"], 26)
        self.assertTrue((STAGE / ".team-init-vfs-public-stage").is_file())
        self.assertNotIn(str(ROOT), (EVIDENCE / "regeneration.txt").read_text())

    def test_positive_and_negative_privacy_controls_clean_temps(self):
        clean = privacy_scan.scan(STAGE)
        self.assertEqual(clean, [])
        cli = subprocess.run(
            [sys.executable, "-B", str(LANE / "scripts" / "privacy_scan.py"),
             "--stage-dir", str(STAGE)],
            cwd=LANE, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(cli.returncode, 0, cli.stdout + cli.stderr)
        self.assertIn("PRIVACY-SCAN PASS", cli.stdout)
        tmp = LANE / "tmp"
        try:
            tmp.mkdir(parents=True, exist_ok=True)
            base = tmp / "unit-privacy-base"
            shutil.copytree(STAGE, base)
            cases = [
                ("package/init_vfs.blood", "\n// /home/alice/private\n",
                 "host-path"),
                ("package/package.blood", "\n// .bloodos/work/leak\n",
                 "bloodos-path"),
                ("package/package.blood", f"\n// {ROOT}/secret\n",
                 "host-path"),
                ("stage.json", "\n// /home/bob/private\n", "host-path"),
                ("stage.json", "\n// .bloodos/private\n", "bloodos-path"),
                ("extra.txt", ".bloodos/private\n", "bloodos-path"),
            ]
            for idx, (rel, payload, expected_kind) in enumerate(cases):
                work = tmp / f"unit-privacy-case-{idx}"
                if work.exists():
                    shutil.rmtree(work)
                shutil.copytree(base, work)
                target = work / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("a", encoding="utf-8") as fh:
                    fh.write(payload)
                kinds = {item["kind"] for item in privacy_scan.scan(work)}
                self.assertIn(expected_kind, kinds, (rel, kinds))
                bad_cli = subprocess.run(
                    [sys.executable, "-B",
                     str(LANE / "scripts" / "privacy_scan.py"),
                     "--stage-dir", str(work)],
                    cwd=LANE, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(bad_cli.returncode, 1, (rel, bad_cli.stdout))
                shutil.rmtree(work)
            shutil.rmtree(base)
        finally:
            if tmp.exists():
                shutil.rmtree(tmp)
        self.assertFalse(tmp.exists())

    def test_stage_manifest_public_identity_and_clean_lane(self):
        meta = json.loads((STAGE / "stage.json").read_text())
        self.assertEqual(meta["schema"], "team-init-vfs-public-stage-v1")
        self.assertEqual(meta["dependencies"]["init_archive"]["source"],
                         "inputs/init_archive.blood")
        self.assertEqual(meta["dependencies"]["vfs"]["source"],
                         "inputs/vfs.blood")
        self.assertEqual(
            (STAGE / ".team-init-vfs-public-stage").read_text().strip(),
            "team-init-vfs-public-stage isolated portable stage",
        )
        self.assertFalse((STAGE / ".team-init-vfs-ready-stage").exists())
        self.assertIn("privacy_scan.py",
                      (LANE / "scripts" / "run_gated.sh").read_text())
        self.assertNotIn("grep -R -n -E",
                         (LANE / "scripts" / "run_gated.sh").read_text())
        self.assertEqual(list(LANE.rglob("__pycache__")), [])
        self.assertEqual(list(LANE.rglob("*.pyc")), [])
        self.assertFalse((LANE / "tmp").exists())
        self.assertFalse((LANE / ".tmp").exists())

    def test_semantic_binding_negative_controls(self):
        """Regression for post-publication semantic negative controls.

        Mechanical pins.json regeneration must not hide tampering with the
        carried runtime binding, static demo hash files, preserved earliest
        failure evidence, or documentation hash claims.
        """
        import verify_ready
        pins = json.loads((LANE / "pins.json").read_text(encoding="utf-8"))
        binding = json.loads(
            (EVIDENCE / "runtime-binding.json").read_text(encoding="utf-8"))
        checks = verify_ready.semantic_binding_checks(LANE, pins, binding)
        self.assertTrue(all(ok for ok, _ in checks),
                        [msg for ok, msg in checks if not ok])
        mutations = [
            ("static-demo-hash",
             lambda d: d["runtime_run2"].__setitem__(
                 "static_demo_sha256", "0" * 64)),
            ("ordered-identities",
             lambda d: d["runtime_run2"]["test_identities_ordered"].reverse()),
            ("tested-source-binding",
             lambda d: d["tested_source_binding"]["bindings"].__setitem__(
                 "stage_package_matches_run2_pkg_sha256", False)),
            ("package-hashes",
             lambda d: d["runtime_run2"]["package_sha256"].__setitem__(
                 "demo.blood", "0" * 64)),
            ("vm-summary",
             lambda d: d["runtime_run2"].__setitem__(
                 "vm_summary", "ok listed=0 picked=9 executed=8 passed=8 "
                 "failed=1 skipped=0 refused=0")),
            ("test-list-summary",
             lambda d: d["runtime_run2"].__setitem__(
                 "test_list_summary", "ok listed=8 picked=8 executed=0 "
                 "passed=0 failed=0 skipped=0 refused=0")),
            ("authorship",
             lambda d: d.__setitem__(
                 "embedded_review_authorship", "authored by a separate reviewer")),
            ("earliest-verifier-evidence",
             lambda d: d["earliest_runtime_verifier_failure"].__setitem__(
                 "evidence", "evidence/preserved/other.txt")),
            ("run1-build-error",
             lambda d: d["runtime_run1"].__setitem__(
                 "build_error", "tampered build error")),
            ("run2-demo-hash",
             lambda d: d["runtime_run2"].__setitem__("demo_sha256", "0" * 64)),
            ("identities-namespace",
             lambda d: d["runtime_run2"].__setitem__(
                 "test_identities_namespace", "other.tests")),
        ]
        for label, mutate in mutations:
            bad = copy.deepcopy(binding)
            mutate(bad)
            bad_checks = verify_ready.semantic_binding_checks(LANE, pins, bad)
            self.assertTrue(any(not ok for ok, _ in bad_checks), label)

    def test_semantic_binding_file_and_anchor_negative_controls(self):
        """Permanent regressions for file/binding tampering and immutable
        anchors derived from carried runtime evidence."""
        import verify_ready
        pins = json.loads((LANE / "pins.json").read_text(encoding="utf-8"))
        binding = json.loads(
            (EVIDENCE / "runtime-binding.json").read_text(encoding="utf-8"))
        preserved = EVIDENCE / "preserved" / "runtime-lightweight-run1.txt"
        self.assertEqual(verify_ready.PRESERVED_EXPECTED[
            "runtime-lightweight-run1.txt"], sha(preserved))
        self.assertEqual(
            verify_ready.EXPECTED_STATIC_DEMO_SHA256,
            "2296ab5ec6593504a93ebfbeadb606df54b98cf115c175ba020b3879d611cece")
        with tempfile.TemporaryDirectory(prefix=".tmp-binding-",
                                         dir=LANE) as td:
            fixture = Path(td) / "lane"
            files = [
                "README.md", "REVIEW.md", "PROVENANCE.md",
                "source/demo.blood",
                "evidence/packaging-first-failure.txt",
                "evidence/runtime-run2/standalone.txt",
                "evidence/runtime-run2/demo-sha256.txt",
                "evidence/runtime-run2/test-list.log",
                "evidence/runtime-run2/test-vm.log",
                "evidence/runtime-run2/pkg-sha256.txt",
                "evidence/runtime-run2/status.txt",
                "evidence/runtime-run1/status.txt",
                "evidence/runtime-run1/build.log",
                "evidence/runtime-run1/check.log",
                "evidence/runtime-run1/lint.log",
                "evidence/runtime-run1/test-vm.log",
            ]
            for rel in files:
                target = fixture / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(LANE / rel, target)
            pkg = fixture / "stage" / "package"
            pkg.mkdir(parents=True)
            for source in (STAGE / "package").iterdir():
                shutil.copyfile(source, pkg / source.name)
            self.assertTrue(all(
                ok for ok, _ in verify_ready.semantic_binding_checks(
                    fixture, pins, binding)))

            def rejected(pins_value=pins, binding_value=binding):
                return any(not ok for ok, _ in
                           verify_ready.semantic_binding_checks(
                               fixture, pins_value, binding_value))

            static_old = verify_ready.EXPECTED_STATIC_DEMO_SHA256
            static_new = "0" * 64
            file_cases = [
                ("runtime-run2-standalone-static-hash",
                 "evidence/runtime-run2/standalone.txt",
                 static_old, static_new),
                ("runtime-run2-demo-sha256-file",
                 "evidence/runtime-run2/demo-sha256.txt",
                 static_old, static_new),
                ("readme-static-demo-hash", "README.md",
                 static_old, static_new),
            ]
            for label, rel, old, new in file_cases:
                path = fixture / rel
                original = path.read_text(encoding="utf-8")
                path.write_text(original.replace(old, new, 1),
                                encoding="utf-8")
                self.assertTrue(rejected(), label)
                path.write_text(original, encoding="utf-8")

            bad_pins = copy.deepcopy(pins)
            bad_pins["preserved_evidence"][
                "runtime-lightweight-run1.txt"] = "0" * 64
            self.assertTrue(rejected(pins_value=bad_pins),
                            "preserved-runtime-lightweight-run1")

            originals = {
                rel: (fixture / rel).read_text(encoding="utf-8")
                for rel in ("README.md", "REVIEW.md",
                            "evidence/runtime-run2/standalone.txt",
                            "evidence/runtime-run2/demo-sha256.txt")
            }
            for rel, text in originals.items():
                (fixture / rel).write_text(
                    text.replace(static_old, static_new), encoding="utf-8")
            bad_binding = copy.deepcopy(binding)
            bad_binding["runtime_run2"]["static_demo_sha256"] = static_new
            for key in ("static_demo_binary_sha256", "run2_static_demo_sha256"):
                bad_binding["tested_source_binding"]["bindings"][key] = \
                    static_new
            self.assertTrue(rejected(binding_value=bad_binding),
                            "consistent-static-demo-hash-rotation")
            for rel, text in originals.items():
                (fixture / rel).write_text(text, encoding="utf-8")

            summary_path = fixture / "evidence" / "runtime-run2" / \
                "test-list.log"
            summary_original = summary_path.read_text(encoding="utf-8")
            tampered_summary = summary_original.replace(
                verify_ready.EXPECTED_TEST_LIST_SUMMARY,
                "ok listed=8 picked=8 executed=0 passed=0 failed=0 "
                "skipped=0 refused=0")
            summary_path.write_text(tampered_summary, encoding="utf-8")
            bad_binding = copy.deepcopy(binding)
            bad_binding["runtime_run2"]["test_list_summary"] = \
                tampered_summary.strip().splitlines()[-1]
            self.assertTrue(rejected(binding_value=bad_binding),
                            "paired-test-list-summary-tamper")
            summary_path.write_text(summary_original, encoding="utf-8")
        self.assertFalse((LANE / "tmp").exists())

    def test_public_path_portability_regression(self):
        """Regression for first publication failure: fixed root depth and
        checkout-scratch dependency paths broke two-component public paths.
        """
        # No script may assume a fixed lane depth or point into .bloodos/work.
        for path in sorted((LANE / "scripts").iterdir()):
            if path.suffix not in (".py", ".sh"):
                continue
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("parents[2]", text, path.name)
            self.assertNotIn(".bloodos/work/team-init-vfs", text, path.name)
        pins = json.loads((SRC / "pins.json").read_text(encoding="utf-8"))
        for name, pin in pins["dependencies"].items():
            self.assertTrue(pin["source"].startswith("inputs/"), name)
            self.assertTrue((LANE / pin["source"]).resolve()
                            .is_relative_to(LANE.resolve()), name)
        # PROJECT.md upward discovery works at 2-component, 3-component, and
        # space-containing paths (simulated under package-local temp).
        with tempfile.TemporaryDirectory(prefix=".tmp-port-", dir=LANE) as td:
            base = Path(td)
            for rel in ("components/init-vfs/scripts",
                        "verification/vfs/init-vfs/scripts",
                        "public path/verification/vfs/init-vfs/scripts"):
                fake_root = base / rel.split("/scripts")[0]
                fake_root.mkdir(parents=True, exist_ok=True)
                (base / "PROJECT.md").write_text("# fake\n", encoding="utf-8")
                script_dir = base / rel
                script_dir.mkdir(parents=True, exist_ok=True)
                self.assertEqual(find_checkout_root(script_dir), base.resolve())
            solo = base / "no-marker"
            solo.mkdir()
            (base / "PROJECT.md").unlink()
            # The real checkout root above the package still has PROJECT.md,
            # so exercise the missing-marker failure path without touching
            # files outside LANE.
            from unittest import mock
            with mock.patch.object(Path, "is_file", return_value=False):
                with self.assertRaises(RuntimeError):
                    find_checkout_root(solo)
        self.assertFalse((LANE / "tmp").exists())


if __name__ == "__main__":
    unittest.main()
