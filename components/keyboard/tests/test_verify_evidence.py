#!/usr/bin/env python3
"""Permanent lightweight regressions for published keyboard evidence.

Public checks are self-contained: they read only ``components/keyboard/`` and
need no ignored sibling lanes.  Local provenance controls run when the
preserved ``.bloodos/work/team-keyboard-*`` evidence tree is present, matching
the hosted checkout; they skip cleanly in a public-only clone.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

KEYBOARD = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KEYBOARD / "scripts"))
import verify_evidence as v  # noqa: E402

ROOT = v.find_root(KEYBOARD)
RUNTIME = ROOT / ".bloodos" / "work" / "team-keyboard-runtime"
REPRO = ROOT / ".bloodos" / "work" / "team-keyboard-repro"
AUDIT = ROOT / ".bloodos" / "work" / "team-keyboard-run4-audit"
HAVE_LOCAL = (RUNTIME / "stage" / "MANIFEST.sha256").is_file() and (
    REPRO / "stage" / "MANIFEST.sha256").is_file()


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tmp_parent() -> Path:
    candidate = os.environ.get("TMPDIR")
    base = Path(candidate) if candidate else ROOT / ".bloodos" / "tmp"
    base.mkdir(parents=True, exist_ok=True)
    return base


def failures_of(checks: list[tuple[bool, str, str]]) -> list[str]:
    return [name + (f": {detail}" if detail else "")
            for ok, name, detail in checks if not ok]


class PublicEvidenceTests(unittest.TestCase):
    def test_public_verifier_passes_and_preserves_published_bytes(self) -> None:
        checks, failures = v.verify_all(ROOT, local=False, fixture=True)
        self.assertEqual(failures, [])
        names = {name for _ok, name, _detail in checks}
        for required in (
            "published_hash:keyboard.blood",
            "published_hash:keyboard_tests.blood",
            "published_hash:demo.blood",
            "published_hash:package.blood",
            "published_hash:blood-lint.json",
            "published_evidence_hash",
            "evidence_exact_ordered_test_names",
            "evidence_pkg_exact_lines",
            "provenance_file_table_exact",
            "provenance_exact_ordered_test_names",
            "provenance_caveat_exact_bounded_text",
            "provenance_caveat_exact_sentence_1",
            "provenance_failure_no_duplicate_labels",
            "provenance_failure_no_stray_prose",
            "provenance_failure_exact_text:Runtime run4:",
            "source_declaration_order_exact",
        ):
            self.assertIn(required, names)
        published = KEYBOARD
        for name, expected in v.CORRECTED_HASHES.items():
            self.assertEqual(sha(published / name), expected, name)
        self.assertEqual(sha(published / "evidence/test-run.txt"),
                         v.PUBLISHED_EVIDENCE)

    def test_provenance_semantic_bindings_reject_swaps_and_contradictions(self) -> None:
        prov = read(KEYBOARD / "PROVENANCE.md")
        self.assertEqual([ok for ok, _n, _d in v.validate_provenance_text(prov)],
                         [True] * len(v.validate_provenance_text(prov)))

        # Swap run1/run2 causes while preserving both token strings globally.
        first = "Harness\n  scratch-isolation defect"
        second = "Isolated Blood source defect"
        swapped = prov.replace(first, "@@A@@").replace(second, first)
        swapped = swapped.replace("@@A@@", second)
        self.assertNotEqual(swapped, prov)
        fails = failures_of(v.validate_provenance_text(swapped))
        self.assertTrue(any("provenance_failure_binding:Runtime run1:" in f
                            for f in fails), fails)
        self.assertTrue(any("provenance_failure_no_cross_cause:Runtime run1:" in f
                            for f in fails), fails)

        # Contradictory inclusion assertion appended inside the caveat.
        old = "excluded from the evidence chain above; originals are preserved unchanged"
        new = ("excluded from the evidence chain above but also included as "
               "pre-fix run4 proof; originals are preserved unchanged")
        self.assertIn(old, prov)
        contradictory = prov.replace(old, new, 1)
        fails = failures_of(v.validate_provenance_text(contradictory))
        self.assertTrue(any("provenance_caveat_exact_bounded_text" in f
                            for f in fails), fails)
        self.assertTrue(any("provenance_caveat_no_contradiction" in f
                            for f in fails), fails)
        self.assertTrue(any("provenance_caveat_exact_sentence_2" in f
                            for f in fails), fails)

        # Ordered test-list reorder in PROVENANCE must not pass.
        lines = prov.splitlines(keepends=True)
        first_idx = next(i for i, line in enumerate(lines)
                         if line.startswith("1. `keyboard.tests."))
        second_idx = next(i for i, line in enumerate(lines)
                          if line.startswith("2. `keyboard.tests."))
        lines[first_idx], lines[second_idx] = lines[second_idx], lines[first_idx]
        fails = failures_of(v.validate_provenance_text("".join(lines)))
        self.assertTrue(any("provenance_exact_ordered_test_names" in f
                            for f in fails), fails)

    def test_evidence_exact_line_rules_reject_duplicates_and_mixed_runs(self) -> None:
        evidence = read(KEYBOARD / "evidence/test-run.txt")
        self.assertEqual(failures_of(v.validate_evidence_text(evidence)), [])

        duplicated_pkg = evidence.replace(
            "== demo binary sha256 ==",
            f"{v.BASELINE_TESTS}  keyboard_tests.blood\n== demo binary sha256 ==",
            1)
        fails = failures_of(v.validate_evidence_text(duplicated_pkg))
        self.assertTrue(any("evidence_pkg_exact_lines" in f for f in fails), fails)
        self.assertTrue(any("evidence_pkg_no_baseline_digest" in f
                            for f in fails), fails)

        mixed_standalone = evidence.replace(
            "== package source sha256 ==",
            f"{v.RUN5_DEMO_BIN}  <lane-scratch>/art/other\n"
            "== package source sha256 ==",
            1)
        fails = failures_of(v.validate_evidence_text(mixed_standalone))
        self.assertTrue(any("evidence_standalone_exact_sha_line" in f
                            for f in fails), fails)
        self.assertTrue(any("evidence_standalone_no_mixed_run_demo" in f
                            for f in fails), fails)

        warning = evidence.replace("advice lint[unmarked_copy]",
                                   "warning lint[unmarked_copy]", 1)
        fails = failures_of(v.validate_evidence_text(warning))
        self.assertTrue(any("evidence_lint_exact_one_advice_no_warning" in f
                            for f in fails), fails)

        unordered = evidence.replace(
            "keyboard.tests.US ASCII translation honors shift, caps lock and num lock (depth 0, Direct) native\n"
            "keyboard.tests.backpressure capacity one retries exact remaining suffix (depth 0, Direct) native",
            "keyboard.tests.backpressure capacity one retries exact remaining suffix (depth 0, Direct) native\n"
            "keyboard.tests.US ASCII translation honors shift, caps lock and num lock (depth 0, Direct) native",
            1)
        fails = failures_of(v.validate_evidence_text(unordered))
        self.assertTrue(any("evidence_exact_ordered_test_names" in f
                            for f in fails), fails)

    def test_source_declaration_order_derived_from_blood_source(self) -> None:
        source = read(KEYBOARD / "keyboard_tests.blood")
        order = v.parse_source_order(source)
        self.assertEqual(order, v.SOURCE_ORDER_TEST_NAMES)
        self.assertEqual(len(order), len(set(order)))
        self.assertEqual(set(order), set(v.EXACT_ORDERED_TEST_NAMES))
        self.assertNotEqual(order, v.EXACT_ORDERED_TEST_NAMES)
        reordered = source.replace(
            'test "normal make and break translate with modifier snapshots" {',
            '@@FIRST@@', 1).replace(
            'test "extended sequences, fake shifts and print screen" {',
            'test "normal make and break translate with modifier snapshots" {', 1)
        reordered = reordered.replace(
            '@@FIRST@@', 'test "extended sequences, fake shifts and print screen" {', 1)
        self.assertNotEqual(v.parse_source_order(reordered),
                            v.SOURCE_ORDER_TEST_NAMES)

    def test_public_portable_fixture_and_negative_controls(self) -> None:
        with tempfile.TemporaryDirectory(prefix="keyboard-public-",
                                         dir=str(tmp_parent())) as td:
            dest = Path(td) / "fixture"
            (dest / "components").mkdir(parents=True)
            shutil.copytree(KEYBOARD, dest / "components" / "keyboard")
            _checks, failures = v.verify_all(dest, local=False, fixture=True)
            self.assertEqual(failures, [])

            def assert_public_rejected(label: str, rel: str, mutate,
                                       expected: str = "") -> None:
                case_dir = Path(td) / f"case-{label}"
                if case_dir.exists():
                    shutil.rmtree(case_dir)
                shutil.copytree(dest, case_dir)
                path = case_dir / "components" / "keyboard" / rel
                path.write_text(mutate(path.read_text(encoding="utf-8")),
                                encoding="utf-8")
                _c, fails = v.verify_all(case_dir, local=False, fixture=True)
                self.assertTrue(fails, f"{label} mutation was not detected")
                if expected:
                    self.assertTrue(any(expected in f for f in fails),
                                    f"{label}: missing {expected}; {fails}")

            assert_public_rejected(
                "source-substitution", "keyboard_tests.blood",
                lambda text: text + "\n// substituted\n")
            assert_public_rejected(
                "ordered-test-names", "evidence/test-run.txt",
                lambda text: text.replace(
                    "keyboard.tests.US ASCII translation honors shift, caps lock and num lock",
                    "keyboard.tests.US ASCII translation renamed", 1))
            assert_public_rejected(
                "evidence-tamper", "evidence/test-run.txt",
                lambda text: text + "tampered\n")
            assert_public_rejected(
                "caveat-attribution", "PROVENANCE.md",
                lambda text: text.replace(
                    "are **not attributed to run4**, and\nare excluded from the evidence chain above",
                    "are **attributed to run4**, and\nare included in the evidence chain above", 1),
                "provenance_caveat_exact_bounded_text")
            assert_public_rejected(
                "caveat-contradiction", "PROVENANCE.md",
                lambda text: text.replace(
                    "excluded from the evidence chain above; originals are preserved unchanged",
                    "excluded from the evidence chain above but also included as pre-fix run4 proof; originals are preserved unchanged", 1),
                "provenance_caveat_exact_bounded_text")
            assert_public_rejected(
                "classification-cause", "PROVENANCE.md",
                lambda text: text.replace(
                    "`MalformedRecovered` yields `malformed=1`. Test assertion defect; assertion",
                    "`MalformedRecovered` yields `malformed=1`. Demo defect; assertion", 1),
                "provenance_failure_exact_text:Runtime run4:")
            # Permanent seven contract controls (team-kbd-caveat-contract):
            # four caveat-bounds and three strict failure-bullet mutations.
            assert_public_rejected(
                "caveat-append-attributed-run4", "PROVENANCE.md",
                lambda text: text.replace(
                    "## Non-claims",
                    "\nThose files are attributed to run4.\n\n## Non-claims", 1),
                "provenance_caveat_exact_bounded_text")
            assert_public_rejected(
                "caveat-append-pre-fix-proof", "PROVENANCE.md",
                lambda text: text.replace(
                    "## Non-claims",
                    "\nThe run4 snapshot is retained as pre-fix run4 proof.\n\n"
                    "## Non-claims", 1),
                "provenance_caveat_exact_bounded_text")
            assert_public_rejected(
                "caveat-append-not-excluded", "PROVENANCE.md",
                lambda text: text.replace(
                    "## Non-claims",
                    "\nThose files are not excluded from the evidence chain "
                    "above.\n\n## Non-claims", 1),
                "provenance_caveat_exact_bounded_text")
            assert_public_rejected(
                "caveat-duplicate-heading", "PROVENANCE.md",
                lambda text: text.replace(
                    "### Disputed historical snapshot caveat",
                    "### Disputed historical snapshot caveat\n\nThose files "
                    "are attributed to run4.\n\n### Disputed historical "
                    "snapshot caveat", 1),
                "provenance_caveat_exact_bounded_text")
            assert_public_rejected(
                "failure-duplicate-run1-bullet", "PROVENANCE.md",
                lambda text: text.replace(
                    "## Earliest failures preserved and classified\n\n",
                    "## Earliest failures preserved and classified\n\n"
                    "- Runtime run1: Isolated Blood source defect.\n", 1),
                "provenance_failure_no_duplicate_labels")
            assert_public_rejected(
                "failure-stray-prose", "PROVENANCE.md",
                lambda text: text.replace(
                    "- Runtime run2:",
                    "Runtime run1 was actually an Isolated Blood source "
                    "defect.\n\n- Runtime run2:", 1),
                "provenance_failure_no_stray_prose")
            assert_public_rejected(
                "failure-appended-unlisted-cause", "PROVENANCE.md",
                lambda text: text.replace(
                    "corrected and regression added.\n- Runtime run5:",
                    "corrected and regression added. Possibly a compiler "
                    "failure.\n- Runtime run5:", 1),
                "provenance_failure_exact_text:Runtime run4:")
            assert_public_rejected(
                "pkg-stale-line", "evidence/test-run.txt",
                lambda text: text.replace(
                    "== demo binary sha256 ==",
                    f"{v.BASELINE_TESTS}  keyboard_tests.blood\n== demo binary sha256 ==", 1))
            assert_public_rejected(
                "ordered-provenance", "PROVENANCE.md",
                lambda text: text.replace(
                    "1. `keyboard.tests.US ASCII translation honors shift, caps lock and num lock`\n"
                    "2. `keyboard.tests.backpressure capacity one retries exact remaining suffix`",
                    "1. `keyboard.tests.backpressure capacity one retries exact remaining suffix`\n"
                    "2. `keyboard.tests.US ASCII translation honors shift, caps lock and num lock`", 1))

    def test_explicit_post_run_caveat_preserved(self) -> None:
        prov = read(KEYBOARD / "PROVENANCE.md")
        self.assertEqual(
            prov.count("### Disputed historical snapshot caveat"), 1)
        caveat = v.section(prov, "### Disputed historical snapshot caveat",
                           "## Non-claims")
        caveat_norm = v.norm(caveat)
        self.assertEqual(
            caveat_norm, v.norm(" ".join(v.CAVEAT_SENTENCES)))
        for sentence in v.CAVEAT_SENTENCES:
            self.assertIn(v.norm(sentence), caveat_norm)
        for phrase in v.CAVEAT_CONTRADICTIONS:
            self.assertNotIn(phrase, caveat_norm)
        self.assertNotIn("pre-fix test in `evidence/pre_correction/run4-stage/`", prov)


class EvidenceDeltaRegressions(unittest.TestCase):
    """Folded from team-kbd-delta-review staged regression (permanent)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.prov = read(KEYBOARD / "PROVENANCE.md")

    def test_baseline_provenance_passes(self) -> None:
        self.assertEqual(failures_of(v.validate_provenance_text(self.prov)), [])

    def test_caveat_consumes_exact_bounded_text(self) -> None:
        for insertion in (
            "\nThose files are attributed to run4.\n",
            "\nThe run4 snapshot is retained as pre-fix run4 proof.\n",
            "\nThose files are not excluded from the evidence chain above.\n",
        ):
            mutated = self.prov.replace(
                "## Non-claims", insertion + "\n## Non-claims", 1)
            fails = failures_of(v.validate_provenance_text(mutated))
            self.assertTrue(any("provenance_caveat_exact_bounded_text" in f
                                for f in fails), fails)
        dup = self.prov.replace(
            "### Disputed historical snapshot caveat",
            "### Disputed historical snapshot caveat\n\nThose files are "
            "attributed to run4.\n\n### Disputed historical snapshot caveat", 1)
        fails = failures_of(v.validate_provenance_text(dup))
        self.assertTrue(any("provenance_caveat_exact_bounded_text" in f
                            for f in fails), fails)

    def test_failure_bullets_strict_unique_exact(self) -> None:
        dup = self.prov.replace(
            "## Earliest failures preserved and classified\n\n",
            "## Earliest failures preserved and classified\n\n"
            "- Runtime run1: Isolated Blood source defect.\n", 1)
        fails = failures_of(v.validate_provenance_text(dup))
        self.assertTrue(any("provenance_failure_no_duplicate_labels" in f
                            for f in fails), fails)
        stray = self.prov.replace(
            "- Runtime run2:",
            "Runtime run1 was actually an Isolated Blood source defect.\n\n"
            "- Runtime run2:", 1)
        fails = failures_of(v.validate_provenance_text(stray))
        self.assertTrue(any("provenance_failure_no_stray_prose" in f
                            for f in fails), fails)
        appended = self.prov.replace(
            "corrected and regression added.\n- Runtime run5:",
            "corrected and regression added. Possibly a compiler failure.\n"
            "- Runtime run5:", 1)
        fails = failures_of(v.validate_provenance_text(appended))
        self.assertTrue(any("provenance_failure_exact_text:Runtime run4:" in f
                            for f in fails), fails)


class LocalProvenanceTests(unittest.TestCase):
    def setUp(self) -> None:
        if not HAVE_LOCAL:
            self.skipTest("preserved local sibling evidence lanes absent")

    def test_local_per_run_binding_and_ordered_identities_pass(self) -> None:
        checks, failures = v.verify_all(ROOT, local=True, fixture=False)
        self.assertEqual(failures, [])
        names = {name for _ok, name, _detail in checks}
        for required in (
            "local_run4_snapshot_post_correction_copy",
            "local_run4_metadata_pins_baseline_originals_preserved",
            "local_run4_explicit_post_run_caveat",
            "local_exact_ordered_test_names:run4",
            "local_exact_ordered_test_names:run5",
            "local_exact_ordered_test_names:run6",
            "local_exact_ordered_test_names:repro_run1",
            "local_native_identities_source_order",
            "local_published_evidence_exact_three_trailing_diffs",
            "local_run5_failed_demo_exact",
            "local_mtime_run4_metadata_before_failure_before_copy",
        ):
            self.assertIn(required, names)

    def test_portable_local_fixture_negative_controls(self) -> None:
        with tempfile.TemporaryDirectory(prefix="keyboard-local-",
                                         dir=str(tmp_parent())) as td:
            controls = v.run_negative_controls(ROOT, Path(td))
        self.assertGreaterEqual(len(controls), 37)
        by_name = {name: (ok, detail) for name, ok, detail in controls}
        self.assertTrue(by_name["portable_fixture_positive_passes"][0],
                        by_name["portable_fixture_positive_passes"][1])
        for name, (ok, detail) in by_name.items():
            self.assertTrue(ok, f"{name}: {detail}")
        for name in (
            "caveat_contradiction_appended_rejected",
            "caveat_append_attributed_to_run4_rejected",
            "caveat_append_pre_fix_run4_proof_rejected",
            "caveat_append_not_excluded_rejected",
            "caveat_duplicate_heading_rejected",
            "failure_duplicate_run1_bullet_rejected",
            "failure_stray_prose_rejected",
            "failure_run4_unlisted_cause_appended_rejected",
            "classification_causes_swapped_run1_run2_rejected",
            "mixed_run_demo_run6_standalone_appended_rejected",
            "source_substitution_run6_pkg_sha_baseline_appended_rejected",
            "source_substitution_repro_pkg_sha_baseline_appended_rejected",
            "native_identities_source_order_swapped_rejected",
        ):
            self.assertIn(name, by_name)

    def test_originals_preserved_and_explicit_caveat(self) -> None:
        r4 = RUNTIME / "evidence/pre_correction/run4-stage"
        self.assertEqual(sha(r4 / "keyboard_tests.blood"), v.CORRECTED_TESTS)
        self.assertNotEqual(sha(r4 / "keyboard_tests.blood"), v.BASELINE_TESTS)
        self.assertIn(f"{v.BASELINE_TESTS}  keyboard/keyboard_tests.blood",
                      read(r4 / "MANIFEST.sha256"))
        self.assertEqual(
            json.loads(read(r4 / "stage.json"))["source_sha256"]
            ["keyboard_tests.blood"], v.BASELINE_TESTS)
        caveat = read(AUDIT / "CAVEAT.md")
        self.assertIn("post-correction copy", caveat)
        self.assertIn("not the pre-fix", caveat)
        self.assertIn("after the run4 failure", caveat)
        self.assertIn("2026-12-26T23:54:11.874030790Z", caveat)
        self.assertEqual(sha(RUNTIME / "evidence/pre_correction/prepare_scratch.sh"),
                         v.PREP_SCRATCH)


if __name__ == "__main__":
    unittest.main()
