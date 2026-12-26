#!/usr/bin/env python3
"""Tests for the BloodOS coordination validator and repositories."""

from __future__ import annotations

import contextlib
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "coordination" / "scripts"))

import validate as v  # noqa: E402


class RepositoryCoordinationTests(unittest.TestCase):
    def test_repository_validation_passes(self) -> None:
        self.assertEqual(v.validate_repository_all(ROOT), [])

    def test_cli_json_reports_success(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = v.main(["--root", str(ROOT), "--json"])
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["errors"], [])

    def test_markdown_links_resolve(self) -> None:
        v.validate_markdown_links(ROOT)

    def test_inventory_gaps_are_indexed_and_recheck_closures_match(self) -> None:
        register = v.load_json(ROOT, "coordination/root-causes.json")
        coverage = json.loads((ROOT / "inventory/dist/coverage.json").read_text(encoding="utf-8"))
        gap_ids = {gap["id"] for gap in coverage["gaps"]}
        indexed = {sid for entry in register["entries"] for sid in entry["source_ids"]}
        self.assertTrue(gap_ids)
        self.assertEqual(gap_ids, indexed)
        self.assertIn("closed", register["policy"]["status_legend"])
        self.assertFalse(register["policy"]["inventory_regeneration_pending"])
        self.assertEqual(register["policy"]["pending_regeneration_ids"], [])
        by_id = {entry["id"]: entry for entry in register["entries"]}
        pending = {entry["id"] for entry in register["entries"] if entry["status"] == "open_pending_regeneration"}
        self.assertEqual(pending, set())
        for i in range(1, 8):
            eid = f"RC-INV-{i:02d}"
            self.assertEqual(by_id[eid]["status"], "closed")
            self.assertTrue(
                any(
                    ref.get("path") == "verification/inventory/RECHECK.md"
                    and ref.get("heading") == "Disposition of the seven prior findings"
                    for ref in by_id[eid]["evidence"]
                )
            )
        trust = by_id["RC-INV-08"]
        self.assertEqual(trust["status"], "open")
        self.assertIn("G-TRUST-01", trust["source_ids"])
        self.assertTrue(
            any(
                ref.get("path") == "verification/inventory/RECHECK.md"
                and ref.get("heading") == "Trust boundary and stable identifiers"
                for ref in trust["evidence"]
            )
        )
        self.assertTrue(
            any(test.get("symbol") == "test_keyring_substitution_rejected_against_external_anchor"
                and test.get("state") == "present" for test in trust["tests"])
        )
        self.assertTrue(
            any(test.get("symbol") == "test_external_anchor_verification_uses_os_keyring_and_distinguishes_locks"
                and test.get("state") == "present" for test in trust["tests"])
        )
        for path in (
            "verification/inventory/RECHECK.md",
            "verification/inventory/recheck-fetch.log",
            "verification/inventory/recheck-test-run.log",
            "verification/inventory/recheck-independent.json",
            "verification/inventory/recheck-coordination-validate.log",
            "verification/inventory/recheck-coordination-tests.log",
        ):
            self.assertTrue((ROOT / path).is_file(), path)
        readme_agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        self.assertNotIn("Inventory regeneration is pending", readme_agents)
        self.assertIn("RECHECK.md", readme_agents)
        self.assertIn("G-TRUST-01", readme_agents)
        self.assertIn("RC-INV-08", readme_agents)

    def test_inventory_schema_references_current_fields(self) -> None:
        register = v.load_json(ROOT, "coordination/root-causes.json")
        by_id = {entry["id"]: entry for entry in register["entries"]}
        coverage = json.loads((ROOT / "inventory/dist/coverage.json").read_text(encoding="utf-8"))
        interfaces = coverage["interfaces"]
        self.assertIn("package_metadata_interface_fields_unique_package_versions", interfaces)
        self.assertIn("field_count_unit", interfaces)
        self.assertIn("unique binary package versions", interfaces["field_count_unit"])
        self.assertNotIn("package_metadata_interface_fields", interfaces)

        summary = json.loads((ROOT / "inventory/dist/summary.json").read_text(encoding="utf-8"))
        for key in (
            "relation_edges_by_group",
            "dependency_edges_positive",
            "active_unmatched_positive_relation_clauses",
            "inactive_out_of_scope_positive_relation_clauses",
        ):
            if key in summary:
                continue
            self.assertIn(key, summary.get("counts", {}))

        rc03_pointers = [
            ref["json_pointer"] for ref in by_id["RC-INV-03"]["evidence"] if "json_pointer" in ref
        ]
        self.assertIn("/interfaces/package_metadata_interface_fields_unique_package_versions", rc03_pointers)
        self.assertIn("/interfaces/field_count_unit", rc03_pointers)
        rc04_pointers = [
            ref["json_pointer"] for ref in by_id["RC-INV-04"]["evidence"] if "json_pointer" in ref
        ]
        self.assertIn("/relation_edges_by_group", rc04_pointers)
        self.assertIn("/counts/dependency_edges_positive", rc04_pointers)
        rc05_pointers = [
            ref["json_pointer"] for ref in by_id["RC-INV-05"]["evidence"] if "json_pointer" in ref
        ]
        self.assertIn("/counts/active_unmatched_positive_relation_clauses", rc05_pointers)
        self.assertIn("/counts/inactive_out_of_scope_positive_relation_clauses", rc05_pointers)

        stale_pointers = {
            "/interfaces/package_metadata_interface_fields",
            "/counts/dependency_edges",
            "/counts/unresolved_optional_or_hard_relation_clauses",
        }
        found: set[str] = set()

        def walk(obj: object) -> None:
            if isinstance(obj, dict):
                if isinstance(obj.get("json_pointer"), str) and obj["json_pointer"] in stale_pointers:
                    found.add(obj["json_pointer"])
                for value in obj.values():
                    walk(value)
            elif isinstance(obj, list):
                for value in obj:
                    walk(value)

        for path in sorted((ROOT / "coordination").glob("*.json")):
            walk(json.loads(path.read_text(encoding="utf-8")))
        self.assertEqual(found, set(), f"stale inventory schema pointers remain: {sorted(found)}")

    def test_boot_verification_findings_indexed_and_iteration_distinguished(self) -> None:
        register = v.load_json(ROOT, "coordination/root-causes.json")
        by_id = {entry["id"]: entry for entry in register["entries"]}
        self.assertIn("open_next_iteration", register["policy"]["status_legend"])
        report_headings = v.markdown_headings(
            (ROOT / "verification/boot/REPORT.md").read_text(encoding="utf-8")
        )
        self.assertIn("Findings and risks before the next boot iteration", report_headings)
        for eid in ("RC-BOOT-01", "RC-BOOT-02", "RC-BOOT-03", "RC-BOOT-04"):
            self.assertIn(eid, by_id)
            entry = by_id[eid]
            self.assertEqual(entry["status"], "open_next_iteration")
            self.assertEqual(entry["category"], "boot_verification_finding")
            self.assertTrue(
                any(
                    ref.get("path") == "verification/boot/REPORT.md"
                    and ref.get("heading") == "Findings and risks before the next boot iteration"
                    for ref in entry["evidence"]
                )
            )

        graph = v.load_json(ROOT, "coordination/dependency-graph.json")
        nodes = {node["id"]: node for node in graph["nodes"]}
        self.assertIn("boot-next-iteration", nodes)
        self.assertEqual(nodes["boot-next-iteration"]["state"], "proposed")
        self.assertIn("historical", nodes["boot-milestone"]["title"].lower())
        edge_pairs = {(edge["from"], edge["to"]) for edge in graph["edges"]}
        self.assertIn(("boot-milestone", "boot-next-iteration"), edge_pairs)
        self.assertIn(("boot-next-iteration", "os-kernel-core"), edge_pairs)

        status = v.load_json(ROOT, "coordination/status.json")
        impl = {item["id"]: item for item in status["implementation"]}
        self.assertIn("historical", impl["boot-milestone"]["maturity"])
        self.assertIn("historical", impl["boot-milestone"]["summary"].lower())
        self.assertEqual(impl["boot-next-iteration"]["status"], "proposed")
        self.assertIn("not implemented", impl["boot-next-iteration"]["summary"].lower())
        self.assertTrue(any("historical" in claim.lower() for claim in status["compatibility"]["non_claims"]))

    def test_inventory_semantic_test_references_are_current(self) -> None:
        test_path = ROOT / "inventory/tests/test_inventory.py"
        text = test_path.read_text(encoding="utf-8")
        expected = [
            "test_debian_self_and_inactive_semantics_against_primary",
            "test_dependency_graph_and_actionable_edges",
            "test_field_counts_are_unique_package_versions",
            "test_keyring_and_signature_chain_tamper_rejected",
            "test_manifest_and_list_are_lock_only_unsigned_side_files",
            "test_documentation_trust_boundary_and_arithmetic",
            "test_index_tamper_is_rejected_by_lock_and_signed_release",
            "test_inventory_records_integrity_and_stable_ids",
            "test_external_anchor_verification_uses_os_keyring_and_distinguishes_locks",
            "test_keyring_substitution_rejected_against_external_anchor",
            "test_external_trust_missing_files_fail_closed",
            "test_external_trust_mismatched_provenance_fails_closed",
            "test_external_trust_docs_and_provenance_preserved",
        ]
        for symbol in expected:
            self.assertTrue(v.test_symbol_present(text, symbol), f"expected inventory test missing: {symbol}")

        retired = [
            "test_dependency_graph_integrity",
            "test_inventory_records_integrity",
            "test_tampered_input_is_rejected_by_lock_and_signed_release",
            "test_snap_manifest_records_preserve_channel_and_revision",
            "test_field_presence_distinguishes_unique_records_from_raw_entries",
            "test_unresolved_relations_split_active_and_inactive_scope",
            "test_conflict_replacement_edges_exclude_source_node",
            "test_documentation_authentication_claims_match_chain",
            "test_inventory_fault_injection_covers_keyring_release_sums_and_manifests",
            "test_semantic_regressions_for_edges_snaps_and_counts",
        ]
        coordination_text = "\n".join(
            path.read_text(encoding="utf-8") for path in sorted((ROOT / "coordination").glob("*.json"))
        )
        for name in retired:
            self.assertNotRegex(
            coordination_text,
            rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])",
            f"retired inventory test name still referenced: {name}",
        )

        register = v.load_json(ROOT, "coordination/root-causes.json")
        for entry in register["entries"]:
            for test in entry.get("tests", []):
                if test.get("path") == "inventory/tests/test_inventory.py" and test.get("state") == "present":
                    self.assertIn("symbol", test)
                    self.assertTrue(v.test_symbol_present(text, test["symbol"]), test["symbol"])

    def test_component_models_index_scope_and_gaps(self) -> None:
        status = v.load_json(ROOT, "coordination/status.json")
        models = status.get("component_models")
        self.assertIsInstance(models, dict)
        self.assertIn("sessions", models)
        self.assertIn("recovery", models)

        sessions = models["sessions"]
        self.assertEqual(sessions["workstream_node"], "sessions-component-prototype")
        self.assertEqual(sessions["source_path"], "components/sessions")
        sessions_scope = " ".join(sessions["implemented_scope"]).lower()
        sessions_gaps = " ".join(sessions["remaining_verification_gaps"]).lower()
        sessions_verification = " ".join(sessions["verification_scope"]).lower()
        self.assertIn("ownership", sessions_scope)
        self.assertIn("delegation", sessions_scope)
        self.assertIn("independent", sessions_verification)
        self.assertIn("recheck", sessions_verification)
        self.assertIn("policy-model", sessions_verification)
        self.assertNotIn("defect 1", sessions_gaps)
        self.assertNotIn("limit 2", sessions_gaps)
        self.assertIn("enforcement", sessions_gaps)
        self.assertIn("rc-comp-sess-01", [x.lower() for x in sessions["root_causes"]])

        recovery = models["recovery"]
        self.assertEqual(recovery["workstream_node"], "recovery-component-prototype")
        self.assertEqual(recovery["source_path"], "components/recovery")
        recovery_scope = " ".join(recovery["implemented_scope"]).lower()
        recovery_gaps = " ".join(recovery["remaining_verification_gaps"]).lower()
        recovery_verification = " ".join(recovery["verification_scope"]).lower()
        self.assertIn("104-byte", recovery_scope)
        self.assertIn("generation", recovery_scope)
        self.assertIn("d2", recovery_gaps)
        self.assertIn("power-cut", recovery_gaps)
        self.assertIn("d1", recovery_verification)
        self.assertIn("RC-COMP-REC-01", recovery["root_causes"])
        self.assertIn("RC-COMP-REC-02", recovery["root_causes"])
        self.assertIn("RC-COMP-REC-03", recovery["root_causes"])

        self.assertIn("memory", models)
        memory = models["memory"]
        self.assertEqual(memory["workstream_node"], "memory-component-prototype")
        self.assertEqual(memory["source_path"], "components/memory")
        memory_scope = " ".join(memory["implemented_scope"]).lower()
        memory_gaps = " ".join(memory["remaining_verification_gaps"]).lower()
        self.assertIn("bitmap", memory_scope)
        self.assertIn("bitmap", memory_gaps)
        self.assertIn("stack", memory_gaps)
        self.assertIn("guest bridge", memory_gaps)
        self.assertIn("rc-comp-mem-01", [x.lower() for x in memory["root_causes"]])

        register = v.load_json(ROOT, "coordination/root-causes.json")
        by_id = {entry["id"]: entry for entry in register["entries"]}
        for rid in ("RC-COMP-SESS-01", "RC-COMP-REC-01"):
            self.assertIn(rid, by_id)
            self.assertEqual(by_id[rid]["status"], "open")
        self.assertEqual(by_id["RC-COMP-REC-02"]["status"], "closed")
        self.assertEqual(by_id["RC-COMP-REC-03"]["status"], "closed")
        self.assertEqual(by_id["RC-COMP-MEM-01"]["status"], "open_pending_fix_recheck")
        graph = v.load_json(ROOT, "coordination/dependency-graph.json")
        nodes = {node["id"]: node for node in graph["nodes"]}
        self.assertEqual(nodes["sessions-component-prototype"]["state"], "actual")
        self.assertEqual(nodes["recovery-component-prototype"]["state"], "actual")
        self.assertEqual(nodes["memory-component-prototype"]["state"], "actual")
        self.assertIn("RC-COMP-SESS-01", nodes["sessions-component-prototype"]["root_causes"])
        self.assertIn("RC-COMP-REC-01", nodes["recovery-component-prototype"]["root_causes"])
        self.assertIn("RC-COMP-REC-03", nodes["recovery-component-prototype"]["root_causes"])
        self.assertIn("RC-COMP-MEM-01", nodes["memory-component-prototype"]["root_causes"])

        registry = v.load_json(ROOT, "coordination/repositories.json")
        repo_ids = {entry["id"] for entry in registry["entries"]}
        for rid in ("components-memory-model", "verification-memory", "verification-recovery"):
            self.assertIn(rid, repo_ids)

        for path, headings in {
            "verification/memory/REPORT.md": (
                "Verification outcome",
                "Handoff findings and risks",
            ),
            "verification/recovery/REPORT.md": (
                "D1 — `check_replay` does not fail closed on equal-sequence ambiguous stores",
            ),
            "verification/recovery/RECHECK.md": (
                "D1 recheck — closed",
                "D2 — explicit recovery marker bypassed by fresh/replay operations",
            ),
        }.items():
            report_headings = v.markdown_headings((ROOT / path).read_text(encoding="utf-8"))
            for heading in headings:
                self.assertIn(heading, report_headings, f"{path}: {heading}")

    def test_memory_and_recovery_findings_scope(self) -> None:
        register = v.load_json(ROOT, "coordination/root-causes.json")
        by_id = {entry["id"]: entry for entry in register["entries"]}
        mem = by_id["RC-COMP-MEM-01"]
        self.assertEqual(mem["status"], "open_pending_fix_recheck")
        self.assertEqual(mem["category"], "component_model_handoff_finding")
        mem_summary = mem["summary"].lower()
        self.assertIn("no functional defect", mem_summary)
        self.assertIn("bitmap", mem_summary)
        self.assertIn("stack", mem_summary)
        self.assertIn("not booted-guest", mem_summary)
        d1 = by_id["RC-COMP-REC-02"]
        self.assertEqual(d1["status"], "closed")
        self.assertTrue(
            any(ref.get("heading") == "D1 recheck — closed" for ref in d1["evidence"])
        )
        d2 = by_id["RC-COMP-REC-03"]
        self.assertEqual(d2["status"], "closed")
        self.assertEqual(d2["closure_scope"], "verified_model_scope_only")
        self.assertTrue(
            any(
                ref.get("path") == "verification/recovery/D2-RECHECK.md"
                and ref.get("heading") == "D2 recheck verdict: `components/recovery/` explicit recovery marker gating"
                for ref in d2["evidence"]
            )
        )
        self.assertIn("journal sequence ownership", d2["summary"].lower())
        self.assertIn("durability", d2["closure_note"].lower())
        self.assertIn("journal sequence ownership", d2["closure_note"].lower())
        for path in (
            "verification/memory/REPORT.md",
            "verification/memory/evidence/summary.txt",
            "verification/memory/evidence/stack-probe.log",
            "verification/memory/evidence/handoff-check.log",
            "verification/recovery/REPORT.md",
            "verification/recovery/RECHECK.md",
            "verification/recovery/D2-RECHECK.md",
            "verification/recovery/evidence/recheck-test-run.log",
            "verification/recovery/evidence/d2-recheck-test-run.log",
            "verification/recovery/probes/check_replay_ambiguous_conformance.blood",
            "verification/recovery/probes/explicit_recovery_conformance.blood",
        ):
            self.assertTrue((ROOT / path).is_file(), path)
        recovery_model = v.load_json(ROOT, "coordination/status.json")["component_models"]["recovery"]
        recovery_gaps = " ".join(recovery_model["remaining_verification_gaps"]).lower()
        self.assertIn("journal sequence ownership", recovery_gaps)
        self.assertIn("durability" if "durability" in recovery_gaps else "power-cut", recovery_gaps)

    def test_compatibility_verification_findings_indexed(self) -> None:
        report = (ROOT / "verification/compatibility/REPORT.md").read_text(encoding="utf-8")
        report_headings = v.markdown_headings(report)
        expected_headings = [
            "1. `dynamic_flags_1` omits `DF_1_PIE` (291 ELF objects)",
            "2. Defined copy-relocation symbols lose their VERNEED version/library (1,633 symbols)",
            "3. udev `rule_count` counts physical lines, not logical rules (19/50 files)",
            "4. Service/config extraction omits adjacent public descriptors",
            "5. ELF summary metric mislabels PIE/interpreter composition; REL count omitted",
            "6. Freeform license metadata and wording gaps",
            "7. Behavioral criteria are static specifications only; closure is incomplete by design",
        ]
        for heading in expected_headings:
            self.assertIn(heading, report_headings)
        register = v.load_json(ROOT, "coordination/root-causes.json")
        by_id = {entry["id"]: entry for entry in register["entries"]}
        for i, heading in enumerate(expected_headings, start=1):
            rid = f"RC-COMPAT-{i:02d}"
            self.assertIn(rid, by_id)
            entry = by_id[rid]
            expected_status = "open" if i == 7 else "open_pending_fix_recheck"
            self.assertEqual(entry["status"], expected_status)
            self.assertEqual(entry["category"], "compatibility_verification_finding")
            self.assertTrue(
                any(
                    ref.get("path") == "verification/compatibility/REPORT.md"
                    and ref.get("heading") == heading
                    for ref in entry["evidence"]
                )
            )
        for path in (
            "verification/compatibility/REPORT.md",
            "verification/compatibility/evidence/independent-verify.log",
            "verification/compatibility/evidence/inputs-unchanged.log",
            "verification/compatibility/scripts/verify.py",
            "verification/compatibility/run.sh",
        ):
            self.assertTrue((ROOT / path).is_file(), path)
        graph = v.load_json(ROOT, "coordination/dependency-graph.json")
        comp_node = next(n for n in graph["nodes"] if n["id"] == "compatibility-selection")
        for i in range(1, 8):
            self.assertIn(f"RC-COMPAT-{i:02d}", comp_node["root_causes"])
        registry = v.load_json(ROOT, "coordination/repositories.json")
        self.assertIn("verification-compatibility", {e["id"] for e in registry["entries"]})
        criteria = v.load_json(ROOT, "coordination/release-criteria.json")
        gcompat = next(g for g in criteria["gates"] if g["id"] == "G-COMPAT")
        for i in range(1, 8):
            self.assertIn(f"RC-COMPAT-{i:02d}", gcompat["blocked_by_root_causes"])

    def test_session_verification_recheck_closures_at_model_scope(self) -> None:
        original = (ROOT / "verification/sessions/REPORT.md").read_text(encoding="utf-8")
        original_headings = v.markdown_headings(original)
        defect_heading = "Defect 1 — failed display start leaves pre-existing capabilities active and usable"
        limit_heading = "Limit 2 — logical clock overflow traps rather than returning a typed failure"
        # Historical report remains preserved with its original findings.
        self.assertIn(defect_heading, original_headings)
        self.assertIn(limit_heading, original_headings)
        self.assertIn("Independent verification of `components/sessions/`", original_headings)

        recheck = (ROOT / "verification/sessions/RECHECK.md").read_text(encoding="utf-8")
        recheck_headings = v.markdown_headings(recheck)
        finding1 = "Finding 1 recheck — failed display start invalidation and stale descendants"
        finding2 = "Finding 2 recheck — typed overflow and mutation-free rejection"
        for heading in (
            "Recheck of fixed `components/sessions/`",
            "Preservation and adaptation",
            finding1,
            finding2,
            "Residual limits and non-claims",
        ):
            self.assertIn(heading, recheck_headings)

        register = v.load_json(ROOT, "coordination/root-causes.json")
        self.assertIn("closed", register["policy"]["status_legend"])
        self.assertIn("open_pending_fix_recheck", register["policy"]["status_legend"])
        by_id = {entry["id"]: entry for entry in register["entries"]}
        for rid, heading in (("RC-COMP-SESS-02", finding1), ("RC-COMP-SESS-03", finding2)):
            entry = by_id[rid]
            self.assertEqual(entry["status"], "closed")
            self.assertEqual(entry["closure_scope"], "verified_policy_model_only")
            self.assertFalse(
                any(test.get("state") == "required" for test in entry["tests"]),
                f"closed model finding still has required tests: {rid}",
            )
            self.assertTrue(
                any(
                    ref.get("path") == "verification/sessions/RECHECK.md"
                    and ref.get("heading") == heading
                    for ref in entry["evidence"]
                )
            )
            self.assertTrue(
                any(
                    ref.get("path") == "verification/sessions/REPORT.md"
                    for ref in entry["evidence"]
                ),
                "historical report evidence must be preserved",
            )
        self.assertEqual(by_id["RC-COMP-SESS-01"]["status"], "open")
        self.assertTrue(
            any(
                test.get("state") == "required"
                and test.get("path") == "verification/security/tests/test_session_enforcement.py"
                for test in by_id["RC-COMP-SESS-01"]["tests"]
            )
        )
        self.assertIn("Residual limits and non-claims", {
            h for ref in by_id["RC-COMP-SESS-01"]["evidence"]
            if ref.get("path") == "verification/sessions/RECHECK.md"
            for h in [ref.get("heading")]
        })
        for path in (
            "verification/sessions/evidence/summary.txt",
            "verification/sessions/evidence-recheck/summary.txt",
            "verification/sessions/evidence-recheck/historical-counterexample-native.log",
            "verification/sessions/evidence-recheck/historical-counterexample-vm.log",
            "verification/sessions/evidence-recheck/original-evidence-unchanged.log",
            "verification/sessions/tests_recheck/recheck_requirements_tests.blood",
            "verification/sessions/tests_recheck/adversarial_recheck_tests.blood",
            "verification/sessions/run_recheck.sh",
        ):
            self.assertTrue((ROOT / path).is_file(), path)

        graph = v.load_json(ROOT, "coordination/dependency-graph.json")
        sessions_node = next(n for n in graph["nodes"] if n["id"] == "sessions-component-prototype")
        self.assertIn("RC-COMP-SESS-02", sessions_node["root_causes"])
        self.assertIn("RC-COMP-SESS-03", sessions_node["root_causes"])
        self.assertTrue(
            any(
                ref.get("path") == "verification/sessions/RECHECK.md"
                and ref.get("heading") == finding1
                for ref in sessions_node["evidence"]
            )
        )
        registry = v.load_json(ROOT, "coordination/repositories.json")
        verification_repo = next(e for e in registry["entries"] if e["id"] == "verification-sessions")
        self.assertIn("RECHECK.md", verification_repo["scope"])
        self.assertIn("Defect 1", verification_repo["scope"])
        self.assertIn("Limit 2", verification_repo["scope"])
        self.assertIn("enforcement", verification_repo["scope"].lower())

        criteria = v.load_json(ROOT, "coordination/release-criteria.json")
        blocked = {rid for gate in criteria["gates"] for rid in gate["blocked_by_root_causes"]}
        self.assertNotIn("RC-COMP-SESS-02", blocked)
        self.assertNotIn("RC-COMP-SESS-03", blocked)
        self.assertIn("RC-COMP-SESS-01", blocked)

    def test_elf_load_plan_scope_indexed_as_static_only(self) -> None:
        register = v.load_json(ROOT, "coordination/root-causes.json")
        by_id = {entry["id"]: entry for entry in register["entries"]}
        elf = by_id["RC-COMP-ELF-01"]
        self.assertEqual(elf["status"], "open")
        self.assertIn("static", elf["summary"].lower())
        self.assertIn("does not map", elf["summary"].lower())
        self.assertIn("no independent verification", elf["summary"].lower())
        status = v.load_json(ROOT, "coordination/status.json")
        model = status["component_models"]["elf"]
        self.assertEqual(model["source_path"], "components/elf")
        self.assertEqual(model["workstream_node"], "elf-load-plan-prototype")
        scope = " ".join(model["implemented_scope"]).lower()
        gaps = " ".join(model["remaining_verification_gaps"]).lower()
        self.assertIn("loadplan", scope.replace(" ", ""))
        self.assertIn("pt_load", scope.lower())
        self.assertIn("no independent verification report", gaps)
        self.assertIn("no loading", gaps)
        graph = v.load_json(ROOT, "coordination/dependency-graph.json")
        node = next(n for n in graph["nodes"] if n["id"] == "elf-load-plan-prototype")
        self.assertEqual(node["state"], "actual")
        self.assertIn("RC-COMP-ELF-01", node["root_causes"])
        registry = v.load_json(ROOT, "coordination/repositories.json")
        self.assertIn("components-elf-model", {e["id"] for e in registry["entries"]})
        for path, heading in (
            ("components/elf/README.md", "What the validator checks"),
            ("components/elf/README.md", "Limits and non-claims"),
            ("components/elf/README.md", "Build, tests, and observed evidence"),
        ):
            headings = v.markdown_headings((ROOT / path).read_text(encoding="utf-8"))
            self.assertIn(heading, headings)
        for path in (
            "components/elf/evidence/test-run.txt",
            "components/elf/evidence/fixture-verification.txt",
            "components/elf/test.sh",
            "components/elf/tests/test_extract_fixtures.py",
        ):
            self.assertTrue((ROOT / path).is_file(), path)

    def test_inventory_recheck_residual_external_anchor_tests_present(self) -> None:
        register = v.load_json(ROOT, "coordination/root-causes.json")
        trust = next(e for e in register["entries"] if e["id"] == "RC-INV-08")
        self.assertEqual(trust["status"], "open")
        self.assertIn("G-TRUST-01", trust["source_ids"])
        self.assertTrue(any(t.get("symbol") == "test_keyring_substitution_rejected_against_external_anchor" and t.get("state") == "present" for t in trust["tests"]))
        self.assertTrue(all(t.get("state") == "present" for t in trust["tests"] if t.get("path") == "inventory/tests/test_inventory.py"))
        for path in (
            "inventory/scripts/verify_external_trust.py",
            "inventory/trust/external-anchor.json",
        ):
            self.assertTrue((ROOT / path).is_file(), path)

    def test_required_inventory_tests_are_not_falsely_present(self) -> None:
        register = v.load_json(ROOT, "coordination/root-causes.json")
        required = [
            test
            for entry in register["entries"]
            for test in entry["tests"]
            if test["state"] == "required" and test["path"].startswith("inventory/tests/")
        ]
        self.assertTrue(required)
        for test in required:
            target = ROOT / test["path"]
            text = target.read_text(encoding="utf-8")
            if "symbol" in test:
                self.assertFalse(
                    v.test_symbol_present(text, test["symbol"]),
                    f"required inventory test already exists; update register: {test['symbol']}",
                )

    def test_no_duplicated_live_metric_keys(self) -> None:
        v.validate_no_duplicated_metrics(ROOT)

    def test_repository_registry_separates_actual_and_proposed(self) -> None:
        registry = v.load_json(ROOT, "coordination/repositories.json")
        kinds = {entry["kind"] for entry in registry["entries"]}
        self.assertEqual(kinds, {"actual_local", "actual_external", "proposed"})
        for entry in registry["entries"]:
            if entry["kind"] == "proposed":
                self.assertIsNone(entry["path"])
                self.assertFalse(entry["exists"])
            else:
                self.assertTrue(entry["exists"])

    def test_release_criteria_cover_required_goal_dimensions(self) -> None:
        criteria = v.load_json(ROOT, "coordination/release-criteria.json")
        required = set(criteria["required_dimensions"])
        covered = {dim for gate in criteria["gates"] for dim in gate["goal_dimensions"]}
        self.assertEqual(required, covered)
        self.assertEqual(criteria["current_release_decision"], "not_release_ready")
        for key in (
            "ubuntu-26.04.1-equivalence",
            "desktop",
            "server",
            "headless-agents",
            "all-blood",
            "independence",
            "native-compiler-runtime-selfhost",
            "drivers-and-apps",
            "no-wrappers",
            "measured-usability",
            "independent-security-verification",
            "temporary-dependency-removal",
            "architecture-recorded-separately",
        ):
            self.assertIn(key, required)


class ValidatorNegativeTests(unittest.TestCase):
    def test_evidence_heading_and_json_pointer_are_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "doc.md").write_text("# Title\n\n## Section\n", encoding="utf-8")
            (root / "data.json").write_text(json.dumps({"gaps": [{"id": "G-A"}]}), encoding="utf-8")
            v.validate_evidence_ref(root, {"path": "doc.md", "heading": "Section"}, "evidence")
            with self.assertRaises(v.CoordinationError):
                v.validate_evidence_ref(root, {"path": "doc.md", "heading": "Missing"}, "evidence")
            v.validate_evidence_ref(
                root,
                {"path": "data.json", "json_pointer": "/gaps", "json_contains": "G-A"},
                "evidence",
            )
            with self.assertRaises(v.CoordinationError):
                v.validate_evidence_ref(
                    root,
                    {"path": "data.json", "json_pointer": "/gaps", "json_contains": "G-B"},
                    "evidence",
                )
            with self.assertRaises(v.CoordinationError):
                v.validate_evidence_ref(root, {"path": "../escape.md"}, "evidence")

    def test_old_inventory_schema_pointers_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            coverage = {
                "interfaces": {
                    "package_metadata_interface_fields_unique_package_versions": {"Commands": 1},
                    "field_count_unit": "unique binary package versions (Package, Version, Architecture)",
                }
            }
            (root / "coverage.json").write_text(json.dumps(coverage), encoding="utf-8")
            v.validate_evidence_ref(
                root,
                {
                    "path": "coverage.json",
                    "json_pointer": "/interfaces/package_metadata_interface_fields_unique_package_versions",
                },
                "evidence",
            )
            with self.assertRaises(v.CoordinationError):
                v.validate_evidence_ref(
                    root,
                    {
                        "path": "coverage.json",
                        "json_pointer": "/interfaces/package_metadata_interface_fields",
                    },
                    "evidence",
                )
            summary = {
                "relation_edges_by_group": {"hard_dependency": 1},
                "counts": {
                    "dependency_edges_positive": 1,
                    "active_unmatched_positive_relation_clauses": 0,
                    "inactive_out_of_scope_positive_relation_clauses": 0,
                },
            }
            (root / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
            for pointer in (
                "/relation_edges_by_group",
                "/counts/dependency_edges_positive",
                "/counts/active_unmatched_positive_relation_clauses",
                "/counts/inactive_out_of_scope_positive_relation_clauses",
            ):
                v.validate_evidence_ref(root, {"path": "summary.json", "json_pointer": pointer}, "evidence")
            for pointer in (
                "/counts/dependency_edges",
                "/counts/unresolved_optional_or_hard_relation_clauses",
            ):
                with self.assertRaises(v.CoordinationError):
                    v.validate_evidence_ref(root, {"path": "summary.json", "json_pointer": pointer}, "evidence")

    def test_present_and_required_test_selectors_are_checked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "test_sample.py").write_text("def test_existing():\n    pass\n", encoding="utf-8")
            v.validate_test_selector(
                root,
                {"path": "test_sample.py", "symbol": "test_existing", "state": "present"},
                "tests[0]",
            )
            with self.assertRaises(v.CoordinationError):
                v.validate_test_selector(
                    root,
                    {"path": "test_sample.py", "symbol": "test_missing", "state": "present"},
                    "tests[0]",
                )
            with self.assertRaises(v.CoordinationError):
                v.validate_test_selector(
                    root,
                    {"path": "test_sample.py", "symbol": "test_existing", "state": "required"},
                    "tests[0]",
                )
            v.validate_test_selector(
                root,
                {"path": "future_test.py", "symbol": "test_future", "state": "required"},
                "tests[1]",
            )

    def test_dependency_cycle_is_rejected(self) -> None:
        with self.assertRaises(v.CoordinationError):
            v.detect_cycle({"a", "b"}, [("a", "b"), ("b", "a")], "graph")

    def test_proposed_repository_cannot_declare_existing_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "coordination").mkdir()
            data = {
                "schema": 1,
                "type": "repository_registry",
                "entries": [
                    {
                        "id": "bad",
                        "name": "bad",
                        "kind": "proposed",
                        "status": "proposed",
                        "path": ".",
                        "exists": True,
                        "scope": "bad",
                        "rationale_evidence": [{"path": "coordination/r.json"}],
                    }
                ],
            }
            (root / "coordination/repositories.json").write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(v.CoordinationError):
                v.validate_repositories(root)

    def test_release_criteria_reject_missing_dimension_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "coordination").mkdir()
            data = {
                "schema": 1,
                "type": "release_criteria",
                "goal": "goal",
                "current_release_decision": "not_release_ready",
                "rules": {"r": "rule"},
                "required_dimensions": ["d1", "d2"],
                "gates": [
                    {
                        "id": "G-ONE",
                        "title": "one",
                        "current_status": "not_met",
                        "goal_dimensions": ["d1"],
                        "requirements": ["req"],
                        "evidence_required": ["ev"],
                        "validation": ["val"],
                        "blocked_by_root_causes": [],
                        "depends_on_gates": [],
                    }
                ],
            }
            path = root / "coordination/release-criteria.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(v.CoordinationError):
                v.validate_release_criteria(root, set())

    def test_broken_markdown_links_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "coordination").mkdir()
            (root / "README.md").write_text("[missing](no-such-file.md)\n", encoding="utf-8")
            (root / "AGENTS.md").write_text("# rules\n", encoding="utf-8")
            with self.assertRaises(v.CoordinationError):
                v.validate_markdown_links(root)

    def test_banned_metric_key_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "coordination").mkdir()
            (root / "coordination/x.json").write_text(json.dumps({"counts": {"a": 1}}), encoding="utf-8")
            with self.assertRaises(v.CoordinationError):
                v.validate_no_duplicated_metrics(root)


if __name__ == "__main__":
    unittest.main()
