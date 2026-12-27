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


def _scratch_dir():
    base = ROOT / ".bloodos" / "tmp"
    base.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix="coord-validator-test-", dir=str(base))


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
        scope_entry = by_id["RC-INV-09"]
        self.assertEqual(scope_entry["status"], "closed")
        self.assertEqual(scope_entry["closure_scope"], "verified_scratch_fixture_preflight_ordering_scope")
        for path, heading in (
            ("verification/inventory/SCOPE_VERDICT.md", "Preflight ordering before downloads/writes (local fixtures only)"),
            ("verification/inventory/BOOTSTRAP_VERDICT.md", "Verdict"),
            ("verification/inventory/BOOTSTRAP_VERDICT.md", "Original programmatic counterexample rerun (scratch fixtures)"),
            ("verification/inventory/BOOTSTRAP_VERDICT.md", "Valid seed offline in scratch"),
        ):
            self.assertTrue(
                any(ref.get("path") == path and ref.get("heading") == heading for ref in scope_entry["evidence"]),
                f"{path}#{heading}",
            )
        self.assertFalse(any(test.get("state") == "required" for test in scope_entry["tests"]))
        for path, heading in (
            ("verification/inventory/SCOPE_VERDICT.md", "Verdict"),
            ("verification/inventory/SCOPE_VERDICT.md", "Separated trust limits (unchanged by scope fix)"),
            ("verification/inventory/BOOTSTRAP_VERDICT.md", "Tests and downstream"),
        ):
            self.assertTrue(
                any(ref.get("path") == path and ref.get("heading") == heading for ref in trust["evidence"]),
                f"trust caveat evidence {path}#{heading}",
            )
        self.assertIn("G-TRUST-01", trust["source_ids"])
        self.assertEqual(trust["status"], "open")
        inventory_status = v.load_json(ROOT, "coordination/status.json")
        impl = {item["id"]: item for item in inventory_status["implementation"]}
        for iid in ("inventory-baseline", "inventory-verification"):
            self.assertNotIn("RC-INV-09", impl[iid]["known_root_causes"])
            self.assertTrue(
                any(ref.get("path") == "verification/inventory/BOOTSTRAP_VERDICT.md" for ref in impl[iid]["evidence"])
            )
            self.assertIn("rc-inv-08", [x.lower() for x in impl[iid]["known_root_causes"]])
        for path in (
            "verification/inventory/RECHECK.md",
            "verification/inventory/SCOPE_VERDICT.md",
            "verification/inventory/BOOTSTRAP_VERDICT.md",
            "verification/inventory/recheck-fetch.log",
            "verification/inventory/recheck-test-run.log",
            "verification/inventory/recheck-independent.json",
            "verification/inventory/recheck-coordination-validate.log",
            "verification/inventory/recheck-coordination-tests.log",
            "verification/inventory/recheck-scope-lock-checks.json",
            "verification/inventory/recheck-scope-tests.log",
            "verification/inventory/recheck-bootstrap-checks.json",
            "verification/inventory/recheck-bootstrap-tests.log",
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
        memory_verification = " ".join(memory["verification_scope"]).lower()
        self.assertIn("recheck-update", memory_verification)
        self.assertIn("storage", memory_verification)

        register = v.load_json(ROOT, "coordination/root-causes.json")
        by_id = {entry["id"]: entry for entry in register["entries"]}
        for rid in ("RC-COMP-SESS-01", "RC-COMP-REC-01"):
            self.assertIn(rid, by_id)
            self.assertEqual(by_id[rid]["status"], "open")
        self.assertEqual(by_id["RC-COMP-REC-02"]["status"], "closed")
        self.assertEqual(by_id["RC-COMP-REC-03"]["status"], "closed")
        self.assertEqual(by_id["RC-COMP-MEM-01"]["status"], "closed")
        self.assertEqual(by_id["RC-COMP-MEM-01"]["closure_scope"], "verified_host_model_storage_and_fixture_scope_only")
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
        self.assertEqual(mem["status"], "closed")
        self.assertEqual(mem["closure_scope"], "verified_host_model_storage_and_fixture_scope_only")
        self.assertEqual(mem["category"], "component_model_handoff_finding")
        mem_summary = mem["summary"].lower()
        self.assertIn("no functional defect", mem_summary)
        self.assertIn("bitmap", mem_summary)
        self.assertIn("stack", mem_summary)
        self.assertIn("recheck-update", mem_summary)
        self.assertIn("not booted-guest", mem_summary)
        self.assertFalse(any(test.get("state") == "required" for test in mem["tests"]))
        for heading in (
            "Scoped verdict",
            "1. Corrected StorageOverflow vs BadStorage boundary",
            "2. Independent legacy v1 and provisional v2 fixture verification",
            "3. Harness fixes for orchestration REPORT finding D3",
            "4. Current layout discrepancies (snapshot, no guest assumption)",
        ):
            self.assertTrue(
                any(
                    ref.get("path") == "verification/memory/RECHECK-UPDATE.md" and ref.get("heading") == heading
                    for ref in mem["evidence"]
                ),
                heading,
            )
        self.assertIn("RC-BOOT-02", mem["related"])
        self.assertIn("RC-BOOT-03", mem["related"])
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
            "verification/memory/RECHECK-UPDATE.md",
            "verification/memory/evidence/summary.txt",
            "verification/memory/evidence/stack-probe.log",
            "verification/memory/evidence/handoff-check.log",
            "verification/memory/recheck/evidence-v2/summary.txt",
            "verification/memory/recheck/evidence-v2/recheck-vm.log",
            "verification/memory/recheck/evidence-v2/fixture-layout-summary.log",
            "verification/memory/recheck/evidence-v2/isolated-exercise.log",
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
            expected_status = "open" if i == 7 else "closed"
            self.assertEqual(entry["status"], expected_status)
            self.assertEqual(entry["category"], "compatibility_verification_finding")
            self.assertTrue(
                any(
                    ref.get("path") == "verification/compatibility/REPORT.md"
                    and ref.get("heading") == heading
                    for ref in entry["evidence"]
                )
            )
            self.assertTrue(
                any(
                    ref.get("path") == "verification/compatibility/RECHECK.md"
                    and ref.get("heading") == "Historical findings closure"
                    for ref in entry["evidence"]
                )
            )
            if i <= 6:
                self.assertEqual(entry["closure_scope"], "verified_static_metadata_schema_scope")
                self.assertFalse(any(test.get("state") == "required" for test in entry["tests"]))
            else:
                self.assertNotIn("closure_scope", entry)
        for path in (
            "verification/compatibility/REPORT.md",
            "verification/compatibility/RECHECK.md",
            "verification/compatibility/evidence/independent-verify.log",
            "verification/compatibility/evidence/inputs-unchanged.log",
            "verification/compatibility/recheck-evidence/recheck-independent.log",
            "verification/compatibility/recheck-evidence/recheck-tests.log",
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
        for i in range(1, 7):
            self.assertNotIn(f"RC-COMPAT-{i:02d}", gcompat["blocked_by_root_causes"])
        self.assertIn("RC-COMPAT-07", gcompat["blocked_by_root_causes"])
        status = v.load_json(ROOT, "coordination/status.json")
        impl = {item["id"]: item for item in status["implementation"]}
        self.assertIn("recheck", impl["compatibility-selection"]["summary"].lower())
        surface = next(x for x in status["compatibility"]["actual_surfaces"] if x["id"] == "compatibility-package-selection")
        self.assertEqual(surface["status"], "static_slice_rechecked_static_only")
        self.assertTrue(any("RC-COMPAT-01..06" in claim and "closed" in claim for claim in status["compatibility"]["non_claims"]))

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
            "verification/sessions/bounded-storage/README.md",
            "verification/sessions/bounded-storage/STATUS.md",
            "verification/sessions/bounded-storage/HANDOFF.md",
            "verification/sessions/bounded-storage/evidence/lightweight-verify.txt",
            "verification/sessions/bounded-storage/evidence/fixture-discovery.txt",
            "verification/sessions/bounded-storage/tests/test_mocked_gated.py",
            "verification/sessions/bounded-storage/evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/evidence/gated/results.json",
            "verification/sessions/bounded-storage/evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/gated-results.txt",
            "verification/sessions/bounded-storage/evidence/historical/gated-attempt-1-lint-fail/MANIFEST.json",
            "verification/sessions/bounded-storage/evidence/historical/gated-attempt-2-quota-vm-fail/MANIFEST.json",
        ):
            self.assertTrue((ROOT / path).is_file(), path)
        bounded_status = (ROOT / "verification/sessions/bounded-storage/STATUS.md").read_text(encoding="utf-8")
        self.assertIn("host-process runtime status PASS", bounded_status)
        self.assertIn("archived gated attempts **FAIL**", bounded_status)
        self.assertFalse((ROOT / "verification/sessions/bounded-storage/evidence/gated").exists())
        attempt1 = json.loads((ROOT / "verification/sessions/bounded-storage/evidence/historical/gated-attempt-1-lint-fail/MANIFEST.json").read_text(encoding="utf-8"))
        attempt2 = json.loads((ROOT / "verification/sessions/bounded-storage/evidence/historical/gated-attempt-2-quota-vm-fail/MANIFEST.json").read_text(encoding="utf-8"))
        self.assertEqual(attempt1["status"], "archived-first-gated-attempt-FAIL")
        self.assertEqual(attempt2["status"], "archived-second-gated-attempt-FAIL")
        attempt3 = json.loads((ROOT / "verification/sessions/bounded-storage/evidence/validated/attempt-3-warm-host-pass-snapshot-625188a0/evidence/gated/results.json").read_text(encoding="utf-8"))
        self.assertEqual(attempt3["status"], "PASS")
        self.assertEqual(attempt3["scope"], "host-first isolated Blood check/lint/VM/native comparison; bounded logs; no QEMU/guest boot")
        self.assertTrue(
            any(
                ref.get("path") == "verification/sessions/bounded-storage/README.md"
                for ref in by_id["RC-COMP-SESS-01"]["evidence"]
            )
        )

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
        self.assertIn("bounded-storage", verification_repo["scope"])
        graph_repo = next(n for n in graph["nodes"] if n["id"] == "sessions-component-prototype")
        self.assertTrue(
            any(
                ref.get("path") == "verification/sessions/bounded-storage/STATUS.md"
                for ref in graph_repo["evidence"]
            )
        )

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
        elf_summary = elf["summary"].lower()
        self.assertIn("static", elf_summary)
        self.assertIn("no loading/mapping/execution", elf_summary)
        self.assertIn("verification/elf/report.md", elf_summary)
        self.assertIn("verification/elf/placement-report.md", elf_summary)
        self.assertTrue(
            any(
                ref.get("path") == "verification/elf/REPORT.md" and ref.get("heading") == "Outcome"
                for ref in elf["evidence"]
            )
        )
        placement = by_id["RC-COMP-ELF-02"]
        self.assertEqual(placement["status"], "closed")
        self.assertEqual(placement["closure_scope"], "verified_static_policy_forged_plan_recheck_scope")
        self.assertEqual(placement["category"], "component_model_verification_finding")
        self.assertTrue(
            any(
                ref.get("path") == "verification/elf/PLACEMENT-REPORT.md"
                and ref.get("heading") == "Defects — forged/inconsistent `LoadPlan` rechecks"
                for ref in placement["evidence"]
            )
        )
        for heading in ("Verdict", "Historical failures rechecked against updated code"):
            self.assertTrue(
                any(
                    ref.get("path") == "verification/elf/RECHECK.md" and ref.get("heading") == heading
                    for ref in placement["evidence"]
                )
            )
        self.assertFalse(any(t.get("state") == "required" for t in placement["tests"]))
        status = v.load_json(ROOT, "coordination/status.json")
        model = status["component_models"]["elf"]
        self.assertEqual(model["source_path"], "components/elf")
        self.assertEqual(model["workstream_node"], "elf-load-plan-prototype")
        scope = " ".join(model["implemented_scope"]).lower()
        gaps = " ".join(model["remaining_verification_gaps"]).lower()
        self.assertIn("loadplan", scope.replace(" ", ""))
        self.assertIn("pt_load", scope.lower())
        self.assertIn("placement", scope)
        self.assertIn("rc-comp-elf-01", gaps)
        self.assertIn("no loading", gaps)
        self.assertTrue(
            any(
                ref.get("path") == "verification/elf/RECHECK.md" and ref.get("heading") == "Verdict"
                for ref in status["component_models"]["elf"]["evidence"]
            )
        )
        graph = v.load_json(ROOT, "coordination/dependency-graph.json")
        node = next(n for n in graph["nodes"] if n["id"] == "elf-load-plan-prototype")
        self.assertEqual(node["state"], "actual")
        self.assertIn("RC-COMP-ELF-01", node["root_causes"])
        self.assertIn("RC-COMP-ELF-02", node["root_causes"])
        registry = v.load_json(ROOT, "coordination/repositories.json")
        repo_ids = {e["id"] for e in registry["entries"]}
        self.assertIn("components-elf-model", repo_ids)
        self.assertIn("verification-elf", repo_ids)
        for path, heading in (
            ("components/elf/README.md", "What the validator checks"),
            ("components/elf/README.md", "Limits and non-claims"),
            ("components/elf/README.md", "Build, tests, and observed evidence"),
            ("verification/elf/REPORT.md", "Outcome"),
            ("verification/elf/PLACEMENT-REPORT.md", "Defects — forged/inconsistent `LoadPlan` rechecks"),
        ):
            headings = v.markdown_headings((ROOT / path).read_text(encoding="utf-8"))
            self.assertIn(heading, headings)
        for path in (
            "components/elf/evidence/test-run.txt",
            "components/elf/evidence/fixture-verification.txt",
            "components/elf/test.sh",
            "components/elf/tests/test_extract_fixtures.py",
            "components/elf/placement_tests.blood",
            "verification/elf/REPORT.md",
            "verification/elf/PLACEMENT-REPORT.md",
            "verification/elf/RECHECK.md",
            "verification/elf/evidence/placement-summary.txt",
            "verification/elf/evidence/recheck-summary.txt",
            "verification/elf/tests/placement_counterexamples.blood",
            "verification/elf/tests/placement_recheck_metadata_tests.blood",
        ):
            self.assertTrue((ROOT / path).is_file(), path)

    def test_ipc_journal_vm_components_published_at_e66dbc2_indexed(self) -> None:
        status = v.load_json(ROOT, "coordination/status.json")
        models = status["component_models"]
        impl = {item["id"]: item for item in status["implementation"]}
        expected = {
            "ipc": ("ipc-component-prototype", "components/ipc", "RC-COMP-IPC-01", "components-ipc", "components-ipc-model"),
            "journal": ("journal-component-prototype", "components/journal", "RC-COMP-JOURNAL-01", "components-journal", "components-journal-model"),
            "vm": ("vm-mapping-plan-prototype", "components/vm", "RC-COMP-VM-01", "components-vm", "components-vm-model"),
        }
        for key, (node_id, source, rid, impl_id, repo_id) in expected.items():
            self.assertIn(key, models)
            model = models[key]
            self.assertEqual(model["workstream_node"], node_id)
            self.assertEqual(model["source_path"], source)
            self.assertIn(rid, model["root_causes"])
            self.assertTrue(model["implemented_scope"])
            self.assertTrue(model["verification_scope"])
            self.assertIn("independent", " ".join(model["remaining_verification_gaps"]).lower())
            self.assertIn(rid, impl[impl_id]["known_root_causes"])
            self.assertEqual(impl[impl_id]["workstream_node"], node_id)
            self.assertTrue(any("evidence/" in ref.get("path", "") for ref in model["evidence"]))
        ipc_key = " ".join(models["ipc"]["implemented_scope"]).lower()
        journal_key = " ".join(models["journal"]["implemented_scope"]).lower()
        vm_key = " ".join(models["vm"]["implemented_scope"]).lower()
        self.assertIn("endpoint", ipc_key)
        self.assertIn("capability", ipc_key)
        self.assertIn("sequence", journal_key)
        self.assertIn("recovery", journal_key)
        self.assertIn("mapping-plan", vm_key)
        self.assertIn("elf", vm_key)
        self.assertIn("memory", vm_key)
        gaps = " ".join(models["vm"]["remaining_verification_gaps"]).lower()
        self.assertIn("page-table", gaps.lower())
        register = v.load_json(ROOT, "coordination/root-causes.json")
        by_id = {entry["id"]: entry for entry in register["entries"]}
        for rid in ("RC-COMP-IPC-01", "RC-COMP-JOURNAL-01", "RC-COMP-VM-01"):
            entry = by_id[rid]
            self.assertEqual(entry["status"], "open")
            self.assertEqual(entry["category"], "component_model_scope_gap")
            self.assertTrue(any(test.get("state") == "required" for test in entry["tests"]))
        self.assertIn("components/journal", by_id["RC-COMP-REC-01"]["summary"])
        graph = v.load_json(ROOT, "coordination/dependency-graph.json")
        nodes = {node["id"]: node for node in graph["nodes"]}
        for node_id, rid in (
            ("ipc-component-prototype", "RC-COMP-IPC-01"),
            ("journal-component-prototype", "RC-COMP-JOURNAL-01"),
            ("vm-mapping-plan-prototype", "RC-COMP-VM-01"),
        ):
            self.assertEqual(nodes[node_id]["state"], "actual")
            self.assertIn(rid, nodes[node_id]["root_causes"])
        edges = {(edge["from"], edge["to"], edge["relation"]) for edge in graph["edges"]}
        for required_edge in (
            ("ipc-component-prototype", "os-kernel-core", "validates"),
            ("recovery-component-prototype", "journal-component-prototype", "requires"),
            ("journal-component-prototype", "os-kernel-core", "validates"),
            ("elf-load-plan-prototype", "vm-mapping-plan-prototype", "requires"),
            ("memory-component-prototype", "vm-mapping-plan-prototype", "requires"),
            ("vm-mapping-plan-prototype", "os-kernel-core", "validates"),
        ):
            self.assertIn(required_edge, edges)
        registry = v.load_json(ROOT, "coordination/repositories.json")
        repo_ids = {entry["id"] for entry in registry["entries"]}
        for repo_id in ("components-ipc-model", "components-journal-model", "components-vm-model"):
            self.assertIn(repo_id, repo_ids)
        criteria = v.load_json(ROOT, "coordination/release-criteria.json")
        gates = {gate["id"]: gate for gate in criteria["gates"]}
        for gate_id, rid in (
            ("G-COMPAT", "RC-COMP-VM-01"),
            ("G-AGENTS", "RC-COMP-IPC-01"),
            ("G-UPDATES", "RC-COMP-JOURNAL-01"),
            ("G-SECURITY", "RC-COMP-IPC-01"),
            ("G-SECURITY", "RC-COMP-JOURNAL-01"),
            ("G-SECURITY", "RC-COMP-VM-01"),
            ("G-EVIDENCE", "RC-COMP-IPC-01"),
            ("G-EVIDENCE", "RC-COMP-JOURNAL-01"),
            ("G-EVIDENCE", "RC-COMP-VM-01"),
        ):
            self.assertIn(rid, gates[gate_id]["blocked_by_root_causes"])
        agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        for guide in ("components/ipc/AGENTS.md", "components/journal/AGENTS.md", "components/vm/AGENTS.md"):
            self.assertIn(guide, agents)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for guide in ("components/ipc/README.md", "components/journal/README.md", "components/vm/README.md"):
            self.assertIn(guide, readme)

    def test_scheduler_vfs_and_independent_verification_and_v3_boot_indexed(self) -> None:
        status = v.load_json(ROOT, "coordination/status.json")
        models = status["component_models"]
        impl = {item["id"]: item for item in status["implementation"]}
        for key, node_id, source, rid, impl_id in (
            ("scheduler", "scheduler-component-prototype", "components/scheduler", "RC-COMP-SCHED-01", "components-scheduler"),
            ("vfs", "vfs-component-prototype", "components/vfs", "RC-COMP-VFS-01", "components-vfs"),
        ):
            self.assertIn(key, models)
            model = models[key]
            self.assertEqual(model["workstream_node"], node_id)
            self.assertEqual(model["source_path"], source)
            self.assertIn(rid, model["root_causes"])
            self.assertIn(rid, impl[impl_id]["known_root_causes"])
            self.assertEqual(impl[impl_id]["workstream_node"], node_id)
            self.assertIn("independent", " ".join(model["verification_scope"]).lower())
            gaps = " ".join(model["remaining_verification_gaps"]).lower()
            self.assertTrue("no kernel" in gaps or "no host" in gaps or "no persistent" in gaps, gaps)
            self.assertTrue(any("verification/" in ref.get("path", "") for ref in model["evidence"]))
            self.assertTrue(any(test.get("path", "").startswith("verification/") and test.get("state") == "present" for test in model["tests"]))
        self.assertIn("scheduler", " ".join(models["scheduler"]["implemented_scope"]).lower())
        self.assertIn("starvation", " ".join(models["scheduler"]["implemented_scope"]).lower())
        self.assertIn("vfs", " ".join(models["vfs"]["implemented_scope"]).lower())
        self.assertIn("path resolution", " ".join(models["vfs"]["implemented_scope"]).lower())

        for key, marker in (("ipc", "7/7"), ("journal", "5/5"), ("vm", "46/46")):
            model = models[key]
            scope = " ".join(model["verification_scope"])
            self.assertIn(marker, scope, key)
            self.assertIn("independent", scope.lower(), key)
            self.assertNotIn("independent verification is pending", " ".join(model["remaining_verification_gaps"]).lower(), key)
            self.assertTrue(any("verification/" in ref.get("path", "") for ref in model["evidence"]), key)

        register = v.load_json(ROOT, "coordination/root-causes.json")
        by_id = {entry["id"]: entry for entry in register["entries"]}
        for rid, category in (
            ("RC-COMP-SCHED-01", "component_model_scope_gap"),
            ("RC-COMP-VFS-01", "component_model_scope_gap"),
            ("RC-BOOT-V3-01", "boot_verification_scope_finding"),
        ):
            entry = by_id[rid]
            self.assertEqual(entry["status"], "open_next_iteration" if rid.startswith("RC-BOOT") else "open", rid)
            self.assertEqual(entry["category"], category, rid)
            self.assertTrue(any(test.get("state") == "required" for test in entry["tests"]), rid)
        self.assertEqual(by_id["RC-BOOT-V2-01"]["status"], "open_next_iteration")
        self.assertIn("preserved", by_id["RC-BOOT-V2-01"]["summary"].lower())
        self.assertIn("self-run", by_id["RC-BOOT-V3-01"]["summary"].lower())
        self.assertIn("pending", by_id["RC-BOOT-V3-01"]["summary"].lower())
        self.assertIn("independent", by_id["RC-BOOT-V3-01"]["summary"].lower())
        self.assertIn("95 pass / 0 fail", by_id["RC-BOOT-V3-01"]["summary"].lower())
        self.assertIn("88 pass / 0 fail", by_id["RC-BOOT-V3-01"]["summary"].lower())
        self.assertIn("synthetic", by_id["RC-BOOT-V3-01"]["summary"].lower())
        self.assertFalse(any("cold-provision" in t.get("path", "") for t in by_id["RC-BOOT-V3-01"]["tests"]))
        self.assertTrue(any("test_v3_guest_early_map_rejection" in t.get("path", "") for t in by_id["RC-BOOT-V3-01"]["tests"]))
        for rid, marker in (
            ("RC-COMP-IPC-01", "7/7"),
            ("RC-COMP-JOURNAL-01", "5/5"),
            ("RC-COMP-VM-01", "46/46"),
        ):
            summary = by_id[rid]["summary"]
            self.assertIn(marker, summary, rid)
            self.assertIn("open", by_id[rid]["status"], rid)
            self.assertNotIn("Independent verification is pending", summary, rid)
            self.assertTrue(any("verification/" in ref.get("path", "") for ref in by_id[rid]["evidence"]), rid)

        boot = impl["boot-milestone"]
        summary = boot["summary"]
        for needle in ("bd5be4d7", "67550f54", "321f39c9", "809ddf3f", "fa6144fd", "7d0b9297", "56c97a2e"):
            self.assertIn(needle, summary)
        self.assertIn("pending", summary.lower())
        self.assertIn("self-run", summary.lower())
        self.assertIn("RC-BOOT-V2-01", boot["known_root_causes"])
        self.assertIn("RC-BOOT-V3-01", boot["known_root_causes"])
        self.assertIn("independent verification/boot/v3/report.md", summary.lower())
        self.assertIn("synthetic", summary.lower())
        self.assertTrue(any("verification/boot/v3/REPORT.md" == ref.get("path") for ref in boot["evidence"]))
        boot_suite = next(s for s in v.load_json(ROOT, "coordination/orchestration.json")["suites"] if s["id"] == "boot-artifacts")
        self.assertEqual(boot_suite["scope"], v.load_json(ROOT, "coordination/orchestration.json")["boot_artifacts"]["scope"])
        self.assertIn("v3", boot_suite["title"].lower())
        current_suite = next(s for s in v.load_json(ROOT, "coordination/orchestration.json")["suites"] if s["id"] == "boot-milestone-current")
        self.assertIn("v3", current_suite["title"].lower())
        self.assertIn("v3", current_suite["scope"].lower())

        graph = v.load_json(ROOT, "coordination/dependency-graph.json")
        nodes = {node["id"]: node for node in graph["nodes"]}
        edges = {(edge["from"], edge["to"], edge["relation"]) for edge in graph["edges"]}
        for node_id, rid in (
            ("scheduler-component-prototype", "RC-COMP-SCHED-01"),
            ("vfs-component-prototype", "RC-COMP-VFS-01"),
            ("boot-milestone", "RC-BOOT-V3-01"),
        ):
            self.assertEqual(nodes[node_id]["state"], "actual" if node_id != "boot-milestone" else "partial")
            self.assertIn(rid, nodes[node_id]["root_causes"])
        for required_edge in (
            ("scheduler-component-prototype", "os-kernel-core", "validates"),
            ("vfs-component-prototype", "os-kernel-core", "validates"),
        ):
            self.assertIn(required_edge, edges)

        registry = v.load_json(ROOT, "coordination/repositories.json")
        repo_ids = {entry["id"] for entry in registry["entries"]}
        for repo_id in (
            "components-scheduler-model",
            "components-vfs-model",
            "verification-ipc",
            "verification-journal",
            "verification-vm",
            "verification-scheduler",
            "verification-vfs",
        ):
            self.assertIn(repo_id, repo_ids)
        criteria = v.load_json(ROOT, "coordination/release-criteria.json")
        gates = {gate["id"]: gate for gate in criteria["gates"]}
        for gate_id, rid in (
            ("G-EVIDENCE", "RC-BOOT-V3-01"),
            ("G-EVIDENCE", "RC-COMP-SCHED-01"),
            ("G-EVIDENCE", "RC-COMP-VFS-01"),
            ("G-SECURITY", "RC-COMP-SCHED-01"),
            ("G-SECURITY", "RC-COMP-VFS-01"),
            ("G-AGENTS", "RC-COMP-SCHED-01"),
            ("G-COMPAT", "RC-COMP-VFS-01"),
            ("G-UPDATES", "RC-COMP-VFS-01"),
        ):
            self.assertIn(rid, gates[gate_id]["blocked_by_root_causes"])

        agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        for guide in ("components/scheduler/AGENTS.md", "components/vfs/AGENTS.md", "boot/V3-INTEGRATION-HANDOFF.md"):
            self.assertIn(guide, agents)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for guide in (
            "components/scheduler/README.md",
            "components/vfs/README.md",
            "verification/ipc/README.md",
            "verification/journal/README.md",
            "verification/vm/REPORT.md",
            "verification/scheduler/README.md",
            "verification/vfs/README.md",
            "boot/V3-INTEGRATION-HANDOFF.md",
        ):
            self.assertIn(guide, readme)

    def test_boot_v2_and_introspection_scoped_status(self) -> None:
        register = v.load_json(ROOT, "coordination/root-causes.json")
        by_id = {entry["id"]: entry for entry in register["entries"]}
        self.assertEqual(by_id["RC-BOOT-V2-01"]["status"], "open_next_iteration")
        self.assertEqual(by_id["RC-COMP-INTRO-01"]["status"], "closed")
        self.assertEqual(by_id["RC-COMP-INTRO-01"]["closure_scope"], "verified_host_policy_model_f1_f3_r1_r4_scope_only")
        status = v.load_json(ROOT, "coordination/status.json")
        impl = {item["id"]: item for item in status["implementation"]}
        boot = impl["boot-milestone"]
        self.assertIn("historical", boot["maturity"])
        self.assertIn("v2", boot["summary"].lower())
        self.assertIn("809ddf3f", boot["summary"])
        self.assertIn("fa6144fd", boot["summary"])
        self.assertIn("7d0b9297", boot["summary"])
        self.assertIn("56c97a2e", boot["summary"])
        intro = impl["components-introspection"]
        self.assertEqual(intro["status"], "prototype")
        self.assertIn("F1", intro["summary"])
        self.assertIn("independent", intro["summary"].lower())
        self.assertIn("R1-R4", intro["summary"])
        self.assertIn("VERDICT.md", " ".join(ref.get("path", "") for ref in intro["evidence"]))
        model = status["component_models"]["introspection"]
        self.assertEqual(model["source_path"], "components/introspection")
        self.assertEqual(model["workstream_node"], "introspection-component-prototype")
        self.assertIn("RC-COMP-INTRO-01", model["root_causes"])
        graph = v.load_json(ROOT, "coordination/dependency-graph.json")
        node = next(n for n in graph["nodes"] if n["id"] == "introspection-component-prototype")
        self.assertEqual(node["state"], "actual")
        self.assertIn("RC-COMP-INTRO-01", node["root_causes"])
        repositories = v.load_json(ROOT, "coordination/repositories.json")
        repo_ids = {e["id"] for e in repositories["entries"]}
        self.assertIn("components-introspection-model", repo_ids)
        self.assertIn("verification-introspection", repo_ids)
        for path in (
            "components/introspection/introspection.blood",
            "components/introspection/introspection_tests.blood",
            "components/introspection/conformance-probes.sh",
            "components/introspection/evidence/conformance-probes.txt",
            "verification/introspection/REPORT.md",
            "verification/introspection/RECHECK.md",
            "verification/introspection/VERDICT.md",
            "verification/introspection/evidence/summary.txt",
            "verification/introspection/evidence-r2/conformance-test-vm.log",
            "verification/introspection/test_r2.sh",
            "verification/introspection/tests_r2/r2_conformance_tests.blood",
            "boot/README.md",
            "boot/evidence/v2-test-run.txt",
            "boot/evidence/v2-artifacts.txt",
            "boot/evidence/v2-provenance.txt",
            "boot/MEMORY-HANDOFF.md",
            "boot/expected-sha256sums",
        ):
            self.assertTrue((ROOT / path).is_file(), path)

    def test_vfs_guest_v1_overlay_indexed_with_scope_labels(self) -> None:
        status = v.load_json(ROOT, "coordination/status.json")
        impl = {item["id"]: item for item in status["implementation"]}
        overlay_impl = impl["boot-vfs-guest-v1"]
        self.assertEqual(overlay_impl["workstream_node"], "vfs-guest-v1")
        self.assertEqual(overlay_impl["status"], "partial")
        self.assertIn("RC-BOOT-VFS-01", overlay_impl["known_root_causes"])
        overlay_evidence = {(ref.get("path"), ref.get("heading") or ref.get("contains")) for ref in overlay_impl["evidence"]}
        self.assertIn(("boot/vfs-guest-v1/README.md", "Status and non-claims (read carefully)"), overlay_evidence)
        self.assertIn(("boot/vfs-guest-v1/evidence/attempt4/README.md", "Evidence and immutable binding"), overlay_evidence)
        self.assertIn(("boot/vfs-guest-v1/evidence/static-checks.txt", "run_all_rc=0"), overlay_evidence)
        self.assertTrue(any(t.get("path", "").startswith("boot/vfs-guest-v1/") and t.get("state") == "present" for t in overlay_impl["tests"]))
        self.assertTrue(any(t.get("state") == "required" for t in overlay_impl["tests"]))
        boot_impl = impl["boot-milestone"]
        self.assertIn("RC-BOOT-VFS-01", boot_impl["known_root_causes"])
        self.assertIn("boot/vfs-guest-v1", boot_impl["summary"])

        register = v.load_json(ROOT, "coordination/root-causes.json")
        by_id = {entry["id"]: entry for entry in register["entries"]}
        rc = by_id["RC-BOOT-VFS-01"]
        self.assertEqual(rc["status"], "open")
        self.assertEqual(rc["category"], "boot_verification_scope_finding")
        summary_lower = rc["summary"].lower()
        self.assertIn("own self-run", summary_lower)
        self.assertIn("independent review pending", summary_lower)
        self.assertIn("no booted-os", summary_lower)
        self.assertIn("no artifact namespace/pin", summary_lower)
        rc_paths = {ref.get("path") for ref in rc["evidence"]}
        self.assertIn("boot/vfs-guest-v1/evidence/attempt4/README.md", rc_paths)
        self.assertIn("boot/vfs-guest-v1/evidence/static-checks.txt", rc_paths)

        graph = v.load_json(ROOT, "coordination/dependency-graph.json")
        nodes = {node["id"]: node for node in graph["nodes"]}
        edges = {(edge["from"], edge["to"], edge["relation"]) for edge in graph["edges"]}
        node = nodes["vfs-guest-v1"]
        self.assertEqual(node["state"], "partial")
        self.assertIn("RC-BOOT-VFS-01", node["root_causes"])
        self.assertIn(("vfs-guest-v1", "vfs-component-prototype", "validates"), edges)
        self.assertIn(("vfs-guest-v1", "os-kernel-core", "validates"), edges)

        registry = v.load_json(ROOT, "coordination/repositories.json")
        entries = {entry["id"]: entry for entry in registry["entries"]}
        repo = entries["boot-vfs-guest-v1"]
        self.assertEqual(repo["path"], "boot/vfs-guest-v1")
        self.assertIn("attempt-4 own self-run", repo["scope"])
        self.assertIn("independent review pending", repo["scope"])
        self.assertIn("boot/vfs-guest-v1", entries["boot-prototype"]["scope"])

        manifest = v.load_json(ROOT, "coordination/manifest.json")
        manifest_ids = {a["id"] for a in manifest["artifacts"]}
        for aid in (
            "boot_vfs_guest_v1_readme",
            "boot_vfs_guest_v1_attempt4_readme",
            "boot_vfs_guest_v1_static_checks",
            "boot_vfs_guest_v1_verify_public_evidence",
        ):
            self.assertIn(aid, manifest_ids)
        root_paths = {entry["path"] for entry in manifest["authoritative_evidence_roots"]}
        self.assertIn("boot/vfs-guest-v1/evidence/attempt4/README.md", root_paths)

        criteria = v.load_json(ROOT, "coordination/release-criteria.json")
        gate = next(g for g in criteria["gates"] if g["id"] == "G-EVIDENCE")
        self.assertIn("RC-BOOT-VFS-01", gate["blocked_by_root_causes"])
        self.assertTrue(any("boot/vfs-guest-v1" in req for req in gate["requirements"]))
        self.assertTrue(any("boot/vfs-guest-v1" in val for val in gate["validation"]))

    def test_stack_analysis_public_candidate_indexed_with_scope_labels(self) -> None:
        status = v.load_json(ROOT, "coordination/status.json")
        impl = {item["id"]: item for item in status["implementation"]}
        stack_impl = impl["boot-stack-analysis"]
        self.assertEqual(stack_impl["workstream_node"], "stack-analysis")
        self.assertEqual(stack_impl["status"], "partial")
        self.assertIn("RC-BOOT-STACK-01", stack_impl["known_root_causes"])
        stack_evidence = {
            (ref.get("path"), ref.get("heading"), ref.get("json_pointer"), ref.get("json_contains"), ref.get("contains"))
            for ref in stack_impl["evidence"]
        }
        self.assertTrue(any(
            ref[0] == "verification/boot/stack-analysis/README.md"
            and ref[1] == "Source-only fixture policy"
            for ref in stack_evidence
        ))
        self.assertIn(
            ("verification/boot/stack-analysis/evidence/scope-unknowns-134.json",
             None, "/artifacts/guest-tasks-payload/status", "UNKNOWN", None),
            stack_evidence,
        )
        self.assertTrue(any(
            t.get("path", "").startswith("verification/boot/stack-analysis/")
            and t.get("state") == "present" for t in stack_impl["tests"]
        ))
        self.assertTrue(any(t.get("state") == "required" for t in stack_impl["tests"]))
        boot_impl = impl["boot-milestone"]
        self.assertIn("RC-BOOT-STACK-01", boot_impl["known_root_causes"])
        self.assertIn("verification/boot/stack-analysis", boot_impl["summary"])

        register = v.load_json(ROOT, "coordination/root-causes.json")
        by_id = {entry["id"]: entry for entry in register["entries"]}
        rc = by_id["RC-BOOT-STACK-01"]
        self.assertEqual(rc["status"], "open")
        self.assertEqual(rc["category"], "boot_verification_scope_finding")
        self.assertIn("verification/boot/stack-analysis", rc["summary"])
        self.assertIn("binary", rc["summary"].lower())
        self.assertIn("full_stack_safety_pass=false", rc["summary"])
        self.assertIn("outside configured preserve paths", rc["summary"])
        rc_paths = {ref.get("path") for ref in rc["evidence"]}
        self.assertIn("verification/boot/stack-analysis/evidence/scope-unknowns-134.json", rc_paths)
        self.assertIn("verification/boot/stack-analysis/evidence/binary-eligibility-134.json", rc_paths)
        self.assertTrue(any(t.get("state") == "required" for t in rc["tests"]))

        graph = v.load_json(ROOT, "coordination/dependency-graph.json")
        nodes = {node["id"]: node for node in graph["nodes"]}
        edges = {(edge["from"], edge["to"], edge["relation"]) for edge in graph["edges"]}
        node = nodes["stack-analysis"]
        self.assertEqual(node["state"], "partial")
        self.assertIn("RC-BOOT-STACK-01", node["root_causes"])
        self.assertIn(("stack-analysis", "boot-milestone", "validates"), edges)
        self.assertIn("RC-BOOT-STACK-01", nodes["boot-milestone"]["root_causes"])

        registry = v.load_json(ROOT, "coordination/repositories.json")
        entries = {entry["id"]: entry for entry in registry["entries"]}
        repo = entries["verification-boot-stack-analysis"]
        self.assertEqual(repo["path"], "verification/boot/stack-analysis")
        self.assertIn("source-only", repo["scope"])
        self.assertIn("outside configured preserve paths", repo["scope"])
        self.assertIn("verification/boot/stack-analysis", entries["boot-prototype"]["scope"])

        manifest = v.load_json(ROOT, "coordination/manifest.json")
        manifest_ids = {a["id"] for a in manifest["artifacts"]}
        for aid in (
            "verification_boot_stack_analysis_readme",
            "verification_boot_stack_analysis_status",
            "verification_boot_stack_analysis_tests",
            "verification_boot_stack_analysis_verifier",
        ):
            self.assertIn(aid, manifest_ids)
        root_paths = {entry["path"] for entry in manifest["authoritative_evidence_roots"]}
        self.assertIn("verification/boot/stack-analysis/evidence/scope-unknowns-134.json", root_paths)

        criteria = v.load_json(ROOT, "coordination/release-criteria.json")
        gate = next(g for g in criteria["gates"] if g["id"] == "G-EVIDENCE")
        self.assertIn("RC-BOOT-STACK-01", gate["blocked_by_root_causes"])
        self.assertTrue(any("verification/boot/stack-analysis" in req for req in gate["requirements"]))
        self.assertTrue(any("verification/boot/stack-analysis" in val for val in gate["validation"]))

        config = v.load_json(ROOT, "coordination/orchestration.json")
        preserve_paths = {
            path.rstrip("/") for suite in config["suites"] for path in suite.get("preserve_paths", [])
        }
        target = "verification/boot/stack-analysis"
        self.assertFalse(any(
            target == path or target.startswith(path + "/") for path in preserve_paths
        ))
        profiles = v.load_json(ROOT, "coordination/evidence/orchestration/input-profiles.json")
        for name in ("public_checkout", "hydrated_inputs"):
            self.assertFalse(any(
                rel == target or rel.startswith(target + "/")
                for rel in profiles["profiles"][name]["inputs"]
            ))

        coord_readme = (ROOT / "coordination" / "README.md").read_text(encoding="utf-8")
        self.assertIn("verification/boot/stack-analysis/", coord_readme)
        self.assertIn("outside configured preserve paths", coord_readme)
        self.assertNotIn("untracked stack-analysis overlays", coord_readme)
        orch_readme = (
            ROOT / "coordination" / "evidence" / "orchestration" / "README.md"
        ).read_text(encoding="utf-8")
        self.assertIn("stack-analysis/ adds no orchestration suite", orch_readme)
        self.assertNotIn("guest/stack-analysis overlays", orch_readme)

        stack_readme = (ROOT / "verification/boot/stack-analysis/README.md").read_text(encoding="utf-8")
        self.assertIn("scratch copy of the checkout", stack_readme)
        self.assertIn("verify.py --root .", stack_readme)
        stack_status = (ROOT / "verification/boot/stack-analysis/STATUS.md").read_text(encoding="utf-8")
        self.assertNotIn("Public promotion into tracked verification paths", stack_status)
        self.assertIn("commit 96a4191", stack_status)

    def test_fdtable_public_candidate_indexed_with_scope_labels(self) -> None:
        status = v.load_json(ROOT, "coordination/status.json")
        models = status["component_models"]
        impl = {item["id"]: item for item in status["implementation"]}
        self.assertIn("fdtable", models)
        model = models["fdtable"]
        self.assertEqual(model["workstream_node"], "fdtable-component-prototype")
        self.assertEqual(model["source_path"], "components/fdtable")
        self.assertIn("RC-COMP-FDTABLE-01", model["root_causes"])
        self.assertIn("RC-COMP-VFS-01", model["root_causes"])
        model_scope = " ".join(model["implemented_scope"]).lower()
        model_verify = " ".join(model["verification_scope"]).lower()
        model_gaps = " ".join(model["remaining_verification_gaps"]).lower()
        self.assertIn("descriptor", model_scope)
        self.assertIn("open-file-description", model_scope)
        self.assertIn("independent reproduction", model_verify)
        self.assertIn("independent review", model_verify)
        self.assertIn("missing pipe integration", model_gaps)
        self.assertIn("missing kernel enforcement", model_gaps)
        self.assertIn("missing syscalls", model_gaps)
        model_evidence = {
            (ref.get("path"), ref.get("heading"), ref.get("json_pointer"), ref.get("json_contains"), ref.get("contains"))
            for ref in model["evidence"]
        }
        self.assertTrue(any(
            ref[0] == "components/fdtable/README.md"
            and ref[1] == "Carried warm-only host evidence and independent reproduction"
            for ref in model_evidence
        ))
        self.assertIn(
            ("components/fdtable/evidence/ready.json", None, None, None, "PASS pins_check rc=0"),
            model_evidence,
        )
        self.assertIn(
            ("components/fdtable/evidence/repro_check.log", None, None, None, "repro-check: PASS errors=0"),
            model_evidence,
        )
        self.assertTrue(any(t.get("path", "").startswith("components/fdtable/") and t.get("state") == "present" for t in model["tests"]))
        self.assertTrue(any(t.get("path") == "verification/security/tests/test_fdtable_enforcement.py" and t.get("state") == "required" for t in model["tests"]))

        fdtable_impl = impl["components-fdtable"]
        self.assertEqual(fdtable_impl["status"], "prototype")
        self.assertEqual(fdtable_impl["workstream_node"], "fdtable-component-prototype")
        self.assertIn("RC-COMP-FDTABLE-01", fdtable_impl["known_root_causes"])
        impl_summary = fdtable_impl["summary"].lower()
        self.assertIn("independent review pending", impl_summary)
        self.assertIn("missing pipe integration", impl_summary)
        self.assertIn("kernel enforcement", impl_summary)
        self.assertIn("syscall abi", impl_summary)
        self.assertIn("warm-only host", impl_summary)

        register = v.load_json(ROOT, "coordination/root-causes.json")
        by_id = {entry["id"]: entry for entry in register["entries"]}
        rc = by_id["RC-COMP-FDTABLE-01"]
        self.assertEqual(rc["status"], "open")
        self.assertEqual(rc["category"], "component_model_scope_gap")
        self.assertEqual(rc["severity"], "high")
        rc_summary = rc["summary"].lower()
        for needle in (
            "independent review remains pending",
            "missing pipe integration",
            "missing kernel enforcement",
            "missing syscall abi",
            "outside configured preserve paths",
            "orchestration profiles do not include it",
            "warm-only host",
            "no cold/qemu/guest",
        ):
            self.assertIn(needle, rc_summary)
        rc_paths = {ref.get("path") for ref in rc["evidence"]}
        for path in (
            "components/fdtable/evidence/warm-only/README.md",
            "components/fdtable/evidence/independent-repro/README.md",
            "components/fdtable/evidence/runtime_reconciliation.json",
            "components/fdtable/evidence/earliest_failures.txt",
            "components/fdtable/provenance/failed-tested/heavy_result.json",
        ):
            self.assertIn(path, rc_paths)
        self.assertTrue(any(
            ref.get("path") == "components/fdtable/evidence/runtime_reconciliation.json"
            and ref.get("json_pointer") == "/preserved_runtime/verdict"
            and ref.get("json_contains") == "FAIL at first heavy compiler check; no retry performed"
            for ref in rc["evidence"]
        ))
        self.assertTrue(any(
            ref.get("path") == "components/fdtable/provenance/failed-tested/heavy_result.json"
            and ref.get("json_pointer") == "/status"
            and ref.get("json_contains") == "FAIL"
            for ref in rc["evidence"]
        ))
        self.assertTrue(any(t.get("state") == "present" for t in rc["tests"]))
        self.assertTrue(any(t.get("state") == "required" for t in rc["tests"]))
        for related in ("RC-COMP-VFS-01", "RC-COMP-PIPE-01"):
            self.assertIn(related, rc["related"])

        graph = v.load_json(ROOT, "coordination/dependency-graph.json")
        nodes = {node["id"]: node for node in graph["nodes"]}
        edges = {(edge["from"], edge["to"], edge["relation"]) for edge in graph["edges"]}
        node = nodes["fdtable-component-prototype"]
        self.assertEqual(node["state"], "actual")
        self.assertIn("RC-COMP-FDTABLE-01", node["root_causes"])
        self.assertIn("RC-COMP-VFS-01", node["root_causes"])
        self.assertIn(("fdtable-component-prototype", "vfs-component-prototype", "requires"), edges)
        self.assertIn(("fdtable-component-prototype", "os-kernel-core", "validates"), edges)

        registry = v.load_json(ROOT, "coordination/repositories.json")
        entries = {entry["id"]: entry for entry in registry["entries"]}
        repo = entries["components-fdtable-model"]
        self.assertEqual(repo["path"], "components/fdtable")
        self.assertEqual(repo["kind"], "actual_local")
        repo_scope = repo["scope"].lower()
        for needle in ("pipe integration", "kernel enforcement", "syscall abi", "outside configured preserve paths"):
            self.assertIn(needle, repo_scope)

        manifest = v.load_json(ROOT, "coordination/manifest.json")
        manifest_ids = {a["id"]: a for a in manifest["artifacts"]}
        self.assertIn("fdtable_component_model_guide", manifest_ids)
        self.assertEqual(manifest_ids["fdtable_component_model_guide"]["path"], "components/fdtable/README.md")
        root_paths = {entry["path"] for entry in manifest["authoritative_evidence_roots"]}
        self.assertIn("components/fdtable/README.md", root_paths)

        criteria = v.load_json(ROOT, "coordination/release-criteria.json")
        gate = next(g for g in criteria["gates"] if g["id"] == "G-EVIDENCE")
        self.assertIn("RC-COMP-FDTABLE-01", gate["blocked_by_root_causes"])
        self.assertTrue(any("components/fdtable" in req for req in gate["requirements"]))
        self.assertTrue(any("components/fdtable" in val for val in gate["validation"]))

        config = v.load_json(ROOT, "coordination/orchestration.json")
        preserve_paths = sorted({
            path.rstrip("/") for suite in config["suites"] for path in suite.get("preserve_paths", [])
        })
        target = "components/fdtable"
        self.assertFalse(any(
            target == path or target.startswith(path + "/") for path in preserve_paths
        ))
        profiles = v.load_json(ROOT, "coordination/evidence/orchestration/input-profiles.json")
        for name in ("public_checkout", "hydrated_inputs"):
            self.assertEqual(sorted(profiles["profiles"][name]["inputs"]), preserve_paths)
            self.assertFalse(any(
                rel == target or rel.startswith(target + "/")
                for rel in profiles["profiles"][name]["inputs"]
            ))

        coord_readme = (ROOT / "coordination" / "README.md").read_text(encoding="utf-8")
        self.assertIn("components/fdtable/", coord_readme)
        self.assertIn("RC-COMP-FDTABLE-01", coord_readme)
        self.assertIn("outside configured preserve paths", coord_readme)
        orch_readme = (
            ROOT / "coordination" / "evidence" / "orchestration" / "README.md"
        ).read_text(encoding="utf-8")
        self.assertIn("components/fdtable/", orch_readme)
        self.assertIn("adds no orchestration suite", orch_readme)

    def test_serial_model_frozen_evaluation_shim_and_final_profiles_indexed(self) -> None:
        status = v.load_json(ROOT, "coordination/status.json")
        models = status["component_models"]
        impl = {item["id"]: item for item in status["implementation"]}
        self.assertIn("serial", models)
        serial = models["serial"]
        self.assertEqual(serial["workstream_node"], "serial-component-prototype")
        self.assertEqual(serial["source_path"], "components/serial")
        self.assertIn("RC-COMP-SERIAL-01", serial["root_causes"])
        self.assertIn("RC-COMP-SERIAL-01", impl["components-serial"]["known_root_causes"])
        self.assertTrue(any("components/serial/" in ref.get("path", "") for ref in serial["evidence"]))
        self.assertTrue(any(t.get("path", "").startswith("components/serial/") and t.get("state") == "present" for t in serial["tests"]))
        self.assertFalse(any("verification/serial" in json.dumps(x) for x in (serial, impl["components-serial"])))

        register = v.load_json(ROOT, "coordination/root-causes.json")
        by_id = {entry["id"]: entry for entry in register["entries"]}
        serial_rc = by_id["RC-COMP-SERIAL-01"]
        self.assertEqual(serial_rc["status"], "open")
        self.assertEqual(serial_rc["category"], "component_model_scope_gap")
        self.assertFalse(any("verification/serial" in ref.get("path", "") for ref in serial_rc["evidence"]))
        self.assertFalse(any("verification/serial" in t.get("path", "") for t in serial_rc["tests"]))
        self.assertTrue(any(t.get("state") == "required" for t in serial_rc["tests"]))

        graph = v.load_json(ROOT, "coordination/dependency-graph.json")
        nodes = {node["id"]: node for node in graph["nodes"]}
        edges = {(edge["from"], edge["to"], edge["relation"]) for edge in graph["edges"]}
        self.assertEqual(nodes["serial-component-prototype"]["state"], "actual")
        self.assertIn("RC-COMP-SERIAL-01", nodes["serial-component-prototype"]["root_causes"])
        self.assertIn(("serial-component-prototype", "os-kernel-core", "validates"), edges)

        repositories = v.load_json(ROOT, "coordination/repositories.json")
        repo_ids = {entry["id"] for entry in repositories["entries"]}
        self.assertIn("components-serial-model", repo_ids)
        self.assertNotIn("verification-serial", repo_ids)
        self.assertIn("verification-boot-v3", repo_ids)
        eval_repo = next(entry for entry in repositories["entries"] if entry["id"] == "evaluation")
        eval_evidence = {(ref.get("path"), ref.get("contains")) for ref in eval_repo["evidence"]}
        self.assertIn(("evaluation/results/blood-current-source-v2-archived-check/evidence.json", None), eval_evidence)
        self.assertIn(("evaluation/results/blood-current-source-v3-check/evidence.json", None), eval_evidence)
        self.assertIn(("evaluation/bloodos_eval/blood_smoke.py", "_apply_v2_checkout_cache_compat_shim"), eval_evidence)

        ev_impl = impl["evaluation-framework"]
        self.assertIn("current_source_v2_pass", ev_impl["summary"])
        self.assertIn("current_source_v3_pass", ev_impl["summary"])
        self.assertIn("compatibility shim", ev_impl["summary"].lower())
        self.assertIn("warm-only", ev_impl["summary"].lower())
        ev_evidence_paths = {ref.get("path") for ref in ev_impl["evidence"]}
        self.assertIn("evaluation/results/blood-current-source-v2-archived-check/evidence.json", ev_evidence_paths)
        self.assertIn("evaluation/results/blood-current-source-v3-check/evidence.json", ev_evidence_paths)
        self.assertIn("evaluation/V3_HANDOFF.md", ev_evidence_paths)

        eval_rc = by_id["RC-CROSS-EVAL-01"]
        self.assertIn("compatibility shim", eval_rc["summary"].lower())
        self.assertIn("current_source_v2_pass", eval_rc["summary"])
        self.assertIn("current_source_v3_pass", eval_rc["summary"])
        rc_paths = {ref.get("path") for ref in eval_rc["evidence"]}
        self.assertIn("evaluation/results/blood-current-source-v2-archived-check/evidence.json", rc_paths)
        self.assertIn("evaluation/results/blood-current-source-v3-check/evidence.json", rc_paths)
        self.assertIn("evaluation/bloodos_eval/blood_smoke.py", rc_paths)

        manifest = v.load_json(ROOT, "coordination/manifest.json")
        root_paths = {entry["path"] for entry in manifest["authoritative_evidence_roots"]}
        for path in (
            "verification/boot/v3/REPORT.md",
            "components/serial/README.md",
            "components/serial/evidence/test-run.txt",
            "evaluation/results/blood-current-source-v2-archived-check/evidence.json",
            "evaluation/results/blood-current-source-v3-check/evidence.json",
            "evaluation/V3_HANDOFF.md",
            "evaluation/bloodos_eval/blood_smoke.py",
        ):
            self.assertIn(path, root_paths)
        self.assertFalse(any("verification/serial" in path for path in root_paths))
        self.assertFalse(any("COLD-PROVISION" in path or "cold-provision" in path for path in root_paths))

        config = v.load_json(ROOT, "coordination/orchestration.json")
        suites = {suite["id"]: suite for suite in config["suites"]}
        self.assertIn("serial-model", suites)
        self.assertNotIn("verification-serial", suites)
        self.assertIn("evaluation-v3-current-source", suites)
        v3 = suites["evaluation-v3-current-source"]
        self.assertFalse(v3["default_enabled"])
        self.assertIn("--v3-current-source-check", next(s for s in v3["steps"] if s["name"] == "v3-current-source-evaluation")["argv"])
        all_preserve = sorted({p for suite in config["suites"] for p in suite.get("preserve_paths", [])})
        self.assertIn("components/serial", all_preserve)
        self.assertNotIn("verification/serial", all_preserve)

        profiles = v.load_json(ROOT, "coordination/evidence/orchestration/input-profiles.json")
        for name in ("public_checkout", "hydrated_inputs"):
            self.assertEqual(sorted(profiles["profiles"][name]["inputs"]), all_preserve)
        deferred = v.load_json(ROOT, "coordination/evidence/orchestration/freshness-deferred.json")
        self.assertNotIn("profile_refresh_deferred", deferred)
        self.assertEqual(deferred["profiles_source"], "input-profiles.json")

        agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        coord_readme = (ROOT / "coordination/README.md").read_text(encoding="utf-8")
        self.assertIn("components/serial/AGENTS.md", agents)
        self.assertIn("components/serial/README.md", readme)
        self.assertIn("verification/boot/v3/REPORT.md", readme)
        self.assertIn("## Publication instructions", coord_readme)
        self.assertIn("verification/serial", coord_readme)
        self.assertNotIn("verification/serial/README.md", readme)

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
        with _scratch_dir() as tmp:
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
        with _scratch_dir() as tmp:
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
        with _scratch_dir() as tmp:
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
        with _scratch_dir() as tmp:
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
        with _scratch_dir() as tmp:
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
        with _scratch_dir() as tmp:
            root = Path(tmp)
            (root / "coordination").mkdir()
            (root / "README.md").write_text("[missing](no-such-file.md)\n", encoding="utf-8")
            (root / "AGENTS.md").write_text("# rules\n", encoding="utf-8")
            with self.assertRaises(v.CoordinationError):
                v.validate_markdown_links(root)

    def test_banned_metric_key_is_rejected(self) -> None:
        with _scratch_dir() as tmp:
            root = Path(tmp)
            (root / "coordination").mkdir()
            (root / "coordination/x.json").write_text(json.dumps({"counts": {"a": 1}}), encoding="utf-8")
            with self.assertRaises(v.CoordinationError):
                v.validate_no_duplicated_metrics(root)


if __name__ == "__main__":
    unittest.main()
