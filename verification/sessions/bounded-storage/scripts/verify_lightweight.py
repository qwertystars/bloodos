#!/usr/bin/env python3
"""Lightweight static/model verification for the portable comparison lane.

No Blood compiler, lint, VM/native test, build, QEMU, scope, heavy job, Git
write, external scratch, delegation, or waits. Verifies pinned inputs, clean
isolated per-variant staging, fixture discovery, separate incompatible
policies, classified expected outcomes, deterministic oracle rerun, and
refusal of missing, stale, malformed, or unexpected gated results.
"""
from __future__ import annotations

import copy
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_lib as lib  # noqa: E402
import snapshot_lib as snap  # noqa: E402

WORK = lib.WORK
ROOT = lib.ROOT
SCRIPTS = lib.SCRIPTS
FIXTURES = lib.FIXTURES
EVIDENCE = lib.EVIDENCE

RESERVATION_BINDINGS = {
    "published_host": [
        "let _c0 = r.create_session(sessions.SessionKind.HeadlessAgent)?",
    ],
    "ready": [
        "let _h = r.create_session(sessions.SessionKind.Human)?",
        "let _gh = g.create_session(sessions.SessionKind.Human)?",
        "let _c0 = r.create_session(sessions.SessionKind.HeadlessAgent)?",
        "let _gc = g.create_session(sessions.SessionKind.HeadlessAgent)?",
    ],
    "quota_release": [
        "let _h = r.create_session(sessions.SessionKind.Human)?",
        "let _gh = g.create_session(sessions.SessionKind.Human)?",
        "let _c0 = r.create_session(sessions.SessionKind.HeadlessAgent)?",
        "let _gc = g.create_session(sessions.SessionKind.HeadlessAgent)?",
    ],
}
ID_ALLOCATION_ASSERTIONS = {
    "published_host": ["sessions.SessionId.raw(h2) == 5u64"],
    "ready": [
        "sessions.SessionId.raw(s9) == 9u64",
        "sessions.SessionId.raw(s10) == 10u64",
        "sessions.SessionId.raw(h2) == 5u64",
    ],
    "quota_release": [
        "sessions.SessionId.raw(s9) == 9u64",
        "sessions.SessionId.raw(s10) == 10u64",
        "sessions.SessionId.raw(h2) == 5u64",
    ],
}


def unused_non_underscore_locals(text: str) -> list[str]:
    """Return test:binding entries for non-underscore locals never read later."""
    unused: list[str] = []
    for test_name, body in lib.extract_tests(text).items():
        for match in re.finditer(r"(?m)^\s*let\s+([A-Za-z]\w*)\s*=", body):
            name = match.group(1)
            line_start = body.rfind("\n", 0, match.start()) + 1
            line_end = body.find("\n", match.end())
            if line_end == -1:
                line_end = len(body)
            rest = body[:line_start] + body[line_end + 1:]
            if not re.search(r"\b" + re.escape(name) + r"\b", rest):
                unused.append(f"{test_name}:{name}")
    return unused


def oracle_output_hashes(root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise AssertionError(f"symlink in oracle output: {path}")
        if path.is_file():
            out[path.relative_to(root).as_posix()] = lib.sha256_file(path)
    return dict(sorted(out.items()))


def balanced(text: str) -> tuple[bool, str]:
    pairs = {")": "(", "]": "[", "}": "{"}
    stack: list[str] = []
    i = 0
    in_string = False
    in_line_comment = False
    in_block_comment = False
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_string:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == '"':
            in_string = True
            i += 1
            continue
        if ch in "([{":
            stack.append(ch)
        elif ch in ")]}":
            if not stack or stack[-1] != pairs[ch]:
                return False, f"unexpected {ch} at offset {i}"
            stack.pop()
        i += 1
    if in_string or in_block_comment:
        return False, "unterminated string/comment"
    if stack:
        return False, f"unclosed {''.join(stack)}"
    return True, "balanced"


def source_symbols(variant_dir: Path) -> tuple[set[str], set[str], set[str], str]:
    source_files = [
        p
        for p in sorted(variant_dir.glob("*.blood"))
        if not any(tok in p.name for tok in ("test", "fixture", "demo"))
    ]
    all_text = "\n".join(p.read_text(encoding="utf-8") for p in source_files)
    types = set(re.findall(r"pub\s+(?:struct|enum)\s+(\w+)", all_text))
    methods = set(re.findall(r"pub\s+fn\s+(\w+)\.(\w+)\s*\(", all_text))
    consts = set(re.findall(r"pub\s+const\s+(\w+)", all_text))
    enum_variants = set()
    for name in re.findall(r"pub\s+enum\s+(\w+)", all_text):
        m = re.search(r"pub\s+enum\s+" + re.escape(name) + r"\s*\{(.*?)\n\}", all_text, re.S)
        if not m:
            continue
        for line in m.group(1).splitlines():
            s = line.strip()
            if not s or s.startswith("//"):
                continue
            head = re.split(r"[\s,{]", s)[0]
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", head):
                enum_variants.add(f"{name}.{head}")
    return types, methods, consts, "\n".join([all_text, json.dumps(sorted(enum_variants))])


def check_fixture_api(fixture_text: str, variant_dir: Path) -> list[str]:
    types, methods, consts, raw = source_symbols(variant_dir)
    issues: list[str] = []
    for type_name, method_name in sorted(set(re.findall(r"sessions\.(\w+)\.(\w+)\s*\(", fixture_text))):
        if method_name.startswith("_"):
            continue
        if type_name in types:
            if (type_name, method_name) not in methods:
                if f"{type_name}.{method_name}" not in raw:
                    issues.append(f"missing method sessions.{type_name}.{method_name}")
        else:
            issues.append(f"unknown type sessions.{type_name} for .{method_name}()")
    for type_name, member in sorted(set(re.findall(r"sessions\.(\w+)\.(\w+)\b(?!\s*\()", fixture_text))):
        if type_name in types and (type_name, member) in methods:
            continue
        if type_name in types and member in ("from_raw", "raw", "none", "view_only", "control", "all"):
            continue
        token = f"{type_name}.{member}"
        if token not in raw:
            issues.append(f"missing enum/const member sessions.{token}")
    for name in sorted(set(re.findall(r"sessions\.([A-Z]\w*)", fixture_text))):
        if name not in types and name not in consts:
            issues.append(f"unknown sessions type/const {name}")
    return issues


def main() -> int:
    checks: list[str] = []
    failures: list[str] = []

    def require(ok: bool, name: str, detail: str = "") -> None:
        if ok:
            checks.append(f"PASS {name}")
        else:
            failures.append(f"FAIL {name}: {detail}")

    # ---- layout/syntax ---------------------------------------------------
    expected_work = ROOT / "verification" / "sessions" / "bounded-storage"
    require(WORK == expected_work and not WORK.is_symlink(), "lane_path_exact")
    for directory in (SCRIPTS, FIXTURES, EVIDENCE):
        require(directory.is_dir() and not directory.is_symlink(), f"dir:{directory.name}")
    required = [
        WORK / "README.md",
        WORK / "STATUS.md",
        WORK / "scripts" / "compare_lib.py",
        WORK / "scripts" / "oracle.py",
        WORK / "scripts" / "make_pins.py",
        WORK / "scripts" / "stage.py",
        WORK / "scripts" / "validate_results.py",
        WORK / "scripts" / "run_gated.py",
        WORK / "scripts" / "verify_lightweight.py",
        WORK / "scripts" / "compare_transcripts.py",
        WORK / "scripts" / "make_transcript_expectations.py",
        WORK / "scripts" / "compare_state_transcripts.py",
        WORK / "scripts" / "make_state_transcript_expectations.py",
        WORK / "scripts" / "make_snapshot.py",
        WORK / "scripts" / "verify_snapshot.py",
        WORK / "scripts" / "snapshot_lib.py",
        WORK / "scripts" / "sync_frozen_fixtures.py",
        WORK / "scripts" / "archive_first_failure.py",
        WORK / "scripts" / "archive_attempt2_failure.py",
        WORK / "scripts" / "internal" / "lifetime_oracle.py",
        WORK / "scripts" / "internal" / "quota_model_oracle.py",
        WORK / "scripts" / "internal" / "state_explore.py",
        WORK / "scripts" / "internal" / "state_model.py",
        FIXTURES / "comparison.json",
        FIXTURES / "expected-outcomes.json",
        FIXTURES / "transcript-expectations.json",
        FIXTURES / "state-transcript-expectations.json",
        FIXTURES / "quota-owner-assertion.patch",
        WORK / "inputs" / "deltas" / "ready" / "sessions.blood.patch",
        WORK / "inputs" / "deltas" / "quota_release" / "sessions.blood.patch",
        WORK / "inputs" / "deltas" / "published_host" / "interleaving_published_host_fixtures.blood",
        WORK / "inputs" / "deltas" / "ready" / "interleaving_ready_fixtures.blood",
        WORK / "inputs" / "deltas" / "quota_release" / "interleaving_quota_fixtures.blood",
        WORK / "snapshot" / "MANIFEST.sha256",
        WORK / "pins.json",
        WORK / "tests" / "test_mocked_gated.py",
        WORK / "tests" / "test_portability_regressions.py",
        WORK / "tests" / "test_complete_binding_regressions.py",
        WORK / "tests" / "test_private_cache_regressions.py",
        WORK / "tests" / "test_fixture_owner_regressions.py",
    ]
    for path in required:
        require(path.is_file() and not path.is_symlink(), f"required:{path.relative_to(WORK)}")
    for script_name in ("make_snapshot.py", "verify_snapshot.py"):
        script_path = SCRIPTS / script_name
        executable = False
        if script_path.is_file() and not script_path.is_symlink():
            executable = bool(stat.S_IMODE(script_path.stat().st_mode) & stat.S_IXUSR)
        require(
            executable,
            f"executable_mode:{script_name}",
            "tracked direct-executable script lost owner executable bit",
        )
    for script in sorted(SCRIPTS.glob("*.py")):
        try:
            compile(script.read_text(encoding="utf-8"), str(script), "exec")
            require(True, f"python_syntax:{script.name}")
        except SyntaxError as exc:
            require(False, f"python_syntax:{script.name}", str(exc))
    for test_script in sorted((WORK / "tests").glob("*.py")):
        try:
            compile(test_script.read_text(encoding="utf-8"), str(test_script), "exec")
            require(True, f"python_syntax:tests/{test_script.name}")
        except SyntaxError as exc:
            require(False, f"python_syntax:tests/{test_script.name}", str(exc))
    pycaches = [str(p.relative_to(WORK)) for p in WORK.rglob("__pycache__")]
    require(not pycaches, "no_pycache_in_lane", ",".join(pycaches))
    private_refs: list[str] = []
    for tree in ("scripts", "fixtures", "inputs", "tests"):
        for path in sorted((WORK / tree).rglob("*")):
            if path.is_symlink():
                private_refs.append(f"symlink:{path.relative_to(WORK)}")
                continue
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            rel_name = path.relative_to(WORK).as_posix()
            if ".bloodos" + "/work" in text:
                private_refs.append(f"scratch-path:{rel_name}")
            if "team-session" + "-portable" in text:
                private_refs.append(f"sibling-lane:{rel_name}")
            if lib.contains_host_identity(text):
                private_refs.append(f"host-path:{rel_name}")
            if lib.split_literal_host_identity(text):
                private_refs.append(f"split-host-path:{rel_name}")
    require(
        not private_refs,
        "self_contained_no_private_scratch_refs",
        ",".join(private_refs[:10]),
    )

    # ---- clean packaged-input snapshot + tamper rejection ----------------
    snapshot_lines = [
        "clean snapshot verification",
        "scope: packaged published host inputs + explicit Blood deltas/scripts/fixtures/tests snapshot manifest",
    ]
    snap_check = subprocess.run(
        [sys.executable, "-B", str(SCRIPTS / "make_snapshot.py"), "--check"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    require(
        snap_check.returncode == 0,
        "snapshot_manifest_generated_fresh",
        (snap_check.stdout + snap_check.stderr).strip(),
    )
    snapshot_lines.append(
        f"{'PASS' if snap_check.returncode == 0 else 'FAIL'} snapshot manifest fresh deterministic"
    )
    snap_verify = snap.verify_snapshot(WORK, ROOT)
    require(not snap_verify, "clean_snapshot_verified", "; ".join(snap_verify[:5]))
    snapshot_lines.append(
        f"{'PASS' if not snap_verify else 'FAIL'} clean snapshot verified failures={len(snap_verify)}"
    )
    tamper_root = lib.STAGE / "snapshot-tamper"
    if tamper_root.exists():
        shutil.rmtree(tamper_root)
    try:
        for tree in ("inputs", "fixtures", "scripts", "tests", "snapshot"):
            shutil.copytree(WORK / tree, tamper_root / tree)
        clean_copy = snap.verify_snapshot(tamper_root, ROOT)
        require(not clean_copy, "snapshot_clean_copy_accepted", "; ".join(clean_copy[:5]))
        snapshot_lines.append(
            f"{'PASS' if not clean_copy else 'FAIL'} clean copy accepted failures={len(clean_copy)}"
        )
        # Tamper a packaged Blood delta byte.
        delta = tamper_root / "inputs" / "deltas" / "ready" / "sessions.blood"
        original = delta.read_bytes()
        delta.write_bytes(original + b"\n// tamper\n")
        tampered = snap.verify_snapshot(tamper_root, ROOT)
        ok_tamper = any(item.startswith("snapshot hash mismatch: @lane/inputs/deltas/ready/sessions.blood") for item in tampered)
        require(ok_tamper, "snapshot_tamper_delta_rejected", str(tampered[:3]))
        snapshot_lines.append(
            f"{'PASS' if ok_tamper else 'FAIL'} tampered Blood delta rejected observed={tampered[:1]}"
        )
        delta.write_bytes(original)
        # Tamper by adding a cross-variant fixture into the wrong delta tree.
        wrong = tamper_root / "inputs" / "deltas" / "published_host" / "interleaving_quota_fixtures.blood"
        wrong.write_bytes((WORK / "inputs/deltas/quota_release/interleaving_quota_fixtures.blood").read_bytes())
        tampered_cross = snap.verify_snapshot(tamper_root, ROOT)
        ok_cross = any(item.startswith("snapshot untracked file: @lane/inputs/deltas/published_host/interleaving_quota_fixtures.blood") for item in tampered_cross)
        require(ok_cross, "snapshot_cross_variant_delta_tamper_rejected", str(tampered_cross[:3]))
        snapshot_lines.append(
            f"{'PASS' if ok_cross else 'FAIL'} cross-variant delta tamper rejected observed={tampered_cross[:1]}"
        )
        wrong.unlink()
        # Tamper manifest bytes.
        manifest = tamper_root / "snapshot" / "MANIFEST.sha256"
        manifest.write_text(manifest.read_text(encoding="utf-8").replace("\n", "\n#tamper\n", 1), encoding="utf-8")
        tampered_manifest = snap.verify_snapshot(tamper_root, ROOT)
        ok_manifest = any(item.startswith("malformed snapshot manifest line") for item in tampered_manifest)
        require(ok_manifest, "snapshot_manifest_tamper_rejected", str(tampered_manifest[:3]))
        snapshot_lines.append(
            f"{'PASS' if ok_manifest else 'FAIL'} tampered snapshot manifest rejected observed={tampered_manifest[:1]}"
        )
    finally:
        if tamper_root.exists():
            shutil.rmtree(tamper_root)
    (EVIDENCE / "snapshot-verification.txt").write_text(
        "\n".join(snapshot_lines) + "\n", encoding="utf-8"
    )

    for label, script, token in (
        (
            "frozen_fixture_mirrors_owner_check",
            "sync_frozen_fixtures.py",
            "PASS frozen mirrors match owner fixtures files=6",
        ),
        (
            "historical_first_failure_archive_owner_check",
            "archive_first_failure.py",
            "PASS immutable archive intact",
        ),
        (
            "historical_second_failure_archive_owner_check",
            "archive_attempt2_failure.py",
            "PASS immutable archive intact",
        ),
    ):
        owner_check = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS / script), "--check"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        require(
            owner_check.returncode == 0 and token in owner_check.stdout,
            label,
            (owner_check.stdout + owner_check.stderr).strip()[:400],
        )

    # ---- manifests/classification ---------------------------------------
    try:
        comp = lib.load_manifest()
    except Exception as exc:  # noqa: BLE001
        print(f"FATAL cannot load comparison manifest: {exc}")
        return 1
    try:
        expected = lib.load_outcomes()
    except Exception as exc:  # noqa: BLE001
        print(f"FATAL cannot load expected outcomes: {exc}")
        return 1
    require(comp.get("schema") == lib.COMPARISON_SCHEMA, "comparison_schema")
    require(expected.get("schema") == lib.OUTCOMES_SCHEMA, "expected_outcomes_schema")
    variant_names = [v["name"] for v in comp.get("variants", [])]
    require(
        variant_names == ["published_host", "ready", "quota_release"],
        "three_isolated_variants",
        str(variant_names),
    )
    require(
        comp.get("policy_separation", {}).get("mode")
        == "separate_immutable_packages_never_merge_sources_or_fixtures",
        "policy_separation_declared",
    )
    require(
        comp.get("execution_policy")
        == {
            "default_execution": "disabled",
            "opt_in": True,
            "requires_heavy_gate_for_runtime": True,
            "runtime_status": "unrun",
        },
        "opt_in_execution_policy",
        str(comp.get("execution_policy")),
    )
    require(
        set(expected.get("variant_expectations", {})) == set(variant_names),
        "expected_variant_classifications_cover_all",
    )
    require(
        len(expected.get("incompatibility_classes", [])) == 8,
        "eight_incompatibility_classes_classified",
    )
    require(
        set(expected.get("expected_scenario_outcomes", {}))
        == {"long_lived_grants", "close_retry", "epoch_expiry", "slot_reuse", "tombstone_eviction"},
        "five_scenario_outcomes_classified",
    )
    require(
        expected.get("result_acceptance", {}).get("schema") == lib.RESULT_SCHEMA,
        "result_schema_classified",
    )
    outcome_classes = expected.get("outcome_classes", {})
    for key in (
        "expected_pass_after_gated_host_run",
        "expected_semantic_divergence_fail_closed",
        "incompatible_policy_do_not_merge",
        "incompatible_public_api_do_not_merge",
        "expected_gap_documented",
        "refuse_missing_result",
        "refuse_stale_result",
        "all_variants_expected_parity_fail_closed",
    ):
        require(key in outcome_classes, f"outcome_class:{key}")
    require(
        all(
            item.get("classification") in outcome_classes
            for item in expected.get("incompatibility_classes", [])
        ),
        "all_ic_classifications_declared_in_outcome_classes",
    )
    try:
        transcript_policy = expected.get("transcript_comparison", {})
        require(
            transcript_policy.get("schema")
            == "bloodos.verification.sessions.bounded-storage.transcript-policy.v1",
            "transcript_comparison_policy_schema",
        )
        require(
            transcript_policy.get("expectations_file")
            == "fixtures/transcript-expectations.json",
            "transcript_expectations_file_bound",
        )
        state_policy = expected.get("state_transcript_comparison", {})
        require(
            state_policy.get("schema")
            == "bloodos.verification.sessions.bounded-storage.state-transcript-policy.v1",
            "state_transcript_comparison_policy_schema",
        )
        require(
            state_policy.get("expectations_file")
            == "fixtures/state-transcript-expectations.json",
            "state_transcript_expectations_file_bound",
        )
        require(
            state_policy.get("required_traces")
            == [f"DT-{i}" for i in range(1, 7)],
            "state_transcript_required_traces",
        )
        require(
            state_policy.get("expected_guest_difference_counts")
            == {"DT-1": 7, "DT-2": 9, "DT-3": 2, "DT-4": 0, "DT-5": 5, "DT-6": 0},
            "state_transcript_expected_difference_counts",
        )
    except Exception as exc:  # noqa: BLE001
        require(False, "transcript_comparison_policy", str(exc))
    recon = comp.get("reconciliation", {})
    require(
        recon.get("baseline_expected_tests")
        == {"published_host": 24, "ready": 31, "quota_release": 38}
        and recon.get("integrated_expected_tests")
        == {"published_host": 30, "ready": 37, "quota_release": 44},
        "reconciliation_baseline_and_integrated_totals",
    )
    require(
        recon.get("integrated_trace_ids") == [f"DT-{i}" for i in range(1, 7)]
        and set(recon.get("integrated_fixtures", {}))
        == {"published_host", "ready", "quota_release"},
        "reconciliation_integrated_fixtures_and_traces",
    )
    for variant in comp["variants"]:
        name = variant["name"]
        exp = expected["variant_expectations"].get(name, {})
        require(
            variant.get("expected_classification") == exp.get("classification")
            == "expected_pass_after_gated_host_run",
            f"variant_classification:{name}",
        )
        require(
            variant.get("expected_tests") == exp.get("expected_tests")
            == sum(group["expected_tests"] for group in variant["test_groups"])
            == recon.get("integrated_expected_tests", {}).get(name),
            f"variant_expected_test_total:{name}",
        )
        require(
            any(
                group.get("file", "").startswith("interleaving_")
                and group.get("expected_tests") == 6
                and len(group.get("required_test_names", [])) == 6
                for group in variant["test_groups"]
            ),
            f"variant_integrated_interleaving_group:{name}",
        )
        require(
            all(group.get("expected") == "pass" for group in variant["test_groups"]),
            f"variant_fixture_groups_expected_pass:{name}",
        )
        require(
            bool(variant.get("forbidden_tokens")),
            f"variant_forbidden_tokens:{name}",
        )
    for isolation in expected.get("cross_variant_fixture_isolation", []):
        require(
            isolation.get("allowed_variant") in variant_names
            and all(v in variant_names for v in isolation.get("forbidden_variants", []))
            and isolation.get("allowed_variant") not in isolation.get("forbidden_variants", []),
            f"fixture_isolation:{isolation.get('fixture')}",
        )

    # ---- pins/input freshness -------------------------------------------
    try:
        pins = lib.load_pins()
    except Exception as exc:  # noqa: BLE001
        print(f"FATAL cannot load pins: {exc}")
        return 1
    require(pins.get("schema") == lib.PINS_SCHEMA, "pins_schema")
    require(
        all(lib.safe_relative(item) for item in comp.get("inputs", [])),
        "manifest_inputs_relative_safe",
    )
    require(
        all(lib.safe_relative(item) for item in comp.get("provenance_files", [])),
        "manifest_provenance_relative_safe",
    )
    try:
        inputs = lib.collect_inputs(comp)
        provenance = lib.collect_provenance(comp)
        require(pins.get("inputs_sha256") == inputs, "pinned_inputs_fresh")
        require(pins.get("provenance_sha256") == provenance, "pinned_provenance_fresh")
    except Exception as exc:  # noqa: BLE001
        inputs: dict[str, str] = {}
        provenance = {}
        require(False, "inputs_collect", str(exc))
    compiler = lib.current_compiler()
    require(compiler is not None, "pinned_compiler_present")
    require(pins.get("compiler") == compiler, "pinned_compiler_hash_fresh")
    require(
        pins.get("policy_separation_mode") == comp["policy_separation"]["mode"],
        "pinned_policy_mode",
    )
    require(
        pins.get("expected_tests")
        == {v["name"]: v["expected_tests"] for v in comp["variants"]},
        "pinned_expected_tests",
    )
    try:
        _identity_records, identity_failures = lib.expected_test_identities(comp)
        identity_sha = lib.test_identities_sha(comp)
        identity_error = "; ".join(identity_failures[:5])
    except Exception as exc:  # noqa: BLE001
        identity_sha = None
        identity_error = str(exc)
    require(
        identity_sha is not None and not identity_error,
        "manifest_full_test_identities",
        identity_error,
    )
    require(
        identity_sha is not None and pins.get("test_identities_sha256") == identity_sha,
        "pinned_test_identities_fresh",
        f"pins={pins.get('test_identities_sha256')!r} actual={identity_sha!r}",
    )
    require(
        all(
            lib.safe_relative(path) and (ROOT / path).is_file() and not (ROOT / path).is_symlink()
            for path in comp.get("inputs", [])
        ),
        "all_manifest_inputs_regular_files",
    )

    # ---- clean isolated staging + deterministic build --------------------
    try:
        entries1 = lib.build_stage(comp)
        sha1 = lib.stage_manifest_sha()
        entries2 = lib.build_stage(comp)
        sha2 = lib.stage_manifest_sha()
        require(entries1 == entries2 and sha1 == sha2, "stage_build_deterministic_rerun")
        stage_failures = lib.verify_stage(comp)
        require(not stage_failures, "stage_manifest_bytes_verified", "; ".join(stage_failures))
        inventory, discovery_failures = lib.expected_test_inventory(comp)
        require(not discovery_failures, "fixture_discovery", "; ".join(discovery_failures))
        for variant in comp["variants"]:
            name = variant["name"]
            inv = inventory.get(name, {})
            require(
                inv.get("discovered_total") == variant["expected_tests"]
                and inv.get("expected_total") == variant["expected_tests"],
                f"fixture_discovery_total:{name}",
                f"{inv.get('discovered_total')} vs {variant['expected_tests']}",
            )
            for group in variant["test_groups"]:
                rep = inv.get("groups", {}).get(group["file"], {})
                require(
                    rep.get("count") == group["expected_tests"],
                    f"fixture_group_count:{name}:{group['file']}",
                )
        require(
            all(
                not (ROOT / spec["from"]).is_symlink()
                for variant in comp["variants"]
                for spec in variant["files"]
            ),
            "staged_sources_not_symlink",
        )
    except Exception as exc:  # noqa: BLE001
        sha1 = None
        inventory = {}
        require(False, "staging_build", str(exc))

    # ---- static non-vacuous test audit ----------------------------------
    audit_lines = [
        "static staged test audit (assert/try counts and vacuity patterns)",
        "scope: static source inspection only; not Blood compiler/test execution",
    ]
    for variant in comp["variants"]:
        name = variant["name"]
        stage_dir = lib.staged_root(lib.STAGE, name)
        for group in variant["test_groups"]:
            path = stage_dir / group["file"]
            if not path.is_file() or path.is_symlink():
                require(False, f"test_audit_file:{name}:{group['file']}", "missing staged file")
                continue
            text = path.read_text(encoding="utf-8")
            matches = list(lib.TEST_RE.finditer(text))
            extracted = lib.extract_tests(text)
            require(
                len(matches) == len(extracted),
                f"no_duplicate_test_declarations:{name}:{group['file']}",
                f"{len(matches)} declarations vs {len(extracted)} unique names",
            )
            for index, match in enumerate(matches):
                body = text[
                    match.end() : matches[index + 1].start()
                    if index + 1 < len(matches)
                    else len(text)
                ]
                test_name = match.group(1)
                asserts = len(re.findall(r"\bassert\b", body))
                tries = len(re.findall(r"\btry\b", body))
                tautologies = []
                if re.search(r"\bassert\s+true\b", body):
                    tautologies.append("assert true")
                if re.search(r"\bassert\s+([A-Za-z0-9_.]+)\s*==\s*\1\s*$", body, re.MULTILINE):
                    tautologies.append("self equality")
                non_vacuous = (asserts + tries) > 0 and not tautologies
                require(
                    non_vacuous,
                    f"non_vacuous_test:{name}:{group['file']}:{test_name}",
                    f"asserts={asserts} try={tries} tautologies={tautologies}",
                )
                audit_lines.append(
                    f"  {name}/{group['file']}: {test_name} asserts={asserts} "
                    f"try={tries} tautologies={len(tautologies)}"
                )
    (EVIDENCE / "test-audit.txt").write_text("\n".join(audit_lines) + "\n", encoding="utf-8")

    # ---- policy separation and forbidden cross-mixing -------------------
    isolation_names = {
        item["fixture"] for item in expected.get("cross_variant_fixture_isolation", [])
    }
    fixture_usage: dict[str, list[str]] = {}
    for variant in comp["variants"]:
        name = variant["name"]
        root = lib.staged_root(lib.STAGE, name)
        texts = ""
        if root.is_dir():
            for path in sorted(root.iterdir()):
                if path.is_file() and not path.is_symlink():
                    texts += "\n" + path.read_text(encoding="utf-8")
        for token in variant.get("forbidden_tokens", []):
            require(token not in texts, f"no_forbidden_policy_token:{name}:{token}")
        for token in comp.get("required_tokens_by_variant", {}).get(name, []):
            require(token in texts, f"required_policy_token:{name}:{token}")
        for fixture in root.glob("*.blood") if root.is_dir() else []:
            if fixture.name in isolation_names:
                fixture_usage.setdefault(fixture.name, []).append(name)
    for isolation in expected.get("cross_variant_fixture_isolation", []):
        fixture = isolation["fixture"]
        observed = fixture_usage.get(fixture, [])
        require(
            observed == [isolation["allowed_variant"]],
            f"fixture_only_in_allowed_variant:{fixture}",
            str(observed),
        )
        for forbidden in isolation["forbidden_variants"]:
            forbidden_root = lib.staged_root(lib.STAGE, forbidden)
            require(
                not (forbidden_root / fixture).exists(),
                f"fixture_absent_from_forbidden:{fixture}:{forbidden}",
            )
    # Ready source must not contain quota-only symbols; published must not either.
    ready_root = lib.staged_root(lib.STAGE, "ready")
    quota_root = lib.staged_root(lib.STAGE, "quota_release")
    if ready_root.is_dir() and quota_root.is_dir():
        ready_text = "\n".join(
            (ready_root / f).read_text(encoding="utf-8")
            for f in ("sessions.blood", "session_policy.blood", "session_storage.blood")
        )
        quota_text = "\n".join(
            (quota_root / f).read_text(encoding="utf-8")
            for f in ("sessions.blood", "session_policy.blood", "session_storage.blood")
        )
        for token in (
            "GenerationExhausted",
            "initial_display_generation",
            "p_reclaim_sessions",
            "p_reclaim_caps",
            "p_revocation_tombstone",
            "RevocationTombstone",
            "GUEST_MAX_REVOCATION_HISTORY",
        ):
            require(token not in ready_text, f"ready_source_no_quota_symbol:{token}")
        for token in (
            "GenerationExhausted",
            "initial_display_generation",
            "p_reclaim_sessions",
            "p_reclaim_caps",
            "p_revocation_tombstone",
            "GUEST_MAX_REVOCATION_HISTORY",
        ):
            require(token in quota_text, f"quota_source_has_quota_symbol:{token}")

    # ---- reconciled frozen state-oracle interleaving fixtures ------------
    unused_delta_issues: list[str] = []
    for path in sorted((WORK / "inputs" / "deltas").rglob("*.blood")):
        rel = path.relative_to(WORK / "inputs" / "deltas").as_posix()
        unused_delta_issues.extend(
            f"{rel}:{item}"
            for item in unused_non_underscore_locals(path.read_text(encoding="utf-8"))
        )
    require(
        not unused_delta_issues,
        "delta_fixture_no_unused_non_underscore_locals",
        "; ".join(unused_delta_issues[:5]),
    )
    interleaving_lines = [
        "packaged frozen state-model interleaving fixtures",
        "scope: static staged source/symbol/token/policy isolation only; no compiler or runtime execution",
    ]
    state_ext_path = WORK / "inputs" / "model" / "state" / "extension.json"
    try:
        if state_ext_path.is_symlink() or not state_ext_path.is_file():
            raise FileNotFoundError(str(state_ext_path))
        extension = lib.load_json(state_ext_path)
    except Exception as exc:  # noqa: BLE001
        extension = {"variants": [], "trace_fixture_test_names": {}, "new_trace_classes": []}
        require(False, "state_extension_load", str(exc))
    require(
        [v["name"] for v in extension.get("variants", [])]
        == ["published_host", "ready", "quota_release"],
        "state_extension_variant_order",
    )
    require(
        sorted(t.get("id") for t in extension.get("new_trace_classes", []))
        == [f"DT-{i}" for i in range(1, 7)],
        "state_extension_trace_classes_dt1_dt6",
    )
    trace_tokens = {
        "published_host": {
            "DT-1": ["Failure.AlreadyRevoked", "use_capability(b, cap2", "raw(retry) == 18u64"],
            "DT-2": ["Failure.WrongHolder", "raw(cap26) == 26u64", "check(a, main"],
            "DT-3": ["active_capabilities() == 15u64", "Failure.Expired", "Failure.Revoked"],
            "DT-4": ["fail_next_teardown(a)", "Failure.NotAuthorized", "Failure.TeardownIncomplete", "DisplayStatus.Stale", "Failure.DisplayAlreadyOpen"],
            "DT-5": ["Failure.MainDisplayInUse", "Failure.DisplayStartFailed", "Failure.SessionClosed", "sessions.SessionId.raw(s10) == 10u64"],
            "DT-6": ["Failure.TeardownIncomplete", "Failure.MainDisplayInUse", "StaleDisplay", "generation == 2u64", "memory_used() == 6u64"],
        },
        "ready": {
            "DT-1": ["g.capability(gcap2) is .None", "g.revoke(gh, gcap1)? == 1u64", "Failure.CapabilityNotFound", "Failure.AccessDenied", "raw(retry) == 18u64"],
            "DT-2": ["raw(cap25) == 25u64", "raw(cap26) == 26u64", "g.capability(sessions.CapId.from_raw(9u64)) is .None", "Failure.WrongHolder"],
            "DT-3": ["g.capability(gcap1) is .None", "Failure.CapabilityNotFound", "Failure.Expired"],
            "DT-4": ["g.fail_next_teardown(ga)", "Failure.TeardownIncomplete", "g.display_status(gda) == sessions.DisplayStatus.Held { owner: ga }", "DisplayStatus.Stale"],
            "DT-5": ["g.session(gc) is .None", "g.session(gd) is .Some(_)", "g.session(ga) is .None", "Failure.MainDisplayInUse"],
            "DT-6": ["g.display_status(gmain) == sessions.DisplayStatus.Held { owner: gh }", "StaleDisplay", "g.audit_ok()"],
        },
        "quota_release": {
            "DT-1": ["Failure.CapabilityLimit", "raw(gretry) == 17u64", "g.capability(gcap1) is .None", "Failure.AccessDenied"],
            "DT-2": ["g.capability(sessions.CapId.from_raw(9u64))", "Failure.CapabilityLimit", "g.capability(sessions.CapId.from_raw(11u64))", "Failure.WrongHolder"],
            "DT-3": ["g.capability(gcap1) is .None", "Failure.Expired", "Failure.Revoked", "Failure.AlreadyRevoked"],
            "DT-4": ["g.fail_next_teardown(ga)", "Failure.TeardownIncomplete", "DisplayStatus.Stale", "Failure.AlreadyClosed"],
            "DT-5": ["g.session(gc) is .None && g.session(gd) is .None", "g.session(ga) is .Some(_)", "Failure.SessionClosed"],
            "DT-6": ["Failure.MainDisplayInUse", "StaleDisplay", "g.use_capability(gb, gcap3, sessions.Right.View)? == gda", "g.audit_ok()"],
        },
    }
    ext_by_name = {v["name"]: v for v in extension.get("variants", [])}
    all_new_staged_names = {v["staged_name"] for v in extension.get("variants", [])}
    for variant in comp["variants"]:
        name = variant["name"]
        ev = ext_by_name.get(name, {})
        fixture_name = ev.get("fixture_source", "").split("/")[-1]
        fixture_source = WORK / "inputs" / "deltas" / name / fixture_name
        frozen_source = WORK / "inputs" / "frozen" / "state" / ev.get("fixture_source", "")
        require(
            ev.get("staged_name")
            and fixture_source.is_file()
            and not fixture_source.is_symlink()
            and frozen_source.is_file()
            and not frozen_source.is_symlink()
            and lib.sha256_file(fixture_source) == lib.sha256_file(frozen_source),
            f"reconciled_fixture_matches_frozen:{name}",
        )
        staged_path = lib.staged_root(lib.STAGE, name) / ev.get("staged_name", "")
        require(
            staged_path.is_file()
            and not staged_path.is_symlink()
            and lib.sha256_file(fixture_source) == lib.sha256_file(staged_path),
            f"reconciled_fixture_staged:{name}",
        )
        text = fixture_source.read_text(encoding="utf-8")
        for other in sorted(all_new_staged_names - {ev.get("staged_name")}):
            require(
                not (lib.staged_root(lib.STAGE, name) / other).exists(),
                f"interleaving_cross_variant_absent:{name}:{other}",
            )
            require(other not in text, f"interleaving_cross_fixture_text_absent:{name}:{other}")
        require(
            f"namespace {ev.get('namespace')};" in text,
            f"interleaving_fixture_namespace:{name}",
        )
        bal_ok, bal_detail = balanced(text)
        require(bal_ok, f"interleaving_fixture_balanced:{name}", bal_detail)
        require("let mut" not in text, f"interleaving_fixture_no_let_mut:{name}")
        tests = lib.extract_tests(text)
        require(
            len(tests) == ev.get("expected_new_tests") == 6,
            f"interleaving_fixture_test_count:{name}",
            f"{len(tests)}/{ev.get('expected_new_tests')}",
        )
        expected_names = {
            extension["trace_fixture_test_names"][tid][name]
            for tid in ev.get("trace_ids", [])
        }
        require(
            set(tests) == expected_names,
            f"interleaving_fixture_test_names:{name}",
            str(sorted(set(tests) ^ expected_names)),
        )
        for token in ev.get("required_tokens", []):
            require(token in text, f"interleaving_required_token:{name}:{token}")
        for token in ev.get("forbidden_tokens", []):
            require(token not in text, f"interleaving_forbidden_token:{name}:{token}")
        for line in RESERVATION_BINDINGS[name]:
            require(
                text.count(line) == 1,
                f"interleaving_id_reservation_binding:{name}:{line}",
                f"count={text.count(line)}",
            )
        for token in ID_ALLOCATION_ASSERTIONS[name]:
            require(token in text, f"interleaving_id_allocation_assertion:{name}:{token}")
        api_issues = check_fixture_api(text, lib.staged_root(lib.STAGE, name))
        require(
            not api_issues,
            f"interleaving_fixture_api_symbols:{name}",
            "; ".join(api_issues[:10]),
        )
        for tid in ev.get("trace_ids", []):
            tname = extension["trace_fixture_test_names"][tid][name]
            body = tests.get(tname, "")
            asserts = body.count("assert ")
            require(
                asserts >= 8 and "try " in body and "audit" in body,
                f"interleaving_fixture_nonvacuous:{name}:{tid}",
                f"asserts={asserts}",
            )
            for token in trace_tokens[name][tid]:
                require(token in body, f"interleaving_trace_token:{name}:{tid}:{token}")
            interleaving_lines.append(
                f"PASS {name} {tid} test={tname!r} asserts={asserts} "
                "api_issues=0 forbidden_absent=yes"
            )
    require(
        "GuestRealm" not in (WORK / "inputs/deltas/published_host/interleaving_published_host_fixtures.blood").read_text(encoding="utf-8"),
        "interleaving_published_fixture_no_guest_api",
    )
    ready_fixture_text = (WORK / "inputs/deltas/ready/interleaving_ready_fixtures.blood").read_text(encoding="utf-8")
    quota_fixture_text = (WORK / "inputs/deltas/quota_release/interleaving_quota_fixtures.blood").read_text(encoding="utf-8")
    require(
        "g.audit_ok()" in ready_fixture_text and "g.audit_ok()" in quota_fixture_text,
        "interleaving_guest_audit_assertions_present",
    )
    require(
        "initial_display_generation" not in ready_fixture_text
        and "initial_display_generation" in quota_fixture_text,
        "interleaving_quota_only_api_isolation",
    )
    (EVIDENCE / "interleaving-static.txt").write_text(
        "\n".join(interleaving_lines) + "\n", encoding="utf-8"
    )

    # ---- strengthened quota-owner assertion overlay -----------------------
    overlay_lines = [
        "quota-owner assertion overlay verification",
        "scope: isolated lane-local staged overlay only; pinned owner lane bytes unchanged",
    ]
    expected_overlay_key = ("quota_release", "sessions_storage_tests.blood")
    try:
        overlays = lib.stage_overlay_map(comp)
    except Exception as exc:  # noqa: BLE001
        overlays = {}
        require(False, "quota_owner_overlay_metadata", str(exc))
    require(
        set(overlays) == {expected_overlay_key},
        "single_quota_owner_assertion_overlay",
        str(sorted(overlays)),
    )
    if expected_overlay_key in overlays:
        overlay = overlays[expected_overlay_key]
        require(
            overlay["base_from"]
            == "verification/sessions/bounded-storage/inputs/deltas/quota_release/sessions_storage_tests.blood",
            "quota_owner_overlay_base_binding",
        )
        try:
            _label, overlay_bytes, _ov = lib._overlay_expected(overlay)
            base_text = (ROOT / overlay["base_from"]).read_text(encoding="utf-8")
            staged_q_path = (
                lib.staged_root(lib.STAGE, "quota_release") / "sessions_storage_tests.blood"
            )
            staged_q_text = staged_q_path.read_text(encoding="utf-8")
            require(
                lib.sha256_file(ROOT / overlay["base_from"]) == overlay["base_sha256"],
                "quota_owner_input_unchanged",
            )
            require(
                "let _guest_next = g.grant" in base_text,
                "quota_owner_base_weak_assertion_documented",
            )
            require(
                staged_q_text == overlay_bytes.decode("utf-8"),
                "quota_owner_staged_matches_overlay",
            )
            require(
                "let _guest_next" not in staged_q_text,
                "quota_owner_weak_assertion_removed_from_stage",
            )
            strengthened_tokens = [
                "let guest_next = g.grant(ghuman, ga, gmain, sessions.Rights.view_only(), 1u64)?",
                "assert sessions.CapId.raw(guest_next) == 17u64",
                "assert g.capability(guest_next) is .Some(_)",
                "assert g.capability(gfirst) is .None",
                "assert (try g.use_capability(ga, gfirst, sessions.Right.View))\n        is .Err(sessions.Failure.Revoked)",
                "assert (try g.revoke(ghuman, gfirst))\n        is .Err(sessions.Failure.AlreadyRevoked)",
            ]
            for token in strengthened_tokens:
                require(
                    token in staged_q_text,
                    f"quota_owner_assertion_strengthened:{token.splitlines()[0]}",
                )
            overlay_lines.append(
                f"PASS base_sha256={overlay['base_sha256']} patch_sha256={overlay['patch_sha256']} patched_sha256={overlay['patched_sha256']}"
            )
            overlay_lines.append(
                "PASS staged quota_release/sessions_storage_tests.blood strengthened: guest grant id 17, live snapshot, id1 tombstone None, Revoked/AlreadyRevoked denial; owner lane untouched"
            )
        except Exception as exc:  # noqa: BLE001
            require(False, "quota_owner_overlay_apply", str(exc))
    (EVIDENCE / "quota-owner-assertion.txt").write_text(
        "\n".join(overlay_lines) + "\n", encoding="utf-8"
    )

    # ---- IC-1..IC-8 against actual staged Blood fixtures -----------------
    ic_lines = [
        "IC-1..IC-8 verification against actual staged Blood fixtures/sources",
        "scope: static fixture/source inspection only; not Blood compiler or runtime execution",
    ]
    ic_contract = {
        item["id"]: (item["class"], item["classification"])
        for item in expected.get("incompatibility_classes", [])
        if isinstance(item, dict)
    }
    ic_fixture_specs = [
        (
            "IC-1",
            [
                ("ready", "lifetime_authority_ready_fixtures.blood", [
                    "assert g.session(sessions.SessionId.from_raw(2u64)) is .None",
                    "assert g.session(sessions.SessionId.from_raw(3u64)) is .Some(_)",
                    "assert g.session_state(sessions.SessionId.from_raw(2u64))",
                    "sessions.SessionState.Closed",
                    "sessions.Failure.AlreadyClosed",
                    "sessions.Failure.SessionClosed",
                ]),
                ("quota_release", "lifetime_quota_review_fixtures.blood", [
                    "assert r.session(sessions.SessionId.from_raw(2u64)) is .Some(_)",
                    "assert g.session(sessions.SessionId.from_raw(2u64)) is .None",
                    "assert g.session_state(sessions.SessionId.from_raw(2u64))",
                    "assert r.capability(cap1) is .Some(_)",
                    "assert g.capability(gcap1) is .None",
                ]),
            ],
        ),
        (
            "IC-2",
            [
                ("ready", "lifetime_authority_ready_fixtures.blood", [
                    "sessions.Failure.CapabilityNotFound",
                    "sessions.Failure.AccessDenied",
                    "sessions.Failure.Revoked",
                    "sessions.Failure.AlreadyRevoked",
                ]),
                ("quota_release", "lifetime_quota_review_fixtures.blood", [
                    "assert g.capability(sessions.CapId.from_raw(9u64)) is .None",
                    "sessions.Failure.Revoked",
                    "sessions.Failure.WrongHolder",
                    "sessions.Failure.AlreadyRevoked",
                    "sessions.Failure.AccessDenied",
                ]),
            ],
        ),
        (
            "IC-3",
            [
                ("ready", "lifetime_authority_ready_fixtures.blood", [
                    "assert g.capability(gcap1) is .None",
                    "sessions.Failure.CapabilityNotFound",
                    "sessions.Failure.AccessDenied",
                    "sessions.Failure.Expired",
                ]),
                ("quota_release", "lifetime_quota_review_fixtures.blood", [
                    "assert g.capability(gcap1) is .Some(_)",
                    "is .Err(sessions.Failure.CapabilityLimit)",
                    "sessions.Failure.Expired",
                    "assert r.capability(cap1) is .Some(_)",
                ]),
            ],
        ),
        (
            "IC-4",
            [
                ("ready", "lifetime_authority_ready_fixtures.blood", [
                    "sessions.CapId.raw(cap25) == 25u64",
                    "sessions.CapId.raw(cap26) == 26u64",
                    "assert g.capability(gcap25) is .Some(_)",
                    "assert g.capability(gcap26) is .Some(_)",
                ]),
                ("quota_release", "lifetime_quota_review_fixtures.blood", [
                    "is .Err(sessions.Failure.CapabilityLimit)",
                    "assert r.capability(cap25) is .Some(_)",
                    "assert g.capability(sessions.CapId.from_raw(25u64)) is .None",
                    "assert g.capability(sessions.CapId.from_raw(26u64)) is .None",
                ]),
            ],
        ),
        (
            "IC-5",
            [
                ("ready", "lifetime_authority_ready_fixtures.blood", [
                    "assert g.session(sessions.SessionId.from_raw(3u64)) is .None",
                    "assert g.session(sessions.SessionId.from_raw(4u64)) is .Some(_)",
                ]),
                ("quota_release", "lifetime_quota_review_fixtures.blood", [
                    "assert g.session(sessions.SessionId.from_raw(2u64)) is .None",
                    "assert g.session(sessions.SessionId.from_raw(3u64)) is .None",
                    "assert g.session(sessions.SessionId.from_raw(8u64)) is .None",
                ]),
            ],
        ),
        (
            "IC-6",
            [
                ("quota_release", "lifetime_quota_review_fixtures.blood", [
                    "initial_display_generation: std.u64.MAX - 1u64",
                    "is .Err(sessions.Failure.GenerationExhausted)",
                    "assert r.display_of(b) is .None",
                    "assert g.display_of(gb) is .None",
                ]),
                ("quota_release", "sessions_storage_tests.blood", [
                    "initial_display_generation: std.u64.MAX - 1u64",
                    "sessions.Failure.GenerationExhausted",
                    "assert g.display_of(gb) is .None",
                ]),
                ("quota_release", "sessions.blood", [
                    "pub initial_display_generation: u64 = 0u64",
                    "GenerationExhausted",
                ]),
                ("quota_release", "session_policy.blood", [
                    "if s.p_next_session() == std.u64.MAX",
                    "if s.p_next_cap() == std.u64.MAX",
                    "fn next_generation(current: u64)",
                    "fail Failure.GenerationExhausted",
                ]),
            ],
        ),
        (
            "IC-7",
            [
                ("published_host", "sessions.blood", ["pub fn Realm.capabilities_of"]),
                ("ready", "sessions.blood", ["pub fn Realm.capabilities_of"]),
                ("quota_release", "sessions.blood", ["pub fn Realm.capabilities_of"]),
                ("ready", "session_storage.blood", ["pub struct GuestRealm"]),
                ("quota_release", "session_storage.blood", [
                    "pub struct GuestRealm",
                    "`GuestRealm` has no `Vec`-returning `capabilities_of`",
                ]),
                ("ready", "lifetime_authority_ready_fixtures.blood", [
                    "assert r.capability(",
                    "assert g.capability(",
                ]),
                ("quota_release", "lifetime_quota_review_fixtures.blood", [
                    "assert r.capability(",
                    "assert g.capability(",
                ]),
            ],
        ),
        (
            "IC-8",
            [
                ("published_host", "lifetime_published_host_fixtures.blood", [
                    "sessions.Realm.new(c)",
                    "assert r.audit().len() == 0u64",
                ]),
                ("ready", "lifetime_authority_ready_fixtures.blood", [
                    "sessions.Realm.new(c)",
                    "assert r.audit().len() == 0u64",
                ]),
                ("quota_release", "lifetime_quota_review_fixtures.blood", [
                    "sessions.Realm.new(c)",
                    "assert r.audit().len() == 0u64",
                    "initial_display_generation: std.u64.MAX - 1u64",
                ]),
            ],
        ),
    ]
    required_ic_ids = [f"IC-{i}" for i in range(1, 9)]
    require(
        list(ic_contract) == required_ic_ids,
        "ic_contract_all_eight_present",
        str(list(ic_contract)),
    )
    for ic_id, specs in ic_fixture_specs:
        missing: list[str] = []
        for variant, filename, tokens in specs:
            path = lib.staged_root(lib.STAGE, variant) / filename
            if path.is_symlink() or not path.is_file():
                missing.append(f"{variant}/{filename}:missing")
                continue
            text = path.read_text(encoding="utf-8")
            for token in tokens:
                if token not in text:
                    missing.append(f"{variant}/{filename}:{token}")
        ic_class, ic_classification = ic_contract.get(ic_id, ("missing", "missing"))
        published_ic = {
            item_id: (class_name, classification)
            for item_id, class_name, classification in
            __import__("compare_transcripts").IC_PUBLISHED_SEMANTICS
        }.get(ic_id)
        classification_ok = (
            ic_classification in outcome_classes
            and published_ic == (ic_class, ic_classification)
        )
        require(
            not missing,
            f"ic_fixture_evidence:{ic_id}:{ic_class}",
            "; ".join(missing[:5]),
        )
        require(
            classification_ok,
            f"ic_classification:{ic_id}",
            f"{ic_classification}",
        )
        ic_lines.append(
            f"{'PASS' if not missing and classification_ok else 'FAIL'} {ic_id} "
            f"class={ic_class} classification={ic_classification} "
            f"fixture_specs={len(specs)} missing={len(missing)}"
        )
    # IC-6 negative API checks: published and ready must lack quota-only API.
    for variant in ("published_host", "ready"):
        for filename in ("sessions.blood", "session_policy.blood"):
            path = lib.staged_root(lib.STAGE, variant) / filename
            text = path.read_text(encoding="utf-8") if path.is_file() else ""
            require(
                "GenerationExhausted" not in text
                and "initial_display_generation" not in text,
                f"ic6_api_absent:{variant}/{filename}",
            )
    for variant, filename in (
        ("published_host", "lifetime_published_host_fixtures.blood"),
        ("ready", "lifetime_authority_ready_fixtures.blood"),
    ):
        path = lib.staged_root(lib.STAGE, variant) / filename
        text = path.read_text(encoding="utf-8") if path.is_file() else ""
        require(
            "GenerationExhausted" not in text
            and "initial_display_generation" not in text,
            f"ic6_fixture_api_absent:{variant}/{filename}",
        )
    ic_lines.append(
        "PASS IC-6 quota-only API absent from staged published/ready fixtures and sources"
    )
    # IC-8 host fixture baseline byte parity across variants.
    host_tests = {}
    for variant in ("published_host", "ready", "quota_release"):
        path = lib.staged_root(lib.STAGE, variant) / "sessions_tests.blood"
        host_tests[variant] = (
            lib.sha256_file(path) if path.is_file() and not path.is_symlink() else None
        )
    require(
        all(host_tests.values()) and len(set(host_tests.values())) == 1,
        "ic8_host_fixture_baseline_parity",
        str(host_tests),
    )
    ic_lines.append(
        "PASS IC-8 published/ready/quota staged sessions_tests.blood share identical baseline bytes"
    )
    (EVIDENCE / "ic-verification.txt").write_text(
        "\n".join(ic_lines) + "\n", encoding="utf-8"
    )

    # ---- deterministic oracle rerun + freshness --------------------------
    oracle_root = EVIDENCE / "oracle"
    rerun_root = lib.STAGE / "oracle-rerun"
    if oracle_root.exists() or oracle_root.is_symlink():
        if oracle_root.is_symlink():
            require(False, "oracle_output_not_symlink")
        else:
            shutil.rmtree(oracle_root)
    if rerun_root.exists():
        shutil.rmtree(rerun_root)
    try:
        proc1 = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS / "oracle.py"), "--out", str(oracle_root)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        require(proc1.returncode == 0, "oracle_first_run", proc1.stderr.strip())
        hashes1 = oracle_output_hashes(oracle_root)
        proc2 = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS / "oracle.py"), "--out", str(rerun_root)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        require(proc2.returncode == 0, "oracle_second_run", proc2.stderr.strip())
        hashes2 = oracle_output_hashes(rerun_root)
        require(hashes1 == hashes2, "oracle_deterministic_rerun")
        require(
            hashes1 == pins.get("oracle_outputs_sha256"),
            "oracle_outputs_match_pins",
            "oracle output is stale relative to pins.json",
        )
    except Exception as exc:  # noqa: BLE001
        hashes1 = {}
        require(False, "oracle_run", str(exc))
    finally:
        if rerun_root.exists():
            shutil.rmtree(rerun_root)
    oracle_doc = {}
    oracle_json_path = oracle_root / "oracle.json"
    if oracle_json_path.is_file():
        try:
            oracle_doc = lib.load_json(oracle_json_path)
        except Exception as exc:  # noqa: BLE001
            require(False, "oracle_json_load", str(exc))
    require(oracle_doc.get("schema") == lib.ORACLE_SCHEMA, "oracle_schema")
    require(oracle_doc.get("input_sha256") == inputs, "oracle_input_binding")
    require(
        oracle_doc.get("package_to_lifetime_variants")
        == {
            v["name"]: v["compatible_lifetime_variants"]
            for v in comp["variants"]
        },
        "oracle_package_mapping",
    )
    oracle_scenarios = oracle_doc.get("scenarios", {})
    require(
        sorted(oracle_scenarios)
        == sorted(["long_lived_grants", "close_retry", "epoch_expiry", "slot_reuse", "tombstone_eviction"]),
        "oracle_five_scenarios",
    )
    total_lifetime_diffs = 0
    for scenario, data in oracle_scenarios.items():
        require(data.get("host_variants_identical") is True, f"oracle_host_parity:{scenario}")
        require(data.get("guest_variants_identical") is False, f"oracle_guest_divergence:{scenario}")
        require(data.get("final_audits_clean") is True, f"oracle_audit_clean:{scenario}")
        require(
            all(count > 0 for count in data.get("step_counts", {}).values()),
            f"oracle_steps_present:{scenario}",
        )
        require(
            len(data.get("run_sha256", {})) == 5,
            f"oracle_five_variants:{scenario}",
        )
        digests = data.get("run_sha256", {})
        require(
            digests.get("published_host") == digests.get("ready_host") == digests.get("quota_host")
            and digests.get("ready_guest") != digests.get("quota_guest")
            and digests.get("published_host") != digests.get("quota_guest"),
            f"oracle_nonvacuous_digests:{scenario}",
        )
        diff_labels = data.get("guest_difference_labels", [])
        diff_count = data.get("guest_difference_count", 0)
        policy_labels = set(
            transcript_policy.get("difference_classes", {}).get(scenario, {})
        )
        require(
            diff_count > 0
            and diff_count == len(diff_labels)
            and set(diff_labels) == policy_labels
            and data.get("all_guest_differences_classified") is True,
            f"oracle_nonvacuous_classified_differences:{scenario}",
            f"count={diff_count} labels={diff_labels} policy={sorted(policy_labels)}",
        )
        total_lifetime_diffs += diff_count
    require(
        oracle_doc.get("total_guest_differences") == total_lifetime_diffs > 0,
        "oracle_total_guest_differences_nonvacuous",
    )
    oracle_classes = oracle_doc.get("incompatibility_classes", [])
    require(
        [item.get("id") for item in oracle_classes]
        == [f"IC-{i}" for i in range(1, 9)],
        "oracle_incompatibility_ids",
    )
    require(
        all(item.get("expected_classification") != "unclassified" for item in oracle_classes),
        "oracle_classes_classified",
    )
    quota_lines = oracle_doc.get("quota_model_lines", [])
    require(len(quota_lines) == 7, "oracle_quota_model_lines", str(len(quota_lines)))
    require(
        all(line.startswith("PASS ") for line in quota_lines),
        "oracle_quota_model_pass_lines",
    )
    state_exploration = oracle_doc.get("state_exploration", {})
    state_safety = state_exploration.get("safety_totals", {})
    require(
        state_safety.get("issues") == 0
        and state_safety.get("poststate_checks", 0) > 0
        and state_safety.get("audit_checks", 0) > 0
        and state_safety.get("stale_handle_probes", 0) > 0,
        "oracle_state_safety_nonvacuous",
        str(state_safety),
    )
    require(
        state_exploration.get("seed_count") == 7
        and state_exploration.get("minimal_pair_traces_count", 0) > 0
        and state_exploration.get("host_only_pair_traces") == 0
        and state_exploration.get("guest_pair_traces", 0) > 0
        and state_exploration.get("curated_trace_ids")
        == [f"DT-{i}" for i in range(1, 7)],
        "oracle_state_exploration_nonvacuous",
        str({k: state_exploration.get(k) for k in ("seed_count", "minimal_pair_traces_count", "host_only_pair_traces", "guest_pair_traces")}),
    )
    state_traces = state_exploration.get("traces", {})
    require(
        sorted(state_traces) == [f"DT-{i}" for i in range(1, 7)],
        "oracle_state_six_traces",
    )
    for tid, data in state_traces.items():
        expected_count = expected["state_transcript_comparison"]["expected_guest_difference_counts"][tid]
        require(
            data.get("step_count", 0) > 0
            and data.get("actions_count") == data.get("step_count")
            and data.get("host_variants_identical") is True
            and data.get("guest_difference_count") == expected_count
            and data.get("guest_difference_indices")
            == sorted(int(k) for k in expected["state_transcript_comparison"]["difference_classes"].get(tid, {}))
            and data.get("safety_issues") == 0
            and data.get("denial_poststate_all_ok") is True
            and data.get("final_audits_clean") is True,
            f"oracle_state_trace_nonvacuous:{tid}",
            str(data),
        )
        require(
            data.get("guest_variants_identical") is (expected_count == 0),
            f"oracle_state_trace_parity_flag:{tid}",
        )
    # Reused lifetime/state oracle output must match pinned upstream evidence exactly.
    upstream_pairs = {
        "lifetime/transcripts.json": "verification/sessions/bounded-storage/inputs/frozen/lifetime/transcripts.json",
        "lifetime/incompatibilities.json": "verification/sessions/bounded-storage/inputs/frozen/lifetime/incompatibilities.json",
        "lifetime/exhaustion-expectations.json": "verification/sessions/bounded-storage/inputs/frozen/lifetime/exhaustion-expectations.json",
        "lifetime/oracle.txt": "verification/sessions/bounded-storage/inputs/frozen/lifetime/oracle.txt",
        "state/exploration.json": "verification/sessions/bounded-storage/inputs/frozen/state/exploration.json",
        "state/regression-traces.json": "verification/sessions/bounded-storage/inputs/frozen/state/regression-traces.json",
        "state/exploration.txt": "verification/sessions/bounded-storage/inputs/frozen/state/exploration.txt",
        "state/minimal-traces.txt": "verification/sessions/bounded-storage/inputs/frozen/state/minimal-traces.txt",
        "state/denial-poststate.txt": "verification/sessions/bounded-storage/inputs/frozen/state/denial-poststate.txt",
        "state/stale-handle.txt": "verification/sessions/bounded-storage/inputs/frozen/state/stale-handle.txt",
    }
    for generated, upstream in upstream_pairs.items():
        require(
            hashes1.get(generated) == inputs.get(upstream),
            f"oracle_matches_upstream_evidence:{generated}",
        )

    # ---- differential transcript comparison + deliberate mutations -------
    gen_check = subprocess.run(
        [sys.executable, "-B", str(SCRIPTS / "make_transcript_expectations.py"), "--check"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    require(
        gen_check.returncode == 0,
        "transcript_expectations_generated_fresh",
        (gen_check.stdout + gen_check.stderr).strip(),
    )
    transcript_proc = subprocess.run(
        [sys.executable, "-B", str(SCRIPTS / "compare_transcripts.py")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    require(
        transcript_proc.returncode == 0,
        "transcript_comparison_runner",
        (transcript_proc.stdout + transcript_proc.stderr).strip()[-500:],
    )
    transcript_report = {}
    report_path = EVIDENCE / "transcript-comparison.json"
    if report_path.is_file():
        try:
            transcript_report = lib.load_json(report_path)
        except Exception as exc:  # noqa: BLE001
            require(False, "transcript_comparison_report_load", str(exc))
    require(
        transcript_report.get("schema")
        == "bloodos.verification.sessions.bounded-storage.transcript-comparison.v1",
        "transcript_comparison_report_schema",
    )
    require(
        transcript_report.get("status") == "PASS"
        and not transcript_report.get("failures"),
        "transcript_comparison_passed",
        str(transcript_report.get("failures", [])[:3]),
    )
    for check in transcript_report.get("checks", []):
        require(
            check.get("ok") is True,
            f"transcript:{check.get('name')}",
            str(check.get("detail", "")),
        )
    transcript_mutations = transcript_report.get("mutations", [])
    expected_mutation_names = {
        "host_step_result_changed",
        "host_poststate_changed",
        "audit_not_clean",
        "collapsed_policy_difference",
        "typed_difference_changed",
        "unexpected_guest_difference",
        "unsafe_access_success",
        "untyped_failure",
        "wrong_variant_failure_type",
        "guest_poststate_changed",
        "ready_guest_tombstone_violation",
        "step_dropped",
        "step_reordered",
        "missing_variant",
        "missing_scenario",
        "unexpected_scenario",
        "config_changed",
        "malformed_step",
        "quota_host_broken_parity",
        "expectations_tampered",
        "expectations_stale_hash",
    }
    require(
        len(transcript_mutations) == 21
        and {case.get("name") for case in transcript_mutations} == expected_mutation_names
        and all(case.get("rejected") is True for case in transcript_mutations),
        "transcript_21_mutation_cases_all_rejected",
        str([
            case.get("name")
            for case in transcript_mutations
            if case.get("rejected") is not True
        ]),
    )

    # ---- deterministic state-trace transcript comparison + mutations -----
    state_gen_check = subprocess.run(
        [sys.executable, "-B", str(SCRIPTS / "make_state_transcript_expectations.py"), "--check"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    require(
        state_gen_check.returncode == 0,
        "state_transcript_expectations_generated_fresh",
        (state_gen_check.stdout + state_gen_check.stderr).strip(),
    )
    state_proc = subprocess.run(
        [sys.executable, "-B", str(SCRIPTS / "compare_state_transcripts.py")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    require(
        state_proc.returncode == 0,
        "state_transcript_comparison_runner",
        (state_proc.stdout + state_proc.stderr).strip()[-500:],
    )
    state_report = {}
    state_report_path = EVIDENCE / "state-transcript-comparison.json"
    if state_report_path.is_file():
        try:
            state_report = lib.load_json(state_report_path)
        except Exception as exc:  # noqa: BLE001
            require(False, "state_transcript_comparison_report_load", str(exc))
    require(
        state_report.get("schema")
        == "bloodos.verification.sessions.bounded-storage.state-transcript-comparison.v1",
        "state_transcript_comparison_report_schema",
    )
    require(
        state_report.get("status") == "PASS"
        and not state_report.get("failures"),
        "state_transcript_comparison_passed",
        str(state_report.get("failures", [])[:3]),
    )
    for check in state_report.get("checks", []):
        require(
            check.get("ok") is True,
            f"state_transcript:{check.get('name')}",
            str(check.get("detail", "")),
        )
    require(
        sorted(state_report.get("trace_summary", {})) == [f"DT-{i}" for i in range(1, 7)],
        "state_transcript_six_trace_summary",
    )
    for tid, expected_count in expected["state_transcript_comparison"]["expected_guest_difference_counts"].items():
        summary = state_report.get("trace_summary", {}).get(tid, {})
        require(
            summary.get("step_count", 0) > 0
            and summary.get("actions_count") == summary.get("step_count")
            and summary.get("guest_differences") == expected_count
            and summary.get("host_parity") is True
            and summary.get("guest_parity") is (expected_count == 0),
            f"state_transcript_summary:{tid}",
            str(summary),
        )
    state_mutations = state_report.get("mutations", [])
    expected_state_mutation_names = {
        "trace_host_result_changed",
        "trace_host_counters_changed",
        "trace_guest_counters_changed",
        "trace_audit_not_clean",
        "trace_denial_poststate_false",
        "trace_safety_issue_present",
        "trace_collapsed_policy_difference",
        "trace_typed_difference_changed",
        "trace_unexpected_guest_difference",
        "trace_unsafe_access_success",
        "trace_untyped_failure",
        "trace_step_dropped",
        "trace_step_reordered",
        "trace_missing_variant",
        "trace_missing_trace",
        "trace_unexpected_trace",
        "trace_config_changed",
        "trace_malformed_step",
        "trace_malformed_denial_flag",
        "trace_ready_tombstone_violation",
        "state_expectations_tampered",
        "state_expectations_stale_hash",
    }
    require(
        len(state_mutations) == 22
        and {case.get("name") for case in state_mutations} == expected_state_mutation_names
        and all(case.get("rejected") is True for case in state_mutations),
        "state_transcript_22_mutation_cases_all_rejected",
        str([
            case.get("name")
            for case in state_mutations
            if case.get("rejected") is not True
        ]),
    )

    # ---- refusal of missing/stale/malformed results ----------------------
    refusal_lines: list[str] = []
    temp_dir = EVIDENCE / "validator-tmp"
    if temp_dir.exists():
        shutil.rmtree(temp_dir)
    temp_dir.mkdir(parents=True)
    try:
        positive = lib.synthetic_pass_result(comp, pins, inputs, sha1 or "")
        require(
            lib.validate_results_document(positive, comp, expected, pins, inputs, sha1) == [],
            "result_validator_positive_control",
        )
        refusal_lines.append("PASS positive synthetic fresh result accepted")

        def check_doc(label: str, doc, code: str) -> None:
            refusals = lib.validate_results_document(doc, comp, expected, pins, inputs, sha1)
            ok = any(item.startswith(code + ":") for item in refusals)
            require(ok, f"refusal:{label}", str(refusals))
            refusal_lines.append(
                f"{'PASS' if ok else 'FAIL'} {label} expected={code} observed={refusals[:2]}"
            )

        missing_path = temp_dir / "missing.json"
        refusals = lib.validate_results_file(
            missing_path, comp, expected, pins, inputs, sha1
        )
        require(
            any(item.startswith("missing_result:") for item in refusals),
            "refusal:missing_result",
            str(refusals),
        )
        refusal_lines.append(f"PASS missing_result observed={refusals}")

        malformed = copy.deepcopy(positive)
        malformed["variants"]["ready"]["commands"]["vm"]["counts"]["passed"] -= 1
        check_doc("unexpected_count", malformed, "unexpected_count")

        stale_inputs = copy.deepcopy(positive)
        first_key = sorted(stale_inputs["inputs_sha256"])[0]
        stale_inputs["inputs_sha256"][first_key] = "0" * 64
        check_doc("stale_inputs", stale_inputs, "stale_inputs")

        stale_stage = copy.deepcopy(positive)
        stale_stage["stage_manifest_sha256"] = "0" * 64
        check_doc("stale_stage", stale_stage, "stale_stage")

        stale_contract = copy.deepcopy(positive)
        stale_contract["expected_outcomes_sha256"] = "0" * 64
        check_doc("stale_contract", stale_contract, "stale_contract")

        stale_transcripts = copy.deepcopy(positive)
        stale_transcripts["transcript_expectations_sha256"] = "0" * 64
        check_doc("stale_transcript_expectations", stale_transcripts, "stale_contract")

        stale_state_transcripts = copy.deepcopy(positive)
        stale_state_transcripts["state_transcript_expectations_sha256"] = "0" * 64
        check_doc(
            "stale_state_transcript_expectations",
            stale_state_transcripts,
            "stale_contract",
        )

        stale_snapshot = copy.deepcopy(positive)
        stale_snapshot["snapshot_manifest_sha256"] = "0" * 64
        check_doc("stale_snapshot_manifest", stale_snapshot, "stale_contract")

        malformed_variant = copy.deepcopy(positive)
        malformed_variant["variants"]["ready"] = "PASS"
        check_doc("malformed_variant_record", malformed_variant, "malformed_result")

        malformed_command = copy.deepcopy(positive)
        malformed_command["variants"]["ready"]["commands"]["vm"] = "counts-ok"
        check_doc("malformed_command_record", malformed_command, "malformed_result")

        for variant in ("published_host", "ready", "quota_release"):
            malformed_commands_container = copy.deepcopy(positive)
            malformed_commands_container["variants"][variant]["commands"] = []
            check_doc(
                f"malformed_commands_container:{variant}",
                malformed_commands_container,
                "malformed_result",
            )
            for command in lib.REQUIRED_COMMANDS:
                malformed_cmd_entry = copy.deepcopy(positive)
                malformed_cmd_entry["variants"][variant]["commands"][command] = None
                check_doc(
                    f"malformed_command_entry:{variant}/{command}",
                    malformed_cmd_entry,
                    "malformed_result",
                )
                missing_cmd_entry = copy.deepcopy(positive)
                del missing_cmd_entry["variants"][variant]["commands"][command]
                check_doc(
                    f"missing_command_entry:{variant}/{command}",
                    missing_cmd_entry,
                    "missing_command",
                )
                missing_exit = copy.deepcopy(positive)
                del missing_exit["variants"][variant]["commands"][command]["exit"]
                check_doc(
                    f"malformed_command_exit:{variant}/{command}",
                    missing_exit,
                    "malformed_result",
                )
                bad_sha = copy.deepcopy(positive)
                bad_sha["variants"][variant]["commands"][command]["log_sha256"] = "bad"
                check_doc(
                    f"malformed_command_log_sha:{variant}/{command}",
                    bad_sha,
                    "malformed_result",
                )
                bad_size = copy.deepcopy(positive)
                bad_size["variants"][variant]["commands"][command]["log_bytes"] = lib.MAX_LOG_BYTES + 1
                check_doc(
                    f"bounded_log_violation:{variant}/{command}",
                    bad_size,
                    "bounded_log_violation",
                )
                bad_trunc = copy.deepcopy(positive)
                bad_trunc["variants"][variant]["commands"][command]["truncated"] = "no"
                check_doc(
                    f"malformed_command_truncated:{variant}/{command}",
                    bad_trunc,
                    "malformed_result",
                )
                bad_elapsed = copy.deepcopy(positive)
                bad_elapsed["variants"][variant]["commands"][command]["elapsed_s"] = -1
                check_doc(
                    f"malformed_command_elapsed:{variant}/{command}",
                    bad_elapsed,
                    "malformed_result",
                )
        unexpected_counts = copy.deepcopy(positive)
        unexpected_counts["variants"]["ready"]["commands"]["check"]["counts"] = {
            "listed": 0, "picked": 37, "executed": 37, "passed": 37,
            "failed": 0, "skipped": 0, "refused": 0,
        }
        check_doc("unexpected_check_counts", unexpected_counts, "malformed_result")
        non_object_result = ["not", "an", "object"]
        require(
            any(
                item.startswith("malformed_result:")
                for item in lib.validate_results_document(
                    non_object_result, comp, expected, pins, inputs, sha1
                )
            ),
            "refusal:non_object_result_document",
        )
        refusal_lines.append("PASS non_object_result_document expected=malformed_result")

        compiler_bad = copy.deepcopy(positive)
        compiler_bad["compiler"]["sha256"] = "0" * 64
        check_doc("compiler_mismatch", compiler_bad, "compiler_mismatch")

        compiler_version_bad = copy.deepcopy(positive)
        compiler_version_bad["compiler"]["version"] = "9.9.9"
        check_doc("compiler_version_mismatch", compiler_version_bad, "compiler_mismatch")

        compiler_missing = copy.deepcopy(positive)
        del compiler_missing["compiler"]
        check_doc("compiler_identity_missing", compiler_missing, "compiler_mismatch")

        compiler_non_object = copy.deepcopy(positive)
        compiler_non_object["compiler"] = "pinned"
        check_doc("compiler_identity_non_object", compiler_non_object, "compiler_mismatch")

        missing_variant = copy.deepcopy(positive)
        del missing_variant["variants"]["ready"]
        check_doc("missing_variant", missing_variant, "missing_variant")

        missing_command = copy.deepcopy(positive)
        del missing_command["variants"]["published_host"]["commands"]["check"]
        check_doc("missing_command", missing_command, "missing_command")

        failed_exit = copy.deepcopy(positive)
        failed_exit["variants"]["quota_release"]["commands"]["native"]["exit"] = 1
        check_doc("unexpected_outcome", failed_exit, "unexpected_outcome")

        status_fail = copy.deepcopy(positive)
        status_fail["status"] = "FAIL"
        check_doc("status_not_pass", status_fail, "status_not_pass")

        bad_log = copy.deepcopy(positive)
        bad_log["variants"]["ready"]["commands"]["lint"]["log"] = "/tmp/leak.log"
        check_doc("unsafe_log_path", bad_log, "unsafe_log_path")

        schema_bad = copy.deepcopy(positive)
        schema_bad["schema"] = "wrong"
        check_doc("schema_mismatch", schema_bad, "schema_mismatch")

        def make_live_base(label: str, doc: dict) -> Path:
            base = temp_dir / label
            gated = base / "evidence" / "gated"
            gated.mkdir(parents=True)
            for variant in comp["variants"]:
                name = variant["name"]
                total = variant["expected_tests"]
                for command in lib.REQUIRED_COMMANDS:
                    body = lib.synthetic_log_body(
                        name,
                        command,
                        total,
                        pins["compiler"]["sha256"],
                        sha1 or "",
                    )
                    (gated / f"{name}-{command}.log").write_text(body, encoding="utf-8")
                    rec = doc["variants"][name]["commands"][command]
                    rec["log_sha256"] = lib.sha256_bytes(body.encode("utf-8"))
                    rec["log_bytes"] = len(body.encode("utf-8"))
                    rec["truncated"] = False
                    rec["elapsed_s"] = 0.0
            path = gated / "results.json"
            path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            return path

        def write_result(path: Path, doc: dict) -> None:
            path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        def check_live_refusal(label: str, code: str, mutate) -> None:
            doc = copy.deepcopy(positive)
            path = make_live_base(label, doc)
            mutate(doc, path)
            refusals = lib.validate_results_file(path, comp, expected, pins, inputs, sha1)
            ok = any(item.startswith(code + ":") for item in refusals)
            require(ok, f"log_refusal:{label}", str(refusals))
            refusal_lines.append(
                f"{'PASS' if ok else 'FAIL'} {label} expected={code} observed={refusals[:2]}"
            )

        live_doc = copy.deepcopy(positive)
        live_path = make_live_base("live-good", live_doc)
        require(
            lib.validate_results_file(live_path, comp, expected, pins, inputs, sha1) == [],
            "genuine_log_positive_control",
        )
        refusal_lines.append("PASS genuine synthetic log layout/hash/header/counts accepted")

        def m_missing_log(doc, path):
            (path.parent / "published_host-check.log").unlink()

        def m_symlink_log(doc, path):
            target = path.parent / "published_host-check.log"
            target.unlink()
            target.symlink_to(path.parent / "published_host-lint.log")

        def m_oversized_log(doc, path):
            (path.parent / "ready-lint.log").write_bytes(
                b"x" * (lib.MAX_LOG_BYTES + 10)
            )

        def m_hash_mismatch(doc, path):
            with (path.parent / "ready-lint.log").open("a", encoding="utf-8") as handle:
                handle.write("tamper\n")

        def m_size_mismatch(doc, path):
            doc["variants"]["ready"]["commands"]["lint"]["log_bytes"] += 1
            write_result(path, doc)

        def m_exit_mismatch(doc, path):
            log = path.parent / "ready-lint.log"
            text = log.read_text(encoding="utf-8").replace("exit=0 elapsed_s=", "exit=1 elapsed_s=", 1)
            log.write_text(text, encoding="utf-8")
            rec = doc["variants"]["ready"]["commands"]["lint"]
            rec["log_sha256"] = lib.sha256_bytes(log.read_bytes())
            rec["log_bytes"] = log.stat().st_size
            write_result(path, doc)

        def m_header_mismatch(doc, path):
            log = path.parent / "ready-lint.log"
            text = log.read_text(encoding="utf-8").replace("variant: ready\n", "variant: other\n", 1)
            log.write_text(text, encoding="utf-8")
            rec = doc["variants"]["ready"]["commands"]["lint"]
            rec["log_sha256"] = lib.sha256_bytes(log.read_bytes())
            rec["log_bytes"] = log.stat().st_size
            write_result(path, doc)

        def m_count_mismatch(doc, path):
            log = path.parent / "ready-vm.log"
            text = log.read_text(encoding="utf-8").replace(
                "ok listed=0 picked=37 executed=37 passed=37",
                "ok listed=0 picked=36 executed=36 passed=36",
                1,
            )
            log.write_text(text, encoding="utf-8")
            rec = doc["variants"]["ready"]["commands"]["vm"]
            rec["log_sha256"] = lib.sha256_bytes(log.read_bytes())
            rec["log_bytes"] = log.stat().st_size
            write_result(path, doc)

        def m_truncation_mismatch(doc, path):
            doc["variants"]["ready"]["commands"]["lint"]["truncated"] = True
            write_result(path, doc)

        def m_unsafe_content(doc, path):
            log = path.parent / "ready-lint.log"
            log.write_text(log.read_text(encoding="utf-8") + str(Path.home()) + "\n", encoding="utf-8")
            rec = doc["variants"]["ready"]["commands"]["lint"]
            rec["log_sha256"] = lib.sha256_bytes(log.read_bytes())
            rec["log_bytes"] = log.stat().st_size
            write_result(path, doc)

        def m_malformed_log(doc, path):
            log = path.parent / "ready-lint.log"
            data = b"\xff\xfe"
            log.write_bytes(data)
            rec = doc["variants"]["ready"]["commands"]["lint"]
            rec["log_sha256"] = lib.sha256_bytes(data)
            rec["log_bytes"] = len(data)
            write_result(path, doc)

        def refresh_log(doc, path, log_name, variant, command, data: bytes) -> None:
            (path.parent / log_name).write_bytes(data)
            rec = doc["variants"][variant]["commands"][command]
            rec["log_sha256"] = lib.sha256_bytes(data)
            rec["log_bytes"] = len(data)
            write_result(path, doc)

        def m_log_compiler_identity(doc, path):
            log = path.parent / "ready-lint.log"
            text = log.read_text(encoding="utf-8")
            good = f"compiler_sha256: {pins['compiler']['sha256']}"
            text = text.replace(good, "compiler_sha256: " + "0" * 64, 1)
            refresh_log(doc, path, "ready-lint.log", "ready", "lint", text.encode("utf-8"))

        def m_partial_log_missing_stderr(doc, path):
            log = path.parent / "ready-lint.log"
            text = log.read_text(encoding="utf-8").split(lib.LOG_STDERR_MARK)[0]
            refresh_log(doc, path, "ready-lint.log", "ready", "lint", text.encode("utf-8"))

        def m_partial_log_missing_ok_summary(doc, path):
            log = path.parent / "ready-vm.log"
            lines = [line for line in log.read_text(encoding="utf-8").splitlines() if not line.startswith("ok listed=")]
            text = "\n".join(lines) + "\n"
            refresh_log(doc, path, "ready-vm.log", "ready", "vm", text.encode("utf-8"))

        def m_partial_log_header_cut(doc, path):
            log = path.parent / "ready-check.log"
            text = log.read_text(encoding="utf-8").split(lib.LOG_HEADER_END)[0]
            refresh_log(doc, path, "ready-check.log", "ready", "check", text.encode("utf-8"))

        def m_cross_variant_log(doc, path):
            other = (path.parent / "published_host-check.log").read_bytes()
            refresh_log(doc, path, "ready-check.log", "ready", "check", other)

        def m_cross_variant_record(doc, path):
            doc["variants"]["ready"]["commands"]["check"] = copy.deepcopy(
                doc["variants"]["published_host"]["commands"]["check"]
            )
            write_result(path, doc)

        def m_cross_variant_count(doc, path):
            other = (path.parent / "published_host-vm.log").read_bytes()
            refresh_log(doc, path, "ready-vm.log", "ready", "vm", other)

        def m_partial_variant_commands(doc, path):
            del doc["variants"]["ready"]["commands"]["lint"]
            write_result(path, doc)

        check_live_refusal("missing_log", "missing_log", m_missing_log)
        check_live_refusal("symlink_log", "unsafe_log_path", m_symlink_log)
        check_live_refusal("oversized_log", "bounded_log_violation", m_oversized_log)
        check_live_refusal("log_hash_mismatch", "log_hash_mismatch", m_hash_mismatch)
        check_live_refusal("log_size_mismatch", "log_size_mismatch", m_size_mismatch)
        check_live_refusal("log_exit_mismatch", "log_exit_mismatch", m_exit_mismatch)
        check_live_refusal("log_header_mismatch", "log_header_mismatch", m_header_mismatch)
        check_live_refusal("log_count_mismatch", "log_count_mismatch", m_count_mismatch)
        check_live_refusal("log_truncation_mismatch", "log_truncation_mismatch", m_truncation_mismatch)
        check_live_refusal("unsafe_log_content", "unsafe_log_content", m_unsafe_content)
        check_live_refusal("malformed_log", "malformed_log", m_malformed_log)
        check_live_refusal("log_compiler_identity_mismatch", "log_header_mismatch", m_log_compiler_identity)
        check_live_refusal("partial_log_missing_stderr_marker", "malformed_log", m_partial_log_missing_stderr)
        check_live_refusal("partial_log_missing_ok_summary", "log_count_mismatch", m_partial_log_missing_ok_summary)
        check_live_refusal("partial_log_header_cut", "log_header_mismatch", m_partial_log_header_cut)
        check_live_refusal("cross_variant_log_content", "log_header_mismatch", m_cross_variant_log)
        check_live_refusal("cross_variant_result_record", "unsafe_log_path", m_cross_variant_record)
        check_live_refusal("cross_variant_count_log", "log_header_mismatch", m_cross_variant_count)
        check_live_refusal("partial_variant_commands", "missing_command", m_partial_variant_commands)

        outside_path = temp_dir / "outside.json"
        outside_path.write_text(live_path.read_text(encoding="utf-8"), encoding="utf-8")
        refusals = lib.validate_results_file(outside_path, comp, expected, pins, inputs, sha1)
        require(
            any(item.startswith("unsafe_result_layout:") for item in refusals),
            "log_refusal:unsafe_result_layout",
            str(refusals),
        )
        refusal_lines.append(f"PASS unsafe_result_layout observed={refusals[:2]}")

        # CLI checks: missing, stale, fresh, malformed, symlink.
        cli_missing = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS / "validate_results.py"), "--results", str(missing_path)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        require(
            cli_missing.returncode != 0 and "REFUSE missing_result" in cli_missing.stdout + cli_missing.stderr,
            "cli_refuses_missing_result",
            cli_missing.stdout + cli_missing.stderr,
        )
        refusal_lines.append("PASS CLI missing result refused nonzero")

        stale_doc = copy.deepcopy(stale_inputs)
        stale_path = make_live_base("stale-cli", stale_doc)
        cli_stale = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS / "validate_results.py"), "--results", str(stale_path)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        require(
            cli_stale.returncode != 0 and "REFUSE stale_inputs" in cli_stale.stdout + cli_stale.stderr,
            "cli_refuses_stale_result",
            cli_stale.stdout + cli_stale.stderr,
        )
        refusal_lines.append("PASS CLI stale result refused nonzero")

        cli_fresh = subprocess.run(
            [sys.executable, "-B", str(SCRIPTS / "validate_results.py"), "--results", str(live_path)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        require(
            cli_fresh.returncode == 0 and "ACCEPT fresh PASS results" in cli_fresh.stdout,
            "cli_accepts_fresh_result",
            cli_fresh.stdout + cli_fresh.stderr,
        )
        refusal_lines.append("PASS CLI fresh genuine-log synthetic result accepted")

        malformed_path = temp_dir / "malformed.json"
        malformed_path.write_text("{not json", encoding="utf-8")
        refusals = lib.validate_results_file(
            malformed_path, comp, expected, pins, inputs, sha1
        )
        require(
            any(item.startswith("malformed_result:") for item in refusals),
            "refusal:malformed_result",
            str(refusals),
        )
        refusal_lines.append(f"PASS malformed_result observed={refusals}")

        symlink_path = temp_dir / "link.json"
        symlink_path.symlink_to(live_path)
        refusals = lib.validate_results_file(
            symlink_path, comp, expected, pins, inputs, sha1
        )
        require(
            any(item.startswith("unsafe_result_symlink:") for item in refusals),
            "refusal:unsafe_result_symlink",
            str(refusals),
        )
        refusal_lines.append(f"PASS unsafe_result_symlink observed={refusals}")

        # ---- bounded log helper and real bounded-capture proof ----------
        log_lines = [
            "bounded log verification",
            "scope: lightweight bounded-capture proof using Python child output only; no compiler/test execution",
        ]
        capped, was_cut = lib.bound_log_text("HEAD" + "A" * 5000 + "TAIL", 512)
        require(
            was_cut
            and len(capped.encode("utf-8")) <= 512
            and capped.startswith("HEAD")
            and capped.endswith("TAIL")
            and "... [truncated " in capped,
            "bound_log_text_head_tail_marker",
        )
        same, cut_small = lib.bound_log_text("small-text", 512)
        require(same == "small-text" and cut_small is False, "bound_log_text_small_unchanged")
        log_proof_dir = temp_dir / "log-proof"
        log_proof_dir.mkdir()
        import run_gated as rg  # lightweight module import; main guarded
        counts_line = "\nok listed=0 picked=7 executed=7 passed=7 failed=0 skipped=0 refused=0\n"
        big_cmd = [
            sys.executable,
            "-B",
            "-c",
            "import sys;sys.stdout.write('H'*1000+"
            + repr(counts_line)
            + "+'T'*200000)",
        ]
        proof_env = os.environ.copy()
        proof_env["PYTHONDONTWRITEBYTECODE"] = "1"
        code, elapsed, captured_log, truncated = rg.run_cmd(
            "proof",
            "vm",
            big_cmd,
            ROOT,
            proof_env,
            temp_dir,
            log_proof_dir,
            "0" * 64,
            "1" * 64,
        )
        proof_file = log_proof_dir / "proof-vm.log"
        proof_bytes = proof_file.read_bytes()
        proof_counts = lib.parse_ok_counts(captured_log)
        require(
            code == 0
            and truncated is True
            and len(proof_bytes) <= lib.MAX_LOG_BYTES
            and proof_file.stat().st_size == len(proof_bytes)
            and captured_log.startswith(lib.LOG_HEADER_START)
            and lib.LOG_STDERR_MARK in captured_log
            and "... [truncated " in captured_log
            and proof_counts == {
                "listed": 0, "picked": 7, "executed": 7, "passed": 7,
                "failed": 0, "skipped": 0, "refused": 0,
            },
            "bounded_capture_real_child",
            f"code={code} trunc={truncated} bytes={len(proof_bytes)} counts={proof_counts}",
        )
        log_lines.append(
            f"PASS bound_log_text max=512 bytes={len(capped.encode('utf-8'))} truncated=yes head/tail/marker preserved"
        )
        log_lines.append(
            f"PASS run_cmd real bounded child max={lib.MAX_LOG_BYTES} bytes={len(proof_bytes)} "
            f"truncated={truncated} ok_counts_preserved={proof_counts is not None}"
        )
        log_lines.append("SCOPE Python-only bounded logging proof; no Blood compiler/test/QEMU execution")
        (EVIDENCE / "log-bounds.txt").write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    finally:
        if temp_dir.exists():
            shutil.rmtree(temp_dir)

    actual_result = EVIDENCE / "gated" / "results.json"
    if actual_result.exists():
        actual_refusals = lib.validate_results_file(
            actual_result, comp, expected, pins, inputs, sha1
        )
        require(
            not actual_refusals,
            "existing_gated_results_fresh",
            "; ".join(actual_refusals),
        )
        refusal_lines.append(
            "PASS existing evidence/gated/results.json validated fresh"
            if not actual_refusals
            else f"FAIL existing evidence/gated/results.json refused: {actual_refusals}"
        )
    else:
        require(True, "gated_results_absent_deferred")
        refusal_lines.append(
            "DEFERRED evidence/gated/results.json absent (expected before authorized heavy slot); missing/stale refusal verified by negative tests"
        )

    # ---- runner refusal/static checks -----------------------------------
    env = os.environ.copy()
    env.pop("BLOODOS_HEAVY_SERIAL", None)
    direct = subprocess.run(
        [sys.executable, "-B", str(SCRIPTS / "run_gated.py")],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    require(
        direct.returncode == 2
        and "must run through coordination/scripts/heavy_job.py" in direct.stderr,
        "gated_runner_refuses_direct_invocation",
        direct.stderr,
    )
    runner_text = (SCRIPTS / "run_gated.py").read_text(encoding="utf-8")
    for token in (
        "BLOODOS_HEAVY_SERIAL",
        "coordination/scripts/heavy_job.py",
        "BLOOD_CACHE_DIR",
        "BLOOD_PKG_CACHE",
        "validate_results_file",
        "MAX_LOG_BYTES",
        "bound_log_text",
        "parse_ok_counts",
        "render_log_header",
        "private_scratch_binding",
        "validate_cache_binding",
        "CACHE_FALLBACK_MARKER",
        "binding_before",
        "contract files changed during gated run",
    ):
        require(token in runner_text, f"runner_token:{token}")
    require(
        all(f'"{cmd}"' in runner_text for cmd in lib.REQUIRED_COMMANDS),
        "runner_has_host_commands",
    )
    require(
        all(token not in runner_text for token in ("qemu-system", "qemu_status", "gated_acceptance")),
        "runner_has_no_qemu_phase",
    )
    require(
        "lib.WORK / log_rel" in runner_text and "lib.ROOT / log_rel" not in runner_text,
        "runner_log_path_under_package",
    )
    require(
        'ROOT / ".bloodos" / "tmp"' in runner_text
        and 'lib.STAGE / "gated-run"' not in runner_text,
        "runner_scratch_under_checkout_bloodos_tmp",
    )
    require(
        "pins_provenance_contract_refusals" in (SCRIPTS / "compare_lib.py").read_text(encoding="utf-8"),
        "validator_binds_pins_provenance_and_oracle_outputs",
    )

    # ---- generated evidence/report --------------------------------------
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / "inputs.sha256").write_text(
        "\n".join(
            f"{digest}  {path}"
            for path, digest in sorted({**inputs, **provenance}.items())
        ) + "\n",
        encoding="utf-8",
    )
    discovery_lines = [
        "fixture discovery from clean isolated staged packages (static only)",
    ]
    for variant in comp["variants"]:
        name = variant["name"]
        inv = inventory.get(name, {})
        discovery_lines.append(
            f"{name}: total={inv.get('discovered_total')} expected={variant['expected_tests']}"
        )
        for filename, group in sorted(inv.get("groups", {}).items()):
            discovery_lines.append(
                f"  {filename}: discovered={group['count']} expected={group['expected']}"
            )
            for test_name in group.get("tests", []):
                discovery_lines.append(f"    test {test_name}")
    discovery_lines.append(
        "SCOPE static fixture discovery only; gated Blood compile/test execution deferred"
    )
    (EVIDENCE / "fixture-discovery.txt").write_text(
        "\n".join(discovery_lines) + "\n", encoding="utf-8"
    )
    oracle_lines = [
        "deterministic combined oracle verification",
        "scope: Python source-model only; not Blood compiler/VM/native/QEMU/boot evidence",
        "",
        "oracle output hashes (generated twice and compared byte-for-byte):",
    ]
    for path, digest in sorted(hashes1.items()):
        oracle_lines.append(f"{digest}  {path}")
    oracle_lines.append("")
    oracle_lines.append("scenario classification:")
    for scenario in sorted(oracle_scenarios):
        data = oracle_scenarios[scenario]
        oracle_lines.append(
            f"  {scenario}: host_variants_identical={data['host_variants_identical']} "
            f"guest_variants_identical={data['guest_variants_identical']} "
            f"guest_diffs={data.get('guest_difference_count')} "
            f"audits_clean={data['final_audits_clean']}"
        )
    oracle_lines.append("")
    oracle_lines.append("state exploration reconciliation (packaged frozen state model):")
    oracle_lines.append(f"  safety_totals={json.dumps(state_safety, sort_keys=True)}")
    oracle_lines.append(
        f"  seeds={state_exploration.get('seed_count')} "
        f"minimal_pair_traces={state_exploration.get('minimal_pair_traces_count')} "
        f"host_only_pairs={state_exploration.get('host_only_pair_traces')} "
        f"guest_pairs={state_exploration.get('guest_pair_traces')}"
    )
    for tid in sorted(state_traces):
        data = state_traces[tid]
        oracle_lines.append(
            f"  {tid}: steps={data['step_count']} host_parity={data['host_variants_identical']} "
            f"guest_diffs={data['guest_difference_count']} "
            f"denial_poststate_all_ok={data['denial_poststate_all_ok']} "
            f"audits_clean={data['final_audits_clean']}"
        )
    oracle_lines.append("")
    oracle_lines.append("incompatibility classes:")
    for item in oracle_classes:
        oracle_lines.append(
            f"  {item['id']} {item['class']} severity={item['severity']} "
            f"classification={item['expected_classification']}"
        )
    oracle_lines.append("")
    oracle_lines.append("quota model oracle lines:")
    for line in quota_lines:
        oracle_lines.append(f"  {line}")
    oracle_lines.append(
        "SCOPE deterministic model/static verification only; compiled results require gated host-first run"
    )
    (EVIDENCE / "oracle-check.txt").write_text(
        "\n".join(oracle_lines) + "\n", encoding="utf-8"
    )
    classification_lines = [
        "expected outcome classifications (incompatible policies kept separate)",
        f"policy_separation_mode={comp['policy_separation']['mode']}",
    ]
    for variant in comp["variants"]:
        exp = expected["variant_expectations"][variant["name"]]
        classification_lines.append(
            f"variant={variant['name']} classification={exp['classification']} "
            f"expected_tests={exp['expected_tests']} policy={exp['policy_summary']}"
        )
    for isolation in expected["cross_variant_fixture_isolation"]:
        classification_lines.append(
            f"fixture={isolation['fixture']} allowed={isolation['allowed_variant']} "
            f"forbidden={','.join(isolation['forbidden_variants'])} "
            f"classification={isolation['classification']}"
        )
    for item in expected["incompatibility_classes"]:
        classification_lines.append(
            f"{item['id']} {item['class']} classification={item['classification']} outcome={item['outcome']}"
        )
    classification_lines.append(
        "SCOPE expected classifications/manifests only; compiled host outcomes remain deferred"
    )
    (EVIDENCE / "classification.txt").write_text(
        "\n".join(classification_lines) + "\n", encoding="utf-8"
    )
    (EVIDENCE / "result-refusal.txt").write_text(
        "\n".join(refusal_lines) + "\n", encoding="utf-8"
    )
    staging_lines = [
        "clean isolated staging",
        f"stage_root={lib.STAGE.relative_to(ROOT).as_posix()}",
        f"manifest_sha256={sha1}",
        f"files={len(entries1) if isinstance(entries1, dict) else 0}",
    ]
    for variant in comp["variants"]:
        name = variant["name"]
        inv = inventory.get(name, {})
        staging_lines.append(
            f"variant={name} files={len(variant['files'])} "
            f"tests={inv.get('discovered_total')} expected={variant['expected_tests']}"
        )
    staging_lines.append(
        "SCOPE static staging only; no Blood compiler/test execution or host scratch"
    )
    (EVIDENCE / "staging.txt").write_text(
        "\n".join(staging_lines) + "\n", encoding="utf-8"
    )

    # Evidence hygiene after writing generated files.
    for path in sorted(EVIDENCE.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if lib.contains_host_identity(text):
            require(False, f"evidence_sanitized:{path.relative_to(EVIDENCE)}", "host path/user leak")

    pycaches = [str(p.relative_to(WORK)) for p in WORK.rglob("__pycache__")]
    require(not pycaches, "no_pycache_after_checks", ",".join(pycaches))

    lines = [
        "verification/sessions/bounded-storage lightweight verification",
        "Scope: static Python/Blood inspection + deterministic Python model oracle only;",
        "no Blood compiler, lint, VM/native test, build, QEMU, scope, heavy job, Git write,",
        "external scratch, delegation, or compiler/release claim.",
        "",
        *checks,
        "",
        *([f"FAILURES: {len(failures)}"] if failures else ["ALL CHECKS PASSED"]),
        *failures,
    ]
    (EVIDENCE / "lightweight-verify.txt").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )
    print("\n".join(lines))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
