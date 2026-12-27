#!/usr/bin/env python3
"""Public-candidate verification and negative privacy controls.

Checks bundled dependency snapshots, pins, source invariants, targeted model
cases, stage identity/cleanliness, generated evidence results, preserved
failure/review provenance, carried runtime run1/run2 bindings, and
positive/negative privacy controls using temporary copies only under this
package's tmp directory (removed before exit). No compiler, build, QEMU, scope,
extraction, device, external scratch, or delegation.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from root import find_checkout_root  # noqa: E402

LANE = Path(__file__).resolve().parent.parent
ROOT = find_checkout_root(LANE)
SRC = LANE / "source"
STAGE = LANE / "stage"
FIXTURES = LANE / "fixtures"
EVIDENCE = LANE / "evidence"
INPUTS = LANE / "inputs"
sys.path.insert(0, str(LANE / "scripts"))
import privacy_scan  # noqa: E402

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
EXPECTED_STATIC_DEMO_SHA256 = (
    "2296ab5ec6593504a93ebfbeadb606df54b98cf115c175ba020b3879d611cece")
EXPECTED_TEST_LIST_SUMMARY = (
    "ok listed=9 picked=9 executed=0 passed=0 failed=0 skipped=0 refused=0")
EXPECTED_VM_SUMMARY = (
    "ok listed=0 picked=9 executed=9 passed=9 failed=0 skipped=0 refused=0")


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def semantic_binding_checks(lane: Path, top_pins: dict,
                            binding: dict) -> list[tuple[bool, str]]:
    """Semantic (not merely hash-pin) binding checks for carried evidence.

    These reject tampering with runtime-binding fields, standalone/demo hash
    files, preserved earliest-failure evidence, and documentation hash claims
    even when mechanical pins.json hashes are regenerated to match.
    """
    checks: list[tuple[bool, str]] = []

    def check(ok: bool, msg: str) -> None:
        checks.append((bool(ok), msg))

    evidence = lane / "evidence"
    stage = lane / "stage"
    source = lane / "source"
    run1 = binding.get("runtime_run1", {})
    run2 = binding.get("runtime_run2", {})
    bindings = binding.get("tested_source_binding", {}).get("bindings", {})
    source_demo = sha(source / "demo.blood")
    staged_demo = sha(stage / "package" / "demo.blood")
    static_hash = run2.get("static_demo_sha256")
    standalone_text = (evidence / "runtime-run2" / "standalone.txt").read_text(
        encoding="utf-8")
    standalone_hashes = re.findall(r"(?m)^([0-9a-f]{64})  ", standalone_text)
    demo_sha_text = (evidence / "runtime-run2" / "demo-sha256.txt").read_text(
        encoding="utf-8").split()
    demo_sha_file = demo_sha_text[0] if demo_sha_text else ""
    test_list_text = (evidence / "runtime-run2" / "test-list.log").read_text(
        encoding="utf-8")
    test_list_lines = [ln for ln in test_list_text.splitlines() if ln.strip()]
    test_vm_text = (evidence / "runtime-run2" / "test-vm.log").read_text(
        encoding="utf-8")
    test_vm_lines = [ln for ln in test_vm_text.splitlines() if ln.strip()]
    test_list_identities = re.findall(
        r"(?m)^(init_vfs\.tests\..+?) \(depth 0, Direct\) native$",
        test_list_text)
    pkg_hashes = {}
    for line in (evidence / "runtime-run2" / "pkg-sha256.txt").read_text(
            encoding="utf-8").splitlines():
        digest, name = line.split()
        pkg_hashes[name] = digest
    staged_pkg = {p.name: sha(p) for p in (stage / "package").iterdir()
                  if p.is_file()}

    check(binding.get("independent_runtime_reproduction") is False,
          "semantic: binding declares no independent runtime reproduction")
    check("UNKNOWN" in binding.get("embedded_review_authorship", ""),
          "semantic: binding preserves unknown embedded-review authorship")
    check("UNKNOWN" in top_pins.get("embedded_review_authorship", ""),
          "semantic: pins preserve unknown embedded-review authorship")
    check(top_pins.get("preserved_evidence", {}).get(
        "runtime-lightweight-run1.txt")
        == PRESERVED_EXPECTED["runtime-lightweight-run1.txt"],
        "semantic: pins bind preserved runtime verifier failure hash")
    check(binding.get("earliest_runtime_verifier_failure", {}).get("evidence")
          == "evidence/preserved/runtime-lightweight-run1.txt",
          "semantic: earliest runtime verifier failure evidence path")
    check(binding.get("first_failure_classification", {}).get("evidence")
          == "evidence/packaging-first-failure.txt",
          "semantic: publication first failure evidence path")
    first_failure = evidence / "packaging-first-failure.txt"
    check(first_failure.is_file()
          and "stage-check: FAIL" in first_failure.read_text(encoding="utf-8")
          and "invalid pinned inputs" in first_failure.read_text(encoding="utf-8"),
          "semantic: publication first failure evidence preserved")

    check(run1.get("status") == "FAIL"
          and run1.get("earliest_failure_step") == "build"
          and run1.get("rc") == 1,
          "semantic: runtime run1 earliest build failure status")
    check("requires LLVM-generated type glue" in run1.get("build_error", ""),
          "semantic: runtime run1 exact build error")
    check(run1.get("evidence") == "evidence/runtime-run1",
          "semantic: runtime run1 evidence path")
    run1_dir = evidence / "runtime-run1"
    check((run1_dir / "status.txt").read_text(encoding="utf-8").startswith(
        "status=FAIL")
        and "earliest_failure_step=build"
        in (run1_dir / "status.txt").read_text(encoding="utf-8"),
        "semantic: carried run1 status records build failure")
    check("requires LLVM-generated type glue"
          in (run1_dir / "build.log").read_text(encoding="utf-8"),
          "semantic: carried run1 build log preserves exact failure")
    check((run1_dir / "check.log").read_text(encoding="utf-8").startswith(
        "ok: check")
          and (run1_dir / "lint.log").read_text(encoding="utf-8").startswith(
              "ok: 0 lint findings")
          and (run1_dir / "test-vm.log").read_text(encoding="utf-8").startswith(
              "ok listed=0"),
          "semantic: carried run1 preceding check/lint/VM logs preserved")
    check(run1.get("preceding_checks", {}).get("check") == "ok: check"
          and run1.get("preceding_checks", {}).get("lint")
          == "ok: 0 lint findings"
          and run1.get("preceding_checks", {}).get("test_list_identities") == 9
          and run1.get("preceding_checks", {}).get("vm_executed") == 9
          and run1.get("preceding_checks", {}).get("vm_passed") == 9,
          "semantic: runtime run1 preceding checks match logs")

    check(run2.get("status") == "PASS", "semantic: runtime run2 status PASS")
    check(run2.get("evidence") == "evidence/runtime-run2",
          "semantic: runtime run2 evidence path")
    check(run2.get("demo_sha256") == source_demo == staged_demo
          == top_pins.get("demo_delta", {}).get("source_demo_sha256")
          == bindings.get("source_demo_sha256")
          == bindings.get("run2_demo_source_sha256"),
          "semantic: source/staged/run2 demo source hash binding")
    check(isinstance(static_hash, str) and len(static_hash) == 64
          and static_hash == EXPECTED_STATIC_DEMO_SHA256
          and static_hash in standalone_hashes
          and static_hash == demo_sha_file
          and static_hash == bindings.get("static_demo_binary_sha256")
          and static_hash == bindings.get("run2_static_demo_sha256"),
          "semantic: static demo hash matches standalone/demo-sha256/binding")
    check(run2.get("matches_candidate_package") is True
          and run2.get("package_sha256") == pkg_hashes == staged_pkg,
          "semantic: run2 package hashes match stage and pkg-sha256")
    check(run2.get("native_test_count") == 9
          and run2.get("vm_picked") == 9
          and run2.get("vm_executed") == 9
          and run2.get("vm_passed") == 9
          and run2.get("vm_failed") == 0
          and run2.get("vm_skipped") == 0
          and run2.get("vm_refused") == 0,
          "semantic: run2 nine VM tests passed with zero failed/skipped/refused")
    check(run2.get("test_identities_namespace") == "init_vfs.tests"
          and run2.get("test_identities_ordered")
          == top_pins.get("test_identities", {}).get("ordered")
          and run2.get("test_identities_qualified_sorted")
          == top_pins.get("test_identities", {}).get("qualified_sorted"),
          "semantic: run2 ordered VM identities match source-derived pins")
    check(run2.get("test_list_summary") == test_list_lines[-1]
          and run2.get("vm_summary") == test_vm_lines[-1]
          and test_list_lines[-1] == EXPECTED_TEST_LIST_SUMMARY
          and test_vm_lines[-1] == EXPECTED_VM_SUMMARY,
          "semantic: run2 test-list/VM summaries match carried logs")
    check(test_list_identities
          == top_pins.get("test_identities", {}).get("qualified_sorted")
          and all(f"init_vfs.tests.{name}" in test_list_text
                  for name in top_pins.get("test_identities", {}).get("ordered", [])),
          "semantic: carried run2 test-list names match source identities")
    check(run2.get("standalone_exit") == 0
          and run2.get("standalone_static") is True
          and run2.get("no_dynamic_section") is True
          and run2.get("no_foreign_libc_strings") is True
          and run2.get("no_writable_load") is True
          and "statically linked" in standalone_text
          and "no dynamic section" in standalone_text
          and "standalone_run_exit=0" in standalone_text,
          "semantic: run2 standalone static demo evidence consistent")
    check((evidence / "runtime-run2" / "status.txt").read_text(
        encoding="utf-8").startswith("status=PASS")
          and "picked=9 executed=9 passed=9 failed=0 skipped=0 refused=0"
          in test_vm_text,
          "semantic: carried run2 status and VM summary files")
    check(bindings.get("init_vfs_tests_sha256")
          == top_pins.get("test_identities", {}).get("source_sha256")
          and bindings.get("nine_vm_identities_match_source_and_test_list")
          is True
          and bindings.get("stage_package_matches_run2_pkg_sha256") is True
          and bindings.get("vm_9_executed_9_passed_0_failed") is True,
          "semantic: tested_source_binding booleans and test hash")

    readme = (lane / "README.md").read_text(encoding="utf-8")
    review = (lane / "REVIEW.md").read_text(encoding="utf-8")
    provenance = (lane / "PROVENANCE.md").read_text(encoding="utf-8")
    check(source_demo in readme and source_demo in review
          and static_hash in readme and static_hash in review,
          "semantic: README/REVIEW demo and static hash claims match binding")
    check("UNKNOWN" in review and "authorship" in review
          and "UNKNOWN" in provenance and "authorship" in provenance
          and "not established" in provenance,
          "semantic: README/REVIEW/PROVENANCE preserve unknown authorship")
    return checks


def main() -> int:
    checks: list[tuple[bool, str]] = []

    def check(ok: bool, msg: str) -> None:
        checks.append((bool(ok), msg))

    # 0. Canonical package, no symlinks, no caches or temp leftovers.
    check(LANE.is_dir() and not LANE.is_symlink(), "package directory canonical")
    symlinks = [p.relative_to(LANE).as_posix() for p in LANE.rglob("*")
                if p.is_symlink()]
    check(not symlinks, f"package has no symlinks ({symlinks[:3]})")
    check(not list(LANE.rglob("__pycache__"))
          and not list(LANE.rglob("*.pyc")),
          "no Python cache artifacts")
    check(not (LANE / "tmp").exists() and not (LANE / ".tmp").exists(),
          "no lane temp directories")

    # 1. Bundled dependency snapshot pins and stage byte identity.
    pins = json.loads((SRC / "pins.json").read_text(encoding="utf-8"))
    check(set(pins["dependencies"]) == {"init_archive", "vfs"},
          "pins cover two bundled dependencies")
    for name, pin in pins["dependencies"].items():
        rel = pin["source"]
        path = (LANE / rel).resolve()
        check(path.is_relative_to(LANE.resolve())
              and rel.startswith("inputs/"),
              f"dependency snapshot package-local: {name}")
        check(path.is_file() and sha(path) == pin["sha256"],
              f"pin matches bundled snapshot: {name}")
        check(isinstance(pin.get("origin"), str) and pin["origin"],
              f"pin records public provenance origin: {name}")
        staged = STAGE / "package" / f"{name}.blood"
        check(staged.is_file() and staged.read_bytes() == path.read_bytes(),
              f"staged dependency byte-identical {name}")
    check(pins["dependencies"]["vfs"]["origin"] == "components/vfs/vfs.blood",
          "vfs pin names published source origin")
    check("team-init-archive-fix" in
          pins["dependencies"]["init_archive"]["origin"],
          "init_archive pin names corrected parser snapshot origin")
    top_pins = json.loads((LANE / "pins.json").read_text(encoding="utf-8"))
    check(top_pins["source_files"]["demo.blood"]
          == sha(SRC / "demo.blood"),
          "top pins bind candidate demo")
    check(top_pins["demo_delta"]["matches_runtime_run2"] is True
          and top_pins["demo_delta"]["fixed_array_marker"] is True,
          "top pins bind fixed-array demo delta to runtime run2")
    check(top_pins["test_identities"]["count"] == 9
          and len(top_pins["test_identities"]["ordered"]) == 9,
          "top pins derive nine test identities")
    check(top_pins["independent_runtime_reproduction"] is False,
          "top pins declare no independent runtime reproduction")

    # 2. Preserved embedded-review authorship and exact failure evidence.
    prov = (LANE / "PROVENANCE.md").read_text(encoding="utf-8")
    check("UNKNOWN" in prov or "not established" in prov or "Unknown" in prov,
          "PROVENANCE preserves unknown embedded-review authorship")
    findings = json.loads((EVIDENCE / "findings.json").read_text())
    check("UNKNOWN" in findings["embedded_review_authorship"],
          "findings preserve unknown embedded-review authorship")
    for name, expected_sha in PRESERVED_EXPECTED.items():
        preserved = EVIDENCE / "preserved" / name
        check(preserved.is_file() and sha(preserved) == expected_sha,
              f"preserved failure evidence exact: {name}")
    for item in findings["preserved_failure_evidence"]:
        check(item["byte_identical"], f"findings bind preserved evidence: "
              f"{item['preserved_file']}")

    # 3. Source invariants.
    source = (SRC / "init_vfs.blood").read_text(encoding="utf-8")
    for marker in ("records_match_archive", "MAX_ARCHIVE_BYTES",
                   "index.trailer_offset()", "index.end_offset()",
                   "trailer_matches", "parse_hex8_checked",
                   "confined_path_bytes(target", "v.create_symlink(",
                   "v.close_handle", "v.audit().count"):
        check(marker in source, f"source marker {marker}")
    check(source.index("init_archive.parse")
          < source.index("stage_records(archive, index, owner, config)?"),
          "parser precedes stage_records")
    check(source.index("records_match_archive") < source.index("vfs.Vfs.new")
          < source.index("NodeLimit") < source.index("HandleLimit"),
          "record validation precedes VFS owner/config/capacity")
    check("destination:" not in source and "dest:" not in source
          and "pub fn stage_records(" in source
          and "pub fn stage_archive(" in source,
          "no destination parameter in adapter signatures")
    check("HandleId.from_parts" not in source
          and "NodeRef.from_parts" not in source,
          "no probe constructors in adapter")

    # 4. Derived parser rules and reproduced findings evidence.
    pr = json.loads((EVIDENCE / "parser-rules.json").read_text())
    check(pr["result"] == "PASS", "parser-rules evidence PASS")
    check(pr["path_error_precedence"]
          ["invalid_byte_checked_before_component_increment_and_NameTooLong"],
          "derived parser InvalidPath precedes NameTooLong")
    check(pr["trailer_content_rules"]["all_derived_rules_ok"],
          "derived trailer content rules match pinned parser")
    check(pr["pinned_parser"]["sha256"]
          == pins["dependencies"]["init_archive"]["sha256"],
          "parser-rules hash matches bundled parser pin")
    check(findings["result"] == "PASS", "findings reproduction evidence PASS")
    check(len(findings["classification_summary"]["source_or_model_issues"]) == 2,
          "two findings classified as source/model issues")
    check(len(findings["classification_summary"]["harness_issues"]) == 1,
          "one finding classified as harness issue")
    check(all(f["reproduced"] for f in findings["findings"]),
          "all three findings reproduced with exact failure evidence")
    diff = json.loads((EVIDENCE / "differential.json").read_text())
    check(diff["result"] == "PASS" and diff["mismatch_count"] == 0,
          "differential result PASS with zero mismatches")
    check(diff["fix_divergence_count"] >= 2,
          "frozen fix-lane divergences retained in differential evidence")
    native = json.loads(
        (EVIDENCE / "native-test-discovery.json").read_text())
    check(native["result"] == "PASS" and native["discovered_count"] == 9,
          "native test discovery finds 9 ordered tests")
    check(native["discovered_names_ordered"]
          == top_pins["test_identities"]["ordered"],
          "native discovery matches pinned source-derived identities")

    # 5. Carried runtime evidence binding (no independent rerun claim).
    binding = json.loads(
        (EVIDENCE / "runtime-binding.json").read_text(encoding="utf-8"))
    check(binding["independent_runtime_reproduction"] is False,
          "runtime binding makes no independent reproduction claim")
    run2 = binding["runtime_run2"]
    run1 = binding["runtime_run1"]
    check(run2["status"] == "PASS", "runtime run2 carried status PASS")
    check(run2["demo_sha256"] == sha(STAGE / "package" / "demo.blood"),
          "runtime run2 demo hash equals candidate staged demo")
    check(run2["matches_candidate_package"] is True,
          "runtime run2 package hashes equal candidate stage package")
    check(run2["native_test_count"] == 9
          and run2["vm_passed"] == 9 and run2["vm_failed"] == 0,
          "runtime run2 nine VM tests passed with zero failed")
    check(run2["standalone_exit"] == 0,
          "runtime run2 standalone demo exit 0")
    check(run1["status"] == "FAIL"
          and run1["earliest_failure_step"] == "build"
          and run1["rc"] == 1,
          "runtime run1 earliest build failure preserved")
    check("requires LLVM-generated type glue" in run1["build_error"],
          "runtime run1 exact build error recorded")
    check("packaging" in binding["first_failure_classification"]["kind"],
          "publication first failure classified as packaging/portability")
    run2_dir = EVIDENCE / "runtime-run2"
    check((run2_dir / "status.txt").read_text().startswith("status=PASS"),
          "carried run2 status file reports PASS")
    check("picked=9 executed=9 passed=9 failed=0 skipped=0 refused=0"
          in (run2_dir / "test-vm.log").read_text(),
          "carried run2 VM summary is 9/9")
    test_list = (run2_dir / "test-list.log").read_text()
    for name in top_pins["test_identities"]["ordered"]:
        check(f"init_vfs.tests.{name}" in test_list,
              f"carried run2 test-list names: {name[:32]}")
    run1_dir = EVIDENCE / "runtime-run1"
    check("status=FAIL" in (run1_dir / "status.txt").read_text()
          and "earliest_failure_step=build"
          in (run1_dir / "status.txt").read_text(),
          "carried run1 status records build failure")
    check("requires LLVM-generated type glue"
          in (run1_dir / "build.log").read_text(),
          "carried run1 build log preserves exact failure")
    check((run1_dir / "check.log").read_text().startswith("ok: check")
          and (run1_dir / "test-vm.log").read_text().startswith("ok listed=0"),
          "carried run1 preceding check/VM logs preserved")
    pkg_hashes = {}
    for line in (run2_dir / "pkg-sha256.txt").read_text().splitlines():
        digest, name = line.split()
        pkg_hashes[name] = digest
    staged_pkg = {p.name: sha(p) for p in (STAGE / "package").iterdir()
                  if p.is_file()}
    check(pkg_hashes == staged_pkg,
          "runtime run2 pkg-sha256 equals exact candidate stage package")
    for ok, msg in semantic_binding_checks(LANE, top_pins, binding):
        check(ok, msg)

    # 6. Targeted model cases.
    ref = load("our_reference", LANE / "scripts" / "reference.py")
    manifest = json.loads((FIXTURES / "MANIFEST.json").read_text())
    fixtures = {item["id"]: (FIXTURES / item["file"]).read_bytes()
                for item in manifest["fixtures"]}
    small = fixtures["valid_small"]
    sym = fixtures["valid_symlink"]
    si = ref.parse_newc(small)
    yi = ref.parse_newc(sym)
    end = si["end_offset"]
    trailer = si["trailer_offset"]

    def rejects(raw, index, owner=1, cfg=None):
        try:
            ref.stage_records(raw, index, owner, cfg or ref.default_config())
            return False
        except ref.StageReject as exc:
            return (exc.cause, exc.code) == ("Adapter", "InvalidRecord")

    check(rejects(small + b"\x00" * (ref.MAX_ARCHIVE_BYTES + 1 - len(small)),
                  si), "oversized alias rejected InvalidRecord")
    check(rejects(small[:end - 1], si),
          "truncated-before-trailer rejected InvalidRecord")
    check(rejects(small + b"X", si),
          "trailing nonzero rejected InvalidRecord")
    check(not rejects(small + b"\x00" * 8, si),
          "valid trailing zeros accepted")
    for label, pos, val in (
        ("trailer-magic", trailer, 0x00),
        ("trailer-name", trailer + ref.HEADER_BYTES, 0x58),
        ("trailer-size", trailer + 54, 0x31),
        ("trailer-checksum", trailer + 102, 0x31),
        ("trailer-padding", trailer + 121, 0x58),
    ):
        mut = bytearray(small)
        mut[pos] = val
        check(rejects(bytes(mut), si),
              f"{label} mutation rejected InvalidRecord")
    check(rejects(fixtures["alias_symlink_traversal"], yi),
          "aliased symlink traversal rejected InvalidRecord")
    check(rejects(fixtures["long_invalid_component"], si),
          "long invalid component alias rejected InvalidRecord")

    target_off = next(e["data_offset"] for e in yi["entries"]
                      if e["kind"] == "Symlink")
    mut = bytearray(sym)
    mut[target_off:target_off + 4] = b"evil"
    staged = ref.stage_records(bytes(mut), yi, 1, ref.default_config())
    check(staged["nodes"][4]["target"] == b"evil",
          "current-slice confined target staged")
    orig = ref.stage_records(sym, yi, 1, ref.default_config())
    check(orig["nodes"][4]["target"] == b"tool",
          "original retry keeps target")

    bad = fixtures["duplicate_path"]
    check(ref.run_case(bad) == {"ok": False, "cause": "Archive",
                                "code": "DuplicatePath"},
          "parser duplicate earliest")
    check(ref.run_case(
        bad, owner=0, config={"max_nodes": 0, "max_handles": 0, "max_mounts": 0})
        == {"ok": False, "cause": "Archive", "code": "DuplicatePath"},
        "parser error precedes invalid VFS")
    check(rejects(small + b"X", si, owner=0,
                  cfg={"max_nodes": 0, "max_handles": 0, "max_mounts": 0}),
          "InvalidRecord precedes invalid VFS")
    check(ref.run_case(fixtures["long_invalid_component"])
          == {"ok": False, "cause": "Archive", "code": "InvalidPath"},
          "long invalid component parser error InvalidPath")

    destination = {"counts": (3, 2, 1), "audit": 0,
                   "paths": ("keep", "keep/f")}
    snapshot = repr(destination)
    for raw, idx in ((fixtures["alias_symlink_traversal"], yi),
                     (small[:end - 1], si), (small + b"X", si)):
        rejects(raw, idx)
        check(repr(destination) == snapshot, "destination unchanged on refusal")
    retry = ref.stage_archive(small, None, 1, ref.default_config())
    check((retry["entries"], retry["node_count"], retry["handle_count"])
          == (3, 4, 1), "fresh retry succeeds")
    check(repr(destination) == snapshot, "destination unchanged on retry")

    # 7. Regeneration evidence.
    regen = json.loads((EVIDENCE / "regeneration.json").read_text())
    check(regen["result"] == "PASS" and not regen["changed_paths"],
          "clean regeneration byte-identical")

    # 8. Stage identity, manifest, cleanliness.
    meta = json.loads((STAGE / "stage.json").read_text())
    check(meta["schema"] == "team-init-vfs-public-stage-v1",
          "stage schema public")
    check("inputs/init_archive.blood" == meta["dependencies"]["init_archive"]["source"]
          and "inputs/vfs.blood" == meta["dependencies"]["vfs"]["source"],
          "stage dependency sources are package-local snapshots")
    check((STAGE / ".team-init-vfs-public-stage").is_file(),
          "stage marker public")
    check(not (STAGE / ".team-init-vfs-ready-stage").exists(),
          "legacy ready stage marker absent")
    manifest_lines = (STAGE / "MANIFEST.sha256").read_text().splitlines()
    listed = {line.split("  ", 1)[1]: line.split("  ", 1)[0]
              for line in manifest_lines}
    actual = {p.relative_to(STAGE).as_posix() for p in STAGE.rglob("*")
              if p.is_file() and p.name not in (
                  "MANIFEST.sha256", ".team-init-vfs-public-stage")}
    check(set(listed) == actual
          and all(sha(STAGE / rel) == digest for rel, digest in listed.items()),
          "stage manifest exact")

    # 9. Positive and negative privacy controls in package-local temp copy.
    privacy_events: list[str] = []

    def record_privacy(ok: bool, msg: str) -> None:
        check(ok, f"privacy: {msg}")
        privacy_events.append(f"{'PASS' if ok else 'FAIL'} {msg}")

    clean_findings = privacy_scan.scan(STAGE)
    record_privacy(not clean_findings,
                   f"public stage clean (findings={len(clean_findings)})")
    cli_clean = subprocess.run(
        [sys.executable, "-B", str(LANE / "scripts" / "privacy_scan.py"),
         "--stage-dir", str(STAGE)],
        cwd=LANE, capture_output=True, text=True, timeout=30,
    )
    record_privacy(cli_clean.returncode == 0 and "PRIVACY-SCAN PASS"
                   in cli_clean.stdout, "scanner CLI accepts clean stage")

    # Whole-package privacy scan for actual host checkout/home paths and
    # forbidden scratch references in executable/package files. Preserved
    # historical evidence and frozen baseline inputs keep their public-safe
    # relative guard/provenance tokens.
    actual_tokens = [str(ROOT)]
    if "/home/" in str(ROOT):
        parts = str(ROOT).split("/home/", 1)[1].split("/")
        if parts:
            actual_tokens.append("/home/" + parts[0] + "/")
    leaks = []
    for path in sorted(LANE.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(LANE).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for token in actual_tokens:
            if token and token in text:
                leaks.append(f"{rel}:{token}")
    record_privacy(not leaks,
                   f"whole package has no actual host path leaks ({leaks[:3]})")

    tmp_root = LANE / "tmp"
    try:
        tmp_root.mkdir(parents=True, exist_ok=True)
        base = tmp_root / "privacy-base"
        shutil.copytree(STAGE, base)
        cases = [
            ("host-home-path-in-package", "package/init_vfs.blood",
             "\n// /home/alice/secret\n", "host-path"),
            ("home-path-in-stage-json", "stage.json",
             "\n// /home/bob/private\n", "host-path"),
            ("checkout-absolute-path-in-package", "package/package.blood",
             f"\n// {ROOT}/private\n", "host-path"),
            ("tmp-path-in-package", "package/demo.blood",
             "\n// /tmp/leak\n", "host-path"),
            ("bloodos-path-in-package", "package/package.blood",
             "\n// .bloodos/work/leak\n", "bloodos-path"),
            ("bloodos-path-in-stage-json", "stage.json",
             "\n// .bloodos/private\n", "bloodos-path"),
            ("bloodos-path-in-non-stagejson-stage-file",
             "extra-metadata.txt", ".bloodos/private\n", "bloodos-path"),
        ]
        for label, rel, payload, expected_kind in cases:
            work = tmp_root / f"case-{label}"
            if work.exists():
                shutil.rmtree(work)
            shutil.copytree(base, work)
            target = work / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("a", encoding="utf-8") as fh:
                fh.write(payload)
            found = privacy_scan.scan(work)
            kinds = {item["kind"] for item in found}
            record_privacy(expected_kind in kinds,
                           f"negative control rejects {label} "
                           f"(matched={expected_kind})")
            proc = subprocess.run(
                [sys.executable, "-B", str(LANE / "scripts" / "privacy_scan.py"),
                 "--stage-dir", str(work)],
                cwd=LANE, capture_output=True, text=True, timeout=30,
            )
            record_privacy(proc.returncode == 1 and "PRIVACY-SCAN FAIL"
                           in proc.stdout,
                           f"scanner CLI rejects {label}")
            shutil.rmtree(work)
        shutil.rmtree(base)
    finally:
        if tmp_root.exists():
            shutil.rmtree(tmp_root)
    record_privacy(not tmp_root.exists(), "privacy temp copies cleaned")
    check(not list(LANE.rglob("__pycache__"))
          and not list(LANE.rglob("*.pyc")),
          "no Python cache artifacts after verification")

    failed = [msg for ok, msg in checks if not ok]
    lines = [f"{'PASS' if ok else 'FAIL'} {msg}" for ok, msg in checks]
    lines.append(f"RESULT: {'PASS' if not failed else 'FAIL'} "
                 f"({len(checks) - len(failed)}/{len(checks)} checks; "
                 "host-process/static only, no compiler/build/QEMU)")
    (EVIDENCE / "ready-verification.txt").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )
    (EVIDENCE / "privacy-controls.txt").write_text(
        "\n".join(privacy_events) + "\n"
        + f"RESULT: {'PASS' if not failed else 'FAIL'} "
          f"({len(privacy_events)} privacy checks; negative controls planted "
          "only in package tmp copies and cleaned)\n",
        encoding="utf-8",
    )
    print("\n".join(lines))
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
