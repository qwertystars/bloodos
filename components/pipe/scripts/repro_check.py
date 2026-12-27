#!/usr/bin/env python3
"""Validate carried independent warm-only reproduction evidence bindings.

Checks exact tested source/stage parity, normalized independent-repro evidence
identities and single-run summaries, standalone ELF hash equality across the
original and independent runs, runner-difference separation, and tamper
rejection for mixed runs, binary hashes, and summaries.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import static_check  # noqa: E402

EXPECTED_SOURCES = {
    "pipe.blood": "3f5a3e5fc15c7711988662dd8d4fc38980086af5736ba9f83f2db8e009bc0839",
    "pipe_tests.blood": "ded9b018e111f22a6a7551333c23cfeb68c2c7006f31005b8bb49c0863f84f08",
    "demo.blood": "710a06528a445e9e0ec9ebacc969459aa01d71acc2bf77ae0d961f12afe29896",
    "package.blood": "90531cfb577f54f145f02b520700adf7075b719e68858721bd1606993427addb",
    "blood-lint.json": "8238e13a2e7a6e25349eea29bbc67d07847957bf47a423a9429fe913eb364d1e",
}
EXPECTED_STAGE_HASHES = {
    "blood-lint.json": EXPECTED_SOURCES["blood-lint.json"],
    "demo.blood": EXPECTED_SOURCES["demo.blood"],
    "ipc.blood": "a36f1a1c9aad3e808d48bde1d207d51c1bde9ad0533f965e9b4231ea1569a022",
    "package.blood": EXPECTED_SOURCES["package.blood"],
    "pipe.blood": EXPECTED_SOURCES["pipe.blood"],
    "pipe_tests.blood": EXPECTED_SOURCES["pipe_tests.blood"],
}
TESTED_STAGE_JSON_SHA = "7342df35f65ca2f28b3f846a9a6f47415bb31e6ad33d7b3effaf5bd56052add5"
ORIGINAL_STAGE_SCOPE = (
    "resume-pipe-demo portable publication candidate clean Blood byte pipe "
    "stage over published IPC concepts; no compiler run"
)
EXPECTED_STAGE_MANIFEST = "ccb91405d26b1d964f73b7f20c29ccf42bdc4385cb4afbeeb1c549a056bdd002"
EXPECTED_ELF = "17df51990ce71e5b0309e196dbd1c14112dc35869492508463bae55322002a31"
EXPECTED_VERSION = "blood 0.0.23 (#304e45c1, store vintage #ce5d0f30)"
EXPECTED_LIST_SUMMARY = "ok listed=16 picked=16 executed=0 passed=0 failed=0 skipped=0 refused=0"
EXPECTED_VM_SUMMARY = "ok listed=0 picked=16 executed=16 passed=16 failed=0 skipped=0 refused=0"
PRESERVED_ORIGINAL_MANIFEST = "4b3d7e0d321940e00afa42d9dcc1870823dae3b1bab93e561de83dc8007fbf6a"
EXPECTED_TOOLCHAIN_HASHES = {
    "SHA256SUMS.txt": "94ebc7de3960f5c4b0279d58216e9520788a4a682a566a12838d08e8ea55ffbb",
    "blood-0.0.23-linux-x86_64.tar.gz": "22bc7b4896607dfc0d69dab91db54416b94367b81646e77d12054f682866ec9a",
    "env.sh": "4a8b4e7d04f2af2b29bed8bee7f48f62552a84e2e1076cc4a974ef98751b08a2",
    "source/blood-main-full.tar.gz": "18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178",
    "v0.0.23/blood": "94a976eface5c6d2aa6e47ecc67791e0efbd041c6cc01b56c430428855e3d654",
    "v0.0.23/blood-dev": "ad40bb4701d2a8f39b617bc6ad3d074dda4bccdd106417029eada04da055d583",
}

ORIGINAL_LOG_SOURCE = "d5ce2593612170f1e0dd95afdc20edcdf053f59dcf0648494c4a76bccf626498"
ORIGINAL_LOG_PUBLIC = "84b52da2c1585c963ea99acfc8f30bbe8ae9b6ca8f356a6ef95215c2191768af"
REPRO_LOG_SOURCE = "8606d12ecb0b91b336b79ae74f8086218b4fd5788e6f2d96003d8139988175c3"
REPRO_LOG_PUBLIC = "820ca86b00649423436d551aee2750f5561914af5d2edda5f9e5ec8cc8fa035a"
ORIGINAL_PREFLIGHT_SOURCE = "494eca7f4e1dbff9db12f452891a2fb91e98f3d8564ede6ebcea0b35648e7995"
REPRO_PREFLIGHT_SOURCE = "2e3de86e28ab16b73dc35c15c3a3b127cdea90ddea514158a06d547e0480447b"
POST_RUN_SOURCE = "88d686164552a5521f44c04c54cc104ebdbd8bbcfa4be1b6488e214d58406a3b"
POST_RUN_PUBLIC = "2a3aef2335e2aaf90f99ecc5b7e59b6658017cf99945d475d1717479f686be05"

EXPECTED_FILE_HASHES = {
    "evidence/independent-repro/README.md":
        "99c4b141599d4da572a62a43edd9f90dcf259132805ec2b765dff2e8ca5a30ef",
    "evidence/independent-repro/precheck.json":
        "9c4a82f88d9d482a382e34fd808f5d2a33dc87a76091992ba7c899a5c7aedb3d",
    "evidence/independent-repro/precheck.txt":
        "c51cf3f8a707cf90db7c7448d5845ddb961029b74b4005d41957b694a2f29091",
    "evidence/independent-repro/vm_identities.json":
        "1bea37f7322836e3b0ad2ed53077ea3797696d2ce09bc16e8bfbdabe4de347ff",
    "evidence/independent-repro/vm_identities.txt":
        "40de9649aa8c54742633341068bc55f443baf6624b18f47a297463e7f2ce61bc",
    "evidence/independent-repro/log_comparison.json":
        "446eb29474e52e86a5ca68c2dcd9491faa82aaa1bebcbde45768086004db8fc8",
    "evidence/independent-repro/log_comparison.txt":
        "5d1a6be12e60b12e6938a308c1a545c0d4afb44faacf38ea0e3c9090b50a823a",
    "evidence/independent-repro/repro_result.json":
        "9332085e727c9ba992e6c3c239763fbde2180d587f669841bf50d5213281b198",
    "evidence/independent-repro/repro_result.txt":
        "badb592d6840f2502bd320223696cf8b4cd811ae0e07b3ffa7904774369e3d30",
    "evidence/independent-repro/heavy_run.txt": REPRO_LOG_PUBLIC,
    "evidence/independent-repro/post_run_check.txt": POST_RUN_PUBLIC,
    "evidence/warm-only/heavy_run.txt": ORIGINAL_LOG_PUBLIC,
}
EXPECTED_QUALIFIED = sorted(
    f"pipe.tests.{name} (depth 0, Direct) native" for name in static_check.EXPECTED_TESTS)
ELF_LINE_RE = re.compile(r"^([0-9a-f]{64})  pipe-demo-x64$", re.MULTILINE)
UID_SCOPE_RE = re.compile(r"bloodos-heavy-[0-9]+\.scope")
CONTRADICTORY_PHRASES = (
    "no independent " + "reproduction claim",
    "not independent " + "reproduction",
    "independent reproduction " + "not claimed",
    "no independent " + "repro claim",
)
SUMMARY_RE = re.compile(
    r"^ok listed=(\d+) picked=(\d+) executed=(\d+) passed=(\d+) failed=(\d+) "
    r"skipped=(\d+) refused=(\d+)$", re.MULTILINE)


def sha_path(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_json(path: Path, errors: list[str], label: str):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        errors.append(f"{label} parse failed: {type(exc).__name__}")
        return None


def qualified_lines(text: str) -> list[str]:
    return sorted(line for line in text.splitlines()
                  if line.startswith("pipe.tests.") and line.endswith(" native"))


def check_contradictory_provenance(lane: Path, errors: list[str]) -> None:
    for path in sorted(lane.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(lane).as_posix()
        if "__pycache__" in Path(rel).parts or path.suffix == ".pyc":
            continue
        try:
            text = path.read_text(encoding="utf-8").lower()
        except (UnicodeDecodeError, OSError):
            continue
        for phrase in CONTRADICTORY_PHRASES:
            if phrase in text:
                errors.append(f"contradictory provenance claim in {rel}")
                break


def check_log_common(text: str, errors: list[str], label: str, allow_list: bool = False):
    if "ok: check" not in text.splitlines():
        errors.append(f"summary mismatch: {label} check line")
    if "ok: 0 lint findings" not in text.splitlines():
        errors.append(f"summary mismatch: {label} lint findings")
    summaries = SUMMARY_RE.findall(text)
    lines = [m.group(0) for m in SUMMARY_RE.finditer(text)]
    if EXPECTED_VM_SUMMARY not in lines:
        errors.append(f"summary mismatch: {label} VM summary")
    allowed = {EXPECTED_VM_SUMMARY}
    if allow_list:
        allowed.add(EXPECTED_LIST_SUMMARY)
    if any(summary not in allowed for summary in lines):
        errors.append(f"summary mismatch: {label} parsed summary set")
    if not allow_list and EXPECTED_LIST_SUMMARY in lines:
        errors.append(f"summary mismatch: {label} unexpected list summary")
    elf_lines = ELF_LINE_RE.findall(text)
    if elf_lines != [EXPECTED_ELF]:
        errors.append(f"binary identity mismatch: {label} ELF hash")
    for marker in ("statically linked", "There is no dynamic section in this file.",
                   "ldd_exit=1", "standalone_run_exit=0"):
        if marker not in text:
            errors.append(f"binary identity mismatch: {label} missing {marker!r}")
    if "heavy_run_rc=0" not in text.splitlines():
        errors.append(f"summary mismatch: {label} heavy_run_rc")
    return lines, summaries


def run_checks(lane: Path) -> tuple[list[str], list[str]]:
    checks: list[str] = []
    errors: list[str] = []
    check_contradictory_provenance(lane, errors)
    checks.append("contradictory_provenance_claims_absent")

    # exact expected evidence/tested-source hashes
    for rel, want in sorted(EXPECTED_FILE_HASHES.items()):
        path = lane / rel
        if path.is_symlink() or not path.is_file():
            errors.append(f"missing evidence file: {rel}")
            continue
        got = sha_path(path)
        if got != want:
            label = ("repro heavy log" if rel.endswith("independent-repro/heavy_run.txt")
                     else "original heavy log" if rel.endswith("warm-only/heavy_run.txt")
                     else "post-run check" if rel.endswith("post_run_check.txt")
                     else "precheck" if rel.endswith("precheck.json")
                     else "vm identities" if rel.endswith("vm_identities.json")
                     else "log comparison" if rel.endswith("log_comparison.json")
                     else "repro result" if rel.endswith("repro_result.json")
                     else "independent repro evidence")
            errors.append(f"{label} hash mismatch: {rel}")
    checks.append("evidence_file_hashes_pinned")

    # candidate tested source parity
    for name, want in sorted(EXPECTED_SOURCES.items()):
        path = lane / name
        if path.is_symlink() or not path.is_file():
            errors.append(f"tested source mismatch: missing {name}")
        elif sha_path(path) != want:
            errors.append(f"tested source mismatch: {name}")
    checks.append("candidate_exact_tested_sources")

    # stage parity including scope-only stage.json difference
    for name, want in sorted(EXPECTED_STAGE_HASHES.items()):
        path = lane / "stage" / name
        if path.is_symlink() or not path.is_file() or sha_path(path) != want:
            errors.append(f"tested stage mismatch: {name}")
    stage_json_path = lane / "stage" / "stage.json"
    stage_doc = load_json(stage_json_path, errors, "stage.json")
    if isinstance(stage_doc, dict):
        normalized = dict(stage_doc)
        normalized["scope"] = ORIGINAL_STAGE_SCOPE
        normalized_text = json.dumps(normalized, indent=2, sort_keys=True) + "\n"
        if hashlib.sha256(normalized_text.encode()).hexdigest() != TESTED_STAGE_JSON_SHA:
            errors.append("tested stage mismatch: stage.json differs beyond scope metadata")
        if stage_doc.get("manifest_sha256") != EXPECTED_STAGE_MANIFEST:
            errors.append("tested stage mismatch: manifest_sha256")
    checks.append("stage_hash_and_scope_metadata_parity")

    # precheck binding
    pre = load_json(lane / "evidence/independent-repro/precheck.json", errors, "precheck")
    if isinstance(pre, dict):
        if pre.get("ok") is not True or pre.get("errors"):
            errors.append("precheck status not PASS")
        pc = pre.get("checks", {})
        if pc.get("package_hashes") != EXPECTED_SOURCES:
            errors.append("tested source mismatch: precheck package hashes")
        stage_checks = pc.get("stage_hashes", {})
        for name, want in sorted(EXPECTED_STAGE_HASHES.items()):
            if stage_checks.get(name) != want:
                errors.append(f"tested stage mismatch: precheck {name}")
        if stage_checks.get("stage.json") != TESTED_STAGE_JSON_SHA:
            errors.append("tested stage mismatch: precheck stage.json")
        if stage_checks.get("MANIFEST.sha256") != EXPECTED_STAGE_MANIFEST:
            errors.append("tested stage mismatch: precheck MANIFEST.sha256")
        if pc.get("test_names") != static_check.EXPECTED_TESTS or pc.get("test_count") != 16:
            errors.append("vm identities mismatch: precheck test names/count")
        if pc.get("toolchain_hashes") != EXPECTED_TOOLCHAIN_HASHES:
            errors.append("precheck toolchain hash mismatch")
        if pc.get("toolchain_version") != EXPECTED_VERSION:
            errors.append("precheck toolchain version mismatch")
        if pc.get("preserved_original_manifest") != PRESERVED_ORIGINAL_MANIFEST:
            errors.append("precheck preserved original manifest mismatch")
        if pc.get("expected_elf_sha256") != EXPECTED_ELF:
            errors.append("binary identity mismatch: precheck expected ELF pin")
    checks.append("precheck_exact_sources_toolchain_elf_pin")

    # vm identities json
    vmj = load_json(lane / "evidence/independent-repro/vm_identities.json", errors,
                    "vm identities")
    if isinstance(vmj, dict):
        if vmj.get("source_ordered_names") != static_check.EXPECTED_TESTS:
            errors.append("vm identities mismatch: source-ordered names")
        if vmj.get("runtime_qualified_sorted") != EXPECTED_QUALIFIED:
            errors.append("vm identities mismatch: runtime qualified sorted lines")
        if vmj.get("list_summary") != EXPECTED_LIST_SUMMARY:
            errors.append("summary mismatch: vm_identities list_summary")
        if vmj.get("vm_summary") != EXPECTED_VM_SUMMARY:
            errors.append("summary mismatch: vm_identities vm_summary")
        if vmj.get("ok") is not True or not all(vmj.get("checks", {}).values()):
            errors.append("vm identities mismatch: checks/ok")
    checks.append("vm_identities_exact_16_order_and_summaries")

    # repro log runner markers, summaries, binary identity
    repro_log_path = lane / "evidence/independent-repro/heavy_run.txt"
    if repro_log_path.is_file():
        repro_text = repro_log_path.read_text(encoding="utf-8")
        for marker in (
            "repro-ready: PASS tests=16 package=5 stage=8 toolchain=6 errors=0",
            "== Exact package/stage/tests/toolchain precheck (no compiler) ==",
            "== Blood test identities (--list) ==",
            "repro/test: all checks passed",
        ):
            if marker not in repro_text:
                errors.append(f"repro log runner marker missing: {marker}")
        for marker in ("== Lightweight static source checks (no compiler) ==",
                       "static-audit:", "pipe/test: all checks passed"):
            if marker in repro_text:
                errors.append(f"runner difference mixed: repro log contains {marker}")
        lines, summaries = check_log_common(repro_text, errors, "repro", allow_list=True)
        if EXPECTED_LIST_SUMMARY not in lines:
            errors.append("summary mismatch: repro list summary")
        if qualified_lines(repro_text) != EXPECTED_QUALIFIED:
            errors.append("vm identities mismatch: repro log qualified lines")
        if lines.count(EXPECTED_LIST_SUMMARY) != 1:
            errors.append("summary mismatch: repro list summary count")
    checks.append("repro_log_markers_summaries_binary_and_identities")

    # original log runner markers, summaries, binary identity
    orig_log_path = lane / "evidence/warm-only/heavy_run.txt"
    if orig_log_path.is_file():
        orig_text = orig_log_path.read_text(encoding="utf-8")
        for marker in (
            "== Lightweight static source checks (no compiler) ==",
            "static-audit: PASS tests=16 deps=1 reviewed_pins=9 stage_entries=8",
            "pipe/test: all checks passed",
        ):
            if marker not in orig_text:
                errors.append(f"original log runner marker missing: {marker}")
        for marker in ("repro-ready:", "== Blood test identities (--list) ==",
                       "repro/test: all checks passed"):
            if marker in orig_text:
                errors.append(f"runner difference mixed: original log contains {marker}")
        lines, _summaries = check_log_common(orig_text, errors, "original")
        if qualified_lines(orig_text):
            errors.append("vm identities mismatch: original log unexpectedly lists identities")
    checks.append("original_log_markers_summaries_binary_no_mix")

    # normalized comparison binding
    comp = load_json(lane / "evidence/independent-repro/log_comparison.json", errors,
                     "log comparison")
    if isinstance(comp, dict):
        hashes = comp.get("hashes", {})
        if hashes.get("original_heavy_log") != ORIGINAL_LOG_SOURCE:
            errors.append("log comparison mismatch: original log source hash")
        if hashes.get("repro_heavy_log") != REPRO_LOG_SOURCE:
            errors.append("log comparison mismatch: repro log source hash")
        if hashes.get("repro_preflight_log") != REPRO_PREFLIGHT_SOURCE:
            errors.append("log comparison mismatch: repro preflight source hash")
        if hashes.get("repro_elf_sha256") != EXPECTED_ELF:
            errors.append("log comparison mismatch: repro ELF hash")
        expected_checks = {
            "all_shared_outcomes_equal", "elf_hash_matches_original_and_pin",
            "original_heavy_rc_zero", "preflight_rc_zero", "repro_heavy_rc_zero",
            "vm_summary_exact",
        }
        if set(comp.get("compare_checks", {})) != expected_checks or not all(
                comp.get("compare_checks", {}).values()):
            errors.append("log comparison mismatch: comparison checks")
        if comp.get("diffs") != []:
            errors.append("log comparison mismatch: non-empty diffs")
        comparison = comp.get("comparison", {})
        if comparison.get("elf_sha256", {}).get("original") != EXPECTED_ELF:
            errors.append("binary identity mismatch: log comparison original ELF")
        if comparison.get("elf_sha256", {}).get("repro") != EXPECTED_ELF:
            errors.append("binary identity mismatch: log comparison repro ELF")
        if comparison.get("vm_summary", {}).get("original") != EXPECTED_VM_SUMMARY or \
                comparison.get("vm_summary", {}).get("repro") != EXPECTED_VM_SUMMARY:
            errors.append("summary mismatch: log comparison VM summary")
    checks.append("normalized_comparison_hashes_and_runner_separation")

    # consolidated result and cleanup
    res = load_json(lane / "evidence/independent-repro/repro_result.json", errors,
                    "repro result")
    if isinstance(res, dict):
        if res.get("ok") is not True:
            errors.append("repro result not PASS")
        if res.get("elf_sha256") != EXPECTED_ELF:
            errors.append("binary identity mismatch: repro_result ELF hash")
        if res.get("vm_summary") != EXPECTED_VM_SUMMARY or \
                res.get("list_summary") != EXPECTED_LIST_SUMMARY:
            errors.append("summary mismatch: repro_result summaries")
        if res.get("heavy_run_log_sha256") != REPRO_LOG_SOURCE:
            errors.append("repro result mismatch: heavy run source hash")
        if res.get("heavy_preflight_log_sha256") != REPRO_PREFLIGHT_SOURCE:
            errors.append("repro result mismatch: preflight source hash")
        if not all(res.get("log_compare_checks", {}).values()):
            errors.append("repro result mismatch: log compare checks")
        cleanup = res.get("cleanup", {})
        if cleanup.get("scope") != "bloodos-heavy-<uid>.scope":
            errors.append("uid scope leak: repro_result.json cleanup.scope not sanitized")
        if UID_SCOPE_RE.search(
                (lane / "evidence/independent-repro/repro_result.json").read_text(
                    encoding="utf-8")):
            errors.append("uid scope leak: numeric scope UID in repro_result.json")
        if cleanup.get("scope_state") != "inactive" or not cleanup.get("ok"):
            errors.append("post-run check mismatch: cleanup/scope state")
    post = lane / "evidence/independent-repro/post_run_check.txt"
    if post.is_file():
        text = post.read_text(encoding="utf-8")
        for marker in ("scope_state=inactive", "scratch_leftovers=[]", "clutter=[]",
                       "preserve_original_check=PASS", "make_pins_check=PASS",
                       "post-run-check: PASS"):
            if marker not in text:
                errors.append(f"post-run check mismatch: missing {marker}")
    checks.append("repro_result_cleanup_and_post_run_checks")
    checks.append("repro_result_uid_scope_sanitized")

    return checks, errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lane", type=Path, default=LANE)
    args = parser.parse_args()
    lane = args.lane.resolve()
    checks, errors = run_checks(lane)
    lines = [f"repro-check: {'PASS' if not errors else 'FAIL'}"]
    for name in checks:
        lines.append(f"PASS {name}")
    for err in errors:
        lines.append(f"FAIL {err}")
    text = "\n".join(lines) + "\n"
    evidence = lane / "evidence"
    if evidence.is_dir():
        (evidence / "repro_check.txt").write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
