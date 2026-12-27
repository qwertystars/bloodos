#!/usr/bin/env python3
"""Validate carried warm-only host evidence and preserved failed history.

Binds exact package/test/stage source hashes, the 16 qualified native test
identities and summaries, standalone ELF hash/markers, the recorded warm-only
heavy log and preflight identities (sanitized host path/uid/PID), pre/post
manifest equality, cleanup observation, and preserved F17 runtime failure and
F19 failed-tested identity. Independent reproduction evidence is bound
separately by `scripts/repro_check.py`. No compiler, VM, QEMU, scope, or heavy
gate is run.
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
    "fdtable.blood": "d285b3d8da11a1ca99c923f7abcbc7ffb451979e73e053405e63c2a77468ff86",
    "fdtable_tests.blood": "3f46949ccf7a14f51882c0d130c626f656f90b1e4be65bfa7ad66bf0e32abada",
    "demo.blood": "cf3569038ca389d943cfab1bcc8137aca52dbf6d284430a6d025319de94abb1a",
    "package.blood": "5492aa33045d847c15b4a20a946caa361019d739e115e7af758e5ac85e02dd43",
    "blood-lint.json": "03cca215e8ce26c60ee33d4105cbe6fb9f88e47dacc3d64033a74702eafc073f",
}
PINNED_VFS = "5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184"
EXPECTED_STAGE_HASHES = {
    "blood-lint.json": EXPECTED_SOURCES["blood-lint.json"],
    "demo.blood": EXPECTED_SOURCES["demo.blood"],
    "fdtable.blood": EXPECTED_SOURCES["fdtable.blood"],
    "fdtable_tests.blood": EXPECTED_SOURCES["fdtable_tests.blood"],
    "package.blood": EXPECTED_SOURCES["package.blood"],
    "vfs.blood": PINNED_VFS,
}
EXPECTED_STAGE_MANIFEST = "48fd19aa12e380cdf2474ab7e25c52c0f7869b756dd119660cb67c8ca3ebc5f6"
EXPECTED_STAGE_JSON = "3a23f3a95ad8329d726938cac521da9504757bd1ba3bd91893fa41eec4bc1895"
EXPECTED_ELF = "1b1e895f7d6ed70987b102a5426dff971deb967dd745d7c8a3ce7cc5cc02b89f"
EXPECTED_LIST_SUMMARY = "ok listed=16 picked=16 executed=0 passed=0 failed=0 skipped=0 refused=0"
EXPECTED_VM_SUMMARY = "ok listed=0 picked=16 executed=16 passed=16 failed=0 skipped=0 refused=0"
EXPECTED_TESTS = static_check.EXPECTED_TESTS
EXPECTED_QUALIFIED = sorted(
    f"fdtable.tests.{name} (depth 0, Direct) native" for name in EXPECTED_TESTS)
EXPECTED_WARM_FILE_HASHES = {
    "evidence/warm-only/README.md":
        "d41c2f29c6bbb96018265369ca1a2bb8598217a63e61e92dd4a5f2df450363a2",
    "evidence/warm-only/heavy_run.txt":
        "6fe7a4d37c6ddace0a07006f1681776ba2dd298b4dd5b6cd8d297caaae4f6f1f",
    "evidence/warm-only/heavy_preflight.txt":
        "ebda0f770b06ebb47c18ec409561fb791822563f1035a560debda7d22985b923",
    "evidence/warm-only/heavy_run.rc":
        "9a271f2a916b0b6ee6cecb2426f0b3206ef074578be55d9bc94f6f3fe3ab86aa",
    "evidence/warm-only/heavy_preflight.rc":
        "9a271f2a916b0b6ee6cecb2426f0b3206ef074578be55d9bc94f6f3fe3ab86aa",
    "evidence/warm-only/heavy_pre_manifest.sha256":
        "1026ef27e272a449b0b5937e400c58a6d566e9cc993fd46afc28cc2fb68f6c92",
    "evidence/warm-only/heavy_post_manifest.sha256":
        "1026ef27e272a449b0b5937e400c58a6d566e9cc993fd46afc28cc2fb68f6c92",
    "evidence/warm-only/heavy_cleanup.txt":
        "b10ca945f5ec48d697f1f459998f0f9a441d3a1a69e9defdc503a50860d79068",
    "evidence/warm-only/heavy_result.json":
        "e09fcc2863293af4bc347f22704a758ea1103e7e736abbda7511ba8a0c9c4d02",
    "evidence/warm-only/heavy_result.txt":
        "db8f51581001e68eb9a011bd3b74b430904203be20239cc64fa8441856feb9ec",
}
EXPECTED_FAILED_EVIDENCE = {
    "provenance/failed-evidence/README.md":
        "afaabf16ce52a3644099d764174b9bce3891e75611291825965b10174cd18c1a",
    "provenance/failed-tested/demo.blood":
        "6745408ffa1705843f211e6f3e09a1b38a85dd8744c8011f0b2e0c302a7881ab",
    "provenance/failed-tested/heavy_run.log":
        "77309628fe534d6cb07502af19ede05f51d8afbcd84d5fe62bafe6b2223f7c48",
    "provenance/failed-tested/heavy_result.json":
        "d4d59232b1a687e761eb6210e3dd594c0aec339331f748ce784ca8ed61ba854e",
    "provenance/failed-tested/heavy_preflight.log":
        "88ae8f98c47c8578b16bb319bd313a5c803caf638420e18615f88083f9ea7eba",
    "provenance/runtime/REPORT.md":
        "cbecd9d2382141df3dc576f853778c0b211f4fd2933670988a421637d1b341ca",
    "provenance/runtime/correction-source.patch":
        "e354b2659675a65c505a75c37ce286a6f3e0dc409b098dc37d343f2e12000e22",
    "provenance/runtime/heavy-run.log":
        "386e03d54171f809b00b518f8bfcfef1c6b11f4bac7fde3731bdc83421e3829b",
    "provenance/runtime/preflight.log":
        "9c149b8211d940d3e9585891b7af962bfa2946a7622da367545e2ca7bbe66e68",
}
EXPECTED_MANIFEST_HASHES = {
    "provenance/manifests/FAILED-TESTED.sha256":
        "a607ed8167f92ac82b6b767654a8ec6fd233bd70433d5ee033868a46198beca5",
    "provenance/manifests/PRE-PROPAGATION.sha256":
        "35d1b7a3b89aa27b7b0fc19728f83b4784779aca156d0cbcc4d0223766a27368",
    "provenance/manifests/REVIEWED-INPUTS.sha256":
        "e1eff282d861a8a186660a6a651119c6f95e6dae8ea6a8b119a9f117e6dff206",
    "provenance/manifests/REVIEWED-LANE.sha256":
        "3f1e636c40d260f27e6cea09e9dd3a2afb765bb60ce0b5372caafe3edfa9ee2f",
    "provenance/manifests/RUNTIME.sha256":
        "446f3967d0398843e20278ace484e5b38296078bed64c72c24d4c9f5cb981166",
    "provenance/public-manifests/FAILED-TESTED.sha256":
        "b2ac8623317abcb46afb0bd8d5d2235ba6deabcc8d8752c266be81a2d19650c5",
    "provenance/public-manifests/PRE-PROPAGATION.sha256":
        "35d1b7a3b89aa27b7b0fc19728f83b4784779aca156d0cbcc4d0223766a27368",
    "provenance/public-manifests/REVIEWED-INPUTS.sha256":
        "e1eff282d861a8a186660a6a651119c6f95e6dae8ea6a8b119a9f117e6dff206",
    "provenance/public-manifests/REVIEWED-LANE.sha256":
        "3f1e636c40d260f27e6cea09e9dd3a2afb765bb60ce0b5372caafe3edfa9ee2f",
    "provenance/public-manifests/RUNTIME.sha256":
        "484b585e3cdc7822027179af810fa21cfc7e3e00f2ae1be8f743aec9f95e3a9d",
}
EXPECTED_TESTED_SOURCE_SHA = {
    "demo.blood": EXPECTED_SOURCES["demo.blood"],
    "fdtable.blood": EXPECTED_SOURCES["fdtable.blood"],
    "fdtable_tests.blood": EXPECTED_SOURCES["fdtable_tests.blood"],
    "package.blood": EXPECTED_SOURCES["package.blood"],
    "stage/MANIFEST.sha256": EXPECTED_STAGE_MANIFEST,
    "stage/demo.blood": EXPECTED_SOURCES["demo.blood"],
    "stage/fdtable.blood": EXPECTED_SOURCES["fdtable.blood"],
    "stage/fdtable_tests.blood": EXPECTED_SOURCES["fdtable_tests.blood"],
    "stage/package.blood": EXPECTED_SOURCES["package.blood"],
    "stage/stage.json": EXPECTED_STAGE_JSON,
    "stage/vfs.blood": PINNED_VFS,
}
EXPECTED_TESTED_PATHS = [
    "demo.blood", "fdtable.blood", "fdtable_tests.blood", "package.blood",
    "stage/demo.blood", "stage/fdtable.blood", "stage/fdtable_tests.blood",
    "stage/package.blood", "stage/vfs.blood", "stage/MANIFEST.sha256",
    "stage/stage.json",
]
EXPECTED_CLEANUP = {
    "candidate_pre_post_manifest_equal": "True",
    "lane_tmp_files": "0",
    "scope_active": "inactive",
    "scope_control_group": "",
    "scope_load_state": "not-found",
    "scope_sub": "dead",
    "scratch_leftovers": "0",
}
EXPECTED_STAGES = {
    "blood_check": "PASS",
    "blood_lint": "PASS",
    "lightweight_static_model": "PASS",
    "standalone_build": "PASS",
    "standalone_rebuild_hash": "PASS",
    "standalone_run_demo": "PASS",
    "test_list_identities": "PASS",
    "vm_tests": "PASS",
}
ELF_LINE_RE = re.compile(r"^([0-9a-f]{64})  fdtable-demo-x64$", re.MULTILINE)
SUMMARY_RE = re.compile(
    r"^ok listed=(\d+) picked=(\d+) executed=(\d+) passed=(\d+) failed=(\d+) "
    r"skipped=(\d+) refused=(\d+)$", re.MULTILINE)
RAW_SCOPE_RE = re.compile(
    r"bloodos-heavy-[0-9]+\.scope|\buser-[0-9]+\.slice\b|\buser@[0-9]+\.service\b|"
    r"\bptyxis-spawn-[0-9a-f-]{36}\b|\bbloodos-fdtable-lane-[0-9]+\b")



def sha_path(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def manifest_map(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        digest, rel = line.split("  ", 1)
        out[rel] = digest
    return out


def cleanup_map(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            out[key.strip()] = value.strip()
    return out


def check_warm_log(text: str, errors: list[str]) -> None:
    lines = [ln.rstrip() for ln in text.splitlines() if ln.strip()]
    def once(expected: str, label: str):
        count = lines.count(expected)
        if count != 1:
            errors.append(f"warm log {label} expected once, found {count}")
    once("ok: check", "check line")
    once("ok: 0 lint findings", "lint line")
    once(EXPECTED_LIST_SUMMARY, "list summary")
    once(EXPECTED_VM_SUMMARY, "VM summary")
    for marker in (
        "PASS blood check/lint",
        "PASS test-list identities=16 summary=" + EXPECTED_LIST_SUMMARY,
        "PASS VM tests=16 summary=" + EXPECTED_VM_SUMMARY,
        "PASS blood tests",
        "PASS standalone build",
        "PASS standalone rebuild binary hash matched: " + EXPECTED_ELF,
        "PASS standalone run and guest-core binary checks",
        "PASS demo binary hash=" + EXPECTED_ELF + " markers=ok",
        "fdtable/test: all checks passed",
    ):
        once(marker, f"marker {marker[:48]!r}")
    for marker in (
        "statically linked",
        "There is no dynamic section in this file.",
        "not a dynamic executable",
        "ldd_exit=1",
        "standalone_run_exit=0",
        "<checkout>/.bloodos/tmp/bloodos-fdtable-lane-<pid>/fdtable-demo-x64",
        "<checkout>/.bloodos/tmp/bloodos-fdtable-lane-<pid>/fdtable-demo-x64-rebuild",
    ):
        if marker not in text:
            errors.append(f"warm log missing marker {marker!r}")
    if text.count("<checkout>/.bloodos/tmp/bloodos-fdtable-lane-<pid>") != 2:
        errors.append("warm log sanitized lane temp path count mismatch")
    if re.search(r"(?m)^\s*(?:FAIL|error:)", text):
        errors.append("warm log contains a failure/error line")
    if "requires LLVM-generated type glue" in text:
        errors.append("warm log contains prior F19 type-glue failure")
    ids = sorted(line for line in lines
                 if line.startswith("fdtable.tests.") and line.endswith(" native"))
    if ids != EXPECTED_QUALIFIED or len(set(ids)) != 16:
        errors.append(f"warm log qualified test identities mismatch: {len(ids)}")
    if ELF_LINE_RE.findall(text) != [EXPECTED_ELF]:
        errors.append("warm log ELF hash line mismatch")
    summaries = [m.group(0) for m in SUMMARY_RE.finditer(text)]
    if summaries.count(EXPECTED_LIST_SUMMARY) != 1 or summaries.count(EXPECTED_VM_SUMMARY) != 1:
        errors.append("warm log summary set mismatch")


def check_sources_and_stage(lane: Path, errors: list[str]) -> None:
    for name, want in sorted(EXPECTED_SOURCES.items()):
        path = lane / name
        if path.is_symlink() or not path.is_file():
            errors.append(f"tested source missing/symlink: {name}")
        elif sha_path(path) != want:
            errors.append(f"tested source hash mismatch: {name}")
    stage = lane / "stage"
    if stage.is_symlink() or not stage.is_dir():
        errors.append("stage directory missing/symlink")
        return
    actual = sorted(p.name for p in stage.iterdir())
    expected_names = sorted(list(EXPECTED_STAGE_HASHES) + ["MANIFEST.sha256", "stage.json"])
    if actual != expected_names:
        errors.append(f"stage entries mismatch: {actual}")
    for name, want in sorted(EXPECTED_STAGE_HASHES.items()):
        p = stage / name
        if p.is_symlink() or not p.is_file():
            errors.append(f"stage file missing/symlink: {name}")
        elif sha_path(p) != want:
            errors.append(f"stage file hash mismatch: {name}")
    manifest_path = stage / "MANIFEST.sha256"
    manifest = manifest_path.read_text(encoding="utf-8") if manifest_path.is_file() else ""
    if not manifest_path.is_file() or sha_path(manifest_path) != EXPECTED_STAGE_MANIFEST:
        errors.append("stage manifest hash mismatch")
    expected_manifest = "\n".join(
        f"{EXPECTED_STAGE_HASHES[name]}  {name}" for name in sorted(EXPECTED_STAGE_HASHES)
    ) + "\n"
    if manifest != expected_manifest:
        errors.append("stage MANIFEST.sha256 content mismatch")
    info_path = stage / "stage.json"
    if not info_path.is_file() or sha_path(info_path) != EXPECTED_STAGE_JSON:
        errors.append("stage.json hash mismatch")
    if info_path.is_file():
        info = json.loads(info_path.read_text(encoding="utf-8"))
        if info.get("files") != dict(sorted(EXPECTED_STAGE_HASHES.items())):
            errors.append("stage.json file hashes mismatch")
        if info.get("manifest_sha256") != EXPECTED_STAGE_MANIFEST:
            errors.append("stage.json manifest_sha256 mismatch")
        if info.get("read_only_sources") != {"vfs.blood": "components/vfs/vfs.blood"}:
            errors.append("stage.json read_only_sources mismatch")
        if "fdtable" not in str(info.get("scope", "")):
            errors.append("stage.json scope missing fdtable")


def check_warm_evidence(lane: Path, errors: list[str]) -> None:
    for rel, want in sorted(EXPECTED_WARM_FILE_HASHES.items()):
        path = lane / rel
        if path.is_symlink() or not path.is_file():
            errors.append(f"warm evidence missing/symlink: {rel}")
        elif sha_path(path) != want:
            errors.append(f"warm evidence hash mismatch: {rel}")
    warm = lane / "evidence/warm-only"
    log_path = warm / "heavy_run.txt"
    if log_path.is_file():
        check_warm_log(log_path.read_text(encoding="utf-8"), errors)
        if RAW_SCOPE_RE.search(log_path.read_text(encoding="utf-8")):
            errors.append("warm log contains raw scope/uid/pid identifier")
    pre_path = warm / "heavy_preflight.txt"
    if pre_path.is_file():
        pre = pre_path.read_text(encoding="utf-8")
        if "heavy-job preflight OK" not in pre or "admission_required=" not in pre \
                or "systemd-run=" not in pre or "user-<uid>" not in pre \
                or "<caller-scope>" not in pre:
            errors.append("warm preflight sanitized content markers mismatch")
        if RAW_SCOPE_RE.search(pre):
            errors.append("warm preflight contains raw scope/uid/pid identifier")
    for rel in ("heavy_run.rc", "heavy_preflight.rc"):
        p = warm / rel
        if not p.is_file() or p.read_text(encoding="utf-8").strip() != "0":
            errors.append(f"warm rc not 0: {rel}")
    pre_text = (warm / "heavy_pre_manifest.sha256").read_text(encoding="utf-8") \
        if (warm / "heavy_pre_manifest.sha256").is_file() else ""
    post_text = (warm / "heavy_post_manifest.sha256").read_text(encoding="utf-8") \
        if (warm / "heavy_post_manifest.sha256").is_file() else ""
    if pre_text != post_text or not pre_text:
        errors.append("warm pre/post manifests differ or are empty")
    pre_map = manifest_map(pre_text)
    post_map = manifest_map(post_text)
    for rel in EXPECTED_TESTED_PATHS:
        want = EXPECTED_TESTED_SOURCE_SHA[rel]
        if pre_map.get("./" + rel) != want or post_map.get("./" + rel) != want:
            errors.append(f"warm pre/post manifest tested source mismatch: {rel}")
    cleanup_path = warm / "heavy_cleanup.txt"
    if cleanup_path.is_file():
        cleanup = cleanup_map(cleanup_path.read_text(encoding="utf-8"))
        if cleanup != EXPECTED_CLEANUP:
            errors.append(f"warm cleanup observation mismatch: {cleanup}")
    result_path = warm / "heavy_result.json"
    result = {}
    if result_path.is_file():
        try:
            result = json.loads(result_path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            errors.append("warm heavy_result.json parse failed")
    if result:
        if result.get("schema") != 1 or result.get("status") != "PASS" \
                or result.get("ok") is not True or result.get("errors") != [] \
                or result.get("failure") is not None:
            errors.append("warm heavy_result status/ok/errors/failure invalid")
        if result.get("stages") != EXPECTED_STAGES:
            errors.append("warm heavy_result stages mismatch")
        if result.get("tested_source_sha256") != dict(sorted(EXPECTED_TESTED_SOURCE_SHA.items())):
            errors.append("warm heavy_result tested_source_sha256 mismatch")
        if result.get("pre_post_manifest_equal") is not True:
            errors.append("warm heavy_result pre_post_manifest_equal not true")
        if result.get("cleanup") != EXPECTED_CLEANUP:
            errors.append("warm heavy_result cleanup mismatch")
        hr = result.get("heavy_run", {})
        if hr.get("rc") != 0 or hr.get("single_slot_no_retry") is not True \
                or hr.get("log_sha256") != EXPECTED_WARM_FILE_HASHES["evidence/warm-only/heavy_run.txt"] \
                or hr.get("rc_sha256") != EXPECTED_WARM_FILE_HASHES["evidence/warm-only/heavy_run.rc"]:
            errors.append("warm heavy_result heavy_run binding mismatch")
        pf = result.get("preflight", {})
        if pf.get("rc") != 0 \
                or pf.get("log_sha256") != EXPECTED_WARM_FILE_HASHES["evidence/warm-only/heavy_preflight.txt"]:
            errors.append("warm heavy_result preflight binding mismatch")
        claims = " ".join(result.get("non_claims", [])).lower()
        if "no retry" not in claims or "prior f19" not in claims or "carried" not in claims:
            errors.append("warm heavy_result non_claims missing carried/no-retry/F19 markers")


def check_failed_history(lane: Path, errors: list[str]) -> None:
    for rel, want in sorted(EXPECTED_FAILED_EVIDENCE.items()):
        path = lane / rel
        if path.is_symlink() or not path.is_file():
            errors.append(f"preserved failed evidence missing/symlink: {rel}")
        elif sha_path(path) != want:
            errors.append(f"preserved failed evidence hash mismatch: {rel}")
    for rel, want in sorted(EXPECTED_MANIFEST_HASHES.items()):
        path = lane / rel
        if path.is_symlink() or not path.is_file():
            errors.append(f"provenance manifest missing/symlink: {rel}")
        elif sha_path(path) != want:
            errors.append(f"provenance manifest hash mismatch: {rel}")
    for rel in ("provenance/failed-tested/heavy_run.rc", "provenance/runtime/heavy-run.rc"):
        p = lane / rel
        if not p.is_file() or p.read_text(encoding="utf-8").strip() != "1":
            errors.append(f"preserved failure rc not 1: {rel}")
    ft = lane / "provenance/failed-tested"
    demo = ft / "demo.blood"
    if demo.is_file() and 'b"f"' not in demo.read_text(encoding="utf-8"):
        errors.append("failed-tested demo missing direct F19 byte literals")
    log = ft / "heavy_run.log"
    if log.is_file() and "requires LLVM-generated type glue (dev)" not in log.read_text(encoding="utf-8"):
        errors.append("failed-tested heavy log missing F19 type-glue error")
    result_path = ft / "heavy_result.json"
    if result_path.is_file():
        try:
            fr = json.loads(result_path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            errors.append("failed-tested heavy_result.json parse failed")
            fr = {}
        if fr:
            if fr.get("status") != "FAIL" or fr.get("ok") is not True:
                errors.append("failed-tested heavy_result status/ok invalid")
            failure = fr.get("failure") or {}
            if failure.get("class") != "F19_standalone_type_glue" \
                    or failure.get("retry_performed") is not False:
                errors.append("failed-tested failure class/retry invalid")
            sites = [(s.get("line"), s.get("literal"))
                     for s in failure.get("demo_byte_literal_sites", [])]
            if sites != [(21, 'b"f"'), (31, 'b"f"')]:
                errors.append(f"failed-tested byte literal sites mismatch: {sites}")
    rlog = lane / "provenance/runtime/heavy-run.log"
    if rlog.is_file():
        txt = rlog.read_text(encoding="utf-8")
        for marker in ("error: 3 definition(s) refused", "fdtable.blood:587",
                       "fdtable.blood:612", "fdtable_tests.blood:8"):
            if marker not in txt:
                errors.append(f"runtime failure log missing marker {marker!r}")
    report = lane / "provenance/runtime/REPORT.md"
    if report.is_file() and "no retry" not in report.read_text(encoding="utf-8").lower():
        errors.append("runtime REPORT missing no-retry marker")


def check_public_labels(lane: Path, errors: list[str]) -> None:
    for rel in ("README.md", "PROVENANCE.md", "STATUS.md", "HANDOFF.md",
                "evidence/warm-only/README.md",
                "evidence/independent-repro/README.md"):
        p = lane / rel
        if not p.is_file():
            errors.append(f"missing public evidence doc: {rel}")
            continue
        text = p.read_text(encoding="utf-8").lower()
        if "independent review pending" not in text:
            errors.append(f"{rel} missing independent-review-pending boundary")
        if "warm-only host" not in text:
            errors.append(f"{rel} missing warm-only host label")

def run_checks(lane: Path) -> tuple[list[str], list[str]]:
    lane = Path(lane)
    checks: list[str] = []
    errors: list[str] = []
    check_sources_and_stage(lane, errors)
    checks.append("tested_source_and_stage_hashes_pinned")
    check_warm_evidence(lane, errors)
    checks.append("warm_only_host_evidence_and_elf_bound")
    check_failed_history(lane, errors)
    checks.append("preserved_f17_and_f19_failed_history_bound")
    check_public_labels(lane, errors)
    checks.append("warm_only_and_review_boundary_labels_present")
    return checks, errors


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    args = parser.parse_args(argv)
    checks, errors = run_checks(LANE)
    lines = [f"{'PASS' if not errors else 'INFO'} {name}" for name in checks]
    lines += [f"FAIL {e}" for e in errors]
    lines.append(f"evidence-check: {'PASS' if not errors else 'FAIL'} errors={len(errors)}")
    print("\n".join(lines))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
