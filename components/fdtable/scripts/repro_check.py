#!/usr/bin/env python3
"""Validate carried independent warm-only reproduction evidence.

Binds exact tested source/stage/runner hashes, 16 source-ordered and runtime
qualified identities, summaries, standalone ELF/rebuild hash, preserved
original and reproduced candidate manifests, sanitized independent
log/preflight/result/precheck/post-run hashes, contradictory-provenance phrase
absence, and raw scope/uid marker separation. No compiler, VM, QEMU, scope, or
heavy gate is run.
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
import evidence_check as ec  # noqa: E402
import static_check  # noqa: E402

EXPECTED_SOURCES = ec.EXPECTED_SOURCES
EXPECTED_STAGE_HASHES = ec.EXPECTED_STAGE_HASHES
EXPECTED_STAGE_MANIFEST = ec.EXPECTED_STAGE_MANIFEST
EXPECTED_STAGE_JSON = ec.EXPECTED_STAGE_JSON
EXPECTED_ELF = ec.EXPECTED_ELF
EXPECTED_LIST_SUMMARY = ec.EXPECTED_LIST_SUMMARY
EXPECTED_VM_SUMMARY = ec.EXPECTED_VM_SUMMARY
EXPECTED_TESTS = static_check.EXPECTED_TESTS
EXPECTED_QUALIFIED = sorted(
    f"fdtable.tests.{name} (depth 0, Direct) native" for name in EXPECTED_TESTS)
EXPECTED_TESTED_SOURCE_SHA = ec.EXPECTED_TESTED_SOURCE_SHA
EXPECTED_VERSION = "blood 0.0.23 (#304e45c1, store vintage #ce5d0f30)"
EXPECTED_TOOLCHAIN_HASHES = {
    "SHA256SUMS.txt": "94ebc7de3960f5c4b0279d58216e9520788a4a682a566a12838d08e8ea55ffbb",
    "blood-0.0.23-linux-x86_64.tar.gz": "22bc7b4896607dfc0d69dab91db54416b94367b81646e77d12054f682866ec9a",
    "env.sh": "4a8b4e7d04f2af2b29bed8bee7f48f62552a84e2e1076cc4a974ef98751b08a2",
    "source/blood-main-full.tar.gz": "18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178",
    "v0.0.23/blood": "94a976eface5c6d2aa6e47ecc67791e0efbd041c6cc01b56c430428855e3d654",
    "v0.0.23/blood-dev": "ad40bb4701d2a8f39b617bc6ad3d074dda4bccdd106417029eada04da055d583",
}
ORIGINAL_RAW_LOG_SHA = "3ae0ec7fb17710e87c0f21185905006f82180d0ec2c50821cc266c8405a42c96"
REPRO_RAW_LOG_SHA = "62155a2caa0eb2be70a02f47e84380fcf9271214d65b94ac990691d709bf61df"
ORIGINAL_RAW_PREFLIGHT_SHA = "7c5a14b601285b9cc8a429ce0fd67ce65484f6d59377de247d74b71571362683"
REPRO_RAW_PREFLIGHT_SHA = "81dc19676ca5a4cf1cf30d5b74a0aae1bdfbfbe91b2145414d71f71a1637129e"
PRESERVED_ORIGINAL_MANIFEST = "65093f8e467b3ab8e791a2e05c8604b0b6b5e0a701a67b7e96db6040934bc95b"
REPRO_CANDIDATE_MANIFEST = "fd8c52f59e3d768e8b25fa80d1bd61543c5a55acf59cb34b3a3479140fc2cced"
REPRO_CANDIDATE_PINS = "09891a0bd5c0bf1145c12c46cd35411defb139a3989aa8512948e07ed4125d33"
REPRO_CANDIDATE_TEST_SH = "5a40ad6bfe17950269aea974b33fbbdd9fe3b281615b3bad4c73f7aef3bdbf57"
EXPECTED_FAILED_TESTED_LOG = "77309628fe534d6cb07502af19ede05f51d8afbcd84d5fe62bafe6b2223f7c48"
EXPECTED_REPRO_FILE_HASHES = {
    "evidence/independent-repro/README.md":
        "48b03067ecc24bf8c4d6eb30b8c2b2f3f0c36e9ab7249b73ef14350d9a75b603",
    "evidence/independent-repro/heavy_run.txt":
        "6fe7a4d37c6ddace0a07006f1681776ba2dd298b4dd5b6cd8d297caaae4f6f1f",
    "evidence/independent-repro/heavy_preflight.txt":
        "6086ba130fb5e4611f87ca7332e9b93134ada64d167b78d69b582ba39ac250da",
    "evidence/independent-repro/heavy_run.rc":
        "9a271f2a916b0b6ee6cecb2426f0b3206ef074578be55d9bc94f6f3fe3ab86aa",
    "evidence/independent-repro/heavy_preflight.rc":
        "9a271f2a916b0b6ee6cecb2426f0b3206ef074578be55d9bc94f6f3fe3ab86aa",
    "evidence/independent-repro/heavy_pre_manifest.sha256":
        REPRO_CANDIDATE_MANIFEST,
    "evidence/independent-repro/heavy_post_manifest.sha256":
        REPRO_CANDIDATE_MANIFEST,
    "evidence/independent-repro/precheck.json":
        "7667bd21f7230d25ac1d5bb81fe905ca7ffb499bfa518d139b80150dd08d5ab1",
    "evidence/independent-repro/precheck.txt":
        "a254dbda26f0264891756bc4b23eabbbcad1362f06213bdd3f935c5571c467a3",
    "evidence/independent-repro/vm_identities.json":
        "f2e4c5243f12a135f13b1e6a7288a6269bb91a2c22f56ef018eed90e2634f58c",
    "evidence/independent-repro/vm_identities.txt":
        "145b01516409396b892b042fff85977f3a05f646a5f997cbdc2de8e5f0e84adf",
    "evidence/independent-repro/log_comparison.json":
        "d1f4f6cd981ad6dbcd3d3dc998864350febf548c89f5fb2eb7e11f40ec3a7bc8",
    "evidence/independent-repro/log_comparison.txt":
        "7c13bca2b8e780b4707de76225ba7a706c9e7bc467c26553812e2830714d413d",
    "evidence/independent-repro/repro_result.json":
        "811d324b807bf86c9ef7aaa2c678aa9424ad7e5b7fc4c603ee220547f8b433c7",
    "evidence/independent-repro/repro_result.txt":
        "f1999ca20229d6c6699b21b4758ef96974d43bd5bcbf4984f4a2baba7f8c7d1e",
    "evidence/independent-repro/post_run_check.txt":
        "ee0effd0dc298ecfa3e295e41747998e88af0527e5eb9385fe1be07d32f15521",
    "evidence/independent-repro/repro_pins.json":
        "4f751f8f0c54a071b29e6b25bcb5966058ba98193cb95449a8149210f013b5b1",
    "provenance/manifests/REPRO-PRESERVED-ORIGINAL.sha256":
        PRESERVED_ORIGINAL_MANIFEST,
}
RAW_SCOPE_RE = re.compile(
    r"bloodos-heavy-[0-9]+\.scope|\buser-[0-9]+\.slice\b|\buser@[0-9]+\.service\b|"
    r"\b(?:ptyxis|tmux)-spawn-[0-9a-f-]{36}\b|\bbloodos-fdtable-lane-[0-9]+\b")
CONTRADICTORY_PHRASES = (
    "no independent " + "reproduction claim",
    "not independent " + "reproduction",
    "independent reproduction " + "not claimed",
    "no independent " + "repro claim",
    "no independent " + "rerun claim",
    "no retry or " + "independent-" + "reproduction/rerun claim",
    "independent-" + "reproduction/rerun claim",
    "no independent-" + "reproduction",
    "no retry or " + "independent " + "reproduction/rerun",
)


def sha_path(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def manifest_map(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if line.strip():
            digest, rel = line.split("  ", 1)
            out[rel] = digest
    return out


def load_json(path: Path, errors: list[str], label: str):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        errors.append(f"{label} parse failed: {type(exc).__name__}")
        return None


def check_contradictory_provenance(lane: Path, errors: list[str]) -> None:
    for path in sorted(lane.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(lane).as_posix()
        if "__pycache__" in Path(rel).parts or path.suffix == ".pyc":
            continue
        try:
            text = re.sub(r"\s+", " ", path.read_text(encoding="utf-8").lower())
        except (UnicodeDecodeError, OSError):
            continue
        for phrase in CONTRADICTORY_PHRASES:
            if phrase in text:
                errors.append(f"contradictory provenance phrase in {rel}")
                break


def check_source_runner_parity(lane: Path, errors: list[str]) -> None:
    for name, want in sorted(EXPECTED_SOURCES.items()):
        p = lane / name
        if p.is_symlink() or not p.is_file():
            errors.append(f"repro tested source missing/symlink: {name}")
        elif sha_path(p) != want:
            errors.append(f"repro tested source hash mismatch: {name}")
    testsh = lane / "test.sh"
    if testsh.is_symlink() or not testsh.is_file():
        errors.append("repro test.sh missing/symlink")
    elif sha_path(testsh) != REPRO_CANDIDATE_TEST_SH:
        errors.append("current test.sh hash differs from reproduced candidate test.sh")
    for name, want in sorted(EXPECTED_STAGE_HASHES.items()):
        p = lane / "stage" / name
        if p.is_symlink() or not p.is_file() or sha_path(p) != want:
            errors.append(f"repro stage file mismatch: {name}")
    for rel, want in (
        ("stage/MANIFEST.sha256", EXPECTED_STAGE_MANIFEST),
        ("stage/stage.json", EXPECTED_STAGE_JSON),
    ):
        p = lane / rel
        if p.is_symlink() or not p.is_file() or sha_path(p) != want:
            errors.append(f"repro stage identity mismatch: {rel}")


def check_preservation(lane: Path, errors: list[str]) -> None:
    def check_manifest(rel: str, count: int, required: dict[str, str],
                       prefix: str = "") -> None:
        p = lane / rel
        if p.is_symlink() or not p.is_file():
            errors.append(f"preservation manifest missing/symlink: {rel}")
            return
        rows = manifest_map(p.read_text(encoding="utf-8"))
        if len(rows) != count:
            errors.append(f"preservation manifest {rel} count={len(rows)} expected={count}")
        if len(set(rows)) != count:
            errors.append(f"preservation manifest {rel} duplicate entries")
        for key, want in required.items():
            if rows.get(prefix + key) != want:
                errors.append(f"preservation manifest {rel} mismatch: {key}")
        if RAW_SCOPE_RE.search(p.read_text(encoding="utf-8")):
            errors.append(f"preservation manifest {rel} contains raw scope/uid marker")

    orig_required = {
        "fdtable.blood": EXPECTED_SOURCES["fdtable.blood"],
        "fdtable_tests.blood": EXPECTED_SOURCES["fdtable_tests.blood"],
        "demo.blood": EXPECTED_SOURCES["demo.blood"],
        "package.blood": EXPECTED_SOURCES["package.blood"],
        "blood-lint.json": EXPECTED_SOURCES["blood-lint.json"],
        "test.sh": REPRO_CANDIDATE_TEST_SH,
        "stage/MANIFEST.sha256": EXPECTED_STAGE_MANIFEST,
        "stage/stage.json": EXPECTED_STAGE_JSON,
        "stage/vfs.blood": EXPECTED_STAGE_VFS if hasattr(ec, "EXPECTED_STAGE_VFS") else "5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184",
        "evidence/heavy_run.log": ORIGINAL_RAW_LOG_SHA,
        "evidence/heavy_preflight.log": ORIGINAL_RAW_PREFLIGHT_SHA,
        "preserved/failed-tested/heavy_run.log": EXPECTED_FAILED_TESTED_LOG,
        "references/propagation_grammar.json":
            "101807b74db7489c1954409405d33d4f8a5b68c7c101014cc7321ade8bd99083",
        "references/standalone_glue.json":
            "e1296a7a338d2ca2fd715db6c33cc01c1f254805cc33e04b3ff20b57c04beb8d",
    }
    check_manifest("provenance/manifests/REPRO-PRESERVED-ORIGINAL.sha256",
                   200, orig_required, prefix="")
    cand_required = {
        "fdtable.blood": EXPECTED_SOURCES["fdtable.blood"],
        "fdtable_tests.blood": EXPECTED_SOURCES["fdtable_tests.blood"],
        "demo.blood": EXPECTED_SOURCES["demo.blood"],
        "package.blood": EXPECTED_SOURCES["package.blood"],
        "blood-lint.json": EXPECTED_SOURCES["blood-lint.json"],
        "test.sh": REPRO_CANDIDATE_TEST_SH,
        "pins.json": REPRO_CANDIDATE_PINS,
        "stage/MANIFEST.sha256": EXPECTED_STAGE_MANIFEST,
        "stage/stage.json": EXPECTED_STAGE_JSON,
        "stage/vfs.blood": "5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184",
        "stage/demo.blood": EXPECTED_SOURCES["demo.blood"],
        "stage/fdtable.blood": EXPECTED_SOURCES["fdtable.blood"],
        "stage/fdtable_tests.blood": EXPECTED_SOURCES["fdtable_tests.blood"],
        "stage/package.blood": EXPECTED_SOURCES["package.blood"],
    }
    check_manifest("evidence/independent-repro/heavy_pre_manifest.sha256",
                   140, cand_required, prefix="./")
    if (lane / "evidence/independent-repro/heavy_pre_manifest.sha256").read_bytes() != \
            (lane / "evidence/independent-repro/heavy_post_manifest.sha256").read_bytes():
        errors.append("repro pre/post manifests differ")


def check_repro_json(lane: Path, errors: list[str]) -> None:
    base = lane / "evidence/independent-repro"
    for rel in sorted(EXPECTED_REPRO_FILE_HASHES):
        p = lane / rel
        if p.is_symlink() or not p.is_file():
            errors.append(f"repro evidence missing/symlink: {rel}")
        elif sha_path(p) != EXPECTED_REPRO_FILE_HASHES[rel]:
            errors.append(f"repro evidence hash mismatch: {rel}")
        elif RAW_SCOPE_RE.search(p.read_text(encoding="utf-8", errors="ignore")):
            errors.append(f"repro evidence contains raw scope/uid/PID: {rel}")
    # Original and reproduction sanitized heavy logs should both be bound and equal.
    for rel in ("evidence/warm-only/heavy_run.txt",
                "evidence/independent-repro/heavy_run.txt"):
        p = lane / rel
        if not p.is_file():
            continue
        ec.check_warm_log(p.read_text(encoding="utf-8"), errors)
        if p.read_text(encoding="utf-8") != (
                lane / "evidence/independent-repro/heavy_run.txt").read_text(encoding="utf-8"):
            errors.append("independent reproduction heavy log differs from sanitized original")
    for rel in ("evidence/warm-only/heavy_preflight.txt",
                "evidence/independent-repro/heavy_preflight.txt"):
        p = lane / rel
        if p.is_file():
            txt = p.read_text(encoding="utf-8")
            if "heavy-job preflight OK" not in txt or "user-<uid>" not in txt \
                    or "<caller-scope>" not in txt:
                errors.append(f"preflight sanitized content mismatch: {rel}")
    for rel in ("evidence/independent-repro/heavy_run.rc",
                "evidence/independent-repro/heavy_preflight.rc"):
        p = lane / rel
        if not p.is_file() or p.read_text(encoding="utf-8").strip() != "0":
            errors.append(f"repro rc not 0: {rel}")

    precheck = load_json(base / "precheck.json", errors, "repro precheck.json")
    if precheck:
        pins = precheck.get("pins", {})
        if precheck.get("schema") != 1 or precheck.get("ok") is not True \
                or precheck.get("errors") != []:
            errors.append("repro precheck status/schema invalid")
        expected_pins = {
            "schema": 1,
            "preserved_original_files": 200,
            "preserved_original_manifest": PRESERVED_ORIGINAL_MANIFEST,
            "candidate_files": 140,
            "candidate_manifest_sha256": REPRO_CANDIDATE_MANIFEST,
            "candidate_pins_sha256": REPRO_CANDIDATE_PINS,
            "candidate_test_sh_sha256": REPRO_CANDIDATE_TEST_SH,
            "test_count": 16,
            "test_names": EXPECTED_TESTS,
            "tested_source_hashes": dict(sorted(EXPECTED_TESTED_SOURCE_SHA.items())),
            "stage_hashes": dict(sorted(EXPECTED_STAGE_HASHES.items())),
            "stage_manifest_sha256": EXPECTED_STAGE_MANIFEST,
            "stage_json_sha256": EXPECTED_STAGE_JSON,
            "expected_check": "ok: check",
            "expected_lint": "ok: 0 lint findings",
            "expected_list_summary": EXPECTED_LIST_SUMMARY,
            "expected_vm_summary": EXPECTED_VM_SUMMARY,
            "expected_demo_elf_sha256": EXPECTED_ELF,
            "expected_rebuild_sha256": EXPECTED_ELF,
            "expected_version": EXPECTED_VERSION,
            "toolchain_hashes": EXPECTED_TOOLCHAIN_HASHES,
            "original_evidence_hashes": {
                "evidence/heavy_preflight.log": ORIGINAL_RAW_PREFLIGHT_SHA,
                "evidence/heavy_run.log": ORIGINAL_RAW_LOG_SHA,
                "preserved/failed-tested/heavy_run.log": EXPECTED_FAILED_TESTED_LOG,
            },
        }
        for key, want in expected_pins.items():
            if pins.get(key) != want:
                errors.append(f"repro precheck pins mismatch: {key}")
        paths = precheck.get("checks", {}).get("candidate_paths", {})
        if paths.get("candidate") != "<candidate>" \
                or paths.get("pins_sha256") != REPRO_CANDIDATE_PINS \
                or paths.get("test_sh_sha256") != REPRO_CANDIDATE_TEST_SH \
                or paths.get("preserved_manifest_sha256") != PRESERVED_ORIGINAL_MANIFEST:
            errors.append("repro precheck candidate_paths mismatch")
        checks = precheck.get("checks", {})
        if (checks.get("candidate_make_pins", {}).get("rc") != 0
                or "pins: PASS" not in checks.get("candidate_make_pins", {}).get("out", "")):
            errors.append("repro precheck make_pins check mismatch")
        if (checks.get("candidate_stage_verify", {}).get("rc") != 0
                or "stage: PASS files=6 manifest=48fd19aa12e3"
                not in checks.get("candidate_stage_verify", {}).get("out", "")):
            errors.append("repro precheck stage verify mismatch")
        tv = checks.get("toolchain_version", {})
        if tv.get("rc") != 0 or tv.get("out") != EXPECTED_VERSION:
            errors.append("repro precheck toolchain version mismatch")

    rpins = load_json(base / "repro_pins.json", errors, "repro_pins.json")
    if rpins:
        if rpins.get("schema") != 1 \
                or rpins.get("preserved_original_files") != 200 \
                or rpins.get("preserved_original_manifest") != PRESERVED_ORIGINAL_MANIFEST \
                or rpins.get("candidate_files") != 140 \
                or rpins.get("candidate_manifest_sha256") != REPRO_CANDIDATE_MANIFEST \
                or rpins.get("candidate_pins_sha256") != REPRO_CANDIDATE_PINS \
                or rpins.get("candidate_test_sh_sha256") != REPRO_CANDIDATE_TEST_SH \
                or rpins.get("test_count") != 16 \
                or rpins.get("test_names") != EXPECTED_TESTS \
                or rpins.get("tested_source_hashes") != dict(sorted(EXPECTED_TESTED_SOURCE_SHA.items())) \
                or rpins.get("stage_hashes") != dict(sorted(EXPECTED_STAGE_HASHES.items())) \
                or rpins.get("stage_manifest_sha256") != EXPECTED_STAGE_MANIFEST \
                or rpins.get("stage_json_sha256") != EXPECTED_STAGE_JSON \
                or rpins.get("expected_demo_elf_sha256") != EXPECTED_ELF \
                or rpins.get("expected_rebuild_sha256") != EXPECTED_ELF \
                or rpins.get("expected_version") != EXPECTED_VERSION \
                or rpins.get("toolchain_hashes") != EXPECTED_TOOLCHAIN_HASHES \
                or rpins.get("expected_check") != "ok: check" \
                or rpins.get("expected_lint") != "ok: 0 lint findings" \
                or rpins.get("expected_list_summary") != EXPECTED_LIST_SUMMARY \
                or rpins.get("expected_vm_summary") != EXPECTED_VM_SUMMARY \
                or rpins.get("original_evidence_hashes") != {
                    "evidence/heavy_preflight.log": ORIGINAL_RAW_PREFLIGHT_SHA,
                    "evidence/heavy_run.log": ORIGINAL_RAW_LOG_SHA,
                    "preserved/failed-tested/heavy_run.log": EXPECTED_FAILED_TESTED_LOG,
                }:
            errors.append("repro_pins.json identity mismatch")

    vm = load_json(base / "vm_identities.json", errors, "vm_identities.json")
    if vm:
        if vm.get("schema") != 1 or vm.get("ok") is not True:
            errors.append("vm_identities.json status/schema invalid")
        if not all(vm.get("checks", {}).values()):
            errors.append("vm_identities.json check flags not all true")
        if vm.get("source_ordered_names") != EXPECTED_TESTS:
            errors.append("vm_identities.json source-ordered names mismatch")
        for key in ("original_qualified_sorted", "runtime_qualified_sorted"):
            if vm.get(key) != EXPECTED_QUALIFIED:
                errors.append(f"vm_identities.json {key} mismatch")
        if vm.get("list_summary") != EXPECTED_LIST_SUMMARY \
                or vm.get("vm_summary") != EXPECTED_VM_SUMMARY:
            errors.append("vm_identities.json summaries mismatch")

    lc = load_json(base / "log_comparison.json", errors, "log_comparison.json")
    if lc:
        if lc.get("schema") != 1 or lc.get("ok") is not True or lc.get("diffs") != []:
            errors.append("log_comparison.json status/schema/diffs invalid")
        if not all(lc.get("compare_checks", {}).values()):
            errors.append("log_comparison.json compare_checks not all true")
        if not all(v.get("same") is True for v in lc.get("comparison", {}).values()
                   if isinstance(v, dict)):
            errors.append("log_comparison.json has non-matching comparison entry")
        hashes = lc.get("hashes", {})
        expected_hashes = {
            "original_heavy_log": ORIGINAL_RAW_LOG_SHA,
            "repro_heavy_log": REPRO_RAW_LOG_SHA,
            "original_preflight_log": ORIGINAL_RAW_PREFLIGHT_SHA,
            "repro_preflight_log": REPRO_RAW_PREFLIGHT_SHA,
            "repro_demo_elf_sha256": EXPECTED_ELF,
        }
        for key, want in expected_hashes.items():
            if hashes.get(key) != want:
                errors.append(f"log_comparison.json hash mismatch: {key}")
        for side in ("facts_original", "facts_repro"):
            facts = lc.get(side, {})
            if facts.get("elf_sha256") != EXPECTED_ELF \
                    or facts.get("rebuild_sha256") != EXPECTED_ELF \
                    or facts.get("demo_check_sha256") != EXPECTED_ELF \
                    or facts.get("identities") != EXPECTED_QUALIFIED \
                    or facts.get("list_summaries") != [EXPECTED_LIST_SUMMARY] \
                    or facts.get("vm_summaries") != [EXPECTED_VM_SUMMARY] \
                    or facts.get("lint_line") != "ok: 0 lint findings":
                errors.append(f"log_comparison.json {side} facts mismatch")

    rr = load_json(base / "repro_result.json", errors, "repro_result.json")
    if rr:
        if rr.get("schema") != 1 or rr.get("ok") is not True:
            errors.append("repro_result.json status/schema invalid")
        cleanup = rr.get("cleanup", {})
        expected_cleanup = {
            "candidate_clutter": [],
            "candidate_pre_post_manifest_equal": True,
            "errors": [],
            "lane_tmp_files": [],
            "ok": True,
            "post_manifest_sha256": REPRO_CANDIDATE_MANIFEST,
            "pre_manifest_sha256": REPRO_CANDIDATE_MANIFEST,
            "scope": "bloodos-heavy-<uid>.scope",
            "scope_active": "inactive",
            "scope_control_group": "",
            "scope_load_state": "not-found",
            "scope_sub": "dead",
            "scratch_leftovers": [],
        }
        for key, want in expected_cleanup.items():
            if cleanup.get(key) != want:
                errors.append(f"repro_result.json cleanup mismatch: {key}")
        sc = cleanup.get("script_checks", {})
        for name, marker in (
            ("preserve_original.py", "preserve-original: PASS files=200 manifest_sha256="
             + PRESERVED_ORIGINAL_MANIFEST),
            ("make_pins.py", "repro-pins: PASS preserved_files=200 candidate_files=140 tests=16"),
            ("prepare_candidate.py", "candidate: PASS exact isolated copy files=144"),
        ):
            row = sc.get(name, {})
            if row.get("rc") != 0 or marker not in row.get("out", ""):
                errors.append(f"repro_result.json script_check mismatch: {name}")
        expected_top = {
            "elf_sha256": EXPECTED_ELF,
            "rebuild_sha256": EXPECTED_ELF,
            "heavy_preflight_rc": "0",
            "heavy_run_rc": "0",
            "lint_line": "ok: 0 lint findings",
            "list_summary": EXPECTED_LIST_SUMMARY,
            "vm_summary": EXPECTED_VM_SUMMARY,
        }
        for key, want in expected_top.items():
            if rr.get(key) != want:
                errors.append(f"repro_result.json {key} mismatch")
        if rr.get("hashes") != {
            "candidate_manifest": REPRO_CANDIDATE_MANIFEST,
            "original_heavy_log": ORIGINAL_RAW_LOG_SHA,
            "preserved_original_manifest": PRESERVED_ORIGINAL_MANIFEST,
            "repro_heavy_log": REPRO_RAW_LOG_SHA,
            "repro_preflight_log": REPRO_RAW_PREFLIGHT_SHA,
        }:
            errors.append("repro_result.json hashes mismatch")
        if not all(rr.get("log_compare_checks", {}).values()) \
                or not all(rr.get("vm_identity_checks", {}).values()):
            errors.append("repro_result.json check flags not all true")

    post_lines = {}
    p = base / "post_run_check.txt"
    if p.is_file():
        for line in p.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                key, val = line.split("=", 1)
                post_lines.setdefault(key, []).append(val)
    expected_post = {
        "scope": ["bloodos-heavy-<uid>.scope"],
        "scope_load_state": ["not-found"],
        "scope_active": ["inactive"],
        "scope_sub": ["dead"],
        "scope_control_group": [""],
        "scratch_leftovers": ["[]"],
        "lane_tmp_files": ["[]"],
        "candidate_clutter": ["[]"],
        "candidate_pre_post_manifest_equal": ["True"],
        "pre_manifest_sha256": [REPRO_CANDIDATE_MANIFEST],
        "post_manifest_sha256": [REPRO_CANDIDATE_MANIFEST],
    }
    for key, want in expected_post.items():
        if post_lines.get(key) != want:
            errors.append(f"post_run_check.txt mismatch: {key}")
    text = (base / "post_run_check.txt").read_text(encoding="utf-8") \
        if (base / "post_run_check.txt").is_file() else ""
    for marker in ("preserve_original.py=0 preserve-original: PASS files=200",
                   "make_pins.py=0 repro-pins: PASS",
                   "prepare_candidate.py=0 candidate: PASS",
                   "post-run-check: PASS"):
        if marker not in text:
            errors.append(f"post_run_check.txt missing marker {marker!r}")
    # Plain text evidence markers
    for rel, markers in (
        ("evidence/independent-repro/precheck.txt",
         (PRESERVED_ORIGINAL_MANIFEST, REPRO_CANDIDATE_TEST_SH, REPRO_CANDIDATE_PINS,
          REPRO_CANDIDATE_MANIFEST, EXPECTED_ELF, "repro-precheck: PASS")),
        ("evidence/independent-repro/vm_identities.txt",
         ("verified=True", "exact_match_original=True", EXPECTED_LIST_SUMMARY,
          EXPECTED_VM_SUMMARY, "runtime blood test --list exact lines (sorted, repro)")),
        ("evidence/independent-repro/log_comparison.txt",
         ("PASS all_shared_outcomes_equal", "log-compare: PASS",
          "repro_heavy_log_sha256=" + REPRO_RAW_LOG_SHA,
          "original_heavy_log_sha256=" + ORIGINAL_RAW_LOG_SHA)),
        ("evidence/independent-repro/repro_result.txt",
         ("repro-result: PASS", EXPECTED_ELF, EXPECTED_LIST_SUMMARY, EXPECTED_VM_SUMMARY)),
    ):
        p = lane / rel
        if p.is_file():
            txt = p.read_text(encoding="utf-8")
            for marker in markers:
                if marker not in txt:
                    errors.append(f"{rel} missing marker {marker[:48]!r}")


def run_checks(lane: Path) -> tuple[list[str], list[str]]:
    lane = Path(lane)
    checks: list[str] = []
    errors: list[str] = []
    check_contradictory_provenance(lane, errors)
    checks.append("contradictory_provenance_claims_absent")
    check_source_runner_parity(lane, errors)
    checks.append("tested_source_stage_and_test_sh_parity")
    check_preservation(lane, errors)
    checks.append("preserved_original_and_repro_candidate_manifests_bound")
    check_repro_json(lane, errors)
    checks.append("independent_repro_evidence_identities_hashes_and_scope_bound")
    return checks, errors


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    args = parser.parse_args(argv)
    checks, errors = run_checks(LANE)
    lines = [f"{'PASS' if not errors else 'INFO'} {name}" for name in checks]
    lines += [f"FAIL {e}" for e in errors]
    lines.append(f"repro-check: {'PASS' if not errors else 'FAIL'} errors={len(errors)}")
    print("\n".join(lines))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
