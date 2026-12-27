#!/usr/bin/env python3
"""Archive the exact second gated FAIL and tested input identity immutably.

The second authorized host-first gated attempt passed published_host and ready
check/lint/VM/native and quota_release check/lint, then failed quota_release-vm
with two differential test assertion failures before quota_release-native.
This owner process preserves the exact original result, summary, and logs
byte-for-byte under `evidence/historical/gated-attempt-2-quota-vm-fail/`, writes
a deterministic manifest binding the tested inputs/compiler/contract hashes and
causes, and only after verification removes the live `evidence/gated/` + summary
so the next gated attempt starts clean. It refuses to overwrite an existing
archive, never rewrites history, and never executes a compiler, build, scope, or
Git command.

Validate the frozen archive read-only:

  python3 -B verification/sessions/bounded-storage/scripts/archive_attempt2_failure.py --check
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import archive_first_failure as a1  # noqa: E402
import compare_lib as lib  # noqa: E402

WORK = Path(__file__).resolve().parent.parent
ROOT = WORK.parents[2]
EVIDENCE = WORK / "evidence"
ARCHIVE = EVIDENCE / "historical" / "gated-attempt-2-quota-vm-fail"
LIVE_GATED = EVIDENCE / "gated"
LIVE_SUMMARY = EVIDENCE / "gated-results.txt"

EXPECTED_FILES = {
    "gated/published_host-check.log": "4f49abf525cccad26404d557bf90cfdbf179103e1758d4d81bfd4c001fccc5fd",
    "gated/published_host-lint.log": "a32e3b6163bbb757fba06cf40eace547c07d511cc7e486bf92ecbf56210a4420",
    "gated/published_host-vm.log": "7be88b0ef033aad86f3cdc8829af11725c3cb8a6d7230f1903775923f9646279",
    "gated/published_host-native.log": "32944dfb9370cd3ca0615985d71c1c2b22dbf089096edbfdc73b5b3506f5a438",
    "gated/ready-check.log": "dcdbbda05b6da5f3f216a4f71fba499500ac0aa8c1cb3bb5e2a8c177920417e9",
    "gated/ready-lint.log": "ddb0cdbf80c7c61634d27c4d41a8f672248272b4e8096b670ab6a8bc3dccc593",
    "gated/ready-vm.log": "2a2b18fc77f089076d8e38ce1cf40d987908627dd718acf7bbf92e4825c16a28",
    "gated/ready-native.log": "b57c173e50b3841299809329883df89e2da69c7b1a4fd5a6cd563b9f185dcb63",
    "gated/quota_release-check.log": "363790aca8c12d877e4dd770a58391785a53f8a27aef0da13ad34b67aaf17734",
    "gated/quota_release-lint.log": "519b501afafc05502eefb708c3bb491a2c986f158fa9a50210feea7a3545d458",
    "gated/quota_release-vm.log": "f36d3ce505e87dab96d8b1a22ec096a2097f3da3a6d73680c135ced48ef2157b",
    "gated/results.json": "eb5357a1ea5b105c139ef81f971628ff16f2a1e096ac16aff42275d9124436ef",
    "gated-results.txt": "cbf3a58699ef2223a14e0e460553fe20a8785f0eeda5c9dccc98a6dcf43f8173",
}
EXPECTED_CONTRACT = {
    "pins_sha256": "ffa009ef3712f2b7f8c649303b76b20573b36d65e075c21c8d46664a0df1e9af",
    "comparison_manifest_sha256": "4ceb08cb333d6b7b2f22ccef074dbed3cdac536101aab986adb25187219f17a3",
    "expected_outcomes_sha256": "8aa02df32cbbf8cca025e139c8e4c93502ac7ebf85aeaa8ad44ad2a96ae3afef",
    "transcript_expectations_sha256": "bcc818ab7444a57252ab7a6db092c1a28b62665abdf11dc1dfd3a740acbd6cda",
    "state_transcript_expectations_sha256": "4476948c9cbf53f401ce400ddeed68436b9e50137307a491527da399ab386969",
    "snapshot_manifest_sha256": "a75ed1e8a097888ad89621bb204bf6122bd5fd4886fa25cc2e8ef60e1af23060",
    "stage_manifest_sha256": "59801fd851626db0c0c158728d6b54f4500bb6151ad66386b8780335cbdb7a9e",
    "compiler": {
        "sha256": "94a976eface5c6d2aa6e47ecc67791e0efbd041c6cc01b56c430428855e3d654",
        "version": "0.0.23",
    },
    "inputs_sha256_canonical": "32429100964b830392b49c15a2b021cc47c0660f0488aaa96c2c8e33fc27fbfc",
    "inputs_count": 48,
}
EXPECTED_FAILING_TESTS = (
    "sessions.storage_tests.differential revoked capability churn preserves bounded history and fails typed",
    "sessions.storage_tests.differential teardown failure stays atomic under reclamation pressure",
)
EXPECTED_COUNTS = "listed=0 picked=44 executed=44 passed=42 failed=2 skipped=0 refused=0"
EXPECTED_SUMMARY_ANCHORS = (
    "status: FAIL",
    "FAIL quota_release-vm exit=1",
    "MISSING quota_release-native",
    "stopped_at_first_failure: true",
    "REFUSE status_not_pass: 'FAIL'",
    "REFUSE missing_command: quota_release/native",
    "REFUSE unexpected_outcome: quota_release/vm exit=1",
    "REFUSE missing_count: quota_release/vm",
    "REFUSE log_count_mismatch: quota_release/vm no ok summary",
)
EXPECTED_GATED_NAMES = sorted(
    rel[len("gated/"):] for rel in EXPECTED_FILES if rel.startswith("gated/")
)


def validate_result_identity(results: dict) -> dict:
    if results.get("schema") != "bloodos.verification.sessions.bounded-storage.gated-results.v1":
        raise ValueError("results schema mismatch")
    if results.get("status") != "FAIL":
        raise ValueError("archived second attempt must be FAIL")
    for key in (
        "pins_sha256",
        "comparison_manifest_sha256",
        "expected_outcomes_sha256",
        "transcript_expectations_sha256",
        "state_transcript_expectations_sha256",
        "snapshot_manifest_sha256",
        "stage_manifest_sha256",
    ):
        if results.get(key) != EXPECTED_CONTRACT[key]:
            raise ValueError(f"results contract mismatch: {key}")
    if results.get("compiler") != EXPECTED_CONTRACT["compiler"]:
        raise ValueError("results compiler mismatch")
    inputs = results.get("inputs_sha256")
    if not isinstance(inputs, dict) or len(inputs) != EXPECTED_CONTRACT["inputs_count"]:
        raise ValueError("results inputs set/count mismatch")
    if a1.canonical_inputs_sha(inputs) != EXPECTED_CONTRACT["inputs_sha256_canonical"]:
        raise ValueError("results tested inputs identity mismatch")
    variants = results.get("variants", {})
    if list(variants) != ["published_host", "quota_release", "ready"]:
        raise ValueError("archived second attempt variant set drift")
    expected_commands = {
        "published_host": ["check", "lint", "native", "vm"],
        "ready": ["check", "lint", "native", "vm"],
        "quota_release": ["check", "lint", "vm"],
    }
    expected_totals = {"published_host": 30, "ready": 37, "quota_release": 44}
    for name, commands_expected in expected_commands.items():
        variant = variants[name]
        commands = variant.get("commands", {})
        if list(commands) != commands_expected:
            raise ValueError(f"archived second attempt command set drift: {name}")
        if variant.get("expected_tests") != expected_totals[name]:
            raise ValueError(f"archived second attempt expected_tests drift: {name}")
        for command, record in commands.items():
            if name == "quota_release" and command == "vm":
                if record.get("exit") != 1:
                    raise ValueError("archived quota_release-vm exit drift")
                if record.get("log") != "evidence/gated/quota_release-vm.log":
                    raise ValueError("archived quota_release-vm log path drift")
                if "counts" in record:
                    raise ValueError("archived quota_release-vm must not carry counts")
                continue
            if record.get("exit") != 0:
                raise ValueError(f"archived command exit drift: {name}/{command}")
            if command in ("vm", "native"):
                counts = record.get("counts")
                total = expected_totals[name]
                if counts != {
                    "listed": 0,
                    "picked": total,
                    "executed": total,
                    "passed": total,
                    "failed": 0,
                    "skipped": 0,
                    "refused": 0,
                }:
                    raise ValueError(f"archived counts drift: {name}/{command}")
    return {
        "compiler": results["compiler"],
        "pins_sha256": results["pins_sha256"],
        "comparison_manifest_sha256": results["comparison_manifest_sha256"],
        "expected_outcomes_sha256": results["expected_outcomes_sha256"],
        "transcript_expectations_sha256": results["transcript_expectations_sha256"],
        "state_transcript_expectations_sha256": results["state_transcript_expectations_sha256"],
        "snapshot_manifest_sha256": results["snapshot_manifest_sha256"],
        "stage_manifest_sha256": results["stage_manifest_sha256"],
        "inputs_sha256": results["inputs_sha256"],
        "inputs_sha256_canonical": a1.canonical_inputs_sha(results["inputs_sha256"]),
    }


def build_manifest(results: dict, files: dict[str, str]) -> dict:
    return {
        "schema": 1,
        "package": "verification/sessions/bounded-storage",
        "archive": "gated-attempt-2-quota-vm-fail",
        "status": "archived-second-gated-attempt-FAIL",
        "immutability": "Frozen historical record; owner script refuses overwrite; do not hand-edit.",
        "first_failure": {
            "stage": "quota_release-vm",
            "command": "vm",
            "exit": 1,
            "log": "gated/quota_release-vm.log",
            "failing_tests": [
                {
                    "test": EXPECTED_FAILING_TESTS[0],
                    "failure": "assertion_failed: 1 != 0",
                },
                {
                    "test": EXPECTED_FAILING_TESTS[1],
                    "failure": "assertion_failed",
                },
            ],
            "counts": EXPECTED_COUNTS,
            "classification": (
                "quota_release differential fixture assertion failures under pinned "
                "Blood 0.0.23 VM; stopped at first failure before quota_release-native"
            ),
            "cause": (
                "two quota_release differential test assertions contradicted the shared "
                "policy: (1) revoked capability churn asserted host active_capabilities()==0 "
                "after granting live host25, while host correctly has 1 live capability; "
                "(2) teardown failure asserted use_capability by Failed victim returns "
                "Revoked, while policy correctly fails SessionFailed on actor liveness "
                "before capability checks and live watcher actor still returns Revoked"
            ),
            "correction": (
                "corrected only those test assertions to explicit host/guest counts "
                "(host 1, guest 0) and SessionFailed for the Failed actor while retaining "
                "live actor Revoked/AlreadyRevoked evidence; no policy/source or lint "
                "allowance changes"
            ),
            "regression": (
                "tests/test_fixture_owner_regressions.py + scripts/verify_lightweight.py "
                "static guards"
            ),
        },
        "tested_input_identity": validate_result_identity(results),
        "files": dict(sorted(files.items())),
        "labels": {
            "historical_frozen": True,
            "run_scope": (
                "second authorized host-first gated attempt (published_host and ready "
                "check/lint/VM/native pass; quota_release check/lint pass; quota_release "
                "VM failed 2/44; quota_release native not run)"
            ),
            "current_corrected_package_reattempted": False,
            "runtime_pass": False,
            "booted_os": False,
            "enforcement": False,
            "security_proof": False,
            "performance": False,
            "hardware": False,
            "release": False,
        },
        "non_claims": [
            "historical FAIL evidence only; not a runtime PASS or current corrected-package rerun",
            "no QEMU/guest boot, booted-OS, enforcement, security, performance, durability, or release claim",
            "archived originals are public-safe exact copies; no private originals were needed",
        ],
    }


def check_failure_anchors(vm_text: str, summary_text: str) -> None:
    for test_name in EXPECTED_FAILING_TESTS:
        if test_name not in vm_text:
            raise ValueError(f"archived quota_release-vm log missing failing test: {test_name}")
    if vm_text.count(EXPECTED_COUNTS) != 1:
        raise ValueError("archived quota_release-vm counts missing or duplicated")
    if not re.search(r"^exit=1 elapsed_s=", vm_text, re.MULTILINE):
        raise ValueError("archived quota_release-vm exit anchor missing")
    for anchor in EXPECTED_SUMMARY_ANCHORS:
        if anchor not in summary_text:
            raise ValueError(f"summary missing second-failure anchor: {anchor}")


def write_archive() -> int:
    if ARCHIVE.exists() or ARCHIVE.is_symlink():
        print("archive_attempt2_failure: refusing to overwrite frozen history", file=sys.stderr)
        return 2
    if WORK != ROOT / "verification" / "sessions" / "bounded-storage" or WORK.is_symlink():
        print("archive_attempt2_failure: unexpected lane path", file=sys.stderr)
        return 2
    try:
        if LIVE_GATED.is_symlink() or not LIVE_GATED.is_dir():
            raise ValueError("live evidence/gated missing or symlink")
        names = sorted(p.name for p in LIVE_GATED.iterdir())
        if names != EXPECTED_GATED_NAMES:
            raise ValueError(f"unexpected live gated file set: {names}")
        payloads = {
            "gated/results.json": a1.read_regular(LIVE_GATED / "results.json", "results.json"),
            "gated-results.txt": a1.read_regular(LIVE_SUMMARY, "evidence/gated-results.txt"),
        }
        for name in EXPECTED_GATED_NAMES:
            if name == "results.json":
                continue
            payloads[f"gated/{name}"] = a1.read_regular(LIVE_GATED / name, name)
        for rel, data in payloads.items():
            digest = a1.sha256_bytes(data)
            if digest != EXPECTED_FILES[rel]:
                raise ValueError(f"live source differs from archived second FAIL hash: {rel}")
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError(f"non-UTF-8 source {rel}: {exc}") from exc
            a1.reject_private(text, rel)
        results = json.loads(payloads["gated/results.json"].decode("utf-8"))
        validate_result_identity(results)
        check_failure_anchors(
            payloads["gated/quota_release-vm.log"].decode("utf-8"),
            payloads["gated-results.txt"].decode("utf-8"),
        )
        manifest = build_manifest(results, EXPECTED_FILES)
        manifest_text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
        a1.reject_private(manifest_text, "MANIFEST.json")
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"archive_attempt2_failure: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    try:
        (ARCHIVE / "gated").mkdir(parents=True, mode=0o755)
        for rel, data in payloads.items():
            dest = ARCHIVE / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        (ARCHIVE / "MANIFEST.json").write_text(manifest_text, encoding="utf-8")
        if check_archive() != 0:
            raise RuntimeError("archive verification failed before live cleanup")
        shutil.rmtree(LIVE_GATED)
        LIVE_SUMMARY.unlink()
    except Exception as exc:  # noqa: BLE001
        print(f"archive_attempt2_failure: archive failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(
        "archive_attempt2_failure: PASS archived 13 exact files + MANIFEST.json "
        "attempt=2 status=FAIL first_failure=quota_release-vm "
        "inputs_canonical=" + EXPECTED_CONTRACT["inputs_sha256_canonical"]
    )
    print("archive_attempt2_failure: live evidence/gated and evidence/gated-results.txt removed for clean next attempt")
    return 0


def check_archive() -> int:
    if WORK != ROOT / "verification" / "sessions" / "bounded-storage" or WORK.is_symlink():
        print("archive_attempt2_failure: unexpected lane path", file=sys.stderr)
        return 2
    failures: list[str] = []
    if ARCHIVE.is_symlink() or not ARCHIVE.is_dir():
        failures.append("archive directory missing or symlink")
    manifest_path = ARCHIVE / "MANIFEST.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        failures.append("MANIFEST.json missing or symlink")
    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1
    actual_files = set()
    for path in sorted(ARCHIVE.rglob("*")):
        rel = path.relative_to(ARCHIVE).as_posix()
        if path.is_symlink():
            failures.append(f"symlink in archive: {rel}")
        elif path.is_file():
            if rel != "MANIFEST.json":
                actual_files.add(rel)
        elif not path.is_dir():
            failures.append(f"non-regular entry in archive: {rel}")
        if path.name == "__pycache__" or path.suffix == ".pyc":
            failures.append(f"python artifact in archive: {rel}")
    if actual_files != set(EXPECTED_FILES):
        failures.append(f"archive file set drift: {sorted(actual_files ^ set(EXPECTED_FILES))}")
    for rel, expected in EXPECTED_FILES.items():
        path = ARCHIVE / rel
        if path.is_symlink() or not path.is_file():
            failures.append(f"archived file missing/symlink: {rel}")
            continue
        data = path.read_bytes()
        if a1.sha256_bytes(data) != expected:
            failures.append(f"archived file hash drift: {rel}")
        try:
            text = data.decode("utf-8")
            a1.reject_private(text, rel)
        except (UnicodeDecodeError, ValueError) as exc:
            failures.append(f"archived privacy failure {rel}: {exc}")
    try:
        manifest_text = manifest_path.read_text(encoding="utf-8")
        a1.reject_private(manifest_text, "MANIFEST.json")
        manifest = json.loads(manifest_text)
    except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        failures.append(f"manifest unreadable: {type(exc).__name__}")
        manifest = None
    if isinstance(manifest, dict) and "results.json" in " ".join(actual_files):
        try:
            results = json.loads((ARCHIVE / "gated/results.json").read_text(encoding="utf-8"))
            expected_manifest = build_manifest(results, EXPECTED_FILES)
            expected_manifest_text = json.dumps(expected_manifest, indent=2, sort_keys=True) + "\n"
            if manifest_text != expected_manifest_text:
                failures.append("MANIFEST.json differs from owner-generated archive manifest")
            check_failure_anchors(
                (ARCHIVE / "gated/quota_release-vm.log").read_text(encoding="utf-8"),
                (ARCHIVE / "gated-results.txt").read_text(encoding="utf-8"),
            )
        except Exception as exc:  # noqa: BLE001
            failures.append(f"archive owner recomputation failed: {type(exc).__name__}: {exc}")
    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1
    print(
        "archive_attempt2_failure: PASS immutable archive intact "
        f"files={len(EXPECTED_FILES) + 1} first_failure=quota_release-vm "
        "tested_inputs_canonical=" + EXPECTED_CONTRACT["inputs_sha256_canonical"]
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--archive", action="store_true", help="archive live second FAIL and clean live evidence")
    group.add_argument("--check", action="store_true", help="verify frozen archive read-only")
    args = parser.parse_args()
    return check_archive() if args.check else write_archive()


if __name__ == "__main__":
    raise SystemExit(main())
