#!/usr/bin/env python3
"""Archive the exact first gated FAIL and tested input identity immutably.

The first authorized host-first gated attempt stopped at `published_host-lint`
(strict pinned Blood 0.0.23 `unused_local` warning on an intentionally
ID-reserving fixture binding). This owner process preserves the exact original
result, summary, and logs byte-for-byte under
`evidence/historical/gated-attempt-1-lint-fail/`, writes a deterministic
manifest binding the tested inputs/compiler/contract hashes and causes, and
only after verification removes the live `evidence/gated/` + summary so the
next gated attempt starts clean. It refuses to overwrite an existing archive,
never rewrites history, and never executes a compiler, build, scope, or Git
command.

Validate the frozen archive read-only:

  python3 -B verification/sessions/bounded-storage/scripts/archive_first_failure.py --check
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_lib as lib  # noqa: E402

WORK = Path(__file__).resolve().parent.parent
ROOT = WORK.parents[2]
EVIDENCE = WORK / "evidence"
ARCHIVE = EVIDENCE / "historical" / "gated-attempt-1-lint-fail"
LIVE_GATED = EVIDENCE / "gated"
LIVE_SUMMARY = EVIDENCE / "gated-results.txt"

EXPECTED_FILES = {
    "gated/published_host-check.log": "be93d1e61d600c440dc35c34b427f9ae3ebfb1b5959de419851a16bbba95af61",
    "gated/published_host-lint.log": "457479f1730af724f9b9884c4795ac63142b7f9c9d3f807b39480a0635a1b416",
    "gated/results.json": "ca85ca32e3fc3372a6e45ad0b9ce492f402d3f7e837d1bd71e422a3036dea2af",
    "gated-results.txt": "8be84f83dfa77c7a6ec982df16f1237a9764f916790d94a9b76153ec92b9c583",
}
EXPECTED_WARNING = (
    "interleaving_published_host_fixtures.blood:322:5: warning lint[unused_local] "
    "(sessions.interleaving_published_tests.interleaving published host human main "
    "fault retry stale generation): local binding `c0` is never read | fix: remove "
    "the binding or prefix it with `_` (`_c0`) if intentionally discarded"
)
EXPECTED_CONTRACT = {
    "pins_sha256": "f336cd1d9fb3943f22bc2fd2c9d59f64991793479fc0ca072d26c18ad1d88cff",
    "comparison_manifest_sha256": "4ceb08cb333d6b7b2f22ccef074dbed3cdac536101aab986adb25187219f17a3",
    "expected_outcomes_sha256": "8aa02df32cbbf8cca025e139c8e4c93502ac7ebf85aeaa8ad44ad2a96ae3afef",
    "transcript_expectations_sha256": "bcc818ab7444a57252ab7a6db092c1a28b62665abdf11dc1dfd3a740acbd6cda",
    "state_transcript_expectations_sha256": "4476948c9cbf53f401ce400ddeed68436b9e50137307a491527da399ab386969",
    "snapshot_manifest_sha256": "924665c24cf52cc21929fe8c1e5cb7e6492848bb4a301f240c0312ec393c6cd0",
    "stage_manifest_sha256": "5f9f8c924560f3af33c9247edaddb349df62177a0370ae46079ba48d092e7fc5",
    "compiler": {
        "sha256": "94a976eface5c6d2aa6e47ecc67791e0efbd041c6cc01b56c430428855e3d654",
        "version": "0.0.23",
    },
    "inputs_sha256_canonical": "241d7446ee8e5618b8a54e6da9c8e1d503463adc311223d4b2dfb727419f0bc9",
    "inputs_count": 48,
}
FORBIDDEN = (
    "/" + "home/",
    ".bloodos/" + "work",
    ".bloodos/" + "private",
    "team-session" + "-portable",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_inputs_sha(inputs: dict) -> str:
    text = json.dumps(inputs, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return sha256_bytes(text.encode("utf-8"))


def reject_private(text: str, label: str) -> None:
    for token in FORBIDDEN:
        if token in text:
            raise ValueError(f"refusing sensitive token {token!r} in {label}")
    if lib.contains_host_identity(text):
        raise ValueError(f"refusing host identity in {label}")


def validate_result_identity(results: dict) -> dict:
    if results.get("schema") != "bloodos.verification.sessions.bounded-storage.gated-results.v1":
        raise ValueError("results schema mismatch")
    if results.get("status") != "FAIL":
        raise ValueError("archived first attempt must be FAIL")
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
    if canonical_inputs_sha(inputs) != EXPECTED_CONTRACT["inputs_sha256_canonical"]:
        raise ValueError("results tested inputs identity mismatch")
    variants = results.get("variants", {})
    if list(variants) != ["published_host"]:
        raise ValueError("archived first attempt variant set drift")
    commands = variants["published_host"].get("commands", {})
    if list(commands) != ["check", "lint"]:
        raise ValueError("archived first attempt command set drift")
    if commands["check"].get("exit") != 0 or commands["lint"].get("exit") != 1:
        raise ValueError("archived first attempt exits drift")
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
        "inputs_sha256_canonical": canonical_inputs_sha(results["inputs_sha256"]),
    }


def build_manifest(results: dict, files: dict[str, str]) -> dict:
    return {
        "schema": 1,
        "package": "verification/sessions/bounded-storage",
        "archive": "gated-attempt-1-lint-fail",
        "status": "archived-first-gated-attempt-FAIL",
        "immutability": "Frozen historical record; owner script refuses overwrite; do not hand-edit.",
        "first_failure": {
            "stage": "published_host-lint",
            "command": "lint",
            "exit": 1,
            "log": "gated/published_host-lint.log",
            "warning": EXPECTED_WARNING,
            "classification": "fixture-owner unused_local under strict pinned Blood 0.0.23 lint; stopped at first failure before VM/native",
            "cause": (
                "interleaving_published_host_fixtures.blood line 322 binds a create_session "
                "call to unused local c0; create_session reserves/increments next_session id 4 "
                "so the call must remain; the compiler requires an underscore-prefixed binding "
                "for an intentionally discarded result"
            ),
            "correction": (
                "renamed intentional unused create_session bindings to underscore-prefixed "
                "names in fixture owners only (published_host _c0; ready/quota_release _h, _gh, "
                "_c0, _gc), regenerated frozen mirrors through scripts/sync_frozen_fixtures.py, "
                "and added static ID-reservation/lint regressions; no blood-lint.json allowance added"
            ),
            "id_reservation_note": (
                "next_session starts at 1 and increments on every successful create_session; "
                "retaining the calls preserves asserted ids (h2=5, s9=9, s10=10) and later stale/reuse checks"
            ),
            "regression": "tests/test_fixture_owner_regressions.py + scripts/verify_lightweight.py static fixture lint guard",
        },
        "tested_input_identity": validate_result_identity(results),
        "files": dict(sorted(files.items())),
        "labels": {
            "historical_frozen": True,
            "run_scope": "first authorized host-first gated attempt (published_host check passed; lint failed; stopped at first failure; VM/native not run)",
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
            "no VM/native/build/QEMU/guest boot, booted-OS, enforcement, security, performance, durability, or release claim",
            "archived originals are public-safe exact copies; no private originals were needed",
        ],
    }


def read_regular(path: Path, label: str) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{label} missing or symlink")
    return path.read_bytes()


def write_archive() -> int:
    if ARCHIVE.exists() or ARCHIVE.is_symlink():
        print("archive_first_failure: refusing to overwrite frozen history", file=sys.stderr)
        return 2
    if WORK != ROOT / "verification" / "sessions" / "bounded-storage" or WORK.is_symlink():
        print("archive_first_failure: unexpected lane path", file=sys.stderr)
        return 2
    try:
        if LIVE_GATED.is_symlink() or not LIVE_GATED.is_dir():
            raise ValueError("live evidence/gated missing or symlink")
        names = sorted(p.name for p in LIVE_GATED.iterdir())
        if names != ["published_host-check.log", "published_host-lint.log", "results.json"]:
            raise ValueError(f"unexpected live gated file set: {names}")
        payloads = {
            "gated/results.json": read_regular(LIVE_GATED / "results.json", "results.json"),
            "gated/published_host-check.log": read_regular(
                LIVE_GATED / "published_host-check.log", "published_host-check.log"
            ),
            "gated/published_host-lint.log": read_regular(
                LIVE_GATED / "published_host-lint.log", "published_host-lint.log"
            ),
            "gated-results.txt": read_regular(LIVE_SUMMARY, "evidence/gated-results.txt"),
        }
        for rel, data in payloads.items():
            digest = sha256_bytes(data)
            if digest != EXPECTED_FILES[rel]:
                raise ValueError(f"live source differs from archived first FAIL hash: {rel}")
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError(f"non-UTF-8 source {rel}: {exc}") from exc
            reject_private(text, rel)
        results = json.loads(payloads["gated/results.json"].decode("utf-8"))
        validate_result_identity(results)
        lint_text = payloads["gated/published_host-lint.log"].decode("utf-8")
        if lint_text.count(EXPECTED_WARNING) != 1:
            raise ValueError("lint warning not exactly preserved")
        summary_text = payloads["gated-results.txt"].decode("utf-8")
        for token in (
            "status: FAIL",
            "FAIL published_host-lint exit=1",
            "MISSING published_host-vm",
            "MISSING published_host-native",
            "stopped_at_first_failure: true",
        ):
            if token not in summary_text:
                raise ValueError(f"summary missing first-failure anchor: {token}")
        manifest = build_manifest(results, EXPECTED_FILES)
        manifest_text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
        reject_private(manifest_text, "MANIFEST.json")
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"archive_first_failure: {type(exc).__name__}: {exc}", file=sys.stderr)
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
        print(f"archive_first_failure: archive failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(
        "archive_first_failure: PASS archived 4 exact files + MANIFEST.json "
        f"attempt=1 status=FAIL first_failure=published_host-lint "
        "inputs_canonical=" + EXPECTED_CONTRACT["inputs_sha256_canonical"]
    )
    print("archive_first_failure: live evidence/gated and evidence/gated-results.txt removed for clean next attempt")
    return 0


def check_archive() -> int:
    if WORK != ROOT / "verification" / "sessions" / "bounded-storage" or WORK.is_symlink():
        print("archive_first_failure: unexpected lane path", file=sys.stderr)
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
        if sha256_bytes(data) != expected:
            failures.append(f"archived file hash drift: {rel}")
        try:
            text = data.decode("utf-8")
            reject_private(text, rel)
        except (UnicodeDecodeError, ValueError) as exc:
            failures.append(f"archived privacy failure {rel}: {exc}")
    try:
        manifest_text = manifest_path.read_text(encoding="utf-8")
        reject_private(manifest_text, "MANIFEST.json")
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
            lint_text = (ARCHIVE / "gated/published_host-lint.log").read_text(encoding="utf-8")
            if lint_text.count(EXPECTED_WARNING) != 1:
                failures.append("archived lint warning missing or duplicated")
            if not re.search(r"^exit=1 elapsed_s=", lint_text, re.MULTILINE):
                failures.append("archived lint exit anchor missing")
        except Exception as exc:  # noqa: BLE001
            failures.append(f"archive owner recomputation failed: {type(exc).__name__}: {exc}")
    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1
    print(
        "archive_first_failure: PASS immutable archive intact "
        f"files={len(EXPECTED_FILES) + 1} first_failure=published_host-lint "
        "tested_inputs_canonical=" + EXPECTED_CONTRACT["inputs_sha256_canonical"]
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--archive", action="store_true", help="archive live first FAIL and clean live evidence")
    group.add_argument("--check", action="store_true", help="verify frozen archive read-only")
    args = parser.parse_args()
    return check_archive() if args.check else write_archive()


if __name__ == "__main__":
    raise SystemExit(main())
