#!/usr/bin/env python3
"""Permanent owner-fixture ID-reservation and strict-lint regressions.

Static/read-only controls only: reads authored delta fixture owners, generated
frozen mirrors, strict lint allowances, and the immutable historical first-FAIL
archive via their owner checks. Never executes a compiler, build, scope, Git
write, or delegation.

The first gated attempt failed `published_host-lint` with strict
`lint[unused_local]` on intentionally discarded `create_session` bindings.
Those calls must stay because `create_session` increments `next_session` and
reserves the asserted session IDs (for example h2=5, s9=9, s10=10); the
compiler requires an underscore prefix for intentionally discarded bindings.
"""
from __future__ import annotations

import json
import os
import pwd
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

WORK = Path(__file__).resolve().parents[1]
ROOT = WORK.parents[2]
if ROOT / "verification" / "sessions" / "bounded-storage" != WORK:
    raise SystemExit("cannot locate checkout root")
sys.path.insert(0, str(WORK / "scripts"))
import compare_lib as lib  # noqa: E402

TEST_ROOT = Path(
    os.environ.get(
        "BOUNDED_STORAGE_FIXTURE_OWNER_TEST_ROOT",
        str(ROOT / ".bloodos" / "work" / "bounded-storage-fixture-owner-regression"),
    )
).resolve()
_allowed_test_root = (ROOT / ".bloodos").resolve()
try:
    _rel_test_root = TEST_ROOT.relative_to(_allowed_test_root)
except ValueError as exc:  # pragma: no cover - defensive guard
    raise SystemExit(f"test scratch must stay inside checkout .bloodos: {exc}") from exc
if _rel_test_root.parts[:1] == ("private",):
    raise SystemExit("test scratch may not use the private tree")

EXPECTED_RESERVATIONS = {
    "inputs/deltas/published_host/interleaving_published_host_fixtures.blood": [
        "let _c0 = r.create_session(sessions.SessionKind.HeadlessAgent)?",
    ],
    "inputs/deltas/ready/interleaving_ready_fixtures.blood": [
        "let _h = r.create_session(sessions.SessionKind.Human)?",
        "let _gh = g.create_session(sessions.SessionKind.Human)?",
        "let _c0 = r.create_session(sessions.SessionKind.HeadlessAgent)?",
        "let _gc = g.create_session(sessions.SessionKind.HeadlessAgent)?",
    ],
    "inputs/deltas/quota_release/interleaving_quota_fixtures.blood": [
        "let _h = r.create_session(sessions.SessionKind.Human)?",
        "let _gh = g.create_session(sessions.SessionKind.Human)?",
        "let _c0 = r.create_session(sessions.SessionKind.HeadlessAgent)?",
        "let _gc = g.create_session(sessions.SessionKind.HeadlessAgent)?",
    ],
}
EXPECTED_ID_ASSERTIONS = {
    "inputs/deltas/published_host/interleaving_published_host_fixtures.blood": [
        "sessions.SessionId.raw(h2) == 5u64",
    ],
    "inputs/deltas/ready/interleaving_ready_fixtures.blood": [
        "sessions.SessionId.raw(s9) == 9u64",
        "sessions.SessionId.raw(s10) == 10u64",
        "sessions.SessionId.raw(h2) == 5u64",
    ],
    "inputs/deltas/quota_release/interleaving_quota_fixtures.blood": [
        "sessions.SessionId.raw(s9) == 9u64",
        "sessions.SessionId.raw(s10) == 10u64",
        "sessions.SessionId.raw(h2) == 5u64",
    ],
}
ALLOWED_LINT_RULES = ["large_copy_struct", "unwired_export"]
CHECKS: list[str] = []
FAILURES: list[str] = []


def check(ok: bool, label: str, detail: str = "") -> None:
    if ok:
        CHECKS.append(f"PASS {label}")
    else:
        FAILURES.append(f"FAIL {label}: {detail}")


def test_blocks(text: str) -> list[tuple[str, str]]:
    matches = list(re.finditer(r'^test\s+"([^"]+)"[^{]*\{', text, re.MULTILINE))
    out: list[tuple[str, str]] = []
    for index, match in enumerate(matches):
        start = match.end()
        depth = 1
        i = start
        while i < len(text) and depth:
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
            i += 1
        out.append((match.group(1), text[start:i - 1]))
    return out


def unused_non_underscore_locals(text: str) -> list[str]:
    """Return test:binding entries for non-underscore locals never read later."""
    unused: list[str] = []
    for test_name, body in test_blocks(text):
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


def run_owner(script: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-B", str(WORK / "scripts" / script), *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def test_reservation_bindings_preserved() -> None:
    for rel, lines in EXPECTED_RESERVATIONS.items():
        text = (WORK / rel).read_text(encoding="utf-8")
        ok = all(text.count(line) == 1 for line in lines)
        check(ok, f"id_reservation_underscore_bindings:{Path(rel).name}",
              "; ".join(f"{line!r} count={text.count(line)}" for line in lines))


def test_id_assertions_preserved() -> None:
    for rel, tokens in EXPECTED_ID_ASSERTIONS.items():
        text = (WORK / rel).read_text(encoding="utf-8")
        ok = all(token in text for token in tokens)
        check(ok, f"id_allocation_assertions:{Path(rel).name}",
              "; ".join(f"{token!r} present={token in text}" for token in tokens))


def test_delta_owner_static_lint_clean() -> None:
    issues: list[str] = []
    for path in sorted((WORK / "inputs" / "deltas").rglob("*.blood")):
        rel = path.relative_to(WORK / "inputs" / "deltas").as_posix()
        issues.extend(f"{rel}:{item}" for item in unused_non_underscore_locals(
            path.read_text(encoding="utf-8")
        ))
    check(not issues, "delta_owner_fixtures_no_unused_non_underscore_locals", "; ".join(issues[:8]))
    published_rel = next(
        rel for rel in EXPECTED_RESERVATIONS if "/published_host/" in rel
    )
    published = (WORK / published_rel).read_text(encoding="utf-8")
    mutated = published.replace(
        "let _c0 = r.create_session(sessions.SessionKind.HeadlessAgent)?",
        "let c0 = r.create_session(sessions.SessionKind.HeadlessAgent)?",
        1,
    )
    detected = unused_non_underscore_locals(mutated)
    check(
        any(item.endswith(":c0") for item in detected),
        "static_lint_scanner_detects_reintroduced_bare_unused_local",
        str(detected),
    )


def test_strict_lint_allowances_unchanged() -> None:
    owner = json.loads((ROOT / "components/sessions/blood-lint.json").read_text(encoding="utf-8"))
    staged = [
        json.loads((WORK / "stage" / name / "sessions" / "blood-lint.json").read_text(encoding="utf-8"))
        for name in ("published_host", "ready", "quota_release")
    ]
    check(
        owner == {"allow": ALLOWED_LINT_RULES}
        and all(item == {"allow": ALLOWED_LINT_RULES} for item in staged)
        and "unused_local" not in owner.get("allow", []),
        "strict_lint_allowances_not_widened_for_unused_local",
        f"owner={owner} staged={staged}",
    )


def test_owner_mirrors_and_archive_checks() -> None:
    mirrors = run_owner("sync_frozen_fixtures.py", "--check")
    check(
        mirrors.returncode == 0
        and "PASS frozen mirrors match owner fixtures files=6" in mirrors.stdout,
        "frozen_fixture_mirrors_owner_check",
        mirrors.stdout + mirrors.stderr,
    )
    archive = run_owner("archive_first_failure.py", "--check")
    manifest_path = WORK / "evidence" / "historical" / "gated-attempt-1-lint-fail" / "MANIFEST.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else {}
    check(
        archive.returncode == 0
        and "PASS immutable archive intact" in archive.stdout
        and manifest.get("status") == "archived-first-gated-attempt-FAIL"
        and manifest.get("first_failure", {}).get("stage") == "published_host-lint"
        and manifest.get("tested_input_identity", {}).get("inputs_sha256_canonical")
        == "241d7446ee8e5618b8a54e6da9c8e1d503463adc311223d4b2dfb727419f0bc9"
        and not (WORK / "evidence" / "gated").exists()
        and not (WORK / "evidence" / "gated-results.txt").exists(),
        "historical_first_fail_archive_and_clean_next_attempt",
        archive.stdout + archive.stderr + json.dumps({
            "status": manifest.get("status"),
            "warning": manifest.get("first_failure", {}).get("warning"),
            "inputs_sha256_canonical": manifest.get("tested_input_identity", {}).get("inputs_sha256_canonical"),
        }),
    )
    archive2 = run_owner("archive_attempt2_failure.py", "--check")
    manifest2_path = (
        WORK / "evidence" / "historical" / "gated-attempt-2-quota-vm-fail" / "MANIFEST.json"
    )
    manifest2 = (
        json.loads(manifest2_path.read_text(encoding="utf-8"))
        if manifest2_path.is_file()
        else {}
    )
    failing_tests = [
        item.get("test")
        for item in manifest2.get("first_failure", {}).get("failing_tests", [])
        if isinstance(item, dict)
    ]
    check(
        archive2.returncode == 0
        and "PASS immutable archive intact" in archive2.stdout
        and manifest2.get("status") == "archived-second-gated-attempt-FAIL"
        and manifest2.get("first_failure", {}).get("stage") == "quota_release-vm"
        and manifest2.get("first_failure", {}).get("counts")
        == "listed=0 picked=44 executed=44 passed=42 failed=2 skipped=0 refused=0"
        and failing_tests
        == [
            "sessions.storage_tests.differential revoked capability churn preserves bounded history and fails typed",
            "sessions.storage_tests.differential teardown failure stays atomic under reclamation pressure",
        ]
        and manifest2.get("tested_input_identity", {}).get("inputs_sha256_canonical")
        == "32429100964b830392b49c15a2b021cc47c0660f0488aaa96c2c8e33fc27fbfc"
        and not (WORK / "evidence" / "gated").exists()
        and not (WORK / "evidence" / "gated-results.txt").exists(),
        "historical_second_fail_archive_and_clean_next_attempt",
        archive2.stdout + archive2.stderr + json.dumps({
            "status": manifest2.get("status"),
            "failing_tests": failing_tests,
            "inputs_sha256_canonical": manifest2.get("tested_input_identity", {}).get("inputs_sha256_canonical"),
        }),
    )


def make_archive_case(name: str) -> tuple[Path, Path]:
    case = TEST_ROOT / "cases" / name
    if case.exists():
        shutil.rmtree(case)
    pkg = case / "verification" / "sessions" / "bounded-storage"
    (pkg / "scripts").mkdir(parents=True)
    shutil.copyfile(
        WORK / "scripts" / "archive_first_failure.py",
        pkg / "scripts" / "archive_first_failure.py",
    )
    shutil.copyfile(
        WORK / "scripts" / "compare_lib.py",
        pkg / "scripts" / "compare_lib.py",
    )
    shutil.copytree(
        WORK / "evidence" / "historical" / "gated-attempt-1-lint-fail",
        pkg / "evidence" / "historical" / "gated-attempt-1-lint-fail",
    )
    return case, pkg


def run_archive_check(case: Path, pkg: Path) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", str(pkg / "scripts" / "archive_first_failure.py"), "--check"],
        cwd=str(case),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def archive_mutation_control(label: str, mutate, expected_token: str) -> None:
    case, pkg = make_archive_case(label)
    try:
        archive = pkg / "evidence" / "historical" / "gated-attempt-1-lint-fail"
        mutate(archive)
        proc = run_archive_check(case, pkg)
        out = proc.stdout + proc.stderr
        check(
            proc.returncode == 1 and expected_token in out,
            label,
            out[:800],
        )
    finally:
        if case.exists():
            shutil.rmtree(case)


def test_archive_canonical_bytes_and_warning_count_regressions() -> None:
    def noncanonical_manifest(archive: Path) -> None:
        path = archive / "MANIFEST.json"
        manifest = json.loads(path.read_text(encoding="utf-8"))
        path.write_text(json.dumps(manifest, indent=4, sort_keys=True) + "\n", encoding="utf-8")

    archive_mutation_control(
        "noncanonical_archive_manifest_bytes_refused",
        noncanonical_manifest,
        "MANIFEST.json differs from owner-generated archive manifest",
    )

    def duplicate_warning(archive: Path) -> None:
        manifest = json.loads((archive / "MANIFEST.json").read_text(encoding="utf-8"))
        warning = manifest["first_failure"]["warning"]
        path = archive / "gated" / "published_host-lint.log"
        path.write_text(path.read_text(encoding="utf-8") + warning + "\n", encoding="utf-8")

    archive_mutation_control(
        "duplicate_archived_lint_warning_refused",
        duplicate_warning,
        "archived lint warning missing or duplicated",
    )

    def missing_warning(archive: Path) -> None:
        manifest = json.loads((archive / "MANIFEST.json").read_text(encoding="utf-8"))
        warning = manifest["first_failure"]["warning"]
        path = archive / "gated" / "published_host-lint.log"
        text = path.read_text(encoding="utf-8")
        if warning not in text:
            raise RuntimeError("archived warning anchor missing")
        path.write_text(text.replace(warning, "warning removed", 1), encoding="utf-8")

    archive_mutation_control(
        "missing_archived_lint_warning_refused",
        missing_warning,
        "archived lint warning missing or duplicated",
    )

    def embedded_host_identity(archive: Path) -> None:
        identities = sorted(lib.host_identity_paths())
        marker = identities[0] if identities else pwd.getpwuid(os.getuid()).pw_dir
        path = archive / "gated-results.txt"
        path.write_text(
            path.read_text(encoding="utf-8") + f"\nidentity={marker}\n",
            encoding="utf-8",
        )

    archive_mutation_control(
        "archive_dynamic_host_identity_refused",
        embedded_host_identity,
        "archived privacy failure",
    )


def test_privacy_split_literals() -> None:
    roots = [
        WORK / "scripts",
        WORK / "tests",
        WORK / "fixtures",
        WORK / "inputs",
    ]
    findings: list[str] = []
    for base in roots:
        for path in sorted(base.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            rel = path.relative_to(WORK).as_posix()
            if lib.contains_host_identity(text):
                findings.append(f"host:{rel}")
            if lib.split_literal_host_identity(text):
                findings.append(f"split:{rel}")
    check(
        not findings,
        "package_sources_no_embedded_host_identity_or_split_literals",
        "; ".join(findings[:8]),
    )
    identities = sorted(lib.host_identity_paths())
    marker = identities[0] if identities else pwd.getpwuid(os.getuid()).pw_name
    cut = max(1, len(marker) // 2)
    probe = f'"{marker[:cut]}" + "{marker[cut:]}"'
    check(
        lib.split_literal_host_identity(probe)
        and not lib.split_literal_host_identity('"not" + "-identity"'),
        "split_literal_host_identity_helper_positive_and_negative",
        f"marker_len={len(marker)} probe_detected={lib.split_literal_host_identity(probe)}",
    )


def main() -> int:
    if TEST_ROOT.exists():
        shutil.rmtree(TEST_ROOT)
    (TEST_ROOT / "tmp").mkdir(parents=True, mode=0o700)
    try:
        test_reservation_bindings_preserved()
        test_id_assertions_preserved()
        test_delta_owner_static_lint_clean()
        test_strict_lint_allowances_unchanged()
        test_owner_mirrors_and_archive_checks()
        test_archive_canonical_bytes_and_warning_count_regressions()
        test_privacy_split_literals()
    finally:
        if TEST_ROOT.exists():
            shutil.rmtree(TEST_ROOT)
    print("verification/sessions/bounded-storage fixture owner regression audit")
    print("scope: static owner fixture ID/lint checks + owner mirror/archive verification only; no compiler execution")
    print("\n".join(CHECKS))
    if FAILURES:
        print(f"FAILURES: {len(FAILURES)}")
        print("\n".join(FAILURES))
        return 1
    print(f"ALL {len(CHECKS)} CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
