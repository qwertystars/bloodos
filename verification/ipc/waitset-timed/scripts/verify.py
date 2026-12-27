#!/usr/bin/env python3
"""Cheapest-first lightweight verification for the portable timed-waitset candidate.

No compiler/VM/native/QEMU/heavy scope/Git write/worktree/external scratch.
All temporary/cache directories live inside this package lane and are cleaned
before exit; the checkout root is located by PROJECT.md upward search.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import check_identities as ci  # noqa: E402
import check_contract as cc  # noqa: E402
import timed_common as tc  # noqa: E402

EVIDENCE = tc.EVIDENCE
CHECKS = []
FAILURES = []
FIRST_FAILURE = None


def env_for(tmp: Path) -> dict[str, str]:
    env = dict(os.environ)
    tmp.mkdir(parents=True, exist_ok=True)
    env.update({
        "PYTHONDONTWRITEBYTECODE": "1",
        "TMPDIR": str(tmp),
        "TMP": str(tmp),
        "TEMP": str(tmp),
        "XDG_CACHE_HOME": str(tmp),
    })
    for key in ("BLOOD_CACHE_DIR", "BLOOD_PKG_CACHE", "BLOOD_OBJ_CACHE"):
        env.pop(key, None)
    return env


def record(ok: bool, name: str, detail: str = ""):
    global FIRST_FAILURE
    line = f"{'PASS' if ok else 'FAIL'} {name}" + (f" {detail}" if detail else "")
    CHECKS.append(line)
    if not ok:
        FAILURES.append(f"{name}: {detail}" if detail else name)
        if FIRST_FAILURE is None:
            FIRST_FAILURE = {"check": name, "detail": detail}
    print(line)


def run_capture(name: str, args: list[str], cwd: Path, env: dict[str, str],
                expect_rc: int = 0):
    cmd = [sys.executable, "-B"] + args
    res = subprocess.run(cmd, cwd=str(cwd), env=env, text=True,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    text = res.stdout.rstrip()
    (EVIDENCE / f"{name}.log").write_text(text + "\n", encoding="utf-8")
    if expect_rc == 0:
        record(res.returncode == 0, name,
               f"rc={res.returncode}" + ("" if res.returncode == 0 else " " +
                                         (text.splitlines()[-1][:180] if text else "")))
    else:
        record(res.returncode == expect_rc, name,
               f"expected_rc={expect_rc} rc={res.returncode}")
    return res


def portable_copy(td: Path) -> Path:
    """Copy the complete candidate to a clean relocated checkout path."""
    fake_root = td / "relocated"
    fake_root.mkdir(parents=True)
    shutil.copy2(tc.ROOT / "PROJECT.md", fake_root / "PROJECT.md")
    copy_lane = fake_root / "verification" / "ipc" / "waitset-timed"
    copy_lane.parent.mkdir(parents=True)
    shutil.copytree(
        tc.LANE, copy_lane,
        ignore=shutil.ignore_patterns(".tmp-*", "__pycache__", "*.pyc"))
    rels = list(tc.ACTUAL)
    for rel in (
        "verification/ipc/waitset/pins.json",
        "verification/ipc/waitset/evidence/gated/repro2/test-list.log",
    ):
        if (tc.ROOT / rel).is_file():
            rels.append(rel)
    stage0 = tc.ROOT / "verification/ipc/waitset/stage"
    if stage0.is_dir():
        for child in sorted(stage0.iterdir()):
            if child.is_file() and not child.is_symlink():
                rels.append(str(child.relative_to(tc.ROOT)))
    for rel in rels:
        src = tc.ROOT / rel
        dst = fake_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return copy_lane


def main() -> int:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".tmp-verify-", dir=tc.LANE) as td:
        tmp = Path(td)
        env = env_for(tmp / "tmp")
        py = ["scripts/check_baseline.py"]

        # 1. Preserve baseline stale-pin and typing failures (expected failures).
        res = run_capture("identities_baseline", ["scripts/check_identities.py",
                                                  "--target", "baseline"],
                          tc.LANE, env, expect_rc=1)
        record("stale_pin_path" in res.stdout and "missing_published_waitset_commit" in res.stdout,
               "baseline_stale_pins_preserved")
        run_capture("baseline_failures", py, tc.LANE, env)

        # 2. Corrected isolated source/stage/pins.
        run_capture("pins_check", ["scripts/make_pins.py", "--check"], tc.LANE, env)
        run_capture("stage_verify", ["scripts/stage.py", "--verify-only"], tc.LANE, env)
        run_capture("identities_corrected", ["scripts/check_identities.py",
                                             "--target", "corrected"], tc.LANE, env)
        run_capture("contract_corrected", ["scripts/check_contract.py",
                                           "--target", "corrected"], tc.LANE, env)
        run_capture("invariants", ["scripts/check_invariants.py"], tc.LANE, env)
        run_capture("review_traces", ["scripts/review_traces.py"], tc.LANE, env)
        run_capture("negative_controls", ["scripts/negative_controls.py"], tc.LANE, env)
        if (tc.ROOT / ".git").exists() and os.environ.get("WAITSET_TIMED_SKIP_RELOCATION") != "1":
            run_capture("dependency_commits", ["scripts/derive_commit_dependencies.py"],
                        tc.LANE, env)
        run_capture("publication", ["scripts/check_publication.py",
                                    "--write-evidence", "--check"], tc.LANE, env)
        run_capture("unit_tests", ["-m", "unittest", "discover", "-s", "tests", "-v"],
                    tc.LANE, env)

        # 2b. Exact local + published test identity verification (unique sets).
        local_names = ci.scan_test_names(
            (tc.SOURCE / "waitset_deadlines_tests.blood").read_text(encoding="utf-8"))
        pub_names = ci.PUBLISHED_WAITSET_TEST_NAMES
        identities = {
            "schema": 1,
            "scope": "static native Blood test declaration identity verification; no compiler run",
            "local_test_file": "source/waitset_deadlines_tests.blood",
            "local_count": len(local_names),
            "local_unique": len(set(local_names)),
            "local_names": local_names,
            "local_matches_expected_order": local_names == cc.EXPECTED_TESTS,
            "published_waitset_commit": tc.PUBLISHED_WAITSET_COMMIT,
            "published_test_file": "verification/ipc/waitset/waitset_tests.blood",
            "published_count": len(pub_names),
            "published_unique": len(set(pub_names)),
            "published_names": pub_names,
            "ok": (local_names == cc.EXPECTED_TESTS and len(local_names) == 8
                   and len(set(local_names)) == 8 and len(pub_names) == 13
                   and len(set(pub_names)) == 13),
        }
        (EVIDENCE / "test_identities.json").write_text(
            json.dumps(identities, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        lines_ti = [
            f"local native tests={len(local_names)} unique={len(set(local_names))}",
        ] + [f"  {i + 1}. {n}" for i, n in enumerate(local_names)] + [
            f"published 905bbda waitset tests={len(pub_names)} unique={len(set(pub_names))}",
        ] + [f"  {i + 1}. {n}" for i, n in enumerate(pub_names)]
        (EVIDENCE / "test_identities.txt").write_text("\n".join(lines_ti) + "\n",
                                                       encoding="utf-8")
        record(identities["ok"], "test_identities_exact",
               f"local={len(local_names)} unique={len(set(local_names))} "
               f"published={len(pub_names)}")

        # 3. Clean relocation run from a fresh checkout layout.
        if not FAILURES and os.environ.get("WAITSET_TIMED_SKIP_RELOCATION") != "1":
            portable_root = tmp / "relocation"
            portable_root.mkdir()
            portable_lane = portable_copy(portable_root)
            reloc_root = portable_lane.parents[2]
            port_tmp = reloc_root / ".relocated-tmp"
            port_env = env_for(port_tmp)
            port_env["XDG_CACHE_HOME"] = str(reloc_root / ".relocated-cache")
            port_env["HOME"] = str(reloc_root / ".relocated-home")
            port_env["WAITSET_TIMED_SKIP_RELOCATION"] = "1"
            r = subprocess.run(
                [sys.executable, "-B", "scripts/verify.py"],
                cwd=str(portable_lane), env=port_env, text=True,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            (EVIDENCE / "relocation.txt").write_text(
                f"relocated=verification/ipc/waitset-timed rc={r.returncode}\n"
                + r.stdout.rstrip() + "\n", encoding="utf-8")
            record(r.returncode == 0, "clean_relocation_verify", f"rc={r.returncode}")

        # 4. Stage privacy explicit transcript.
        privacy_lines = ["stage privacy check: PASS"]
        for path in sorted(tc.STAGE.iterdir()):
            text = path.read_text(encoding="utf-8")
            findings = tc.privacy_findings_text(text, path.name)
            if findings:
                privacy_lines.append(f"FAIL {findings}")
            privacy_lines.append(f"  {path.name} sha256={tc.sha_path(path)}")
        (EVIDENCE / "stage_privacy.txt").write_text("\n".join(privacy_lines) + "\n",
                                                    encoding="utf-8")
        record(all("FAIL" not in ln for ln in privacy_lines), "stage_privacy_clean",
               f"entries={len(list(tc.STAGE.iterdir()))}")

        # 5. Published 905bbda inputs unchanged before/after lightweight run.
        published_hashes = {rel: tc.sha_path(tc.ROOT / rel) for rel in tc.ACTUAL}
        unchanged = published_hashes == tc.ACTUAL
        record(unchanged, "published_905bbda_and_corrected_scheduler_unchanged",
               f"inputs={len(published_hashes)}")

    # 5b. Full-package privacy scan with exact historical internal-token exceptions.
    privacy_hits, privacy_exceptions = tc.full_package_privacy_findings(
        tc.LANE, tc.ROOT)
    exception_lines = [
        f"historical_exception: {rel} ({tc.FULL_PACKAGE_HISTORICAL_PRIVACY_EXCEPTIONS[rel]})"
        for rel in privacy_exceptions
    ]
    (EVIDENCE / "candidate_privacy.txt").write_text(
        ("candidate privacy check: PASS\n"
         + "\n".join(exception_lines) + ("\n" if exception_lines else "")
         if not privacy_hits else
         "candidate privacy check: FAIL\n" + "\n".join(privacy_hits[:40])
         + "\nused_exceptions=" + ",".join(privacy_exceptions) + "\n"),
        encoding="utf-8")
    record(not privacy_hits, "candidate_privacy_clean",
           f"findings={len(privacy_hits)} historical_exceptions={len(privacy_exceptions)}")
    clutter = []
    for path in tc.LANE.rglob("*"):
        rel = path.relative_to(tc.LANE)
        if "__pycache__" in rel.parts or path.suffix == ".pyc":
            clutter.append(str(rel))
        elif any(part.startswith(".tmp-") for part in rel.parts):
            clutter.append(str(rel))
        elif path.is_symlink():
            clutter.append(f"{rel} (symlink)")
        elif path.is_file() and os.access(path, os.X_OK) and path.suffix in (".so", ".o", ".bin"):
            clutter.append(f"{rel} (binary)")
    record(not clutter, "no_generated_clutter_or_temp",
           str(clutter[:5]) if clutter else "")

    lines = CHECKS[:]
    if FAILURES:
        lines.append("FAILURES: " + "; ".join(FAILURES))
    (EVIDENCE / "lightweight.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    ready = {
        "schema": 1,
        "scope": "lightweight host-static/model integration verification; no Blood compiler/VM/native/QEMU claim",
        "ok": not FAILURES,
        "first_failure": FIRST_FAILURE,
        "checks": CHECKS,
        "failures": FAILURES,
        "stage_manifest_sha256": tc.sha_path(tc.STAGE / "MANIFEST.sha256") if (tc.STAGE / "MANIFEST.sha256").is_file() else None,
        "source_hashes": {name: tc.sha_path(tc.SOURCE / name) for name in tc.LANE_SOURCES},
    }
    (EVIDENCE / "ready.json").write_text(json.dumps(ready, indent=2, sort_keys=True) + "\n",
                                         encoding="utf-8")
    if FAILURES:
        print("VERIFY: FAIL " + "; ".join(FAILURES[:5]))
        return 1
    print(f"VERIFY: PASS checks={len(CHECKS)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
