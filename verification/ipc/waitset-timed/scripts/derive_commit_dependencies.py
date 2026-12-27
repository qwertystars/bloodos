#!/usr/bin/env python3
"""Derive dependency blob hashes from published 905bbda and 383c135 commits.

Read-only git object inspection (git show/ls-tree); no Git write, checkout,
worktree, compiler, VM, or external scratch. Writes only this package's
evidence/dependency_commits.json.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import check_publication as cp  # noqa: E402
import timed_common as tc  # noqa: E402


def git_bytes(args: list[str]) -> bytes | None:
    res = subprocess.run(["git", "-C", str(tc.ROOT)] + args,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if res.returncode != 0:
        return None
    return res.stdout


def blob_sha(commit: str, rel: str) -> str | None:
    data = git_bytes(["show", f"{commit}:{rel}"])
    if data is None:
        return None
    return hashlib.sha256(data).hexdigest()


def tree_paths(commit: str, prefix: str) -> set[str]:
    data = git_bytes(["ls-tree", "-r", "--name-only", commit, prefix])
    if data is None:
        return set()
    return {line for line in data.decode().splitlines() if line}


def main() -> int:
    errors = []
    out = {
        "schema": 1,
        "scope": "read-only git blob derivation from published 905bbda waitset and 383c135 scheduler/runtime commits",
        "derived_from_commits": {
            "published_waitset": tc.PUBLISHED_WAITSET_COMMIT,
            "published_scheduler_runtime": tc.PUBLISHED_SCHEDULER_RUNTIME_COMMIT,
        },
        "commits": {},
    }
    for label, commit, expected_map in (
        ("905bbda", tc.PUBLISHED_WAITSET_COMMIT, cp.EXPECTED_905BBDA),
        ("383c135", tc.PUBLISHED_SCHEDULER_RUNTIME_COMMIT, cp.EXPECTED_383C135),
    ):
        entries = {}
        for rel, expected in sorted(expected_map.items()):
            actual = blob_sha(commit, rel)
            if actual != expected:
                errors.append(f"{label}:{rel} blob={actual} != expected {expected}")
            entries[rel] = {"sha256": actual, "expected_sha256": expected,
                            "matches_expected": actual == expected}
        out["commits"][label] = {"commit": commit, "paths": entries}
    old_stage = tree_paths(tc.PUBLISHED_WAITSET_COMMIT, "verification/ipc/waitset/stage")
    out["commits"]["905bbda"]["clock_blood_present"] = (
        "verification/ipc/waitset/stage/clock.blood" in old_stage)
    if out["commits"]["905bbda"]["clock_blood_present"]:
        errors.append("905bbda unexpectedly carries stage/clock.blood")
    out["tested_dependencies"] = cp.EXPECTED_TESTED
    out["comparison"] = {
        "383c135_scheduler_matches_tested": (
            blob_sha(tc.PUBLISHED_SCHEDULER_RUNTIME_COMMIT,
                     "verification/scheduler/deadline-queue/inputs/fixed/scheduler.blood")
            == cp.EXPECTED_TESTED["scheduler"]),
        "383c135_clock_matches_tested": (
            blob_sha(tc.PUBLISHED_SCHEDULER_RUNTIME_COMMIT,
                     "verification/scheduler/deadline-queue/inputs/fixed/clock.blood")
            == cp.EXPECTED_TESTED["clock"]),
        "383c135_ipc_matches_tested": (
            blob_sha(tc.PUBLISHED_SCHEDULER_RUNTIME_COMMIT, "components/ipc/ipc.blood")
            == cp.EXPECTED_TESTED["ipc"]),
        "905bbda_scheduler_matches_tested": (
            blob_sha(tc.PUBLISHED_WAITSET_COMMIT,
                     "verification/ipc/waitset/stage/scheduler.blood")
            == cp.EXPECTED_TESTED["scheduler"]),
        "905bbda_ipc_matches_tested": (
            blob_sha(tc.PUBLISHED_WAITSET_COMMIT,
                     "verification/ipc/waitset/stage/ipc.blood")
            == cp.EXPECTED_TESTED["ipc"]),
        "905bbda_clock_absent": not out["commits"]["905bbda"]["clock_blood_present"],
    }
    expected_comparison = {
        "383c135_scheduler_matches_tested": True,
        "383c135_clock_matches_tested": True,
        "383c135_ipc_matches_tested": True,
        "905bbda_scheduler_matches_tested": False,
        "905bbda_ipc_matches_tested": True,
        "905bbda_clock_absent": True,
    }
    if out["comparison"] != expected_comparison:
        errors.append("commit comparison does not match tested dependency classification")
    out["ok"] = not errors
    out["errors"] = errors
    tc.EVIDENCE.mkdir(parents=True, exist_ok=True)
    (tc.EVIDENCE / "dependency_commits.json").write_text(
        json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if errors:
        print("commit-dependencies: FAIL " + "; ".join(errors[:5]))
        return 1
    print("commit-dependencies: PASS 905bbda(scheduler differs, ipc same, clock absent) "
          "383c135(scheduler/clock/ipc all match tested)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
