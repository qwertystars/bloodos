#!/usr/bin/env python3
"""Regenerate packaged frozen fixture mirrors from their delta owners.

The authored fixture owners live under `inputs/deltas/<variant>/`; the
byte-identical frozen copies under `inputs/frozen/{lifetime,state}/tests/source/`
are mirrors used for byte-parity checks. Never hand-edit the frozen mirrors:
edit the owner fixture and run this generator (then regenerate snapshot/pins).

  python3 -B verification/sessions/bounded-storage/scripts/sync_frozen_fixtures.py
  python3 -B verification/sessions/bounded-storage/scripts/sync_frozen_fixtures.py --check
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

sys.dont_write_bytecode = True

WORK = Path(__file__).resolve().parent.parent
ROOT = WORK.parents[2]

FIXTURE_MIRRORS = {
    "inputs/frozen/lifetime/tests/source/lifetime_authority_ready_fixtures.blood":
        "inputs/deltas/ready/lifetime_authority_ready_fixtures.blood",
    "inputs/frozen/lifetime/tests/source/lifetime_published_host_fixtures.blood":
        "inputs/deltas/published_host/lifetime_published_host_fixtures.blood",
    "inputs/frozen/lifetime/tests/source/lifetime_quota_review_fixtures.blood":
        "inputs/deltas/quota_release/lifetime_quota_review_fixtures.blood",
    "inputs/frozen/state/tests/source/interleaving_published_host_fixtures.blood":
        "inputs/deltas/published_host/interleaving_published_host_fixtures.blood",
    "inputs/frozen/state/tests/source/interleaving_quota_fixtures.blood":
        "inputs/deltas/quota_release/interleaving_quota_fixtures.blood",
    "inputs/frozen/state/tests/source/interleaving_ready_fixtures.blood":
        "inputs/deltas/ready/interleaving_ready_fixtures.blood",
}
MIRROR_TREES = (
    "inputs/frozen/lifetime/tests/source",
    "inputs/frozen/state/tests/source",
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def mirror_failures() -> list[str]:
    failures: list[str] = []
    for target_rel, owner_rel in sorted(FIXTURE_MIRRORS.items()):
        owner = WORK / owner_rel
        target = WORK / target_rel
        if owner.is_symlink() or not owner.is_file():
            failures.append(f"missing/symlink owner fixture: {owner_rel}")
            continue
        if target.is_symlink() or not target.is_file():
            failures.append(f"missing/symlink frozen mirror: {target_rel}")
            continue
        if target.read_bytes() != owner.read_bytes():
            failures.append(
                f"frozen mirror differs from owner: {target_rel} != {owner_rel}"
            )
    for tree_rel in MIRROR_TREES:
        base = WORK / tree_rel
        if base.is_symlink() or not base.is_dir():
            failures.append(f"missing/symlink mirror tree: {tree_rel}")
            continue
        actual = {
            path.relative_to(WORK).as_posix()
            for path in base.iterdir()
            if path.is_file() and not path.is_symlink()
        }
        expected = {
            target for target in FIXTURE_MIRRORS if target.startswith(tree_rel + "/")
        }
        if actual != expected:
            failures.append(
                f"mirror tree file set drift {tree_rel}: "
                f"{sorted(actual ^ expected)}"
            )
        for path in base.iterdir():
            if path.is_symlink() or not path.is_file():
                failures.append(
                    f"non-regular entry in mirror tree: "
                    f"{path.relative_to(WORK).as_posix()}"
                )
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify frozen mirrors read-only")
    args = parser.parse_args()
    if WORK != ROOT / "verification" / "sessions" / "bounded-storage" or WORK.is_symlink():
        print("sync_frozen_fixtures: unexpected or symlinked lane path", file=sys.stderr)
        return 2
    if args.check:
        failures = mirror_failures()
        if failures:
            for failure in failures:
                print(f"FAIL {failure}")
            return 1
        print(
            "sync_frozen_fixtures: PASS frozen mirrors match owner fixtures "
            f"files={len(FIXTURE_MIRRORS)}"
        )
        return 0
    # Write only missing/differing mirrors from owner bytes; never delete or
    # touch unrelated files (check mode refuses extras after generation).
    for target_rel, owner_rel in sorted(FIXTURE_MIRRORS.items()):
        owner = WORK / owner_rel
        target = WORK / target_rel
        if owner.is_symlink() or not owner.is_file():
            print(f"sync_frozen_fixtures: missing/symlink owner {owner_rel}", file=sys.stderr)
            return 2
        if target.is_symlink():
            print(f"sync_frozen_fixtures: refusing symlink mirror {target_rel}", file=sys.stderr)
            return 2
        data = owner.read_bytes()
        if not target.is_file() or target.read_bytes() != data:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    failures = mirror_failures()
    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1
    print(
        "sync_frozen_fixtures: wrote frozen mirrors from delta owners "
        f"files={len(FIXTURE_MIRRORS)}"
    )
    for target_rel in sorted(FIXTURE_MIRRORS):
        print(f"  {sha256_file(WORK / target_rel)}  {target_rel}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
