#!/usr/bin/env python3
"""Identity tests: baseline review pins vs published 905bbda/corrected scheduler."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import timed_common as tc  # noqa: E402

EVIDENCE = tc.EVIDENCE
SRC = tc.SOURCE
STAGE = tc.STAGE
PINS_PATH = tc.PINS
BASELINE_PINS = tc.BASELINE / "review-corrected-pins.json"
SCRATCH_PREFIX = "." + "bloodos/"
SCRATCH_WORK_PREFIX = SCRATCH_PREFIX + "work/"
PUBLISHED_WAITSET_TEST_NAMES = [
    "bounded config, entry capacity, snapshots, clear and init",
    "readiness-before-block picks lowest ready index and cancels earlier tokens",
    "blocked wait uses serialized notify and deterministic resolve winner",
    "explicit cancellation cancels tokens wakes owner and prevents dispatch",
    "revocation wakes blocked owner and deterministically reports cancellation or ready winner",
    "rollback on waitset and realm waiter capacity exhaustion and revoked handle",
    "task cancellation and slot reuse reject stale waitset and clean tokens",
    "stale notify after external wake and key reuse preserves other waiter",
    "arm rejects duplicate wait key while another task is blocked",
    "armed init rejects busy and preserves token ownership",
    "failed notify WrongOwner keeps blocked obligation and retries after wait-slot reuse",
    "failed cancel under waiter exhaustion reclaims slot and retry wakes owner",
    "stale token after endpoint close and waiter slot reuse preserves new waiter",
]


def strip_comments(text: str) -> str:
    out = []
    in_block = False
    for line in text.splitlines():
        buf = ""
        i = 0
        while i < len(line):
            if in_block:
                if line[i:i + 2] == "*/":
                    in_block = False
                    i += 2
                else:
                    i += 1
            elif line[i:i + 2] == "/*":
                in_block = True
                i += 2
            elif line[i:i + 2] == "//":
                break
            else:
                buf += line[i]
                i += 1
        out.append(buf)
    return "\n".join(out)


def scan_test_names(text: str) -> list[str]:
    return re.findall(r'^\s*test\s+"([^"]+)"\s*\{', strip_comments(text), re.MULTILINE)


def published_test_identities() -> dict:
    path = tc.ROOT / tc.PUBLISHED_WAITSET_PACKAGE / "waitset_tests.blood"
    names = scan_test_names(path.read_text(encoding="utf-8"))
    errors = []
    if names != PUBLISHED_WAITSET_TEST_NAMES:
        errors.append(
            f"published 905bbda test identities drift: {names} != {PUBLISHED_WAITSET_TEST_NAMES}")
    if len(names) != 13 or len(set(names)) != 13:
        errors.append("published 905bbda test identities not exact 13 unique")
    return {"count": len(names), "names": names, "errors": errors}


def audit_baseline() -> tuple[list[str], dict]:
    """Expose reviewer corrected pins still bound to internal .bloodos lanes."""
    errors = []
    details = {}
    if not BASELINE_PINS.is_file() or BASELINE_PINS.is_symlink():
        return ["baseline review-corrected pins snapshot missing"], details
    pins = json.loads(BASELINE_PINS.read_text(encoding="utf-8"))
    reviewed = pins.get("reviewed_source_pins", {})
    for rel, expected in tc.ACTUAL.items():
        if rel not in reviewed:
            errors.append(f"stale_pin_path: missing published identity {rel} (expected {expected[:12]})")
    for key in sorted(reviewed):
        if key.startswith(SCRATCH_PREFIX) or ("/" + SCRATCH_PREFIX) in key:
            errors.append(f"stale_pin_path: internal lane provenance {key}")
        elif key not in tc.ACTUAL:
            errors.append(f"stale_pin_path: unexpected provenance {key}")
        elif reviewed[key] != tc.ACTUAL[key]:
            errors.append(f"stale_pin_hash: {key} {reviewed[key][:12]} != {tc.ACTUAL[key][:12]}")
    for required in ("verification/ipc/waitset/waitset.blood",
                     "verification/ipc/waitset/blood-lint.json",
                     "verification/scheduler/deadline-queue/inputs/fixed/scheduler.blood",
                     "verification/scheduler/deadline-queue/inputs/fixed/clock.blood",
                     "verification/scheduler/deadline-queue/prototype/source_model.py",
                     "verification/scheduler/deadline-queue/prototype/reference_model.py"):
        if required not in reviewed:
            errors.append(f"missing_published_identity: {required}")
    if pins.get("published_waitset_commit") != tc.PUBLISHED_WAITSET_COMMIT:
        errors.append("missing_published_waitset_commit: pins omit 905bbda waitset publication")
    if pins.get("published_commit") != tc.PUBLISHED_SCHEDULER_COMMIT:
        errors.append("stale_scheduler_commit: pinned scheduler commit mismatch")
    for target in ("scheduler.blood", "clock.blood"):
        source = pins.get("stage_dependencies", {}).get(target, {}).get("source", "")
        if source.startswith(SCRATCH_WORK_PREFIX):
            errors.append(f"stale_dependency_source: {target} source {source}")
        elif source != tc.STAGE_DEPENDENCIES[target]["source"]:
            errors.append(f"stale_dependency_source: {target} source {source} not published path")
    for rel, info in pins.get("vendor_model_pins", {}).items():
        upstream = info.get("upstream", "")
        if upstream.startswith(SCRATCH_WORK_PREFIX):
            errors.append(f"stale_vendor_upstream: {rel} -> {upstream}")
    text = json.dumps(pins, sort_keys=True)
    if SCRATCH_PREFIX in text:
        errors.append("baseline pins contain internal .bloodos paths")
    details = {
        "baseline_pins_path": str(BASELINE_PINS.relative_to(tc.LANE)),
        "reviewed_entries": len(reviewed),
        "internal_pin_paths": sorted(k for k in reviewed if k.startswith(SCRATCH_PREFIX)),
        "published_commit_claimed": pins.get("published_commit"),
        "published_waitset_commit_claimed": pins.get("published_waitset_commit"),
    }
    return errors, details


def audit_corrected() -> tuple[list[str], dict]:
    errors = []
    details = {}
    if not PINS_PATH.is_file() or PINS_PATH.is_symlink():
        return ["corrected pins.json missing or symlinked"], details
    pins = json.loads(PINS_PATH.read_text(encoding="utf-8"))
    raw = json.dumps(pins, sort_keys=True)
    if (SCRATCH_PREFIX in raw or ("/" + "home/") in raw
            or ("/" + "sri" + "jan") in raw):
        errors.append("corrected pins contain host/internal lane path")
    if pins.get("published_waitset_commit") != tc.PUBLISHED_WAITSET_COMMIT:
        errors.append("corrected pins published waitset commit mismatch")
    if pins.get("published_scheduler_commit") != tc.PUBLISHED_SCHEDULER_COMMIT:
        errors.append("corrected pins published scheduler commit mismatch")
    if pins.get("published_waitset_package") != tc.PUBLISHED_WAITSET_PACKAGE:
        errors.append("corrected pins published waitset package mismatch")
    if pins.get("published_scheduler_package") != tc.PUBLISHED_SCHEDULER_PACKAGE:
        errors.append("corrected pins published scheduler package mismatch")
    reviewed = pins.get("reviewed_source_pins", {})
    if reviewed != tc.ACTUAL:
        for rel in sorted(set(reviewed) | set(tc.ACTUAL)):
            if reviewed.get(rel) != tc.ACTUAL.get(rel):
                errors.append(f"corrected reviewed pin missing/mismatch: {rel}")
    for rel, expected in tc.ACTUAL.items():
        path = tc.ROOT / rel
        if path.is_symlink() or not path.is_file():
            errors.append(f"published source missing/symlink: {rel}")
        elif tc.sha_path(path) != expected:
            errors.append(f"published source drift: {rel}")
    for name in tc.LANE_SOURCES:
        path = SRC / name
        if path.is_symlink() or not path.is_file():
            errors.append(f"lane source missing/symlink: {name}")
        elif pins.get("lane_sources", {}).get(name) != tc.sha_path(path):
            errors.append(f"lane source pin mismatch: {name}")
    for target, info in tc.STAGE_DEPENDENCIES.items():
        pinned = pins.get("stage_dependencies", {}).get(target, {})
        if pinned.get("source") != info["source"]:
            errors.append(f"stage dependency source not published: {target} {pinned.get('source')}")
        if pinned.get("identity") != info["identity"]:
            errors.append(f"stage dependency identity mismatch: {target}")
        if pinned.get("sha256") != info["sha256"]:
            errors.append(f"stage dependency sha mismatch: {target}")
        path = tc.ROOT / info["source"]
        if path.is_symlink() or not path.is_file():
            errors.append(f"stage dependency missing/symlink: {info['source']}")
        elif tc.sha_path(path) != info["sha256"]:
            errors.append(f"stage dependency drift: {info['source']}")
    for rel, info in tc.VENDOR_MODELS.items():
        pinned = pins.get("vendor_model_pins", {}).get(rel, {})
        if pinned.get("upstream") != info["upstream"] or pinned.get("sha256") != info["sha256"]:
            errors.append(f"vendor model pin mismatch: {rel}")
        path = tc.LANE / rel
        if path.is_symlink() or not path.is_file() or tc.sha_path(path) != info["sha256"]:
            errors.append(f"vendor model missing/drift: {rel}")
        upstream = tc.ROOT / info["upstream"]
        if upstream.is_symlink() or not upstream.is_file() or tc.sha_path(upstream) != info["sha256"]:
            errors.append(f"vendor model upstream missing/drift: {rel} -> {info['upstream']}")
    if STAGE.is_dir():
        stage_json = STAGE / "stage.json"
        if stage_json.is_file() and not stage_json.is_symlink():
            try:
                sj = json.loads(stage_json.read_text(encoding="utf-8"))
                for target, info in tc.STAGE_DEPENDENCIES.items():
                    got = sj.get("dependency_identities", {}).get(target, {})
                    if got.get("identity") != info["identity"] or got.get("sha256") != info["sha256"]:
                        errors.append(f"stage dependency identity mismatch: {target}")
                if sj.get("published_waitset_commit") != tc.PUBLISHED_WAITSET_COMMIT:
                    errors.append("stage.json published waitset commit mismatch")
                if sj.get("published_scheduler_commit") != tc.PUBLISHED_SCHEDULER_COMMIT:
                    errors.append("stage.json published scheduler commit mismatch")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"stage.json unreadable: {exc}")
        else:
            errors.append("stage.json missing/symlink")
        errors.extend(tc.privacy_findings_tree(STAGE))
    else:
        errors.append("stage missing")
    published = published_test_identities()
    errors.extend(published["errors"])
    local_names = scan_test_names((SRC / "waitset_deadlines_tests.blood").read_text(encoding="utf-8"))
    details = {
        "reviewed_identity_count": len(reviewed),
        "published_waitset_commit": tc.PUBLISHED_WAITSET_COMMIT,
        "published_scheduler_commit": tc.PUBLISHED_SCHEDULER_COMMIT,
        "published_test_identity_count": published["count"],
        "local_test_identity_count": len(local_names),
        "local_test_identities": local_names,
    }
    return errors, details


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", choices=["baseline", "corrected"], required=True)
    args = parser.parse_args()
    errors, details = audit_baseline() if args.target == "baseline" else audit_corrected()
    payload = {
        "schema": 1,
        "target": args.target,
        "scope": "host-static identity/provenance integration checks; no Blood compiler/VM/QEMU",
        "ok": not errors,
        "error_count": len(errors),
        "errors": errors,
        "details": details,
    }
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / f"identities_{args.target}.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if errors:
        print(f"identities[{args.target}]: FAIL findings={len(errors)}")
        for err in errors:
            print(f"  - {err}")
        return 1
    print(
        "identities[{}]: PASS reviewed={} published_tests={} local_tests={}".format(
            args.target, details.get("reviewed_identity_count"),
            details.get("published_test_identity_count"),
            details.get("local_test_identity_count")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
