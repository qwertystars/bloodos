#!/usr/bin/env python3
"""Shared constants/helpers for the portable timed-waitset publication candidate.

Self-contained package under verification/ipc/waitset-timed (or an isolated
copy anywhere in a checkout); locates the checkout root by walking upward for
PROJECT.md instead of assuming a fixed work-lane depth. Host-static and
lightweight Python checks only; no Blood compiler/VM/native, QEMU, heavy
scope, Git write, or external scratch.
"""
from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
LANE = HERE.parent


def locate_root(start: Path) -> Path:
    for candidate in (start, *start.parents):
        if (candidate / "PROJECT.md").is_file():
            return candidate
    raise SystemExit(f"cannot locate checkout root (PROJECT.md) above {start}")


ROOT = locate_root(LANE)
SOURCE = LANE / "source"
STAGE = LANE / "stage"
VENDOR = LANE / "vendor"
EVIDENCE = LANE / "evidence"
BASELINE = LANE / "baseline"
PINS = LANE / "pins.json"

PUBLISHED_WAITSET_COMMIT = (
    "905bbda74f598c8ad8f59a0c6215d0ec69505d3a112fd6bc599cdd44abe95590"
)
PUBLISHED_SCHEDULER_COMMIT = (
    "1478fe0b1a23dd1f25550e168654c63f7c024fb791fe9eaf4e5f716078e92dc1"
)
PUBLISHED_SCHEDULER_RUNTIME_COMMIT = (
    "383c135acea09165d4d05d652aa663241a0fad809652a07dc3de9d8756e9457e"
)
PUBLISHED_WAITSET_PACKAGE = "verification/ipc/waitset"
PUBLISHED_SCHEDULER_PACKAGE = "verification/scheduler/deadline-queue"
PUBLICATION_PACKAGE = "verification/ipc/waitset-timed"
EXPECTED_STAGE_MANIFEST_SHA256 = (
    "c2a62047ff3399e987dff0f79c6fd38ec8edf7e23c2aaa5a528f918055570a04"
)
RUN2_BINARY_SHA256 = (
    "e558d1e3bdad8cf56e4634b65bac57b99a716b3e1261309cdc12623189264d1d"
)
RUN2_LINT_ADVICE_PREFIX = (
    "clock.MonotonicClock: advice lint[unmarked_copy] (clock.MonotonicClock):"
)

# Actual published identities read from the existing checkout (read-only).
ACTUAL = {
    "verification/ipc/waitset/waitset.blood":
        "539ee67eb5edbbf1a67b6d1d2bb8dad416a105cd821f193ddf6199556d6cb340",
    "verification/ipc/waitset/waitset_tests.blood":
        "c70205f1548273ba31d727320cd83a7e4c7f4f4cce7dec63a97deb913856a65b",
    "verification/ipc/waitset/demo.blood":
        "5dd532df1f1b5f3429efaf30e96a6ce2d6922b87b5f232b8225c8889405a32fa",
    "verification/ipc/waitset/package.blood":
        "d68b04c56e109cb9af4ba676e10167b467fb00f11cd21cec8287ae0cac38ef49",
    "verification/ipc/waitset/blood-lint.json":
        "03cca215e8ce26c60ee33d4105cbe6fb9f88e47dacc3d64033a74702eafc073f",
    "verification/ipc/waitset/stage/scheduler.blood":
        "4b8a60e0eb0894aac9d87e2c6945ff759ed91c27861ed7dbacdadde50e9005ef",
    "verification/ipc/waitset/stage/ipc.blood":
        "a36f1a1c9aad3e808d48bde1d207d51c1bde9ad0533f965e9b4231ea1569a022",
    "verification/scheduler/deadline-queue/inputs/fixed/scheduler.blood":
        "81b6c3adfb2ca5c4ce12399602613a8f53852472b1b60d92230bb3a9086c6c79",
    "verification/scheduler/deadline-queue/inputs/fixed/clock.blood":
        "ea2a4678dc897708cf15de241033d2f763bd89f1d22e4a29a8f4082b47f41e85",
    "verification/scheduler/deadline-queue/prototype/source_model.py":
        "d67657b25cbcccde11f04c341783e3bcf329ac8edeef88d08c4d1dfe31cf41e0",
    "verification/scheduler/deadline-queue/prototype/reference_model.py":
        "bf2d1fef75516a71697e2cf19403a187d3886fd87b04956523a5dd7f39f1dd8a",
    "components/ipc/ipc.blood":
        "a36f1a1c9aad3e808d48bde1d207d51c1bde9ad0533f965e9b4231ea1569a022",
    "boot/task-guest-v1/tools/blood_model.py":
        "5694aa08350846cc4f521cc9123ed2a133d60654e671efc96ac96b5a913f753f",
}

STAGE_DEPENDENCIES = {
    "scheduler.blood": {
        "source": "verification/scheduler/deadline-queue/inputs/fixed/scheduler.blood",
        "identity": "verification/scheduler/deadline-queue@1478fe0/inputs/fixed/scheduler.blood",
        "sha256": "81b6c3adfb2ca5c4ce12399602613a8f53852472b1b60d92230bb3a9086c6c79",
    },
    "clock.blood": {
        "source": "verification/scheduler/deadline-queue/inputs/fixed/clock.blood",
        "identity": "verification/scheduler/deadline-queue@1478fe0/inputs/fixed/clock.blood",
        "sha256": "ea2a4678dc897708cf15de241033d2f763bd89f1d22e4a29a8f4082b47f41e85",
    },
    "ipc.blood": {
        "source": "components/ipc/ipc.blood",
        "identity": "components/ipc/ipc.blood",
        "sha256": "a36f1a1c9aad3e808d48bde1d207d51c1bde9ad0533f965e9b4231ea1569a022",
    },
}

LANE_SOURCES = [
    "waitset_deadlines.blood",
    "waitset_deadlines_tests.blood",
    "demo.blood",
    "package.blood",
    "blood-lint.json",
]

VENDOR_MODELS = {
    "vendor/runtime_source_model.py": {
        "upstream": "verification/scheduler/deadline-queue/prototype/source_model.py",
        "sha256": "d67657b25cbcccde11f04c341783e3bcf329ac8edeef88d08c4d1dfe31cf41e0",
    },
    "vendor/runtime_reference_model.py": {
        "upstream": "verification/scheduler/deadline-queue/prototype/reference_model.py",
        "sha256": "bf2d1fef75516a71697e2cf19403a187d3886fd87b04956523a5dd7f39f1dd8a",
    },
    "vendor/ipc_reference_model.py": {
        "upstream": "boot/task-guest-v1/tools/blood_model.py",
        "sha256": "5694aa08350846cc4f521cc9123ed2a133d60654e671efc96ac96b5a913f753f",
    },
}

STAGE_SCOPE = (
    "verification/ipc/waitset-timed portable publication candidate stage over "
    "published verification/scheduler/deadline-queue@383c135 (inputs fixed at "
    "1478fe0) corrected scheduler/clock and published components/ipc, integrated "
    "against published verification/ipc/waitset@905bbda identities; warm-only "
    "run2 host evidence imported, no independent reproduction claim"
)


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_path(path: Path) -> str:
    return sha_bytes(path.read_bytes())


SCRATCH_PREFIX = "." + "bloodos/"
INTERNAL_LANE_RE = re.compile(r"\bteam-[a-z0-9][a-z0-9-]*\b")
INTERNAL_RESUME_RE = re.compile(r"\bresume-[a-z0-9][a-z0-9-]*\b")
PRIVACY_PATTERNS = [
    ("host-path", re.compile("/" + "home/")),
    ("host-path", re.compile("/" + "sri" + "jan")),
    ("host-path", re.compile("/" + "Users/")),
    ("host-username", re.compile("sri" + "jan")),
    ("private-key", re.compile("-----BEGIN " + r"[A-Z ]*PRIVATE KEY-----")),
    ("internal-path", re.compile(re.escape(SCRATCH_PREFIX))),
    ("internal-lane", INTERNAL_LANE_RE),
    ("internal-lane", INTERNAL_RESUME_RE),
]

# Exact preserved historical files whose bytes intentionally retain internal
# work-lane path/lane tokens to reproduce or document classified failures.
# Host paths, usernames, private keys, checkout paths, and generated clutter
# are still rejected in these files by the full-package scanner.
FULL_PACKAGE_HISTORICAL_PRIVACY_EXCEPTIONS = {
    "baseline/README.md":
        "preserved baseline fixture provenance documentation",
    "baseline/review-corrected-pins.json":
        "preserved classified stale-pin baseline fixture",
    "evidence/baseline_failures.json":
        "owner-regenerated baseline failure classification from preserved fixture",
    "evidence/baseline_failures.log":
        "owner-regenerated baseline failure log from preserved fixture",
    "evidence/baseline_failures.txt":
        "owner-regenerated baseline failure output from preserved fixture",
    "evidence/identities_baseline.json":
        "owner-regenerated baseline identity findings from preserved fixture",
    "evidence/identities_baseline.log":
        "owner-regenerated baseline identity log from preserved fixture",
    "evidence/earliest_packaging_failure.txt":
        "preserved publication-staging earliest failure record",
    "evidence/input_verification.txt":
        "preserved historical runtime-lane input verification record",
}


def privacy_findings_text(text: str, label: str) -> list[str]:
    out = []
    for kind, pat in PRIVACY_PATTERNS:
        if pat.search(text):
            out.append(f"privacy: {label} matches forbidden pattern {kind}")
    return out


def full_package_privacy_findings(lane: Path, root: Path) -> tuple[list[str], list[str]]:
    """Scan the whole public package with exact historical internal-token exceptions."""
    findings: list[str] = []
    used_exceptions: list[str] = []
    for path in sorted(lane.rglob("*")):
        rel = path.relative_to(lane)
        if any(part.startswith(".tmp-") for part in rel.parts):
            continue
        rel_s = rel.as_posix()
        if path.is_symlink():
            findings.append(f"symlink:{rel_s}")
            continue
        if not path.is_file():
            continue
        if (path.suffix in (".pyc", ".pyo", ".so", ".o", ".bin")
                or "__pycache__" in rel.parts):
            findings.append(f"generated:{rel_s}")
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            findings.append(f"binary:{rel_s}")
            continue
        if str(root) in text:
            findings.append(f"checkout_path:{rel_s}")
        for kind, pat in PRIVACY_PATTERNS:
            if not pat.search(text):
                continue
            if (kind in ("internal-path", "internal-lane")
                    and rel_s in FULL_PACKAGE_HISTORICAL_PRIVACY_EXCEPTIONS):
                if rel_s not in used_exceptions:
                    used_exceptions.append(rel_s)
                continue
            findings.append(f"{kind}:{rel_s}")
    return findings, sorted(used_exceptions)


def privacy_findings_tree(root: Path, extra: dict[str, bytes] | None = None) -> list[str]:
    findings = []
    if root.is_symlink():
        return [f"privacy: {root.name} is a symlink"]
    for path in sorted(root.rglob("*")):
        rel = str(path.relative_to(root))
        if path.is_symlink():
            findings.append(f"privacy: symlink forbidden {rel}")
        elif path.is_dir():
            findings.append(f"privacy: nested directory forbidden {rel}")
        else:
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                findings.append(f"privacy: binary/non-utf8 forbidden {rel}")
                continue
            findings.extend(privacy_findings_text(text, rel))
    if extra:
        for name, data in extra.items():
            findings.extend(privacy_findings_text(data.decode("utf-8", errors="replace"), name))
    return findings
