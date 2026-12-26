#!/usr/bin/env python3
"""Portable end-to-end acceptance harness for a future verified candidate toolchain.

This harness is fail-closed and read-only for published inputs until a future
authorized owner supplies a verified candidate toolchain cache and runs it under
the heavy gate. It:

- enforces candidate package/manifest/receipt identity and journal pin identity;
- resolves only an explicit pre-provisioned candidate toolchain cache whose
  compiler and std-store hashes match the accepted manifest (never a warm
  baseline pin, never cold provisioning or a provisioner fallback);
- generates the three contract fixtures from the published recovery golden
  vector and builds/emits/runs them with the candidate toolchain and pinned
  QEMU; and
- requires genuine requires_violation traps for short/long (`exit:11`, debug
  exit code 5) and a successful valid checksum (`exit:181`, debug exit code 90),
  strictly distinguishing signals, timeouts, wrong exits, and malformed tokens.

The current blocked candidate is refused before any toolchain, scratch, build,
or QEMU operation. No runtime claim is made by this file or its tests.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

LANE = Path(__file__).resolve().parent
sys.path.insert(0, str(LANE))
import fixtures as F  # noqa: E402

WANT_PACKAGE_SCHEMA = "bloodos.contract-provider-candidate.manifest.v1"
WANT_PACKAGE_VERSION = "1.0.0"
WANT_GATED_SCHEMA = "bloodos.contract-provider-candidate.gated-validation.v2"
WANT_TARBALL = "18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178"
WANT_BASELINE_PATCH = "c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0"
WANT_DELTA = "f5bae7d052d8a9b2049398f41ef547f08e8c2fa905fd3ee58aa8601beba0ea76"
WANT_PROVIDER_DELTA = "684578fec6c86834aa1bdaa7ae01c5100b0b26c0d1c2bd5f6af027a727c71e07"
WANT_PROVIDER_COMBINED = "970f1bfc4e30b197b16cbf6793317fb3682aa7ee3890e49df64e9e2cd6d3bf6c"
WANT_RELEASE_COMBINED = "8438c965021ad1910d094a18ec997423f508a80ffb2938bbfb9ac0e54690719f"
WANT_PROVISIONER = "899e469592d2f2765794480f9f37fe8f06829635b87a8375a21447ec0c61b3d1"
WANT_WARM_COMPILER = "5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749"
WANT_WARM_STD = "d61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc"
WANT_RECOVERY = F.WANT_RECOVERY
WANT_RECOVERY_TESTS = F.WANT_RECOVERY_TESTS
WANT_SHA256SUMS = "1bb3be01daab51bef8a98022b7c3dec927f99760a1a6d96a81f287e9e48fa931"
REJECTED_WARM_HASHES = frozenset((WANT_WARM_COMPILER, WANT_WARM_STD))
WANT_CHANGED = [
    "compiler/dev_x64/elf.blood",
    "compiler/dev_x64/elf_tests.blood",
    "compiler/emit/dev/x64.blood",
]
WANT_BASELINE_FILES = {
    "compiler/dev_x64/elf.blood": "717e1f663025dea8c7289526aa3776c0d5e5beef4e9d6bbe5bf994b28b3d9fa6",
    "compiler/dev_x64/elf_tests.blood": "05398c412584e4ca8c0ef26233c7ca791cbd7bed00c170ccf66a73bddf4a8e54",
    "compiler/dev_x64/image.blood": "7385ab6133fbd5f5d0aeb0c85c62532f0da669ca34b5b7a233168ff102cab35f",
    "compiler/drive/build/product/verify.blood": "3ef28087dff50adaf008a585ec1cb6000710595a2e832d846c4cc4c87c5b8b58",
    "compiler/drive_core/host.blood": "dad6429a52c2405b621df86383e51fd610d19a1b765e856403cfcaef290f8e76",
    "compiler/emit/dev/selection.blood": "22ac2350f158f52d1e1c199b3d5a51833cb8ce8520a891756b22820164b0a8c4",
    "compiler/emit/dev/x64.blood": "a714640ffc243e4595ea33db0d32b83aa0f8c193dc9ac53c425bb6b035bd7ed3",
    "std/guest.blood": "6c08b436f7a3917c931459611ea35ce26695ea49c2991ba6c95fd5cef36491aa",
}
WANT_CANDIDATE_FILES = {
    "compiler/dev_x64/elf.blood": "c753856eda2f157827165ddbd833b99c6da00d5b294a6128f0ba28e0ebc64992",
    "compiler/dev_x64/elf_tests.blood": "a593e541e8021a3fdb75b177c342e8ed9d7d31bade9228167e3bc6632bc85278",
    "compiler/dev_x64/image.blood": "7385ab6133fbd5f5d0aeb0c85c62532f0da669ca34b5b7a233168ff102cab35f",
    "compiler/drive/build/product/verify.blood": "3ef28087dff50adaf008a585ec1cb6000710595a2e832d846c4cc4c87c5b8b58",
    "compiler/drive_core/host.blood": "dad6429a52c2405b621df86383e51fd610d19a1b765e856403cfcaef290f8e76",
    "compiler/emit/dev/selection.blood": "22ac2350f158f52d1e1c199b3d5a51833cb8ce8520a891756b22820164b0a8c4",
    "compiler/emit/dev/x64.blood": "aa34870fc64ac784d75e7b5a76a532b83c47fe67d6d03db85e35613cf90873a5",
    "std/guest.blood": "6c08b436f7a3917c931459611ea35ce26695ea49c2991ba6c95fd5cef36491aa",
}

WANT_JOURNAL_PINS = {
    "components/journal/journal.blood": "7865062929e765de2005d31ceac49037d19765649ef0a4a2371222327b394096",
    "components/recovery/recovery.blood": WANT_RECOVERY,
    "components/recovery/recovery_tests.blood": WANT_RECOVERY_TESTS,
    "toolchain/boot_emit/main.blood": "66a66480d8d4253321181264582ae48616cf7cac231b6abc492632cfef611abf",
    "toolchain/boot_emit/package.blood": "c1a1b4ac90d29437afdc8306886c7ed1c9e2cf4ac32ad4430e9f6a45ce319ec1",
    "boot/tests/hardening/qemu_status.py": "89a082187721598602eebae3b87a85a68716d71d2858078bd364051644bdb5a5",
    "boot/tests/hardening/check_emitted_wx.py": "ce382c6a3ec546bdab01b8bb26444b463779d7b9ab3705ff8ba0586d02438ac0",
}
WANT_JOURNAL_PASS_STATUS = 90
WANT_JOURNAL_EXPECTED_QEMU_EXIT = 181
WANT_QEMU_VERSION_PREFIX = "QEMU emulator version 10.2.1"
WANT_QEMU_TIMEOUT = 8.0
WANT_FAILED_ATTEMPT_SHA256 = "d6dd1c5d6776a915e9b4aedcc0f4e674be8ee679d10c58efd9a9003efbad5c8c"
WX_SUCCESS_LINE = (
    "emitted_wx_static_ok: full no-W+X, effective permissions, page tables, "
    "GDT/TSS/IDT, handoff v2 ranges (real/fixture mode)"
)

TRAP_STUB_REQUIRES = bytes([0xBF, 0x05, 0x00, 0x00, 0x00, 0x0F, 0x0B, 0xF4, 0xEB, 0xFE])
BLAME_STUB = bytes([0xC3]) + bytes([0xCC]) * 15
EXPECTED_FIXTURES = {
    "valid": (F.VALID_QEMU_EXIT, F.PASS_STATUS),
    "invalid_short": (F.TRAP_QEMU_EXIT, F.REQUIRES_VIOLATION_TRAP_CODE),
    "invalid_long": (F.TRAP_QEMU_EXIT, F.REQUIRES_VIOLATION_TRAP_CODE),
}
TOKEN_RE = re.compile(r"^(exit|signal):(0|[1-9][0-9]{0,2})$|^timeout$")
FIXTURES_DIR = LANE / "fixtures"
PREFLIGHT_SCHEMA = "bloodos.journal-contract-acceptance.preflight.v2"
RESULT_SCHEMA = "bloodos.journal-contract-acceptance.result.v2"
WANT_FIXTURES_MANIFEST_SHA256 = "3810f7d6663ab5314f7db740b4e34a4d4b919024db3a62f6c9a89e41a1b11a66"
WANT_FIXTURES_IDENTITY_SHA256 = "fb366ed46abce95099d12b7e51f1a7fa2b93440dfdd3ae2f262d6166c246ffa9"
PAYLOAD_STATIC_OK = {
    "elf64_exec": True,
    "no_foreign_libc": True,
    "no_syscalls": True,
    "requires_violation_trap_stub": True,
    "blame_stub": True,
}


class AcceptanceRefusal(Exception):
    """Fail-closed refusal with a stable, path-safe reason."""


def refuse(msg: str) -> None:
    raise AcceptanceRefusal(msg)


def sha_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def is_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _check_no_symlink(base: Path, target: Path, label: str) -> None:
    try:
        rel = target.relative_to(base)
    except ValueError:
        refuse(f"{label} escapes allowed base")
    cur = base
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            refuse(f"{label} contains a symlink")


def safe_path(base: Path, raw: str | Path, label: str) -> Path:
    if not str(raw):
        refuse(f"missing {label}")
    p = Path(raw)
    if not p.is_absolute():
        if any(part in ("..", "") for part in p.parts):
            refuse(f"invalid {label}")
        p = base / p
    text = os.path.normpath(str(p))
    if text != str(p):
        refuse(f"non-canonical {label}")
    target = Path(text)
    try:
        target.relative_to(base)
    except ValueError:
        refuse(f"{label} escapes allowed base")
    _check_no_symlink(base, target, label)
    if os.path.realpath(text) != text:
        refuse(f"non-canonical {label}")
    return target


def resolve_root(arg: str) -> Path:
    raw = Path(arg) if arg else Path.cwd()
    if not raw.is_absolute():
        raw = Path.cwd() / raw
    text = os.path.normpath(str(raw))
    if text != str(raw) or not raw.is_dir() or raw.is_symlink():
        refuse("invalid --root")
    if os.path.realpath(text) != text:
        refuse("--root contains symlinks")
    root = Path(text)
    for marker in (
        "PROJECT.md",
        "components/recovery/recovery.blood",
        "boot/journal-guest-v1/pins.json",
        "toolchain/contract-provider-candidate/manifest.json",
    ):
        p = root / marker
        if p.is_symlink() or not p.is_file():
            refuse("checkout root is missing required published inputs")
    ws = os.environ.get("BLOODOS_WORKSPACE_ROOT")
    if ws:
        if not ws.startswith("/") or ".." in Path(ws).parts or not Path(ws).is_dir() or Path(ws).is_symlink():
            refuse("invalid BLOODOS_WORKSPACE_ROOT")
        if os.path.realpath(ws) != ws or Path(ws) != root:
            refuse("--root must match canonical BLOODOS_WORKSPACE_ROOT")
    return root


def require_regular_file(path: Path, label: str, *, executable: bool = False) -> None:
    if path.is_symlink() or not path.is_file():
        refuse(f"missing or symlinked {label}")
    if executable and not os.access(path, os.X_OK):
        refuse(f"not executable {label}")


def require_regular_dir(path: Path, label: str) -> None:
    if path.is_symlink() or not path.is_dir():
        refuse(f"missing or symlinked {label}")


def validate_measured_pair(mc: object, ms: object) -> None:
    if not is_sha256_hex(mc):
        refuse("candidate measured compiler hash missing or invalid")
    if not is_sha256_hex(ms):
        refuse("candidate measured std-store hash missing or invalid")
    if mc in REJECTED_WARM_HASHES or ms in REJECTED_WARM_HASHES:
        refuse("candidate accepted measured hash reuses old warm baseline pin")
    if mc == ms:
        refuse("candidate accepted compiler and std-store hashes are not distinct")


def validate_candidate_package(pkg: Path) -> dict:
    require_regular_dir(pkg, "candidate package directory")
    manifest_path = safe_path(pkg, "manifest.json", "candidate manifest")
    require_regular_file(manifest_path, "candidate manifest")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        refuse(f"candidate manifest is not valid JSON: {exc}")
    if not isinstance(manifest, dict):
        refuse("candidate manifest must be a JSON object")
    if manifest.get("schema") != WANT_PACKAGE_SCHEMA:
        refuse("candidate manifest schema mismatch")
    if manifest.get("package_version") != WANT_PACKAGE_VERSION:
        refuse("candidate manifest package_version mismatch")
    if manifest.get("build_status") != "uncompiled":
        refuse("candidate manifest build_status identity changed (must stay explicit uncompiled)")

    pins = manifest.get("pins")
    if not isinstance(pins, dict):
        refuse("candidate manifest missing pins")
    expected_pins = {
        "source_tarball_sha256": WANT_TARBALL,
        "tracked_baseline_patch_sha256": WANT_BASELINE_PATCH,
        "candidate_delta_sha256": WANT_DELTA,
        "provider_upstream_delta_sha256": WANT_PROVIDER_DELTA,
        "provider_combined_historical_sha256": WANT_PROVIDER_COMBINED,
        "reference_release_combined_patch_sha256": WANT_RELEASE_COMBINED,
        "recovery_blood_sha256": WANT_RECOVERY,
        "recovery_tests_sha256": WANT_RECOVERY_TESTS,
    }
    for key, want in expected_pins.items():
        if pins.get(key) != want:
            refuse(f"candidate manifest pin mismatch: {key}")
    if pins.get("changed_files") != WANT_CHANGED:
        refuse("candidate manifest changed_files mismatch")
    if pins.get("baseline_files") != WANT_BASELINE_FILES:
        refuse("candidate manifest baseline_files mismatch")
    if pins.get("candidate_files") != WANT_CANDIDATE_FILES:
        refuse("candidate manifest candidate_files mismatch")

    prov = manifest.get("production_provisioner")
    if not isinstance(prov, dict):
        refuse("candidate manifest missing production_provisioner identity")
    if prov.get("path") != "toolchain/scripts/provision_patched_toolchain.sh":
        refuse("candidate production provisioner path mismatch")
    if prov.get("sha256") != WANT_PROVISIONER or prov.get("unchanged") is not True:
        refuse("candidate production provisioner identity mismatch")
    prov_pins = prov.get("pins_preserved")
    if not isinstance(prov_pins, dict) or prov_pins != {
        "patch_sha256": WANT_BASELINE_PATCH,
        "compiler_sha256": WANT_WARM_COMPILER,
        "std_store_sha256": WANT_WARM_STD,
    }:
        refuse("candidate production provisioner preserved pins mismatch")

    delta_path = safe_path(pkg, "patches/candidate-delta.patch", "candidate delta")
    require_regular_file(delta_path, "candidate delta")
    if sha_file(delta_path) != WANT_DELTA:
        refuse("candidate delta patch hash mismatch")
    sums_path = safe_path(pkg, "patches/SHA256SUMS", "candidate checksum list")
    require_regular_file(sums_path, "candidate checksum list")
    package_files = manifest.get("package_files")
    if not isinstance(package_files, dict):
        refuse("candidate manifest missing package_files")
    if package_files.get("patches/candidate-delta.patch") != WANT_DELTA:
        refuse("candidate manifest delta package pin mismatch")
    if package_files.get("patches/SHA256SUMS") != WANT_SHA256SUMS:
        refuse("candidate manifest checksum-list package pin mismatch")
    if sha_file(sums_path) != WANT_SHA256SUMS:
        refuse("candidate checksum list file hash mismatch")
    expected_sum_line = f"{WANT_DELTA}  patches/candidate-delta.patch"
    if sums_path.read_text(encoding="utf-8").strip() != expected_sum_line:
        refuse("candidate checksum list content mismatch")

    acc = manifest.get("acceptance")
    if not isinstance(acc, dict):
        refuse("candidate manifest missing acceptance object")
    if acc.get("requires_new_measured_compiler_std") is not True:
        refuse("candidate acceptance does not require newly measured hashes")
    if acc.get("requires_gated_validation") is not True:
        refuse("candidate acceptance does not require gated validation")
    if acc.get("warm_compiler_sha256_rejected") != WANT_WARM_COMPILER or acc.get(
        "warm_std_store_sha256_rejected"
    ) != WANT_WARM_STD:
        refuse("candidate acceptance warm-pin rejection guard mismatch")
    status = acc.get("status")
    if status == "blocked_pending_cold_build_and_gated_validation":
        gated = acc.get("gated_validation")
        if not isinstance(gated, dict) or gated.get("status") != "not_run":
            refuse("blocked candidate has inconsistent gated validation state")
        if acc.get("measured_compiler_sha256") is not None or acc.get("measured_std_store_sha256") is not None:
            refuse("blocked candidate must not claim measured hashes")
        refuse(
            "candidate acceptance is blocked_pending_cold_build_and_gated_validation "
            "(measured hashes null; gated_validation=not_run; requires verified cold measurement and gated evidence)"
        )
    if status != "accepted_with_measured_hashes_and_gated_validation":
        refuse(f"unknown candidate acceptance status: {status!r}")

    mc = acc.get("measured_compiler_sha256")
    ms = acc.get("measured_std_store_sha256")
    validate_measured_pair(mc, ms)
    gated = acc.get("gated_validation")
    if not isinstance(gated, dict) or gated.get("status") != "passed":
        refuse("accepted candidate missing passed gated validation")
    ev_rel = gated.get("evidence_path")
    ev_sha = gated.get("evidence_sha256")
    if not isinstance(ev_rel, str) or not ev_rel.startswith("evidence/"):
        refuse("candidate gated validation evidence must stay under evidence/")
    if not is_sha256_hex(ev_sha):
        refuse("candidate gated validation evidence hash missing or invalid")
    ev_path = safe_path(pkg, ev_rel, "candidate gated receipt")
    require_regular_file(ev_path, "candidate gated receipt")
    if ev_path.stat().st_size <= 0:
        refuse("candidate gated validation evidence is empty")
    if sha_file(ev_path) != ev_sha:
        refuse("candidate gated validation evidence hash mismatch")
    try:
        receipt = json.loads(ev_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        refuse(f"candidate gated receipt is not valid JSON: {exc}")
    if not isinstance(receipt, dict):
        refuse("candidate gated receipt must be a JSON object")
    checks = [
        (receipt.get("schema") == WANT_GATED_SCHEMA, "schema"),
        (receipt.get("status") == "passed", "status=passed"),
        (receipt.get("heavy_job_gated") is True, "heavy_job_gated=true"),
        (receipt.get("package_version") == WANT_PACKAGE_VERSION, "package_version"),
        (receipt.get("candidate_delta_sha256") == WANT_DELTA, "candidate_delta_sha256 binding"),
        (receipt.get("source_tarball_sha256") == WANT_TARBALL, "source_tarball_sha256 binding"),
        (receipt.get("tracked_baseline_patch_sha256") == WANT_BASELINE_PATCH, "tracked_baseline_patch_sha256 binding"),
        (receipt.get("measured_compiler_sha256") == mc, "measured compiler hash match"),
        (receipt.get("measured_std_store_sha256") == ms, "measured std-store hash match"),
    ]
    for ok, label in checks:
        if not ok:
            refuse(f"candidate gated receipt failed: {label}")
    refs = receipt.get("evidence")
    if not isinstance(refs, list) or len(refs) == 0:
        refuse("candidate gated receipt evidence references must be non-empty")
    receipt_norm = Path(ev_rel).as_posix()
    seen: set[str] = set()
    for idx, entry in enumerate(refs):
        if not isinstance(entry, dict):
            refuse(f"candidate gated receipt evidence[{idx}] must be an object")
        rel = entry.get("path")
        digest = entry.get("sha256")
        if not isinstance(rel, str) or not rel.startswith("evidence/"):
            refuse(f"candidate gated receipt evidence[{idx}] path must stay under evidence/")
        if not is_sha256_hex(digest):
            refuse(f"candidate gated receipt evidence[{idx}] sha256 missing or invalid")
        norm = Path(rel).as_posix()
        if ".." in Path(rel).parts or norm == receipt_norm:
            refuse(f"candidate gated receipt evidence[{idx}] path is invalid or self-referential")
        if norm in seen:
            refuse(f"candidate gated receipt duplicate evidence reference: {norm}")
        ev_file = safe_path(pkg, rel, f"candidate gated evidence[{idx}]")
        require_regular_file(ev_file, f"candidate gated evidence[{idx}]")
        if ev_file.stat().st_size <= 0:
            refuse(f"candidate gated evidence[{idx}] is empty")
        if sha_file(ev_file) != digest:
            refuse(f"candidate gated evidence[{idx}] hash mismatch")
        seen.add(norm)

    return {
        "manifest": manifest,
        "measured_compiler_sha256": mc,
        "measured_std_store_sha256": ms,
        "gated_receipt": ev_rel,
        "gated_receipt_sha256": ev_sha,
    }


def validate_journal_package(root: Path, journal: Path, candidate_manifest: dict) -> dict:
    require_regular_dir(journal, "journal package directory")
    pins_path = safe_path(journal, "pins.json", "journal pins")
    require_regular_file(pins_path, "journal pins")
    try:
        pins = json.loads(pins_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        refuse(f"journal pins are not valid JSON: {exc}")
    if not isinstance(pins, dict) or pins.get("schema") != "bloodos.journal-overlay.pins.v1":
        refuse("journal pins schema mismatch")
    files = pins.get("files")
    if not isinstance(files, dict):
        refuse("journal pins missing files map")
    for rel, want in WANT_JOURNAL_PINS.items():
        entry = files.get(rel)
        if not isinstance(entry, dict) or entry.get("sha256") != want:
            refuse(f"journal pin mismatch: {rel}")
        src = safe_path(root, rel, f"journal input {rel}")
        require_regular_file(src, f"journal input {rel}")
        if sha_file(src) != want:
            refuse(f"journal pinned input hash mismatch: {rel}")
    c_pins = candidate_manifest.get("pins", {})
    if c_pins.get("recovery_blood_sha256") != files["components/recovery/recovery.blood"]["sha256"]:
        refuse("candidate/journal recovery.blood pin identity mismatch")
    if c_pins.get("recovery_tests_sha256") != files["components/recovery/recovery_tests.blood"]["sha256"]:
        refuse("candidate/journal recovery_tests pin identity mismatch")
    for rel in ("staging/guest/journal.blood", "staging/guest/recovery.blood"):
        staged = safe_path(journal, rel, f"journal staging {rel}")
        require_regular_file(staged, f"journal staging {rel}")
        source_name = "components/journal/journal.blood" if rel.endswith("journal.blood") else "components/recovery/recovery.blood"
        source = root / source_name
        if staged.read_bytes() != source.read_bytes():
            refuse(f"journal staged source differs from published source: {rel}")
    layout = pins.get("layout")
    if not isinstance(layout, dict):
        refuse("journal pins missing layout")
    if layout.get("pass_status") != WANT_JOURNAL_PASS_STATUS:
        refuse("journal pass_status identity mismatch")
    if layout.get("expected_qemu_exit") != WANT_JOURNAL_EXPECTED_QEMU_EXIT:
        refuse("journal expected QEMU exit identity mismatch")
    if layout.get("qemu_version_prefix") != WANT_QEMU_VERSION_PREFIX:
        refuse("journal QEMU version prefix identity mismatch")
    if layout.get("qemu_timeout_seconds") != WANT_QEMU_TIMEOUT:
        refuse("journal QEMU timeout identity mismatch")
    if "volatile" not in str(layout.get("storage_scope", "")).lower():
        refuse("journal volatile-RAM label identity mismatch")
    failed = safe_path(journal, "evidence/failed-attempt.txt", "journal failed-attempt record")
    require_regular_file(failed, "journal failed-attempt record")
    failed_text = failed.read_text(encoding="utf-8", errors="replace")
    if (
        failed.stat().st_size <= 0
        or "__blood_blame" not in failed_text
        or sha_file(failed) != WANT_FAILED_ATTEMPT_SHA256
    ):
        refuse("journal blocked failed-attempt record identity mismatch")
    return pins


def load_published_fixtures(root: Path, journal_pins: dict, candidate_manifest: dict) -> tuple[dict[str, bytes], dict, dict]:
    """Rebuild golden fixtures from published inputs and bind checked-in identity."""
    recovery = (root / "components/recovery/recovery.blood").read_bytes()
    recovery_tests = (root / "components/recovery/recovery_tests.blood").read_bytes()
    try:
        files, fixture_manifest = F.build_files(
            recovery, recovery_tests, journal_pins, candidate_manifest
        )
        identity = F.fixture_identity(files)
        F.check_files(FIXTURES_DIR, files)
    except (F.FixtureError, OSError) as exc:
        refuse(f"fixture identity check failed: {exc}")
    if identity["manifest_sha256"] != WANT_FIXTURES_MANIFEST_SHA256:
        refuse("checked-in fixture manifest identity mismatch")
    if identity["identity_sha256"] != WANT_FIXTURES_IDENTITY_SHA256:
        refuse("checked-in fixture set identity mismatch")
    return files, fixture_manifest, identity


def validate_toolchain_identity(root: Path, cache_arg: str, identity: dict) -> dict:
    if not cache_arg:
        refuse(
            "missing explicit --toolchain-cache; cold provisioning/fallback to a warm or built toolchain is forbidden"
        )
    toolchains = root / ".bloodos" / "toolchains"
    if toolchains.is_symlink() or not toolchains.is_dir() or os.path.realpath(str(toolchains)) != str(toolchains):
        refuse("invalid checkout .bloodos/toolchains root")
    cache = safe_path(toolchains, cache_arg, "candidate toolchain cache")
    require_regular_dir(cache, "candidate toolchain cache")
    if cache == toolchains:
        refuse("candidate toolchain cache must be a provisioned cache directory")
    blood = safe_path(cache, "blood", "candidate compiler")
    require_regular_file(blood, "candidate compiler", executable=True)
    std_dir = safe_path(cache, "std-store", "candidate std-store")
    require_regular_dir(std_dir, "candidate std-store")
    sysroot = safe_path(std_dir, "sysroot.k2", "candidate std-store sysroot")
    require_regular_file(sysroot, "candidate std-store sysroot")
    stamp = safe_path(cache, "stamp", "candidate cache stamp")
    require_regular_file(stamp, "candidate cache stamp")

    sha_blood = sha_file(blood)
    sha_std = sha_file(sysroot)
    if sha_blood == sha_std:
        refuse("candidate compiler and std-store hashes must be distinct")
    if sha_blood in REJECTED_WARM_HASHES or sha_std in REJECTED_WARM_HASHES:
        refuse("candidate toolchain cache is an old warm baseline toolchain; refusing fallback")
    if sha_blood != identity["measured_compiler_sha256"]:
        refuse("candidate compiler binary hash does not match accepted manifest measured hash")
    if sha_std != identity["measured_std_store_sha256"]:
        refuse("candidate std-store sysroot hash does not match accepted manifest measured hash")

    stamp_lines = [
        line.strip()
        for line in stamp.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip()
    ]
    if f"compiler_sha256={sha_blood}" not in stamp_lines:
        refuse("candidate cache stamp compiler identity missing or mismatched")
    std_lines = [line for line in stamp_lines if line.startswith("std_store_sysroot_sha256=")]
    if std_lines and std_lines != [f"std_store_sysroot_sha256={sha_std}"]:
        refuse("candidate cache stamp std-store identity mismatched")
    return {
        "cache": cache,
        "blood": blood,
        "std_store_dir": std_dir,
        "std_store_sysroot": sysroot,
        "compiler_sha256": sha_blood,
        "std_store_sha256": sha_std,
    }


def parse_qemu_token(token: str) -> dict:
    text = (token or "").strip()
    if text == "timeout":
        return {"kind": "timeout", "value": None, "token": text}
    m = TOKEN_RE.fullmatch(text)
    if not m or m.group(1) is None:
        refuse(f"malformed QEMU status token: {text!r}")
    kind = m.group(1)
    value = int(m.group(2))
    if kind == "exit":
        if value > 255:
            refuse(f"malformed QEMU exit status token: {text!r}")
    else:
        if value < 1 or value > 255:
            refuse(f"malformed QEMU signal status token: {text!r}")
    return {"kind": kind, "value": value, "token": text}


def evaluate_contract_status(name: str, token: str) -> dict:
    if name not in EXPECTED_FIXTURES:
        refuse(f"unknown contract fixture: {name}")
    want_exit, want_code = EXPECTED_FIXTURES[name]
    parsed = parse_qemu_token(token)
    if parsed["kind"] == "timeout":
        refuse(f"{name}: timeout before contract result (not a genuine trap or successful checksum)")
    if parsed["kind"] == "signal":
        refuse(
            f"{name}: terminated_by_signal signal:{parsed['value']} "
            f"(distinguished from genuine exit:{want_exit} contract result)"
        )
    if parsed["kind"] != "exit":
        refuse(f"{name}: malformed QEMU status token")
    value = parsed["value"]
    if value != want_exit:
        refuse(f"{name}: wrong_exit exit:{value}, expected exit:{want_exit}")
    if value % 2 != 1:
        refuse(f"{name}: exit:{value} is not an isa-debug-exit status ((code << 1) | 1)")
    decoded = (value - 1) // 2
    if decoded != want_code:
        refuse(f"{name}: debug exit code {decoded} != expected {want_code}")
    kind = "successful_valid_checksum" if name == "valid" else "genuine_requires_violation_trap"
    return {
        "fixture": name,
        "token": f"exit:{value}",
        "debug_code": decoded,
        "classification": kind,
    }


def validate_payload_preflight(data: bytes, name: str) -> None:
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        refuse(f"{name}: payload is not ELF64 little-endian")
    if int.from_bytes(data[16:18], "little") != 2:
        refuse(f"{name}: payload is not ET_EXEC")
    for bad in (b"libc.so", b"ld-linux", b"glibc"):
        if bad in data:
            refuse(f"{name}: foreign libc string in payload")
    if TRAP_STUB_REQUIRES not in data:
        refuse(f"{name}: missing genuine freestanding requires_violation trap stub bytes (mov edi,5; ud2; hlt; jmp $)")
    if BLAME_STUB not in data:
        refuse(f"{name}: missing returning __blood_blame stub bytes (ret + int3 padding)")


def validate_payload_disasm(payload_path: Path, name: str) -> None:
    try:
        dis = subprocess.check_output(
            ["objdump", "-d", str(payload_path)], text=True, timeout=30
        )
    except (OSError, subprocess.SubprocessError) as exc:
        refuse(f"{name}: cannot disassemble payload for syscall check: {exc}")
    syscalls = []
    for line in dis.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)(.*)$", line)
        if m and re.search(r"(?:^|\s)syscall$", m.group(3).strip()):
            syscalls.append(m.group(1))
    if syscalls:
        refuse(f"{name}: decoded syscall instructions in freestanding payload: {syscalls}")


def wx_static_success(text: str) -> bool:
    return any(line.strip() == WX_SUCCESS_LINE for line in text.splitlines())


def validate_acceptance_result(
    result: dict,
    *,
    fixture_manifest: dict,
    fixture_identity: dict,
    artifacts_dir: Path,
    logs_dir: Path,
) -> None:
    """Require fixture/artifact/log identity bindings, not just matching tokens."""
    if not isinstance(result, dict):
        refuse("result identity missing: must be an object")
    if result.get("schema") != RESULT_SCHEMA:
        refuse("result schema mismatch")
    if result.get("scope") != "gated-contract-toolchain-acceptance":
        refuse("result scope mismatch")
    if result.get("status") != "passed":
        refuse("result status is not passed")
    if result.get("candidate_acceptance") != "accepted_with_measured_hashes_and_gated_validation":
        refuse("result candidate acceptance identity missing or mismatched")
    validate_measured_pair(
        result.get("compiler_sha256"), result.get("std_store_sha256")
    )
    if result.get("fixture_identity") != fixture_identity:
        refuse("result fixture identity missing or mismatched")
    if result.get("fixture_identity_sha256") != fixture_identity.get("identity_sha256"):
        refuse("result fixture identity digest missing or mismatched")
    if result.get("fixture_manifest_sha256") != fixture_identity.get("manifest_sha256"):
        refuse("result fixture manifest identity missing or mismatched")
    fixtures = result.get("fixtures")
    if not isinstance(fixtures, dict) or set(fixtures) != set(EXPECTED_FIXTURES):
        refuse("result fixture entries incomplete; matching exit tokens alone cannot pass")
    for name in sorted(EXPECTED_FIXTURES):
        entry = fixtures.get(name)
        if not isinstance(entry, dict):
            refuse(f"{name}: result entry missing or not an object")
        meta = fixture_manifest.get("fixtures", {}).get(name)
        if not isinstance(meta, dict):
            refuse(f"{name}: fixture manifest entry missing")
        if entry.get("fixture_identity_sha256") != fixture_identity.get("identity_sha256"):
            refuse(f"{name}: fixture identity binding missing or mismatched")
        if entry.get("fixture_files") != meta.get("files"):
            refuse(f"{name}: fixture file hashes missing or mismatched")
        if entry.get("body_sha256") != meta.get("body_sha256"):
            refuse(f"{name}: fixture body hash missing or mismatched")
        for key in ("payload_sha256", "image_sha256", "qemu_log_sha256", "wx_log_sha256"):
            if not is_sha256_hex(entry.get(key)):
                refuse(f"{name}: {key} binding missing or invalid; matching exit token alone cannot pass")
        if entry.get("payload_static") != PAYLOAD_STATIC_OK:
            refuse(f"{name}: payload static-check binding missing or mismatched")
        token = entry.get("token")
        if not isinstance(token, str):
            refuse(f"{name}: missing raw QEMU status token")
        evaluated = evaluate_contract_status(name, token)
        if token != evaluated["token"]:
            refuse(f"{name}: raw QEMU status token is not canonical")
        if (
            entry.get("fixture") != name
            or entry.get("debug_code") != evaluated["debug_code"]
            or entry.get("classification") != evaluated["classification"]
        ):
            refuse(f"{name}: status classification binding mismatch")
        payload_path = artifacts_dir / f"{name}-payload.elf"
        image_path = artifacts_dir / f"{name}-image.elf"
        require_regular_file(payload_path, f"{name} payload artifact")
        require_regular_file(image_path, f"{name} image artifact")
        if sha_file(payload_path) != entry.get("payload_sha256"):
            refuse(f"{name}: payload artifact hash differs from result binding")
        if sha_file(image_path) != entry.get("image_sha256"):
            refuse(f"{name}: image artifact hash differs from result binding")
        validate_payload_preflight(payload_path.read_bytes(), name)
        validate_payload_disasm(payload_path, name)
        qemu_log = logs_dir / f"qemu-wrapper-{name}.log"
        require_regular_file(qemu_log, f"{name} QEMU wrapper log")
        if sha_file(qemu_log) != entry.get("qemu_log_sha256"):
            refuse(f"{name}: QEMU wrapper log hash differs from result binding")
        lines = [
            line.strip()
            for line in qemu_log.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip()
        ]
        if len(lines) != 2 or lines[0] != "rc=0" or lines[1] != token:
            refuse(f"{name}: QEMU wrapper log does not bind exactly rc=0 and raw status token")
        wx_log = logs_dir / f"wx-{name}.log"
        require_regular_file(wx_log, f"{name} W^X log")
        if sha_file(wx_log) != entry.get("wx_log_sha256"):
            refuse(f"{name}: W^X log hash differs from result binding")
        if not wx_static_success(wx_log.read_text(encoding="utf-8", errors="replace")):
            refuse(f"{name}: W^X log lacks static success marker")


def require_heavy_env(env: dict[str, str]) -> None:
    if env.get("BLOODOS_HEAVY_SERIAL") != "1":
        refuse("must run under heavy_job.py serialized gate (BLOODOS_HEAVY_SERIAL=1)")
    if env.get("BLOODOS_BUILD_JOBS") != "1":
        refuse("must run under heavy_job.py serialized gate (BLOODOS_BUILD_JOBS=1)")


def resolve_qemu(arg: str) -> str:
    qemu = arg or "qemu-system-x86_64"
    if "/" in qemu:
        candidate = Path(qemu)
        if not candidate.is_file() or candidate.is_symlink() or not os.access(candidate, os.X_OK):
            refuse("QEMU path missing or not executable")
        qemu = str(candidate)
    else:
        found = shutil.which(qemu)
        if not found:
            refuse("QEMU executable not found")
        qemu = found
    try:
        proc = subprocess.run(
            [qemu, "--version"], capture_output=True, text=True, timeout=5, check=False
        )
    except (OSError, subprocess.SubprocessError) as exc:
        refuse(f"cannot query QEMU version: {exc}")
    first = (proc.stdout or "").splitlines()[0] if proc.stdout else ""
    if proc.returncode != 0 or not first.startswith(WANT_QEMU_VERSION_PREFIX):
        refuse(f"QEMU not pinned to 10.2.1: {first[:80]!r}")
    return qemu


def prepare_scratch(root: Path, raw: str) -> tuple[Path, Path]:
    if not raw:
        raw = ".bloodos/tmp/journal-contract-acceptance"
    p = Path(raw)
    if p.is_absolute():
        text = os.path.normpath(str(p))
        if text != str(p):
            refuse("non-canonical --scratch")
        target = Path(text)
        try:
            rel = target.relative_to(root)
        except ValueError:
            refuse("--scratch must stay under checkout .bloodos/{tmp,work}")
        if len(rel.parts) < 3 or rel.parts[0] != ".bloodos" or rel.parts[1] not in ("tmp", "work"):
            refuse("--scratch must stay under checkout .bloodos/{tmp,work}")
        _check_no_symlink(root, target, "--scratch")
        if os.path.realpath(text) != text:
            refuse("non-canonical --scratch")
        base = target
    else:
        if any(part in ("..", "") for part in p.parts):
            refuse("invalid --scratch")
        target = root / p
        rel = target.relative_to(root)
        if len(rel.parts) < 3 or rel.parts[0] != ".bloodos" or rel.parts[1] not in ("tmp", "work"):
            refuse("--scratch must stay under checkout .bloodos/{tmp,work}")
        _check_no_symlink(root, target, "--scratch")
        if os.path.realpath(str(target)) != str(target):
            refuse("non-canonical --scratch")
        base = target
    if any(part == "private" for part in base.parts):
        refuse("--scratch must not use .bloodos/private")
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    if base.is_symlink() or not base.is_dir():
        refuse("invalid --scratch directory")
    work = Path(tempfile.mkdtemp(prefix="run-", dir=base))
    return base, work


def sanitize_text(text: str, root: Path, toolchain: dict) -> str:
    out = text
    for raw, token in (
        (str(toolchain["cache"]), "<toolchain-cache>"),
        (str(toolchain["std_store_dir"]), "<toolchain-std-store>"),
        (str(root / ".bloodos"), "<checkout-scratch>"),
        (str(root), "<checkout>"),
    ):
        if raw:
            out = out.replace(raw, token)
    return out


def run_command(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    log_path: Path,
    timeout: int = 300,
) -> str:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise AcceptanceRefusal(f"command timed out after {timeout}s: {Path(cmd[0]).name}") from exc
    except OSError as exc:
        raise AcceptanceRefusal(f"cannot execute command: {exc}") from exc
    output = (proc.stdout or "") + (proc.stderr or "")
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(f"rc={proc.returncode}\n{output}", encoding="utf-8")
    if proc.returncode != 0:
        tail = output[-1200:].strip()
        raise AcceptanceRefusal(
            f"command failed rc={proc.returncode}: {Path(cmd[0]).name}: {tail}"
        )
    return output


def run_acceptance(
    root: Path,
    candidate: Path,
    journal: Path,
    toolchain_cache: str,
    qemu_arg: str,
    llvm_bin: str,
    scratch_arg: str,
    preflight_only: bool,
) -> dict:
    # 1. Identity gates before any scratch/log/toolchain/build/QEMU action.
    identity = validate_candidate_package(candidate)
    manifest = identity["manifest"]
    journal_pins = validate_journal_package(root, journal, manifest)
    fixture_files, fixture_manifest, fixture_identity = load_published_fixtures(
        root, journal_pins, manifest
    )
    toolchain = validate_toolchain_identity(root, toolchain_cache, identity)
    result = {
        "schema": PREFLIGHT_SCHEMA,
        "scope": "static-identity-preflight-only-no-runtime-claim",
        "status": "preflight_passed",
        "candidate_acceptance": "accepted_with_measured_hashes_and_gated_validation",
        "compiler_sha256": toolchain["compiler_sha256"],
        "std_store_sha256": toolchain["std_store_sha256"],
        "journal_pins_verified": True,
        "fixture_identity": fixture_identity,
        "fixture_identity_sha256": fixture_identity["identity_sha256"],
        "fixture_manifest_sha256": fixture_identity["manifest_sha256"],
        "fixtures_verified": len(fixture_manifest["fixtures"]),
        "activation_performed": False,
        "harness_cold_provisioning_performed": False,
        "toolchain_from_cold_provisioning": False,
    }
    if preflight_only:
        return result

    # 2. Future heavy-gated build/emit/QEMU sequence (not run in this lightweight lane).
    require_heavy_env(dict(os.environ))
    qemu = resolve_qemu(qemu_arg)
    base, work = prepare_scratch(root, scratch_arg)
    try:
        logs = work / "logs"
        artifacts = work / "artifacts"
        emit = work / "emit"
        tmp = work / "tmp"
        xdg = work / "xdg-cache"
        for d in (logs, artifacts, emit, tmp, xdg, work / "db-emit"):
            d.mkdir(parents=True, mode=0o700)

        fixtures_dir = work / "fixtures"
        F.write_files(fixtures_dir, fixture_files)
        F.check_files(fixtures_dir, fixture_files)
        if F.fixture_identity(fixture_files) != fixture_identity:
            refuse("generated fixture identity drifted before build")

        shutil.copy2(root / "toolchain/boot_emit/package.blood", emit / "package.blood")
        shutil.copy2(root / "toolchain/boot_emit/main.blood", emit / "main.blood")

        env = dict(os.environ)
        env.update(
            {
                "PYTHONDONTWRITEBYTECODE": "1",
                "TMPDIR": str(tmp),
                "TMP": str(tmp),
                "TEMP": str(tmp),
                "XDG_CACHE_HOME": str(xdg),
                "BLOOD_STD_STORE": str(toolchain["std_store_dir"]),
                "BLOOD_JOBS": "1",
                "BLOOD_THREADS": "1",
            }
        )
        env.pop("BLOOD_CACHE_DIR", None)
        env.pop("BLOODOS_PATCHED_TOOLCHAIN", None)
        llvm = llvm_bin
        if not llvm:
            candidate_default = (
                root / ".bloodos/toolchains/bloodos-toolchain/temp-deps/root/usr/lib/llvm-21/bin"
            )
            if candidate_default.is_dir() and not candidate_default.is_symlink():
                llvm = str(candidate_default)
        if llvm:
            llvm_path = safe_path(root, llvm, "--llvm-bin")
            require_regular_dir(llvm_path, "--llvm-bin")
            env["PATH"] = f"{llvm_path}:{env.get('PATH', '')}"

        blood = str(toolchain["blood"])
        run_command(
            [blood, "--db", str(work / "db-emit"), "check", "."],
            cwd=emit,
            env=env,
            log_path=logs / "check-emit.log",
            timeout=120,
        )
        run_command(
            [
                blood,
                "--db",
                str(work / "db-emit"),
                "build",
                "--dev",
                "boot.emit.main",
                "-o",
                str(artifacts / "boot-emit"),
            ],
            cwd=emit,
            env=env,
            log_path=logs / "build-emit.log",
            timeout=300,
        )
        emitter = artifacts / "boot-emit"
        require_regular_file(emitter, "built boot emitter", executable=True)

        qemu_status_script = root / "boot/tests/hardening/qemu_status.py"
        wx_script = root / "boot/tests/hardening/check_emitted_wx.py"

        fixture_results = {}
        for name in ("valid", "invalid_short", "invalid_long"):
            fixture_meta = fixture_manifest.get("fixtures", {}).get(name)
            if not isinstance(fixture_meta, dict):
                refuse(f"fixture manifest missing {name}")
            src = work / f"fixture-{name}"
            src.mkdir(mode=0o700)
            for fname in ("package.blood", "main.blood", "recovery.blood"):
                shutil.copy2(fixtures_dir / name / fname, src / fname)
                if sha_file(src / fname) != fixture_meta["files"][fname]["sha256"]:
                    refuse(f"{name}: copied fixture source hash mismatch: {fname}")
            db = work / f"db-{name}"
            db.mkdir(mode=0o700)
            run_command(
                [blood, "--db", str(db), "check", "."],
                cwd=src,
                env=env,
                log_path=logs / f"check-{name}.log",
                timeout=120,
            )
            payload = artifacts / f"{name}-payload.elf"
            image = artifacts / f"{name}-image.elf"
            build_env = dict(env)
            build_env.update(
                {
                    "BLOOD_DEV_STRICT": "1",
                    "BLOOD_DEV_BACKEND": "x64",
                    "BLOOD_DEV_STANDALONE": "freestanding",
                }
            )
            run_command(
                [
                    blood,
                    "--db",
                    str(db),
                    "build",
                    "--dev",
                    f"fixture.{name}.main",
                    "-o",
                    str(payload),
                ],
                cwd=src,
                env=build_env,
                log_path=logs / f"build-{name}.log",
                timeout=300,
            )
            require_regular_file(payload, f"{name} payload")
            validate_payload_preflight(payload.read_bytes(), name)
            validate_payload_disasm(payload, name)
            run_command(
                [str(emitter), str(payload), str(image)],
                cwd=work,
                env=env,
                log_path=logs / f"emit-{name}.log",
                timeout=120,
            )
            require_regular_file(image, f"{name} image")
            wx_out = run_command(
                [sys.executable, "-B", str(wx_script), str(image)],
                cwd=root,
                env=env,
                log_path=logs / f"wx-{name}.log",
                timeout=120,
            )
            if not wx_static_success(wx_out):
                refuse(f"{name}: emitted W^X static check did not report success")
            err_log = logs / f"qemu-{name}.err"
            qemu_out = run_command(
                [
                    sys.executable,
                    "-B",
                    str(qemu_status_script),
                    str(WANT_QEMU_TIMEOUT),
                    str(err_log),
                    qemu,
                    "-m",
                    "64M",
                    "-kernel",
                    str(image),
                    "-display",
                    "none",
                    "-serial",
                    "none",
                    "-device",
                    "isa-debug-exit,iobase=0x501,iosize=0x04",
                    "-no-reboot",
                ],
                cwd=root,
                env=env,
                log_path=logs / f"qemu-wrapper-{name}.log",
                timeout=int(WANT_QEMU_TIMEOUT) + 10,
            )
            token = (qemu_out.strip().splitlines() or [""])[-1].strip()
            evaluated = evaluate_contract_status(name, token)
            fixture_results[name] = {
                **evaluated,
                "fixture_identity_sha256": fixture_identity["identity_sha256"],
                "fixture_files": fixture_meta["files"],
                "body_sha256": fixture_meta["body_sha256"],
                "payload_sha256": sha_file(payload),
                "image_sha256": sha_file(image),
                "qemu_log_sha256": sha_file(logs / f"qemu-wrapper-{name}.log"),
                "wx_log_sha256": sha_file(logs / f"wx-{name}.log"),
                "payload_static": dict(PAYLOAD_STATIC_OK),
            }

        result = {
            "schema": RESULT_SCHEMA,
            "scope": "gated-contract-toolchain-acceptance",
            "status": "passed",
            "candidate_acceptance": "accepted_with_measured_hashes_and_gated_validation",
            "compiler_sha256": toolchain["compiler_sha256"],
            "std_store_sha256": toolchain["std_store_sha256"],
            "journal_pins_verified": True,
            "fixture_identity": fixture_identity,
            "fixture_identity_sha256": fixture_identity["identity_sha256"],
            "fixture_manifest_sha256": fixture_identity["manifest_sha256"],
            "fixtures_verified": len(fixture_manifest["fixtures"]),
            "activation_performed": False,
            "harness_cold_provisioning_performed": False,
            "toolchain_from_cold_provisioning": False,
            "fixtures": fixture_results,
            "trap_contract": {
                "requires_violation_trap_code": F.REQUIRES_VIOLATION_TRAP_CODE,
                "invalid_short": "exit:11",
                "invalid_long": "exit:11",
                "valid": "exit:181",
            },
        }
        validate_acceptance_result(
            result,
            fixture_manifest=fixture_manifest,
            fixture_identity=fixture_identity,
            artifacts_dir=artifacts,
            logs_dir=logs,
        )
        return result
    except AcceptanceRefusal as exc:
        try:
            msg = sanitize_text(str(exc), root, toolchain)
        except Exception:
            msg = "command failed"
        raise AcceptanceRefusal(msg) from None
    finally:
        shutil.rmtree(work, ignore_errors=True)

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="")
    ap.add_argument("--candidate", default="")
    ap.add_argument("--journal", default="")
    ap.add_argument(
        "--toolchain-cache",
        default="",
        help="explicit existing candidate-provisioned toolchain cache under checkout .bloodos/toolchains",
    )
    ap.add_argument("--qemu", default="")
    ap.add_argument("--llvm-bin", default="")
    ap.add_argument("--scratch", default="")
    ap.add_argument("--preflight-only", action="store_true")
    args = ap.parse_args(argv)
    try:
        root = resolve_root(args.root)
        candidate_raw = args.candidate or "toolchain/contract-provider-candidate"
        journal_raw = args.journal or "boot/journal-guest-v1"
        candidate = safe_path(root, candidate_raw, "candidate package")
        journal = safe_path(root, journal_raw, "journal package")
        result = run_acceptance(
            root,
            candidate,
            journal,
            args.toolchain_cache,
            args.qemu,
            args.llvm_bin,
            args.scratch,
            args.preflight_only,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        if not args.preflight_only:
            print("acceptance: PASS scope=gated-contract-toolchain-acceptance")
        return 0
    except AcceptanceRefusal as exc:
        print(f"acceptance: REFUSED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
