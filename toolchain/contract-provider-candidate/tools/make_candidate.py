#!/usr/bin/env python3
"""Owner generator for the portable opt-in contract-provider candidate package.

The package ships only the cleaned candidate delta patch (applies on the tracked
freestanding baseline patch). It does not copy the Blood source tarball, the
baseline patch, staged source files, or a combined patch. The generator derives
baseline and candidate tree hashes in validated checkout scratch from pinned
inputs, checks the frozen delta provenance, and writes/checks the package manifest
and patch checksum.

Acceptance is opt-in only: the manifest stays blocked until newly measured
compiler/std-store hashes and a gated-validation receipt are supplied. This tool
never modifies the active compiler patch or provisioner pins, never invokes a
compiler or QEMU, and never uses Git or external scratch.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]
ROOT = PKG.parents[1]

WANT_TARBALL = "18d244b5a0ae0c4ce81bee1432f41c2b8928bfb10f2713931ef7b0a049e77178"
WANT_BASELINE_PATCH = "c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0"
WANT_DELTA = "f5bae7d052d8a9b2049398f41ef547f08e8c2fa905fd3ee58aa8601beba0ea76"
WANT_PROVIDER_DELTA = "684578fec6c86834aa1bdaa7ae01c5100b0b26c0d1c2bd5f6af027a727c71e07"
WANT_PROVIDER_COMBINED = "970f1bfc4e30b197b16cbf6793317fb3682aa7ee3890e49df64e9e2cd6d3bf6c"
WANT_RELEASE_COMBINED = "8438c965021ad1910d094a18ec997423f508a80ffb2938bbfb9ac0e54690719f"
WANT_PROVISIONER = "899e469592d2f2765794480f9f37fe8f06829635b87a8375a21447ec0c61b3d1"
WANT_WARM_COMPILER = "5b1a8e55c8954fa9ff90a10a3bd6ab758d785235d8f31c34a4ea1b9e2cc98749"
WANT_WARM_STD = "d61d7221ffbdcd7d137019899f48aa71cc6eff8559faaeb5b0adb3a71d9216dc"
WANT_RECOVERY = "82e8b1563df991658c912a1641da99f57bc7522b5f1c2affb051ba91d3338fce"
WANT_RECOVERY_TESTS = "ce60ae90f42a40a809ff2e83e715afe53d254fb0cff4f7e7acdc9f08c0006a6e"

AFFECTED = [
    "compiler/dev_x64/elf.blood",
    "compiler/dev_x64/elf_tests.blood",
    "compiler/dev_x64/image.blood",
    "compiler/drive/build/product/verify.blood",
    "compiler/drive_core/host.blood",
    "compiler/emit/dev/selection.blood",
    "compiler/emit/dev/x64.blood",
    "std/guest.blood",
]
RAW_EXPECTED = [rel for rel in AFFECTED if rel != "std/guest.blood"]
BASELINE_FILES = {
    "compiler/dev_x64/elf.blood": "717e1f663025dea8c7289526aa3776c0d5e5beef4e9d6bbe5bf994b28b3d9fa6",
    "compiler/dev_x64/elf_tests.blood": "05398c412584e4ca8c0ef26233c7ca791cbd7bed00c170ccf66a73bddf4a8e54",
    "compiler/dev_x64/image.blood": "7385ab6133fbd5f5d0aeb0c85c62532f0da669ca34b5b7a233168ff102cab35f",
    "compiler/drive/build/product/verify.blood": "3ef28087dff50adaf008a585ec1cb6000710595a2e832d846c4cc4c87c5b8b58",
    "compiler/drive_core/host.blood": "dad6429a52c2405b621df86383e51fd610d19a1b765e856403cfcaef290f8e76",
    "compiler/emit/dev/selection.blood": "22ac2350f158f52d1e1c199b3d5a51833cb8ce8520a891756b22820164b0a8c4",
    "compiler/emit/dev/x64.blood": "a714640ffc243e4595ea33db0d32b83aa0f8c193dc9ac53c425bb6b035bd7ed3",
    "std/guest.blood": "6c08b436f7a3917c931459611ea35ce26695ea49c2991ba6c95fd5cef36491aa",
}
CANDIDATE_FILES = {
    "compiler/dev_x64/elf.blood": "c753856eda2f157827165ddbd833b99c6da00d5b294a6128f0ba28e0ebc64992",
    "compiler/dev_x64/elf_tests.blood": "a593e541e8021a3fdb75b177c342e8ed9d7d31bade9228167e3bc6632bc85278",
    "compiler/dev_x64/image.blood": "7385ab6133fbd5f5d0aeb0c85c62532f0da669ca34b5b7a233168ff102cab35f",
    "compiler/drive/build/product/verify.blood": "3ef28087dff50adaf008a585ec1cb6000710595a2e832d846c4cc4c87c5b8b58",
    "compiler/drive_core/host.blood": "dad6429a52c2405b621df86383e51fd610d19a1b765e856403cfcaef290f8e76",
    "compiler/emit/dev/selection.blood": "22ac2350f158f52d1e1c199b3d5a51833cb8ce8520a891756b22820164b0a8c4",
    "compiler/emit/dev/x64.blood": "aa34870fc64ac784d75e7b5a76a532b83c47fe67d6d03db85e35613cf90873a5",
    "std/guest.blood": "6c08b436f7a3917c931459611ea35ce26695ea49c2991ba6c95fd5cef36491aa",
}
CHANGED = [
    "compiler/dev_x64/elf.blood",
    "compiler/dev_x64/elf_tests.blood",
    "compiler/emit/dev/x64.blood",
]
PACKAGE_VERSION = "1.0.0"
SCHEMA = "bloodos.contract-provider-candidate.manifest.v1"
GATED_SCHEMA = "bloodos.contract-provider-candidate.gated-validation.v2"
DELTA_REL = "patches/candidate-delta.patch"
REJECTED_WARM_HASHES = frozenset((WANT_WARM_COMPILER, WANT_WARM_STD))


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_file(path: Path) -> str:
    return sha_bytes(path.read_bytes())


def fail(msg: str) -> None:
    raise SystemExit(f"make_candidate: FAIL: {msg}")


def validate_scratch(root: Path, arg: str | None) -> Path:
    raw = arg or os.environ.get("BLOODOS_CONTRACT_SCRATCH") or ".bloodos/tmp/contract-provider-candidate"
    p = Path(raw)
    if p.is_absolute():
        try:
            rel = p.relative_to(root)
        except ValueError:
            fail("scratch override must stay under checkout .bloodos/{tmp,work}")
        parts = rel.parts
    else:
        parts = p.parts
    if not parts or ".." in parts or parts[0] != ".bloodos" or len(parts) < 2 or parts[1] not in ("tmp", "work"):
        fail("scratch override must stay under checkout .bloodos/{tmp,work} (never external, private, or traversal)")
    cur = root
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            fail("scratch override path contains a symlink")
    resolved_root = root.resolve()
    resolved = (root / Path(*parts)).resolve()
    try:
        resolved.relative_to(resolved_root)
    except ValueError:
        fail("scratch override escapes checkout")
    allowed = (root / ".bloodos" / parts[1]).resolve()
    try:
        resolved.relative_to(allowed)
    except ValueError:
        fail("scratch override must stay under checkout .bloodos/{tmp,work}")
    return root / Path(*parts)


def temp_dir(scratch: Path, prefix: str) -> Path:
    scratch.mkdir(parents=True, exist_ok=True, mode=0o700)
    if scratch.is_symlink() or not scratch.is_dir():
        fail("scratch root is not a real directory")
    return Path(tempfile.mkdtemp(prefix=prefix, dir=scratch))


def safe_package_path(pkg: Path, rel: str) -> Path:
    p = Path(rel)
    if p.is_absolute() or not p.parts or any(part in ("", ".", "..") for part in p.parts):
        fail(f"refused unsafe package path: {rel!r}")
    cur = pkg
    for part in p.parts:
        cur = cur / part
        if cur.is_symlink():
            fail(f"refused symlink package path: {rel!r}")
    try:
        cur.resolve().relative_to(pkg.resolve())
    except ValueError:
        fail(f"refused package path escape: {rel!r}")
    return cur


def patch_paths(data: bytes) -> list[str]:
    names: set[str] = set()
    for line in data.decode("utf-8").splitlines():
        if line.startswith("--- /dev/null"):
            continue
        if line.startswith("--- a/") or line.startswith("+++ b/"):
            names.add(line[6:].split(None, 1)[0])
    return sorted(names)


def check_portable_delta(data: bytes) -> None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        fail("candidate delta is not UTF-8")
    for line in text.splitlines():
        if line.startswith("diff "):
            fail("candidate delta is not a portable unified diff (diff header)")
        if line.startswith("--- ") or line.startswith("+++ "):
            if "\t" in line:
                fail("candidate delta is not timestamp-free")
            if not (line.startswith("--- a/") or line.startswith("+++ b/") or line == "--- /dev/null"):
                fail(f"candidate delta has non-portable header: {line!r}")
    if "--- /dev/null" in text:
        fail("candidate delta must modify existing files only")
    if patch_paths(data) != CHANGED:
        fail("candidate delta target file set differs from the pinned three files")


def apply_patch(tree: Path, data: bytes, label: str, scratch: Path) -> None:
    env = {
        **os.environ,
        "PYTHONDONTWRITEBYTECODE": "1",
        "TMPDIR": str(scratch),
        "TMP": str(scratch),
        "TEMP": str(scratch),
    }
    r = subprocess.run(
        ["patch", "-p1", "--batch", "--forward", "--fuzz=0"],
        cwd=tree,
        input=data,
        capture_output=True,
        env=env,
    )
    if r.returncode != 0:
        fail(f"{label} failed to apply: {(r.stdout + r.stderr).decode(errors='replace').strip()}")


def extract_raw(tarball: Path, dst: Path) -> dict[str, bytes]:
    raw: dict[str, bytes] = {}
    with tarfile.open(tarball, "r:gz") as tf:
        for rel in RAW_EXPECTED:
            try:
                m = tf.getmember("blood-dev/" + rel)
            except KeyError:
                fail(f"pinned tarball missing expected source: {rel}")
            data = tf.extractfile(m).read()
            raw[rel] = data
            out = dst / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(data)
    if sorted(raw) != sorted(RAW_EXPECTED):
        fail("pinned tarball source set mismatch")
    return raw


def read_tree(tree: Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for rel in sorted(AFFECTED):
        p = tree / rel
        if not p.is_file():
            fail(f"missing expected tree file: {rel}")
        out[rel] = p.read_bytes()
    return out


def tree_hashes(files: dict[str, bytes]) -> dict[str, str]:
    return {rel: sha_bytes(data) for rel, data in sorted(files.items())}


def validate_provisioner(path: Path) -> dict:
    if not path.is_file():
        fail(f"missing production provisioner: {path.name}")
    if sha_file(path) != WANT_PROVISIONER:
        fail("production provisioner hash mismatch (must stay unchanged)")
    text = path.read_text()
    for label, needle in [
        ("patch", f'PINNED_PATCH_SHA="{WANT_BASELINE_PATCH}"'),
        ("compiler", f'PINNED_COMPILER_SHA="{WANT_WARM_COMPILER}"'),
        ("std-store", f'PINNED_STD_STORE_SHA="{WANT_WARM_STD}"'),
    ]:
        if needle not in text:
            fail(f"production provisioner {label} pin changed")
    return {
        "path": "toolchain/scripts/provision_patched_toolchain.sh",
        "sha256": sha_file(path),
        "unchanged": True,
        "pins_preserved": {
            "patch_sha256": WANT_BASELINE_PATCH,
            "compiler_sha256": WANT_WARM_COMPILER,
            "std_store_sha256": WANT_WARM_STD,
        },
    }


def canonical_delta(base: dict[str, bytes], cand: dict[str, bytes]) -> bytes:
    parts: list[bytes] = []
    for rel in sorted(AFFECTED):
        if base[rel] == cand[rel]:
            continue
        old_lines = base[rel].decode("utf-8").splitlines(keepends=True)
        new_lines = cand[rel].decode("utf-8").splitlines(keepends=True)
        text = "".join(difflib.unified_diff(old_lines, new_lines, f"a/{rel}", f"b/{rel}", n=3))
        parts.append(text.encode("utf-8"))
    return b"".join(parts)


def is_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def validate_receipt_evidence(receipt_rel: str, refs: object) -> None:
    if not isinstance(refs, list) or len(refs) == 0:
        fail("gated validation evidence failed: non-empty evidence references")
    receipt_norm = Path(receipt_rel).as_posix()
    seen: set[str] = set()
    for idx, entry in enumerate(refs):
        if not isinstance(entry, dict):
            fail(f"gated validation evidence[{idx}] must be an object with path and sha256")
        rel = entry.get("path")
        sha = entry.get("sha256")
        if not isinstance(rel, str) or rel == "":
            fail(f"gated validation evidence[{idx}] missing path")
        if not is_sha256_hex(sha):
            fail(f"gated validation evidence[{idx}] missing valid sha256")
        parts = Path(rel).parts
        if len(parts) < 2 or parts[0] != "evidence":
            fail(f"gated validation evidence[{idx}] must stay under evidence/")
        norm = Path(*parts).as_posix()
        if norm == receipt_norm:
            fail("gated validation evidence must not reference its own receipt")
        if norm in seen:
            fail(f"duplicate gated validation evidence reference: {norm}")
        p = safe_package_path(PKG, rel)
        if not p.is_file():
            fail(f"gated validation evidence file missing: {norm}")
        if p.stat().st_size <= 0:
            fail(f"gated validation evidence file is empty: {norm}")
        if sha_file(p) != sha:
            fail(f"gated validation evidence hash mismatch: {norm}")
        seen.add(norm)


def validate_acceptance_args(args: argparse.Namespace) -> dict | None:
    supplied = bool(args.accept or args.measured_compiler or args.measured_std or args.gated_evidence)
    if not supplied:
        return None
    if not (args.accept and args.measured_compiler and args.measured_std and args.gated_evidence):
        fail("acceptance requires --accept, --measured-compiler, --measured-std, and --gated-evidence")
    for label, val in [
        ("compiler", args.measured_compiler),
        ("std-store", args.measured_std),
    ]:
        if len(val) != 64 or any(c not in "0123456789abcdef" for c in val):
            fail(f"measured {label} hash must be lowercase 64-hex")
    if args.measured_compiler in REJECTED_WARM_HASHES:
        fail("measured compiler hash must be newly measured, not an old warm pin")
    if args.measured_std in REJECTED_WARM_HASHES:
        fail("measured std-store hash must be newly measured, not an old warm pin")
    if args.measured_compiler == args.measured_std:
        fail("measured compiler and std-store hashes must be distinct")
    ev_rel = args.gated_evidence
    parts = Path(ev_rel).parts
    if len(parts) < 2 or parts[0] != "evidence":
        fail("gated validation evidence must be a relative path under evidence/")
    ev_path = safe_package_path(PKG, ev_rel)
    if not ev_path.is_file():
        fail("gated validation evidence file missing")
    if ev_path.stat().st_size <= 0:
        fail("gated validation evidence file is empty")
    ev_sha = sha_file(ev_path)
    try:
        ev = json.loads(ev_path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        fail(f"gated validation evidence is not valid JSON: {exc}")
    if not isinstance(ev, dict):
        fail("gated validation evidence must be a JSON object")
    checks = [
        (ev.get("schema") == GATED_SCHEMA, "schema"),
        (ev.get("status") == "passed", "status=passed"),
        (ev.get("heavy_job_gated") is True, "heavy_job_gated=true"),
        (ev.get("package_version") == PACKAGE_VERSION, "package_version"),
        (ev.get("candidate_delta_sha256") == WANT_DELTA, "candidate_delta_sha256 binding"),
        (ev.get("source_tarball_sha256") == WANT_TARBALL, "source_tarball_sha256 binding"),
        (ev.get("tracked_baseline_patch_sha256") == WANT_BASELINE_PATCH, "tracked_baseline_patch_sha256 binding"),
        (ev.get("measured_compiler_sha256") == args.measured_compiler, "measured compiler hash match"),
        (ev.get("measured_std_store_sha256") == args.measured_std, "measured std-store hash match"),
    ]
    for ok, label in checks:
        if not ok:
            fail(f"gated validation evidence failed: {label}")
    validate_receipt_evidence(ev_rel, ev.get("evidence"))
    return {
        "evidence_path": ev_rel,
        "evidence_sha256": ev_sha,
        "measured_compiler": args.measured_compiler,
        "measured_std": args.measured_std,
    }


def build_manifest(acceptance_in: dict | None, provisioner_info: dict, sums_sha: str) -> dict:
    if acceptance_in is None:
        acceptance = {
            "status": "blocked_pending_cold_build_and_gated_validation",
            "active_toolchain_modified": False,
            "owner_activation_performed": False,
            "requires_new_measured_compiler_std": True,
            "requires_gated_validation": True,
            "measured_compiler_sha256": None,
            "measured_std_store_sha256": None,
            "warm_compiler_sha256_rejected": WANT_WARM_COMPILER,
            "warm_std_store_sha256_rejected": WANT_WARM_STD,
            "gated_validation": {
                "status": "not_run",
                "evidence_path": None,
                "evidence_sha256": None,
            },
            "blocker": "cold reprovision and gated validation have not run under the serial heavy gate; newly measured compiler/std-store hashes and gated validation evidence are required before activation",
        }
    else:
        acceptance = {
            "status": "accepted_with_measured_hashes_and_gated_validation",
            "active_toolchain_modified": False,
            "owner_activation_performed": False,
            "requires_new_measured_compiler_std": True,
            "requires_gated_validation": True,
            "measured_compiler_sha256": acceptance_in["measured_compiler"],
            "measured_std_store_sha256": acceptance_in["measured_std"],
            "warm_compiler_sha256_rejected": WANT_WARM_COMPILER,
            "warm_std_store_sha256_rejected": WANT_WARM_STD,
            "gated_validation": {
                "status": "passed",
                "evidence_path": acceptance_in["evidence_path"],
                "evidence_sha256": acceptance_in["evidence_sha256"],
            },
            "note": "opt-in candidate validation only; active compiler/provisioner pins remain unchanged until an authorized owner performs activation",
        }
    return {
        "schema": SCHEMA,
        "package_version": PACKAGE_VERSION,
        "generated_by": "tools/make_candidate.py",
        "scope": "portable opt-in static candidate delta; no build, boot, or activation claim",
        "build_status": "uncompiled",
        "pins": {
            "source_tarball_sha256": WANT_TARBALL,
            "tracked_baseline_patch_sha256": WANT_BASELINE_PATCH,
            "candidate_delta_sha256": WANT_DELTA,
            "provider_upstream_delta_sha256": WANT_PROVIDER_DELTA,
            "provider_combined_historical_sha256": WANT_PROVIDER_COMBINED,
            "reference_release_combined_patch_sha256": WANT_RELEASE_COMBINED,
            "recovery_blood_sha256": WANT_RECOVERY,
            "recovery_tests_sha256": WANT_RECOVERY_TESTS,
            "baseline_files": BASELINE_FILES,
            "candidate_files": CANDIDATE_FILES,
            "changed_files": CHANGED,
        },
        "production_provisioner": provisioner_info,
        "acceptance": acceptance,
        "package_files": {
            DELTA_REL: WANT_DELTA,
            "patches/SHA256SUMS": sums_sha,
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="verify generated files match package")
    ap.add_argument("--write", action="store_true", help="write generated package files")
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--tarball", default="")
    ap.add_argument("--tracked-patch", default="")
    ap.add_argument("--provisioner", default="")
    ap.add_argument("--recovery", default="")
    ap.add_argument("--recovery-tests", default="")
    ap.add_argument("--provider-delta", default="", help="optional pinned provider delta for provenance re-derivation")
    ap.add_argument("--scratch", default="")
    ap.add_argument("--measured-compiler", default="")
    ap.add_argument("--measured-std", default="")
    ap.add_argument("--gated-evidence", default="")
    ap.add_argument("--accept", action="store_true")
    args = ap.parse_args()
    if args.check == args.write:
        fail("choose exactly one of --check or --write")

    root = Path(args.root).resolve()
    tarball = Path(args.tarball).resolve() if args.tarball else root / ".bloodos/toolchains/bloodos-toolchain/source/blood-main-full.tar.gz"
    tracked_patch = Path(args.tracked_patch).resolve() if args.tracked_patch else root / "toolchain/patches/blood-freestanding.patch"
    provisioner = Path(args.provisioner).resolve() if args.provisioner else root / "toolchain/scripts/provision_patched_toolchain.sh"
    recovery = Path(args.recovery).resolve() if args.recovery else root / "components/recovery/recovery.blood"
    recovery_tests = Path(args.recovery_tests).resolve() if args.recovery_tests else root / "components/recovery/recovery_tests.blood"
    provider_delta = Path(args.provider_delta).resolve() if args.provider_delta else None

    scratch = validate_scratch(root, args.scratch or None)
    acceptance_in = validate_acceptance_args(args)

    if not tarball.is_file() or sha_file(tarball) != WANT_TARBALL:
        fail("pinned source tarball hash mismatch")
    if not tracked_patch.is_file() or sha_file(tracked_patch) != WANT_BASELINE_PATCH:
        fail("tracked baseline patch hash mismatch")
    if not recovery.is_file() or sha_file(recovery) != WANT_RECOVERY:
        fail("tracked recovery.blood hash mismatch")
    if not recovery_tests.is_file() or sha_file(recovery_tests) != WANT_RECOVERY_TESTS:
        fail("tracked recovery_tests.blood hash mismatch")
    provisioner_info = validate_provisioner(provisioner)

    delta_path = safe_package_path(PKG, DELTA_REL)
    if not delta_path.is_file():
        fail("missing packaged candidate delta patch")
    delta = delta_path.read_bytes()
    if sha_bytes(delta) != WANT_DELTA:
        fail("packaged candidate delta patch hash mismatch")
    check_portable_delta(delta)

    if provider_delta is not None:
        if not provider_delta.is_file() or sha_file(provider_delta) != WANT_PROVIDER_DELTA:
            fail("provider delta patch pin mismatch")

    tmp = temp_dir(scratch, "gen-")
    try:
        raw_dir = tmp / "raw"
        base_dir = tmp / "base"
        cand_dir = tmp / "cand"
        for d in (raw_dir, base_dir, cand_dir):
            d.mkdir()
        raw = extract_raw(tarball, raw_dir)
        for rel, data in raw.items():
            p = base_dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        apply_patch(base_dir, tracked_patch.read_bytes(), "baseline patch", scratch)
        base_files = read_tree(base_dir)
        if tree_hashes(base_files) != BASELINE_FILES:
            fail("baseline tree hashes differ from pinned baseline pins")
        shutil.rmtree(cand_dir)
        shutil.copytree(base_dir, cand_dir)
        apply_patch(cand_dir, delta, "candidate delta patch", scratch)
        cand_files = read_tree(cand_dir)
        if tree_hashes(cand_files) != CANDIDATE_FILES:
            fail("candidate tree hashes differ from pinned candidate pins")
        changed = sorted(rel for rel in AFFECTED if base_files[rel] != cand_files[rel])
        if changed != CHANGED:
            fail(f"unexpected candidate changed-file set: {changed}")

        if provider_delta is not None:
            prov_dir = tmp / "prov"
            shutil.copytree(base_dir, prov_dir)
            apply_patch(prov_dir, provider_delta.read_bytes(), "provider delta patch", scratch)
            prov_files = read_tree(prov_dir)
            if prov_files != cand_files:
                fail("provider delta output differs from packaged candidate delta")
            if canonical_delta(base_files, prov_files) != delta:
                fail("packaged candidate delta is not the canonical cleaned provider delta")
            provenance = "provider_delta_reconciled=true"
        else:
            provenance = "provider_delta=not-supplied"

        sums_bytes = f"{WANT_DELTA}  {DELTA_REL}\n".encode("utf-8")
        manifest = build_manifest(acceptance_in, provisioner_info, sha_bytes(sums_bytes))
        manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
        generated = {
            "patches/SHA256SUMS": sums_bytes,
            "manifest.json": manifest_bytes,
        }
        expected_patch_files = {DELTA_REL, "patches/SHA256SUMS"}
        patches_dir = safe_package_path(PKG, "patches")
        if not patches_dir.is_dir():
            fail("missing package patches directory")
        actual_patch_files = {
            str(p.relative_to(PKG))
            for p in patches_dir.iterdir()
            if p.is_file() or p.is_symlink()
        }
        if args.check:
            if actual_patch_files != expected_patch_files:
                fail(f"unexpected package patches file set: {sorted(actual_patch_files)}")
        else:
            if DELTA_REL not in actual_patch_files or not actual_patch_files.issubset(expected_patch_files):
                fail(f"unexpected package patches file set: {sorted(actual_patch_files)}")

        if args.check:
            for rel, data in sorted(generated.items()):
                path = safe_package_path(PKG, rel)
                if not path.is_file() or path.read_bytes() != data:
                    fail(f"generated package drift: {rel}")
            print(
                "make_candidate: CHECK PASS "
                f"version={PACKAGE_VERSION} delta={WANT_DELTA[:12]} "
                f"baseline_files={len(BASELINE_FILES)} candidate_files={len(CANDIDATE_FILES)} "
                f"changed={len(CHANGED)} acceptance={manifest['acceptance']['status']} "
                f"uncompiled=true {provenance}"
            )
        else:
            changed_paths: list[str] = []
            for rel, data in sorted(generated.items()):
                path = safe_package_path(PKG, rel)
                old = path.read_bytes() if path.is_file() else None
                if old == data:
                    continue
                changed_paths.append(rel)
                path.write_bytes(data)
            print(
                "make_candidate: WROTE "
                f"version={PACKAGE_VERSION} files={len(generated)} delta={WANT_DELTA[:12]} "
                f"changed={len(changed_paths)} acceptance={manifest['acceptance']['status']} "
                f"uncompiled=true {provenance}"
            )
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
