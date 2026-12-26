#!/usr/bin/env python3
"""Portable path discovery and containment helpers for the vm-guest-v1 overlay.

No compiler, build, QEMU, Git write, network, or external scratch is used. The
overlay lives at `boot/vm-guest-v1/`; all mutable staging/check scratch stays
inside checkout-local `.bloodos/work/team-vm-evidence-fix/`.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

SCRATCH_REL = Path(".bloodos/work/team-vm-evidence-fix")
OVERLAY_REL = Path("boot/vm-guest-v1")

REPO_MARKERS = (
    "components/vm/vm.blood",
    "components/elf/elf.blood",
    "components/elf/placement.blood",
    "components/memory/memory.blood",
    "toolchain/boot_emit/package.blood",
    "toolchain/boot_emit/main.blood",
    "boot/expected-sha256sums.v3",
)

PUBLISHED = [
    ("components/vm/vm.blood", "vm.blood"),
    ("components/elf/elf.blood", "elf.blood"),
    ("components/elf/placement.blood", "placement.blood"),
    ("components/elf/fixtures/ubuntu_fixtures.blood", "ubuntu_fixtures.blood"),
    ("components/memory/memory.blood", "memory.blood"),
]
GUEST_FILES = [
    "package.blood",
    "main.blood",
    "vm_guest.blood",
    "vm_guest_tests.blood",
]
EMITTER_FILES = [
    ("toolchain/boot_emit/package.blood", "package.blood"),
    ("toolchain/boot_emit/main.blood", "main.blood"),
]

OVERLAY_PINNED_FILES = [
    "README.md",
    "run.sh",
    "source/guest/package.blood",
    "source/guest/main.blood",
    "source/guest/vm_guest.blood",
    "source/guest/vm_guest_tests.blood",
    "scripts/overlay_paths.py",
    "scripts/stage.py",
    "scripts/static_review.py",
    "scripts/reference_model_test.py",
    "scripts/model_tests.py",
    "scripts/independent_fixtures.py",
    "scripts/mutation_check.py",
    "scripts/negative_tests.py",
    "scripts/verify_overlay.py",
    "scripts/write_provenance.py",
    "scripts/check_evidence.py",
    "scripts/verify_heavy_evidence.py",
    "scripts/run_all.py",
    "scripts/gated_acceptance.sh",
]

V3_PINS = {
    "boot/out/v3/boot-image.elf": "bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988",
    "boot/out/v3/kernel-payload.elf": "67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6",
    "boot/expected-sha256sums.v3": "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790",
    "boot/out/v3/SHA256SUMS": "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790",
    "components/memory/memory.blood": "8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125",
    "boot/kernel/memory.blood": "8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125",
}

UPSTREAM_PINS = {
    "components/vm/vm.blood": "36c03a0e36fb016f71ff3d0d27560e74bb301d083639c9f86dd5f17211a77431",
    "components/elf/elf.blood": "74c323d66b00ea365d6f77656f3fb37d62aabc67002f581ab2237392eba700d7",
    "components/elf/placement.blood": "db896e31c9f2f9117d593c717946e12d33310c386b875db31cf84641b5b5afe7",
    "components/elf/fixtures/ubuntu_fixtures.blood": "6d497b61b1ccf58cd0bb4e5af6e4e16249003c941895e4a8aac278ecf3768516",
    "components/memory/memory.blood": "8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125",
    "toolchain/boot_emit/main.blood": "66a66480d8d4253321181264582ae48616cf7cac231b6abc492632cfef611abf",
    "toolchain/boot_emit/package.blood": "c1a1b4ac90d29437afdc8306886c7ed1c9e2cf4ac32ad4430e9f6a45ce319ec1",
}

GUEST_PINS = {
    "source/guest/package.blood": "f1b133ebed172d969fd8ce339215f1003f5a79738702bb02c42868132253b8f1",
    "source/guest/main.blood": "57fba90e261fb96e51bc6e0fdda356908e7ebd63dcee0cb1edf7ac38e32865fb",
    "source/guest/vm_guest.blood": "667404a7e44740a5a9c279f0a4feee240ae7008729676dcab0d1cd896454fba6",
    "source/guest/vm_guest_tests.blood": "92669c03313d3e5dba8ff1f71f3f9ccce8ca352a9f16cd88529e993145ee1702",
}

ROLLBACK_MARKERS = (
    "need(state3[0] == corrupted_word, 18u8)?",
    "need(alloc3.allocated_count() == 0u64 && alloc3.free_count() == FRAME_COUNT, 18u8)?",
    "need(pages3[0].paddr == 0u64 && pages3[1].paddr == 0u64, 18u8)?",
    "frame_state(state3, FRAME_BASE)",
    "for i in 1..FRAME_COUNT",
    "state_w[0] == corrupted_w0 && state_w[1] == corrupted_w1",
    "alloc_w.free_count() == WORD_FRAME_COUNT && alloc_w.allocated_count() == 0u64",
    "three_pages[0].paddr == 0u64 && three_pages[1].paddr == 0u64",
    "three_pages[2].paddr == 0u64 && three_pages[3].paddr == 0u64",
    "three_pages[1].vaddr == IMAGE_MAP_START + elf.PAGE_SIZE",
    "three_pages[3].vaddr == 0u64",
    "frame_state(state_w, FRAME_BASE + 31u64 * memory.PAGE_SIZE)",
    "frame_state(state_w, FRAME_BASE + 32u64 * memory.PAGE_SIZE)",
    "frame_state(state_w, FRAME_BASE + 33u64 * memory.PAGE_SIZE)",
)

INPUT_FILES = [
    "components/vm/vm.blood",
    "components/elf/elf.blood",
    "components/elf/placement.blood",
    "components/elf/fixtures/ubuntu_fixtures.blood",
    "components/memory/memory.blood",
    "toolchain/boot_emit/main.blood",
    "toolchain/boot_emit/package.blood",
    "boot/vm-guest-v1/source/guest/package.blood",
    "boot/vm-guest-v1/source/guest/main.blood",
    "boot/vm-guest-v1/source/guest/vm_guest.blood",
    "boot/vm-guest-v1/source/guest/vm_guest_tests.blood",
]


def expected_input_pins() -> dict[str, str]:
    pins: dict[str, str] = {}
    for rel in INPUT_FILES:
        if rel.startswith(OVERLAY_REL.as_posix() + "/"):
            pins[rel] = GUEST_PINS[rel[len(OVERLAY_REL.as_posix()) + 1:]]
        else:
            pins[rel] = UPSTREAM_PINS[rel]
    return pins


def expected_stage_manifest() -> dict[str, tuple[str, str]]:
    """Map staged relative path -> (pinned sha256, expected owner label)."""
    out: dict[str, tuple[str, str]] = {}
    for owner_rel, name in PUBLISHED:
        out[f"pkg/{name}"] = (UPSTREAM_PINS[owner_rel], owner_rel)
    for name in GUEST_FILES:
        owner_rel = f"{OVERLAY_REL.as_posix()}/source/guest/{name}"
        out[f"pkg/{name}"] = (GUEST_PINS[f"source/guest/{name}"], owner_rel)
    for owner_rel, name in EMITTER_FILES:
        out[f"emit/{name}"] = (UPSTREAM_PINS[owner_rel], owner_rel)
    return out


def validate_provenance(base: Path, repo: Path) -> dict:
    """Fail closed on source/pin/provenance drift for both evidence validators."""
    prov_path = base / "PROVENANCE.json"
    if prov_path.is_symlink() or not prov_path.is_file():
        raise RuntimeError("missing/symlink PROVENANCE.json")
    try:
        prov = json.loads(prov_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"invalid PROVENANCE.json: {exc}") from exc
    if not isinstance(prov, dict):
        raise RuntimeError("PROVENANCE.json is not an object")
    if prov.get("schema") != 1 or prov.get("namespace") != "vm-guest-v1":
        raise RuntimeError("PROVENANCE schema/namespace mismatch")
    if prov.get("overlay_root") != OVERLAY_REL.as_posix():
        raise RuntimeError("PROVENANCE overlay_root mismatch")
    if prov.get("status") != "planning-only-runtime-pending":
        raise RuntimeError("PROVENANCE must retain planning-only status")
    runtime = prov.get("runtime") or {}
    if (runtime.get("state") != "pending"
            or runtime.get("artifacts_published") is not False
            or runtime.get("artifact_namespace") is not None
            or runtime.get("independent_review") != "pending"):
        raise RuntimeError("PROVENANCE runtime/publication must remain pending")
    if prov.get("upstream_pins") != UPSTREAM_PINS:
        raise RuntimeError("PROVENANCE upstream pins mismatch")
    if prov.get("v3_pins") != V3_PINS:
        raise RuntimeError("PROVENANCE v3 pins mismatch")
    expected_guest = {
        name.split("/")[-1]: digest for name, digest in GUEST_PINS.items()
    }
    if prov.get("source_origin", {}).get("integrated_guest_sha256") != expected_guest:
        raise RuntimeError("PROVENANCE integrated guest hashes mismatch")
    ov_files = prov.get("overlay_files")
    if not isinstance(ov_files, dict) or set(ov_files) != set(OVERLAY_PINNED_FILES):
        raise RuntimeError("PROVENANCE overlay file set mismatch")
    for rel in OVERLAY_PINNED_FILES:
        p = base / rel
        if p.is_symlink() or not p.is_file():
            raise RuntimeError(f"missing/symlink overlay file {rel}")
        if ov_files.get(rel) != sha256_file(p):
            raise RuntimeError(f"PROVENANCE overlay hash mismatch: {rel}")
    for rel, want in {**UPSTREAM_PINS, **V3_PINS}.items():
        p = repo / rel
        if p.is_symlink() or not p.is_file():
            raise RuntimeError(f"missing/symlink pinned owner {rel}")
        if sha256_file(p) != want:
            raise RuntimeError(f"pinned source mismatch: {rel}")
    for rel, want in GUEST_PINS.items():
        p = base / rel
        if p.is_symlink() or not p.is_file():
            raise RuntimeError(f"missing/symlink guest source {rel}")
        if sha256_file(p) != want:
            raise RuntimeError(f"guest source pin mismatch: {rel}")
    return prov


def provenance_sha256(base: Path) -> str:
    return sha256_file(base / "PROVENANCE.json")


def overlay_state_sha256(base: Path) -> str:
    payload = {
        "overlay_files": {
            rel: sha256_file(base / rel) for rel in sorted(OVERLAY_PINNED_FILES)
        },
        "provenance_sha256": provenance_sha256(base),
        "upstream_pins": UPSTREAM_PINS,
        "v3_pins": V3_PINS,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canonical).hexdigest()


def base_from_script(script_file: str | Path) -> Path:
    return Path(script_file).resolve().parents[1]


def find_repo_root(start: Path) -> Path:
    cur = start.resolve()
    for cand in (cur, *cur.parents):
        if all((cand / marker).is_file() for marker in REPO_MARKERS):
            return cand
    raise SystemExit(f"vm-guest-v1: cannot locate checkout root from {start}")


def repo_from_script(script_file: str | Path) -> tuple[Path, Path, Path]:
    base = base_from_script(script_file)
    repo = find_repo_root(base)
    return base, repo, repo / SCRATCH_REL


def has_symlink_component(path: Path, stop: Path) -> bool:
    try:
        rel = path.relative_to(stop)
    except ValueError:
        return True
    cur = stop
    if cur.is_symlink():
        return True
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def ensure_scratch_root(repo: Path) -> Path:
    for parent in (repo / ".bloodos", repo / ".bloodos" / "work"):
        if parent.is_symlink():
            raise SystemExit(f"vm-guest-v1: refusing symlinked scratch ancestor {parent}")
    root = repo / SCRATCH_REL
    if root.is_symlink():
        raise SystemExit(f"vm-guest-v1: refusing symlinked scratch root {root}")
    if root.exists() and not root.is_dir():
        raise SystemExit(f"vm-guest-v1: scratch root is not a directory {root}")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if root.resolve() != root:
        raise SystemExit(f"vm-guest-v1: scratch root escaped containment {root}")
    return root


def resolve_contained_scratch_dir(repo: Path, raw: str) -> Path:
    """Resolve a caller-supplied scratch subdir and fail closed outside containment."""
    root = ensure_scratch_root(repo)
    if not raw or raw.startswith("/"):
        raise SystemExit(f"vm-guest-v1: refusing non-relative scratch path {raw!r}")
    rel = Path(raw)
    if any(part in ("", ".", "..") or part.startswith(".") or part == "private"
           for part in rel.parts):
        raise SystemExit(f"vm-guest-v1: refusing hidden/private/traversal path {raw!r}")
    cand = root / rel
    if has_symlink_component(cand, root):
        raise SystemExit(f"vm-guest-v1: refusing symlink in scratch path {raw!r}")
    resolved = cand.resolve()
    try:
        resolved.relative_to(root)
    except ValueError:
        raise SystemExit(f"vm-guest-v1: refusing path outside scratch root {raw!r}")
    if resolved == root:
        raise SystemExit("vm-guest-v1: refusing to use scratch root as output dir")
    return resolved


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()
