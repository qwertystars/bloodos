#!/usr/bin/env python3
"""Shared public-safe helpers for the standalone opt-in boot/vfs-guest-v1 overlay.

No builds, QEMU, network, Git writes, or writes outside checkout `.bloodos` task
scratch. The overlay reads only tracked published checkout inputs plus its own
tracked files and never a private sibling lane.
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

OVERLAY_REL = "boot/vfs-guest-v1"
SCRATCH_REL = ".bloodos/work/vfs-guest-v1"

# Preserved v3 candidate pins (artifact pins, sources, emitter, helpers).
PRESERVED_V3 = {
    "boot/expected-sha256sums.v3":
        "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790",
    "boot/out/v3/SHA256SUMS":
        "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790",
    "boot/out/v3/boot-image.elf":
        "bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988",
    "boot/out/v3/kernel-payload.elf":
        "67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6",
    "boot/test.sh":
        "70dcd9f53b467179e51875d44bc136769932f2a6c51dd41d316bbdec67bf6f6e",
    "boot/kernel/main.blood":
        "928e69a82c09ca1a5deb65f9eee18cc3cda8a95127862150c4863738a7f71ba3",
    "boot/kernel/memory.blood":
        "8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125",
    "boot/kernel/package.blood":
        "4e36045f7c973f5fb20e7963868bad36834480a5abeacf751eb71c4a4ddc5662",
    "boot/hardening-fixtures/early_map_cases.json":
        "1462401c069ac66a20e3eecde12b99a7f46d681b6d627e42187f20b13fde149b",
    "toolchain/boot_emit/main.blood":
        "66a66480d8d4253321181264582ae48616cf7cac231b6abc492632cfef611abf",
    "toolchain/boot_emit/package.blood":
        "c1a1b4ac90d29437afdc8306886c7ed1c9e2cf4ac32ad4430e9f6a45ce319ec1",
}

# Preserved v2 archive pins and artifacts (evaluation paths unchanged).
PRESERVED_V2 = {
    "boot/expected-sha256sums":
        "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6",
    "boot/out/SHA256SUMS":
        "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6",
    "boot/out/boot-image.elf":
        "809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340",
    "boot/out/kernel-payload.elf":
        "fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a",
}

# Published VFS owners and pinned toolchain/helper inputs.
SUPPORT_PINS = {
    "components/vfs/vfs.blood":
        "5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184",
    "components/vfs/vfs_tests.blood":
        "a666268de525c9ee3187fedd4f83cebaa03619a5272c4ef97c72c881164017fd",
    "components/vfs/demo.blood":
        "63ff6e3b89d2a0018610ecedbab25bdf86bdc6efa7f8c0869ee0c391d287f19d",
    "components/vfs/package.blood":
        "982514e40f6f3a32071b8e0a8ead0eb5d2627b016a181af4267ec113d99c7347",
    "components/vfs/blood-lint.json":
        "03cca215e8ce26c60ee33d4105cbe6fb9f88e47dacc3d64033a74702eafc073f",
    "components/memory/memory.blood":
        "8ec4dc1f604be66ed940e603aa453ed261751b9b42adafbef9d2ed28fc96e125",
    "toolchain/patches/blood-freestanding.patch":
        "c2db3cd77746466da1dc0cbc3ac61bc13a0b77f99e3a80c8f4c6eb1a73c3e8e0",
    "toolchain/scripts/provision_patched_toolchain.sh":
        "899e469592d2f2765794480f9f37fe8f06829635b87a8375a21447ec0c61b3d1",
    "boot/tests/hardening/qemu_status.py":
        "89a082187721598602eebae3b87a85a68716d71d2858078bd364051644bdb5a5",
    "boot/tests/hardening/qemu_status_regression.py":
        "5cf33f0afaee0534c8a0273ffca4f289a21e201a769ab61419652e202dd0926a",
    "boot/tests/hardening/check_emitted_wx.py":
        "ce382c6a3ec546bdab01b8bb26444b463779d7b9ab3705ff8ba0586d02438ac0",
    "coordination/scripts/heavy_job.py":
        "239ddf593ab035801ef5a55b38eaa0dc67d8bd9315127b19cadaee1565f78ecc",
}

INPUT_PINS = {**PRESERVED_V3, **PRESERVED_V2, **SUPPORT_PINS}

# Historical frozen attempt-20 source anchors (frozen evidence only). These
# bind the sanitized prior-attempt-20 logs/results; they are NOT the current
# candidate source. Historical runtime results never transfer to a modified guest.
HISTORICAL_ATTEMPT20_SOURCE_ANCHORS = {
    "source/vfs.blood":
        "41232917001b65da7b9b5b2f11c17f3e7c2f215ba5a1e93ce96bc89486c8e377",
    "source/guest/vfs.blood":
        "173dc90d91665565d2e20f60b0b31da33936a42c806fcdf2bbedd512783c4d3d",
    "source/guest/main.blood":
        "2717b5bdeeff95231737aed94d58b0aeb7a11fcd6c371c7df8a5fbcb36b22906",
    "source/guest/package.blood":
        "3c4b46feff6e6849eee2c3bad289fbc89a744d356353529716e93d862dc23d3b",
}

# Reviewed candidate source anchors (integrated reservation ledger + per-image
# geometry correction). Evidence checkers verify these independently of mutable
# logs; tampering with the candidate fails closed and never inherits prior-20.
FROZEN_SOURCE_ANCHORS = {
    "source/vfs.blood":
        "f53ba1ccc932741399f02bbd08af71d04a9c78a3d83809eb4ec7d42ddd655ed3",
    "source/guest/vfs.blood":
        "ca2fa5267104ba3085e4039340097a3e881dab4ed5e1e6023b1183d74665684c",
    "source/guest/main.blood":
        "d83f309c2603dfb5b60640bca8da8d7526ec9e13545eb2fd30c6d54fb3eeb192",
    "source/guest/package.blood":
        "3c4b46feff6e6849eee2c3bad289fbc89a744d356353529716e93d862dc23d3b",
}

# Pinned v3 stack geometry (payload-entry vs RSP0/STACK_TOP coordinates).
STACK_LOW = 0x02001000
STACK_ENTRY_RSP = 0x02004FE8
STACK_RSP0 = 0x02004FF0
STACK_RSP0_SPAN_BYTES = STACK_RSP0 - STACK_LOW          # 16368
STACK_USABLE_ENTRY_BYTES = STACK_ENTRY_RSP - STACK_LOW  # 16360
STACK_ENTRY_TO_RSP0_BYTES = STACK_RSP0 - STACK_ENTRY_RSP  # 8
STATIC_ENTRY_ROOT_OVERHEAD_BYTES = 8   # main push rbp only; payload entry stub bypassed
STATIC_STACK_TOP_EXTRA_BYTES = 8       # trampoline call return slot at RSP0/STACK_TOP


def stack_accounting(static_path_bound_bytes: int, runtime_bucket_upper_bytes: int) -> dict:
    """Reconcile raw frames+edges static estimate with both stack coordinates.

    `static_path_bound_bytes` is frames + 16 B per call edge only.
    Entry-RSP coordinate adds 8 B fixed root overhead (main push rbp; 7752 for 7744).
    RSP0/STACK_TOP coordinate adds 16 B (main push rbp + trampoline call return;
    7760 for 7744). The emitted boot trampoline calls main directly, so the
    payload ELF entry stub's alignment gap and entry->main call are not executed.
    Runtime canary bucket upper is in RSP0 coordinate (8192 for status 80);
    payload-entry coordinate subtracts the 8 B entry->RSP0 slot (8184).
    Thus 16360 - 8184 = 8176 = 16368 - 8192 runtime headroom, while the
    mixed-coordinate subtraction 16360 - 8192 = 8168 is 8 B lower and is
    recorded explicitly, never used as the runtime headroom. The canary bucket
    is a 512 B interval, so runtime headroom is a conservative lower bound.
    """
    entry_footprint = static_path_bound_bytes + STATIC_ENTRY_ROOT_OVERHEAD_BYTES
    top_footprint = static_path_bound_bytes + (
        STATIC_ENTRY_ROOT_OVERHEAD_BYTES + STATIC_STACK_TOP_EXTRA_BYTES)
    static_headroom_entry = STACK_USABLE_ENTRY_BYTES - entry_footprint
    static_headroom_top = STACK_RSP0_SPAN_BYTES - top_footprint
    assert static_headroom_entry == static_headroom_top,         "static headroom coordinate mismatch"
    payload_bucket_upper = runtime_bucket_upper_bytes - STACK_ENTRY_TO_RSP0_BYTES
    runtime_headroom_entry = STACK_USABLE_ENTRY_BYTES - payload_bucket_upper
    runtime_headroom_rsp0 = STACK_RSP0_SPAN_BYTES - runtime_bucket_upper_bytes
    assert runtime_headroom_entry == runtime_headroom_rsp0,         "runtime headroom coordinate mismatch"
    mixed_explicit = STACK_USABLE_ENTRY_BYTES - runtime_bucket_upper_bytes
    assert mixed_explicit + STACK_ENTRY_TO_RSP0_BYTES == runtime_headroom_entry,         "explicit 16360 - rsp0_bucket reconciliation failed"
    return {
        "static_path_bound_bytes": static_path_bound_bytes,
        "static_entry_footprint_bytes": entry_footprint,
        "static_stack_top_footprint_bytes": top_footprint,
        "static_headroom_entry_bytes": static_headroom_entry,
        "static_headroom_rsp0_bytes": static_headroom_top,
        "reported_prior_static_headroom_bytes": 8624,
        "reported_prior_static_headroom_error_bytes": 8624 - static_headroom_entry,
        "checker_patch_claimed_static_headroom_bytes": 8592,
        "checker_patch_static_headroom_error_bytes": 8592 - static_headroom_entry,
        "usable_entry_bytes": STACK_USABLE_ENTRY_BYTES,
        "rsp0_span_bytes": STACK_RSP0_SPAN_BYTES,
        "entry_to_rsp0_bytes": STACK_ENTRY_TO_RSP0_BYTES,
        "runtime_bucket_upper_rsp0_bytes": runtime_bucket_upper_bytes,
        "runtime_bucket_upper_entry_bytes": payload_bucket_upper,
        "explicit_usable_minus_rsp0_bucket_bytes": mixed_explicit,
        "runtime_headroom_entry_bytes": runtime_headroom_entry,
        "runtime_headroom_rsp0_bytes": runtime_headroom_rsp0,
        "runtime_headroom_bytes": runtime_headroom_entry,
        "conservative_headroom_bytes": min(static_headroom_entry,
                                           runtime_headroom_entry),
        "static_bucket_contains_footprint": (
            (runtime_bucket_upper_bytes - 512) < top_footprint <= runtime_bucket_upper_bytes),
        "raw_bound_numerically_inside_bucket": (
            (runtime_bucket_upper_bytes - 512) < static_path_bound_bytes <= runtime_bucket_upper_bytes),
    }

# Published owner files mirrored byte-identically under source/host/.
HOST_OWNER_PARITY = {
    "source/host/vfs_tests.blood": "components/vfs/vfs_tests.blood",
    "source/host/package.blood": "components/vfs/package.blood",
    "source/host/blood-lint.json": "components/vfs/blood-lint.json",
}

# Allowed top-level overlay entries (hygiene/public-safety check).
ALLOWED_TOP = {
    "README.md", "STATUS.md", "HANDOFF.md", "PROVENANCE.json", "pins.json",
    "source", "fixtures", "patches", "scripts", "tests", "staging",
    "evidence", "provenance",
}

FORBIDDEN_PUBLIC_TOKENS = (
    "/" + "home/",
    "sri" + "jan",
    ".bloodos/" + "private",
    "team-vfs" + "-runtime",
)


class OverlayError(RuntimeError):
    """Integrity, staging, or portability check failed."""


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_file(path: Path) -> str:
    return sha_bytes(path.read_bytes())


def find_checkout_root(base: Path) -> Path:
    start = base.resolve()
    for cand in (start, *start.parents):
        if (cand / "PROJECT.md").is_file() \
                and (cand / "components" / "vfs" / "vfs.blood").is_file() \
                and (cand / "coordination" / "scripts" / "heavy_job.py").is_file():
            root = cand.resolve()
            env = os.environ.get("BLOODOS_WORKSPACE_ROOT")
            if env:
                validate_workspace_root(env, root)
            return root
    raise OverlayError("checkout root with PROJECT.md/VFS/heavy gate not found")


def validate_workspace_root(raw: str, root: Path) -> Path:
    if "\0" in raw or not raw.startswith("/"):
        raise OverlayError("invalid BLOODOS_WORKSPACE_ROOT (must be absolute)")
    if "/../" in f"/{raw}/" or "/./" in f"/{raw}/" or "//" in raw or raw.endswith("/"):
        raise OverlayError("invalid BLOODOS_WORKSPACE_ROOT (must be canonical)")
    path = Path(raw)
    if str(path) != raw or path.is_symlink() or not path.is_dir():
        raise OverlayError("invalid BLOODOS_WORKSPACE_ROOT (missing/symlink/non-canonical)")
    resolved = path.resolve()
    if resolved != path:
        raise OverlayError("invalid BLOODOS_WORKSPACE_ROOT (symlink/non-canonical)")
    if resolved == root:
        return resolved
    bloodos = (root / ".bloodos").resolve()
    if resolved == bloodos or resolved == root / ".bloodos" / "private" \
            or (root / ".bloodos" / "private") in resolved.parents:
        raise OverlayError("invalid BLOODOS_WORKSPACE_ROOT (private/.bloodos root rejected)")
    if bloodos not in resolved.parents:
        raise OverlayError("invalid BLOODOS_WORKSPACE_ROOT (must be checkout or under .bloodos)")
    return resolved


def verify_preserved_pins(root: Path) -> None:
    for rel, want in INPUT_PINS.items():
        path = root / rel
        if path.is_symlink() or not path.is_file():
            raise OverlayError(f"missing preserved/input pin: {rel}")
        got = sha_file(path)
        if got != want:
            raise OverlayError(f"preserved/input pin drift: {rel} ({got} != {want})")


def verify_host_parity(root: Path, base: Path) -> None:
    for rel, owner in HOST_OWNER_PARITY.items():
        local = base / rel
        if local.is_symlink() or not local.is_file():
            raise OverlayError(f"missing overlay host mirror: {rel}")
        if local.read_bytes() != (root / owner).read_bytes():
            raise OverlayError(f"overlay {rel} differs from published {owner}")


def sanitize_text(text: str, root: Path, base: Path, scratch: Path | None = None) -> str:
    text = text.replace(str(root), "<checkout>")
    text = text.replace(str(base), "<overlay>")
    if scratch is not None:
        text = text.replace(str(scratch), "<checkout-scratch>")
    text = re.sub(re.escape("/" + "home/") + r"[^/\s]+", "<home>", text)
    text = text.replace(str(Path.home()), "<home>")
    return text


def overlay_source_files(base: Path) -> list[str]:
    """Tracked overlay files excluding generated/evidence/provenance outputs."""
    out: list[str] = []
    skip_dirs = {"__pycache__"}
    for p in sorted(base.rglob("*")):
        rel = p.relative_to(base).as_posix()
        parts = set(p.relative_to(base).parts)
        if parts & skip_dirs:
            continue
        if rel in ("PROVENANCE.json", "pins.json"):
            continue
        if any(rel == d or rel.startswith(d + "/") for d in ("provenance", "evidence")):
            continue
        if p.is_file():
            out.append(rel)
    return out
