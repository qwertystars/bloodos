#!/usr/bin/env python3
"""Shared public-safe integrity helpers for the standalone map-guest-v1 overlay.

No builds, QEMU, network, or writes into tracked checkout files. Scratch paths must
resolve inside checkout-local `.bloodos/` task scratch and never under `.bloodos/private`.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

OVERLAY_REL = "boot/map-guest-v1"

# Preserved v3 candidate pins (artifact pin, manifest, artifacts, test/source baseline).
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

# Current published mandatory gate/tooling pin (commit 83c2dc5). Keep this
# separate from archived runtime evidence: the gated QEMU run retained in
# evidence/runtime/ was executed with the earlier historical hash recorded in
# ARCHIVED_TESTED_GATE_PINS below, which is never rewritten or required to
# equal current bytes. Live/current checks must match CURRENT_GATE_PINS.
CURRENT_GATE_PINS = {
    "coordination/scripts/heavy_job.py":
        "239ddf593ab035801ef5a55b38eaa0dc67d8bd9315127b19cadaee1565f78ecc",
}
CURRENT_GATE_SOURCE = {
    "path": "coordination/scripts/heavy_job.py",
    "commit": "83c2dc554d078a2be3c8f80a71bdea2bc9b7dd97d1e831852ae51b33bab3af32",
    "commit_subject": "Harden heavy-job gate handshake and teardown",
    "committed_at": "2026-12-27T14:33:38+05:30",
}
# Historical tested-input hash preserved byte-for-byte in
# evidence/runtime/input-sha256.txt and results.json from the archived gated
# QEMU run; this is historical provenance evidence, not a current-file pin.
ARCHIVED_TESTED_GATE_PINS = {
    "coordination/scripts/heavy_job.py":
        "12e3e17f7ede0911fa9383b73b9646cc19874f1a7bf116f1f19fc42e0cc97f9a",
}
ARCHIVED_TESTED_GATE_SOURCE = {
    "path": "coordination/scripts/heavy_job.py",
    "recorded_in": "evidence/runtime/input-sha256.txt",
    "results_in": "evidence/runtime/results.json",
    "archived_evidence_commit": "dc38c4351eee2c8fe7346c3e9ceb53f043aac099981328be07ae21349c57e67e",
    "archived_evidence_committed_at": "2026-12-27T04:14:16+05:30",
}
GATE_PIN_SEPARATION_DATE = "2026-12-27"
GATE_PIN_SEPARATION_SUMMARY = (
    "2026-12-27: current published coordination/scripts/heavy_job.py gate/tooling "
    "pin is separated from the archived gated QEMU run's exact tested-input hash; "
    "archived evidence/runtime/input-sha256.txt and results.json retain the historical "
    "tested hash unchanged, while current gate checks require the current pin and all "
    "other archived tested inputs still match published bytes."
)

# Published owner/toolchain/helper inputs read by the overlay or its deferred runner.
SUPPORT_PINS = {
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
}

INPUT_PINS = {
    **PRESERVED_V3,
    **PRESERVED_V2,
    **SUPPORT_PINS,
    **CURRENT_GATE_PINS,
}

PIN_ROLES = {
    "boot/expected-sha256sums.v3": "preserved v3 artifact pin manifest",
    "boot/out/v3/SHA256SUMS": "preserved v3 artifact manifest",
    "boot/out/v3/boot-image.elf": "preserved v3 boot image",
    "boot/out/v3/kernel-payload.elf": "preserved v3 kernel payload",
    "boot/test.sh": "preserved v3 self-gated acceptance script",
    "boot/kernel/main.blood": "preserved v3 guest main source",
    "boot/kernel/memory.blood": "preserved v3 memory mirror",
    "boot/kernel/package.blood": "preserved v3 guest package",
    "boot/hardening-fixtures/early_map_cases.json": "preserved v3 early-map JSON contract",
    "toolchain/boot_emit/main.blood": "preserved v3 boot emitter source",
    "toolchain/boot_emit/package.blood": "preserved v3 boot emitter package",
    "boot/expected-sha256sums": "preserved v2 artifact pin manifest",
    "boot/out/SHA256SUMS": "preserved v2 artifact manifest",
    "boot/out/boot-image.elf": "preserved v2 boot image",
    "boot/out/kernel-payload.elf": "preserved v2 kernel payload",
    "components/memory/memory.blood": "published memory component source",
    "toolchain/patches/blood-freestanding.patch": "pinned freestanding compiler/std patch",
    "toolchain/scripts/provision_patched_toolchain.sh": "pinned toolchain provisioning script",
    "boot/tests/hardening/qemu_status.py": "published signal-safe QEMU status wrapper",
    "boot/tests/hardening/qemu_status_regression.py": "published QEMU status regression",
    "boot/tests/hardening/check_emitted_wx.py": "published emitted W^X checker",
    "coordination/scripts/heavy_job.py": "current mandatory heavy-job gate/tooling pin",
}


def gate_pin_separation() -> dict:
    return {
        "recorded_on": GATE_PIN_SEPARATION_DATE,
        "summary": GATE_PIN_SEPARATION_SUMMARY,
        "current_gate": {
            rel: {
                "sha256": digest,
                "role": PIN_ROLES[rel],
                "source_commit": CURRENT_GATE_SOURCE["commit"],
                "source_commit_subject": CURRENT_GATE_SOURCE["commit_subject"],
                "source_committed_at": CURRENT_GATE_SOURCE["committed_at"],
            }
            for rel, digest in sorted(CURRENT_GATE_PINS.items())
        },
        "archived_runtime_tested_gate_input": {
            rel: {
                "sha256": digest,
                "role": "archived gated QEMU run tested gate/tooling input (historical; not current pin)",
                "recorded_in": ARCHIVED_TESTED_GATE_SOURCE["recorded_in"],
                "results_in": ARCHIVED_TESTED_GATE_SOURCE["results_in"],
                "archived_evidence_commit": ARCHIVED_TESTED_GATE_SOURCE["archived_evidence_commit"],
                "archived_evidence_committed_at": ARCHIVED_TESTED_GATE_SOURCE["archived_evidence_committed_at"],
            }
            for rel, digest in sorted(ARCHIVED_TESTED_GATE_PINS.items())
        },
    }

# Generated/manifest-managed files excluded from the source overlay manifest.
EXCLUDED_TOP = {"PROVENANCE.json", "STAGE_MANIFEST.json", "STAGE_SHA256SUMS"}
EXCLUDED_DIRS = {"provenance", "evidence"}


class OverlayError(RuntimeError):
    """Integrity, staging, or portability check failed."""


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_file(path: Path) -> str:
    return sha_bytes(path.read_bytes())


def _workspace_root_from_env() -> Path | None:
    workspace_env = os.environ.get("BLOODOS_WORKSPACE_ROOT")
    if not workspace_env:
        return None
    if "\0" in workspace_env or not workspace_env.startswith("/"):
        raise OverlayError(
            "invalid BLOODOS_WORKSPACE_ROOT (must be an existing non-symlink absolute dir)"
        )
    if "/../" in f"/{workspace_env}/" or "/./" in f"/{workspace_env}/":
        raise OverlayError("invalid BLOODOS_WORKSPACE_ROOT (must be canonical)")
    if workspace_env.endswith("/") or "//" in workspace_env:
        raise OverlayError("invalid BLOODOS_WORKSPACE_ROOT (must be canonical)")
    raw = Path(workspace_env)
    if str(raw) != workspace_env or raw.is_symlink() or not raw.is_dir():
        raise OverlayError(
            "invalid BLOODOS_WORKSPACE_ROOT (must be an existing non-symlink absolute dir)"
        )
    try:
        workspace = raw.resolve(strict=True)
    except OSError as exc:
        raise OverlayError("invalid BLOODOS_WORKSPACE_ROOT (cannot resolve)") from exc
    if workspace != raw or str(workspace) != workspace_env:
        raise OverlayError("invalid BLOODOS_WORKSPACE_ROOT (must be canonical)")
    return workspace


def find_checkout_root(base: Path) -> Path:
    workspace = _workspace_root_from_env()
    start = base.resolve()
    for cand in (start, *start.parents):
        overlay = cand / OVERLAY_REL
        if not (
            (cand / "PROJECT.md").is_file()
            and (cand / "boot/expected-sha256sums.v3").is_file()
            and overlay.is_dir()
            and overlay.resolve() == start
        ):
            continue
        if workspace is not None and cand != workspace:
            raise OverlayError("checkout root discovery escaped BLOODOS_WORKSPACE_ROOT")
        return cand
    raise OverlayError("cannot locate checkout root from overlay")


def overlay_source_files(base: Path) -> list[str]:
    rows: list[str] = []
    for p in sorted(base.rglob("*")):
        if p.is_dir() and not p.is_symlink():
            continue
        rel = p.relative_to(base).as_posix()
        if rel in EXCLUDED_TOP or rel.split("/", 1)[0] in EXCLUDED_DIRS:
            continue
        if "__pycache__" in p.parts or p.suffix == ".pyc":
            continue
        rows.append(rel)
    return rows


def verify_preserved_pins(root: Path) -> None:
    root = root.resolve()
    for rel, want in INPUT_PINS.items():
        p = root / rel
        if p.is_symlink() or not p.is_file():
            raise OverlayError(f"missing or symlink published input: {rel}")
        got = sha_file(p)
        if got != want:
            raise OverlayError(f"published input drift: {rel}: {got} != {want}")


def _inside(parent: Path, child: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def validate_root(anchor: Path, root: Path) -> Path:
    anchor_real = anchor.resolve()
    root_real = root.resolve()
    if root_real == anchor_real:
        return root_real
    scratch = anchor_real / ".bloodos"
    if scratch.is_symlink():
        raise OverlayError("checkout .bloodos must not be a symlink")
    if _inside(scratch, root_real):
        rel = root_real.relative_to(scratch)
        if rel.parts and not any(part in {"private", ".bloodos"} for part in rel.parts):
            return root_real
        raise OverlayError(
            "--root under .bloodos must be a non-private task scratch path"
        )
    raise OverlayError(
        "--root must be this checkout root or an isolated copy under checkout .bloodos"
    )


def validate_scratch_path(root: Path, raw: str, label: str, min_depth: int = 2) -> Path:
    root = root.resolve()
    p = Path(raw)
    if str(p) == "":
        raise OverlayError(f"{label}: empty path")
    if p.is_absolute():
        cand = p
    else:
        if any(part in ("", ".", "..") for part in p.parts):
            raise OverlayError(f"{label}: unsafe relative path {raw!r}")
        cand = root / p
    if any(part in ("", "..") for part in cand.parts):
        raise OverlayError(f"{label}: unsafe path {raw!r}")
    try:
        lex = cand.relative_to(root)
    except ValueError as exc:
        raise OverlayError(f"{label}: path must stay inside checkout .bloodos scratch") from exc
    if lex.parts and lex.parts[0] == ".bloodos":
        if len(lex.parts) < 2 or any(
            part in {"private", ".bloodos"} for part in lex.parts[1:]
        ):
            raise OverlayError(
                f"{label}: path must be a task scratch subdirectory, not private/shared root")
    else:
        raise OverlayError(f"{label}: path must stay inside checkout .bloodos scratch")
    # Reject symlinks on any existing path component before following them.
    cur = root
    for part in lex.parts:
        cur = cur / part
        if cur.is_symlink():
            raise OverlayError(f"{label}: refusing symlink path component {cur}")
    try:
        resolved = cand.resolve(strict=False)
    except OSError as exc:
        raise OverlayError(f"{label}: cannot resolve path: {exc}") from exc
    scratch = root / ".bloodos"
    if scratch.is_symlink():
        raise OverlayError(f"{label}: checkout .bloodos must not be a symlink")
    if not _inside(scratch, resolved):
        raise OverlayError(f"{label}: path must stay inside checkout .bloodos scratch")
    rel = resolved.relative_to(scratch)
    if (
        not rel.parts
        or len(rel.parts) < min_depth
        or any(part in {"private", ".bloodos"} for part in rel.parts)
    ):
        raise OverlayError(
            f"{label}: path must be a task scratch subdirectory, not private/shared root"
        )
    return resolved


def validate_stage_dir(base: Path, root: Path, stage_dir: Path) -> Path:
    base_real = base.resolve()
    if stage_dir.is_symlink():
        raise OverlayError("staging path must not be a symlink")
    resolved = stage_dir.resolve(strict=False)
    if _inside(base_real, resolved):
        if resolved == base_real:
            raise OverlayError("staging directory must not be the overlay root")
        return resolved
    scratch = root.resolve() / ".bloodos"
    if scratch.is_symlink():
        raise OverlayError("checkout .bloodos must not be a symlink")
    if _inside(scratch, resolved):
        rel = resolved.relative_to(scratch)
        if (
            not rel.parts
            or len(rel.parts) < 2
            or any(part in {"private", ".bloodos"} for part in rel.parts)
        ):
            raise OverlayError(
                "staging directory under .bloodos must be a task scratch subdir "
                "(not private/shared root)"
            )
        return resolved
    raise OverlayError(
        "staging directory must stay inside overlay tree or checkout .bloodos task scratch"
    )


def parse_hashes_manifest(path: Path, label: str) -> dict[str, str]:
    if path.is_symlink() or not path.is_file():
        raise OverlayError(f"{label}: missing or symlink")
    rows: dict[str, str] = {}
    order: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise OverlayError(f"{label}: malformed manifest line")
        digest, rel = parts[0], parts[1].strip()
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise OverlayError(f"{label}: malformed digest for {rel}")
        if rel in rows:
            raise OverlayError(f"{label}: duplicate path {rel}")
        rows[rel] = digest
        order.append(rel)
    if order != sorted(order):
        raise OverlayError(f"{label}: entries are not sorted")
    return rows
