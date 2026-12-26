#!/usr/bin/env python3
"""Shared read-only integrity helpers for the serial-guest-v1 standalone overlay.

No builds, QEMU, network, or writes into the checkout. Scratch paths are validated to stay
inside the checkout `.bloodos` tree and never under the private subtree.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

V3_PIN_SHA = "321f39c9804e4aa9f41e1f9ce32a5cfac2c793468242b38b2f8d936f58355790"
V3_FILES = {
    "boot-image.elf": "bd5be4d7888dc06d13a9ee994e9e6b7d8874f5bdc48e47e38d82fcaf73190988",
    "kernel-payload.elf": "67550f54014bd9b912189f5d5e02e71f7fc4b770f88b7f0af40bbd8917ba99a6",
}
V2_PIN_SHA = "101e3b3b046b09c5eaaf6e1911b891bf732d42b42c9c14657efba507c57844f6"
V2_FILES = {
    "boot-image.elf": "809ddf3f7e2dc13acb41e4512986f200c2268050e7662275bcabab2345994340",
    "kernel-payload.elf": "fa6144fd4a1ea88d5c0f8ccfc8e589a21ccce31b76d389273c83f5d0dc04dc5a",
}
LEGACY_PIN_SHA = "256035dab7cb90b61c3c1b737889ca8ea66822187672cee11cfe79fc111474db"
LEGACY_FILES = {
    "boot-image.elf": "7d0b929708452763a9633f75fe48029721627c29780ed18889991143b698453c",
    "kernel-payload.elf": "56c97a2eaeb48b2d3e894275c538a9907d215165ef52a03d75ed7e532c8a18ea",
}
SERIAL_V1_PIN_SHA = "54a5a3a2c1ef531d4c00c07b03077900e2b76d1989e3659d36fc0e3f8807e621"
SERIAL_V1_FILES = {
    "boot-image.elf": "acfaaee8b30281ea501cdf2d66647884b34c10830749d8a61546b8ff0ab38f98",
    "kernel-payload.elf": "193c2a4bb84fbf9a23878664846d8d88a004994fbede4973c237a315cb1ccd1d",
}
DRIVER_SHA = "43e226f47fd87f74c4e9f3f9d2aee94ad187dc625dc0eea1b1617a22a7cfc503"

EXPECTED_OVERLAY_PATHS = {
    "overlay/boot/AGENTS.md",
    "overlay/boot/MEMORY-HANDOFF.md",
    "overlay/boot/README.md",
    "overlay/boot/hardening-fixtures/validate_fixtures.py",
    "overlay/boot/hardening-fixtures/wx_permissions.json",
    "overlay/boot/hardening-specs/01-full-wx-page-permissions.md",
    "overlay/boot/kernel/main.blood",
    "overlay/boot/kernel/protocol.blood",
    "overlay/boot/kernel/serial.blood",
    "overlay/boot/kernel/serial_guest.blood",
    "overlay/boot/test.sh",
    "overlay/boot/tests/hardening/check_emitted_wx.py",
    "overlay/boot/tests/hardening/check_serial_v1_artifact.py",
    "overlay/boot/tests/hardening/early_map_fixture_tests.py",
    "overlay/boot/tests/qemu_serial_readiness.py",
    "overlay/toolchain/boot_emit/main.blood",
    "overlay/toolchain/boot_emit/port_emit.blood",
    "overlay/toolchain/boot_emit/protocol.blood",
    "overlay/verification/boot/v3/verify_static.py",
}


class OverlayError(RuntimeError):
    """Integrity or portability check failed."""


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_file(path: Path) -> str:
    return sha_bytes(path.read_bytes())


def _safe_relative(text: str, label: str) -> str:
    if not text or text.startswith("/") or "\\" in text or "\x00" in text:
        raise OverlayError(f"{label}: unsafe path {text!r}")
    parts = Path(text).parts
    if any(part in ("", ".", "..") for part in parts):
        raise OverlayError(f"{label}: unsafe path {text!r}")
    if ".bloodos" in parts or ".git" in parts:
        raise OverlayError(f"{label}: private/scratch path rejected: {text!r}")
    return text


def parse_manifest(path: Path, label: str) -> dict[str, str]:
    if path.is_symlink() or not path.is_file():
        raise OverlayError(f"{label}: missing or symlink: {path}")
    rows: dict[str, str] = {}
    order: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise OverlayError(f"{label}: malformed line")
        digest, rel = parts[0], parts[1].strip()
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise OverlayError(f"{label}: malformed digest for {rel}")
        _safe_relative(rel, label)
        if rel in rows:
            raise OverlayError(f"{label}: duplicate path {rel}")
        rows[rel] = digest
        order.append(rel)
    if order != sorted(order):
        raise OverlayError(f"{label}: paths are not sorted")
    return rows


def parse_artifact_manifest(path: Path, label: str) -> dict[str, str]:
    if path.is_symlink() or not path.is_file():
        raise OverlayError(f"{label}: missing or symlink: {path}")
    rows: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise OverlayError(f"{label}: malformed line")
        digest, name = parts[0].strip(), parts[1].strip()
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise OverlayError(f"{label}: malformed digest for {name}")
        if name in rows:
            raise OverlayError(f"{label}: duplicate entry {name}")
        rows[name] = digest
    if set(rows) != {"boot-image.elf", "kernel-payload.elf"}:
        raise OverlayError(f"{label}: entries must be boot-image.elf/kernel-payload.elf")
    return rows


def expected_input_relpaths(root: Path, base: Path) -> set[str]:
    rels = {"components/serial/serial.blood", "boot/serial-guest-v1/README.md"}
    for sub in ("overlay", "scripts", "fixtures", "negative-fixtures", "evidence"):
        d = base / sub
        if not d.is_dir():
            raise OverlayError(f"missing overlay support directory: boot/serial-guest-v1/{sub}")
        for p in sorted(d.rglob("*")):
            if p.is_symlink():
                raise OverlayError(f"symlink rejected under boot/serial-guest-v1/{sub}: {p.name}")
            if not p.is_file():
                continue
            rel_parts = p.relative_to(base).parts
            if "__pycache__" in rel_parts or p.suffix == ".pyc":
                continue
            sub_rel = p.relative_to(d).parts
            if sub == "negative-fixtures" and sub_rel and sub_rel[0] == "out":
                continue
            rels.add(p.relative_to(root).as_posix())
    return rels


def _check_preserved(root: Path, errors: list[str]) -> None:
    def need(rel: str, want: str, label: str) -> None:
        p = root / rel
        if p.is_symlink() or not p.is_file():
            errors.append(f"{label}: missing or symlink: {rel}")
        elif sha_file(p) != want:
            errors.append(f"{label}: hash drift: {rel}")

    need("boot/expected-sha256sums.v3", V3_PIN_SHA, "preserved v3 pin")
    need("boot/out/v3/SHA256SUMS", V3_PIN_SHA, "preserved v3 manifest")
    for name, want in V3_FILES.items():
        need(f"boot/out/v3/{name}", want, "preserved v3 artifact")
    need("boot/expected-sha256sums", V2_PIN_SHA, "preserved v2 pin")
    need("boot/out/SHA256SUMS", V2_PIN_SHA, "preserved v2 manifest")
    for name, want in V2_FILES.items():
        need(f"boot/out/{name}", want, "preserved v2 artifact")
    need("boot/out/legacy-v1/SHA256SUMS", LEGACY_PIN_SHA, "preserved legacy-v1 manifest")
    for name, want in LEGACY_FILES.items():
        need(f"boot/out/legacy-v1/{name}", want, "preserved legacy-v1 artifact")


def verify_overlay_integrity(root: Path, base: Path, verbose: bool = True) -> dict:
    """Verify tracked overlay inputs/artifacts/driver/preserved pins without writes."""
    root = root.resolve()
    base = base.resolve()
    if base != (root / "boot/serial-guest-v1").resolve():
        raise OverlayError(f"overlay path is not boot/serial-guest-v1 under {root}")
    if not base.is_dir() or base.is_symlink():
        raise OverlayError("overlay directory missing or symlink")
    errors: list[str] = []
    checks: list[str] = []

    # Public-safety scan and symlink rejection over all tracked overlay files.
    forbidden = [b"/" + b"ho" + b"me/", b"sri" + b"jan", b".bloodos/wo" + b"rk"]
    for p in sorted(base.rglob("*")):
        if p.is_symlink():
            errors.append(f"symlink rejected in tracked overlay: {p.relative_to(base)}")
            continue
        if not p.is_file():
            continue
        data = p.read_bytes()
        for pat in forbidden:
            if pat in data:
                errors.append(f"public-safety scan matched in {p.relative_to(base).as_posix()}")
    checks.append("public-safety scan and symlink rejection across tracked overlay")

    # Overlay file manifest (paths relative to boot/serial-guest-v1).
    overlay_manifest = parse_manifest(base / "provenance/overlay-files.sha256",
                                      "overlay-files manifest")
    actual_overlay = {
        p.relative_to(base).as_posix(): p
        for p in sorted((base / "overlay").rglob("*"))
        if p.is_file() or p.is_symlink()
    }
    if set(overlay_manifest) != EXPECTED_OVERLAY_PATHS:
        errors.append("overlay manifest paths differ from expected 19-file overlay set")
    if set(actual_overlay) != EXPECTED_OVERLAY_PATHS:
        errors.append("overlay tree paths differ from expected 19-file overlay set")
    if set(overlay_manifest) != set(actual_overlay):
        errors.append("overlay manifest paths do not match actual overlay tree")
    for rel, digest in overlay_manifest.items():
        p = base / rel
        if p.is_symlink() or not p.is_file():
            errors.append(f"overlay file missing/symlink: {rel}")
        elif sha_file(p) != digest:
            errors.append(f"overlay file hash drift: {rel}")
    checks.append("overlay 19-file tree matches provenance/overlay-files.sha256")

    # Input provenance manifest (paths relative to checkout root).
    inputs_manifest = parse_manifest(base / "provenance/inputs.sha256", "inputs manifest")
    expected_inputs = expected_input_relpaths(root, base)
    if set(inputs_manifest) != expected_inputs:
        missing = sorted(expected_inputs - set(inputs_manifest))[:3]
        extra = sorted(set(inputs_manifest) - expected_inputs)[:3]
        errors.append(f"inputs manifest set differs from expected set (missing={missing}, extra={extra})")
    if "components/serial/serial.blood" not in inputs_manifest:
        errors.append("inputs manifest missing published driver components/serial/serial.blood")
    for rel, digest in inputs_manifest.items():
        p = root / rel
        if p.is_symlink() or not p.is_file():
            errors.append(f"input missing/symlink: {rel}")
        elif sha_file(p) != digest:
            errors.append(f"input hash drift: {rel}")
    checks.append("overlay inputs match provenance/inputs.sha256 (including published driver)")

    # Accepted serial-guest-v1 artifacts, manifest and pin.
    art = base / "artifacts"
    pin_path = base / "expected-sha256sums.serial-guest-v1"
    manifest_path = art / "SHA256SUMS"
    try:
        pin_rows = parse_artifact_manifest(pin_path, "serial-guest-v1 pin")
        manifest_rows = parse_artifact_manifest(manifest_path, "serial-guest-v1 manifest")
        if pin_path.is_symlink() or manifest_path.is_symlink():
            errors.append("serial-guest-v1 pin/manifest symlink rejected")
        if pin_path.read_bytes() != manifest_path.read_bytes():
            errors.append("serial-guest-v1 SHA256SUMS differs from expected pin bytes")
        if sha_file(pin_path) != SERIAL_V1_PIN_SHA:
            errors.append("serial-guest-v1 pin file hash drift")
        if pin_rows != SERIAL_V1_FILES or manifest_rows != SERIAL_V1_FILES:
            errors.append("serial-guest-v1 pin/manifest entries differ from published hashes")
        for name, want in SERIAL_V1_FILES.items():
            p = art / name
            if p.is_symlink() or not p.is_file():
                errors.append(f"serial-guest-v1 artifact missing/symlink: {name}")
            elif sha_file(p) != want:
                errors.append(f"serial-guest-v1 artifact hash drift: {name}")
    except OverlayError as exc:
        errors.append(str(exc))
    checks.append("serial-guest-v1 artifacts, SHA256SUMS and expected pin exact")

    # Preserved v3/v2/legacy-v1 pins, manifests and artifacts.
    _check_preserved(root, errors)
    checks.append("preserved v3, v2 and legacy-v1 pins/manifests/artifacts exact")

    # Real published driver mirror and fixture mirrors.
    driver = root / "components/serial/serial.blood"
    if driver.is_symlink() or not driver.is_file():
        errors.append("published driver components/serial/serial.blood missing/symlink")
    elif sha_file(driver) != DRIVER_SHA:
        errors.append("published driver components/serial/serial.blood hash drift")
    mirrors = [
        (base / "overlay/boot/kernel/serial.blood", driver),
        (base / "negative-fixtures/ack-guest/serial.blood", driver),
        (base / "negative-fixtures/budget-guest/serial.blood", driver),
    ]
    for p, ref in mirrors:
        if p.is_symlink() or not p.is_file() or not ref.is_file():
            errors.append(f"driver mirror missing/symlink: {p.name}")
        elif p.read_bytes() != ref.read_bytes():
            errors.append(f"driver mirror differs from published components/serial/serial.blood: {p.relative_to(base)}")
    guest_src = base / "overlay/boot/kernel/serial_guest.blood"
    proto_src = base / "overlay/boot/kernel/protocol.blood"
    if sha_file(proto_src) != sha_file(base / "overlay/toolchain/boot_emit/protocol.blood"):
        errors.append("boot/emitter protocol mirrors differ")
    for d in ("ack-guest", "budget-guest"):
        if sha_file(base / f"negative-fixtures/{d}/serial_guest.blood") != sha_file(guest_src):
            errors.append(f"negative fixture serial_guest mirror drift: {d}")
        if sha_file(base / f"negative-fixtures/{d}/protocol.blood") != sha_file(proto_src):
            errors.append(f"negative fixture protocol mirror drift: {d}")
    checks.append("published serial driver and guest/protocol fixture mirrors byte-identical")

    # Namespace separation against preserved versions.
    if sha_file(pin_path) == V3_PIN_SHA or sha_file(pin_path) in (V2_PIN_SHA, LEGACY_PIN_SHA):
        errors.append("serial-guest-v1 pin substitutes a preserved version pin")
    preserved_artifacts = set(V3_FILES.values()) | set(V2_FILES.values()) | set(LEGACY_FILES.values())
    if not set(SERIAL_V1_FILES.values()).isdisjoint(preserved_artifacts):
        errors.append("serial-guest-v1 artifacts substitute preserved version artifacts")
    checks.append("serial-guest-v1 namespace/pin/artifacts distinct from v3/v2/legacy-v1")

    if verbose:
        for msg in checks:
            print(f"PASS {msg}")
        for msg in errors:
            print(f"FAIL {msg}")
    if errors:
        raise OverlayError(f"{len(errors)} overlay integrity error(s)")
    return {
        "checks": len(checks),
        "artifacts": SERIAL_V1_FILES,
        "pin_sha256": SERIAL_V1_PIN_SHA,
        "driver_sha256": DRIVER_SHA,
        "inputs_manifest_sha256": sha_file(base / "provenance/inputs.sha256"),
        "overlay_manifest_sha256": sha_file(base / "provenance/overlay-files.sha256"),
    }


def validate_scratch_path(root: Path, raw: str, label: str, min_depth: int = 2) -> Path:
    """Resolve a scratch path inside <root>/.bloodos, never private/symlink/traversal."""
    root = root.resolve()
    if not raw:
        raise OverlayError(f"{label}: empty scratch path")
    cand = Path(raw)
    if not cand.is_absolute():
        cand = Path.cwd() / cand
    try:
        resolved = cand.resolve(strict=False)
    except OSError as exc:
        raise OverlayError(f"{label}: cannot resolve scratch path: {exc}") from exc
    bloodos = (root / ".bloodos").resolve()
    try:
        rel = resolved.relative_to(bloodos)
    except ValueError as exc:
        raise OverlayError(f"{label}: scratch must stay inside checkout .bloodos: {raw}") from exc
    parts = rel.parts
    if len(parts) < min_depth or any(part in ("", ".", "..") for part in parts):
        raise OverlayError(f"{label}: scratch path is too shallow or unsafe: {raw}")
    if parts[0] == "private":
        raise OverlayError(f"{label}: .bloodos private path is forbidden")
    accum = root
    for part in resolved.relative_to(root).parts:
        accum = accum / part
        if accum.exists() and accum.is_symlink():
            raise OverlayError(f"{label}: symlink in scratch path: {accum}")
    return resolved
