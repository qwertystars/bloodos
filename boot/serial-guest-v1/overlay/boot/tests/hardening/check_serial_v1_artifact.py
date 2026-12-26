#!/usr/bin/env python3
"""Strict versioned artifact namespace / cross-version substitution guard.

Default v3 pins/artifacts stay byte-exact; serial-guest-v1 is a distinct namespace, manifest and
pin file. Rejects pin/manifest/artifact substitution across v2 archive, v3, legacy-v1 and
serial-guest-v1 roles. Read-only; no builds, QEMU, network or writes.
"""
from __future__ import annotations

import argparse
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
NAMESPACES = {
    "v3": ("boot/expected-sha256sums.v3", "boot/out/v3"),
    "serial-guest-v1": ("boot/expected-sha256sums.serial-guest-v1", "boot/out/serial-guest-v1"),
}


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def parse_pin(p: Path) -> dict[str, str]:
    if p.is_symlink() or not p.is_file():
        raise ValueError(f"pin missing or symlink: {p}")
    rows: dict[str, str] = {}
    for line in p.read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        name = name.strip()
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError(f"malformed pin digest for {name}")
        if name in rows:
            raise ValueError(f"duplicate pin entry {name}")
        rows[name] = digest
    if set(rows) != {"boot-image.elf", "kernel-payload.elf"}:
        raise ValueError(f"pin entries must be exactly boot-image.elf/kernel-payload.elf: {sorted(rows)}")
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", required=True)
    ap.add_argument("--version", required=True, choices=sorted(NAMESPACES))
    ap.add_argument("--pin", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--boot", default=None)
    ap.add_argument("--payload", default=None)
    ap.add_argument("--require-serial-pin", action="store_true")
    args = ap.parse_args()
    root = Path(args.root).resolve()
    errs: list[str] = []

    def req(ok: bool, msg: str) -> None:
        if not ok:
            errs.append(msg)

    try:
        # All preserved pins/artifacts remain exact and distinct.
        v3_pin = root / "boot/expected-sha256sums.v3"
        v3_manifest = root / "boot/out/v3/SHA256SUMS"
        v2_pin = root / "boot/expected-sha256sums"
        v2_manifest = root / "boot/out/SHA256SUMS"
        legacy_manifest = root / "boot/out/legacy-v1/SHA256SUMS"
        req(v3_pin.is_file() and not v3_pin.is_symlink() and sha(v3_pin) == V3_PIN_SHA,
            "v3 pin file missing/symlink/hash drift")
        req(v3_manifest.is_file() and not v3_manifest.is_symlink() and sha(v3_manifest) == V3_PIN_SHA,
            "v3 SHA256SUMS missing/symlink/hash drift")
        req(v2_pin.is_file() and not v2_pin.is_symlink() and sha(v2_pin) == V2_PIN_SHA,
            "preserved v2 pin drift")
        req(v2_manifest.is_file() and not v2_manifest.is_symlink() and sha(v2_manifest) == V2_PIN_SHA,
            "preserved v2 manifest drift")
        if legacy_manifest.is_file():
            req(not legacy_manifest.is_symlink() and sha(legacy_manifest) == LEGACY_PIN_SHA,
                "legacy-v1 manifest drift")
        for role, files in (("v3", V3_FILES), ("v2", V2_FILES)):
            d = root / ("boot/out/v3" if role == "v3" else "boot/out")
            for name, want in files.items():
                p = d / name
                req(p.is_file() and not p.is_symlink() and sha(p) == want,
                    f"preserved {role} artifact drift: {name}")

        pin_rel, out_rel = NAMESPACES[args.version]
        raw_pin = Path(args.pin)
        raw_out = Path(args.out)
        req(raw_pin.exists() and not raw_pin.is_symlink(), "selected pin missing or symlink")
        pin = raw_pin.resolve()
        out = raw_out.resolve()
        req(pin == (root / pin_rel).resolve(), f"pin path not in {args.version} namespace: {pin}")
        req(out == (root / out_rel).resolve(), f"out path not in {args.version} namespace: {out}")
        rows = parse_pin(pin)
        pin_sha = sha(pin)
        section_manifest = out / "SHA256SUMS"
        if section_manifest.exists():
            req(not section_manifest.is_symlink() and sha(section_manifest) == pin_sha,
                "selected out SHA256SUMS differs from selected pin")
        for name in ("boot-image.elf", "kernel-payload.elf"):
            p_out = out / name
            if p_out.exists():
                req(not p_out.is_symlink() and sha(p_out) == rows[name],
                    f"selected out artifact differs from selected pin: {name}")

        if args.version == "v3":
            req(pin_sha == V3_PIN_SHA and rows == V3_FILES, "v3 namespace pin/manifest substitution")
        else:
            req(pin_sha not in (V3_PIN_SHA, V2_PIN_SHA, LEGACY_PIN_SHA),
                "serial-guest-v1 pin substitutes a preserved version pin")
            req(set(rows.values()).isdisjoint(set(V3_FILES.values()) | set(V2_FILES.values()) | set(LEGACY_FILES.values())),
                "serial-guest-v1 artifact hashes substitute preserved version artifacts")
            req(rows != V3_FILES and rows != V2_FILES and rows != LEGACY_FILES,
                "serial-guest-v1 manifest substitutes preserved version manifest")
            if args.require_serial_pin:
                req(pin.is_file(), "serial-guest-v1 pin missing")
        # Candidate artifacts (if supplied) must match selected pin and not another namespace.
        candidates = {}
        if args.boot:
            candidates["boot-image.elf"] = Path(args.boot)
        if args.payload:
            candidates["kernel-payload.elf"] = Path(args.payload)
        for name, p in candidates.items():
            req(p.is_file() and not p.is_symlink(), f"candidate artifact missing/symlink: {name}")
            if p.is_file():
                got = sha(p)
                req(got == rows[name], f"candidate {name} does not match {args.version} pin")
                other = set(V3_FILES.values()) | set(V2_FILES.values()) | set(LEGACY_FILES.values())
                if args.version == "serial-guest-v1":
                    req(got not in other, f"candidate {name} substitutes a preserved version artifact")
    except Exception as exc:  # fail closed
        errs.append(f"validation error: {exc}")

    if errs:
        for e in errs:
            print(f"FAIL {e}")
        return 1
    print(f"PASS artifact namespace {args.version} pin/manifest/artifacts distinct; v3/v2/legacy pins preserved")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
