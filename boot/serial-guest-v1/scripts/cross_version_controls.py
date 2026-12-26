#!/usr/bin/env python3
"""Static cross-version substitution negative controls for check_serial_v1_artifact.py."""
from __future__ import annotations
import shutil, subprocess, sys, tempfile
from pathlib import Path

def main():
    if len(sys.argv) != 4:
        print("usage: cross_version_controls.py ROOT ARTIFACT_DIR EVIDENCE_DIR", file=sys.stderr)
        return 2
    root = Path(sys.argv[1]).resolve()
    art = Path(sys.argv[2]).resolve()
    evd = Path(sys.argv[3]).resolve()
    checker = (
        Path(__file__).resolve().parent.parent
        / "overlay/boot/tests/hardening/check_serial_v1_artifact.py"
    )

    def base_tree(dest: Path):
        for rel in ["boot/expected-sha256sums.v3", "boot/expected-sha256sums",
                    "boot/out/v3/SHA256SUMS", "boot/out/v3/boot-image.elf",
                    "boot/out/v3/kernel-payload.elf", "boot/out/SHA256SUMS",
                    "boot/out/boot-image.elf", "boot/out/kernel-payload.elf",
                    "boot/out/legacy-v1/SHA256SUMS"]:
            src = root / rel
            dst = dest / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
        s_dir = dest / "boot/out/serial-guest-v1"
        s_dir.mkdir(parents=True, exist_ok=True)
        for name in ["boot-image.elf", "kernel-payload.elf", "SHA256SUMS"]:
            shutil.copy2(art / name, s_dir / name)
        pin_src = art / "expected-sha256sums.serial-guest-v1"
        if not pin_src.is_file():
            pin_src = root / "boot/expected-sha256sums.serial-guest-v1"
        shutil.copy2(pin_src, dest / "boot/expected-sha256sums.serial-guest-v1")

    def run(rootdir: Path, version: str, boot: Path | None = None, payload: Path | None = None):
        pin_rel, out_rel = {
            "v3": ("boot/expected-sha256sums.v3", "boot/out/v3"),
            "serial-guest-v1": ("boot/expected-sha256sums.serial-guest-v1", "boot/out/serial-guest-v1"),
        }[version]
        cmd = [sys.executable, "-B", str(checker), "--root", str(rootdir), "--version", version,
               "--pin", str(rootdir / pin_rel), "--out", str(rootdir / out_rel)]
        if boot: cmd += ["--boot", str(boot)]
        if payload: cmd += ["--payload", str(payload)]
        p = subprocess.run(cmd, capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr

    failures = 0
    with tempfile.TemporaryDirectory(prefix="cv-", dir=str(evd)) as td:
        base = Path(td)
        # Valid controls first.
        valid = base / "valid"; base_tree(valid)
        rc, out = run(valid, "v3")
        print(("PASS" if rc == 0 else "FAIL") + " valid v3 namespace accepted")
        failures += rc != 0
        rc, out = run(valid, "serial-guest-v1", valid/"boot/out/serial-guest-v1/boot-image.elf",
                      valid/"boot/out/serial-guest-v1/kernel-payload.elf")
        print(("PASS" if rc == 0 else "FAIL") + " valid serial-guest-v1 namespace accepted")
        failures += rc != 0

        def negative(name, mutate, version, use_candidates=False):
            nonlocal failures
            d = base / name; base_tree(d); mutate(d)
            boot = payload = None
            if use_candidates:
                boot = d/"boot/out/serial-guest-v1/boot-image.elf"
                payload = d/"boot/out/serial-guest-v1/kernel-payload.elf"
            rc, out = run(d, version, boot, payload)
            ok = rc != 0
            print(("PASS" if ok else "FAIL") + f" rejects {name}")
            if not ok: print(out)
            failures += not ok

        def swap_pin(d): shutil.copy2(d/"boot/expected-sha256sums.serial-guest-v1", d/"boot/expected-sha256sums.v3")
        negative("v3-pin-replaced-by-serial", swap_pin, "v3")
        def serial_pin_v3(d): shutil.copy2(d/"boot/expected-sha256sums.v3", d/"boot/expected-sha256sums.serial-guest-v1")
        negative("serial-pin-replaced-by-v3", serial_pin_v3, "serial-guest-v1", True)
        def serial_artifact_v3(d): shutil.copy2(d/"boot/out/v3/boot-image.elf", d/"boot/out/serial-guest-v1/boot-image.elf")
        negative("serial-out-boot-replaced-by-v3", serial_artifact_v3, "serial-guest-v1", True)
        def v3_artifact_serial(d): shutil.copy2(d/"boot/out/serial-guest-v1/boot-image.elf", d/"boot/out/v3/boot-image.elf")
        negative("v3-boot-replaced-by-serial", v3_artifact_serial, "v3")
        def missing_serial_pin(d): (d/"boot/expected-sha256sums.serial-guest-v1").unlink()
        negative("serial-pin-missing", missing_serial_pin, "serial-guest-v1")
        def symlink_pin(d):
            p = d/"boot/expected-sha256sums.serial-guest-v1"; p.unlink()
            p.symlink_to(d/"boot/out/serial-guest-v1/SHA256SUMS")
        negative("serial-pin-symlink", symlink_pin, "serial-guest-v1")
    print(f"CROSS_VERSION {'PASS' if failures == 0 else 'FAIL'} ({failures} failed)")
    return 0 if failures == 0 else 1

if __name__ == "__main__":
    raise SystemExit(main())
