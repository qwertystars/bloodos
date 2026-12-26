#!/usr/bin/env python3
"""Lightweight strict static verification for the tracked serial-guest-v1 overlay.

No builds, QEMU, Blood compiler, heavy gate or Git writes. Verifies tracked manifests,
published artifacts/pin, preserved v3/v2/legacy pins/artifacts, published-driver mirror,
independent full 261-byte RPC loop/capture/arm evidence, static fixture/source checks, strict
namespace/cross-version controls, and isolated-staging parity. Scratch stays under checkout
`.bloodos` and is removed on success unless --keep-scratch.
"""
from __future__ import annotations

import argparse
import ast
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from overlay_common import (  # noqa: E402
    OverlayError,
    validate_scratch_path,
    verify_overlay_integrity,
)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--scratch-dir", default=None,
                    help="scratch directory under checkout .bloodos (default .bloodos/tmp/...)")
    ap.add_argument("--keep-scratch", action="store_true", help="retain scratch after a passing run")
    args = ap.parse_args()

    here = Path(__file__).resolve().parent
    base = here.parent
    root = here.parents[2]
    failures: list[str] = []

    def fail(msg: str) -> None:
        failures.append(msg)
        print(f"FAIL {msg}")

    try:
        info = verify_overlay_integrity(root, base, verbose=True)
    except OverlayError as exc:
        print(f"FAIL overlay integrity: {exc}")
        return 1
    checks = int(info["checks"])

    raw_scratch = args.scratch_dir
    if raw_scratch is None:
        raw_scratch = str(root / ".bloodos/tmp" / f"serial-guest-v1-verify-{os.getpid()}")
    try:
        scratch = validate_scratch_path(root, raw_scratch, "verify scratch", min_depth=2)
    except OverlayError as exc:
        fail(str(exc))
        return 1
    if scratch.exists():
        fail(f"verify scratch already exists (use a fresh scratch path): {scratch}")
        return 1
    scratch.mkdir(parents=True, exist_ok=False)
    for name in ("tmp", "cross"):
        (scratch / name).mkdir()
    (scratch / ".serial-guest-v1-verify").write_text("serial-guest-v1 verify scratch\n",
                                                     encoding="utf-8")

    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["TMPDIR"] = str(scratch / "tmp")
    env["TMP"] = env["TMPDIR"]
    env["TEMP"] = env["TMPDIR"]

    def run_checked(label: str, cmd: list[str], cwd: Path | None = None,
                    contains: str | list[str] | None = None, timeout: int = 120) -> str | None:
        nonlocal checks
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(cwd) if cwd else None,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            fail(f"{label}: {exc}")
            return None
        out = proc.stdout or ""
        needles = [] if contains is None else ([contains] if isinstance(contains, str) else contains)
        ok = proc.returncode == 0 and all(n in out for n in needles)
        if ok:
            checks += 1
            print(f"PASS {label}")
            return out
        fail(f"{label}: rc={proc.returncode}")
        print(out[-2000:])
        return None

    keep = False
    try:
        stage = scratch / "stage"
        out = run_checked(
            "fresh isolated staging via stage_isolated.py",
            [sys.executable, "-B", str(here / "stage_isolated.py"),
             "--stage-dir", str(stage), "--quiet"],
            cwd=root,
            contains=f"STAGED {stage}",
        )

        # Syntax checks (no execution / no bytecode).
        parse_errors: list[str] = []
        for p in sorted(base.rglob("*.py")):
            if p.is_symlink():
                parse_errors.append(f"symlink: {p.name}")
                continue
            try:
                ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
            except (SyntaxError, UnicodeDecodeError) as exc:
                parse_errors.append(f"{p.relative_to(base)}: {exc}")
        if parse_errors:
            fail(f"Python syntax check: {parse_errors[:3]}")
        else:
            checks += 1
            print("PASS Python syntax parse for all overlay scripts")

        shell_scripts = [
            base / "overlay/boot/test.sh",
            base / "scripts/run_controls.sh",
            base / "scripts/reproduce.sh",
        ]
        missing_shell = [str(p.relative_to(base)) for p in shell_scripts if not p.is_file()]
        if missing_shell:
            fail(f"missing shell scripts: {missing_shell}")
        else:
            shell_ok = True
            for p in shell_scripts:
                proc = subprocess.run(["bash", "-n", str(p)], env=env,
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                if proc.returncode != 0:
                    shell_ok = False
                    fail(f"bash -n {p.name}: {proc.stdout.strip()}")
            if shell_ok:
                checks += 1
                print("PASS bash syntax check for overlay boot/test.sh and scripts")

        run_checked(
            "static source protocol/field/opcode/RPC-template/overlay checks",
            [sys.executable, "-B", str(here / "check_source.py")],
            cwd=root,
            contains="PASS source protocol/field/opcode/RPC-template/overlay/dependency static checks",
        )
        run_checked(
            "independent serial-guest-v1 artifact/evidence verifier",
            [sys.executable, "-B", str(here / "verify_serial_v1_evidence.py"),
             "--artifact-dir", str(base / "artifacts"),
             "--pin", str(base / "expected-sha256sums.serial-guest-v1"),
             "--capture", str(base / "evidence/com1-capture.log"),
             "--read-disasm", str(base / "evidence/mailbox-read-arm-disasm.txt"),
             "--write-disasm", str(base / "evidence/mailbox-write-arm-disasm.txt"),
             "--serial-source", str(root / "components/serial/serial.blood"),
             "--root", str(root),
             "--input-manifest", str(base / "provenance/inputs.sha256")],
            cwd=root,
            contains=[
                "PASS exact 146-byte CRLF COM1 capture retained",
                "PASS full 261-byte actual boot RPC loop matches independent encoding/branch model",
                "PASS Read arm independently identified",
                "PASS Write arm independently identified",
                "VERIFY OK",
            ],
        )

        # Strict static checks in the isolated staged tree (no build/QEMU).
        run_checked(
            "staged hardening fixtures static validation",
            [sys.executable, "-B", str(stage / "boot/hardening-fixtures/validate_fixtures.py")],
            contains="fixtures_static_ok",
        )
        run_checked(
            "staged offline early-map reference cases (synthetic, not booted guest)",
            [sys.executable, "-B", str(stage / "boot/tests/hardening/early_map_fixture_tests.py"),
             str(stage / "boot/hardening-fixtures")],
            contains="early_map_fixture_tests_ok",
        )
        run_checked(
            "staged full-W^X/page-table/handoff check on published serial-guest-v1 image",
            [sys.executable, "-B", str(stage / "boot/tests/hardening/check_emitted_wx.py"),
             str(stage / "boot/out/serial-guest-v1/boot-image.elf")],
            contains="emitted_wx_static_ok",
        )
        run_checked(
            "QEMU status wrapper regression (exit/signal/timeout distinct)",
            [sys.executable, "-B", str(stage / "boot/tests/hardening/qemu_status_regression.py")],
            cwd=scratch / "tmp",
            contains="qemu_status_regression_ok",
        )
        run_checked(
            "staged synthetic boundary/exhaustion negative controls generation",
            [sys.executable, "-B",
             str(stage / "boot/serial-guest-v1/negative-fixtures/make_synthetic_negatives.py")],
            cwd=stage / "boot/serial-guest-v1/negative-fixtures",
            contains="synthetic_controls_ok 15",
        )
        run_checked(
            "strict namespace guard accepts serial-guest-v1",
            [sys.executable, "-B", str(stage / "boot/tests/hardening/check_serial_v1_artifact.py"),
             "--root", str(stage), "--version", "serial-guest-v1",
             "--pin", str(stage / "boot/expected-sha256sums.serial-guest-v1"),
             "--out", str(stage / "boot/out/serial-guest-v1"),
             "--boot", str(stage / "boot/out/serial-guest-v1/boot-image.elf"),
             "--payload", str(stage / "boot/out/serial-guest-v1/kernel-payload.elf")],
            contains="PASS artifact namespace serial-guest-v1",
        )
        run_checked(
            "strict namespace guard still accepts preserved v3",
            [sys.executable, "-B", str(stage / "boot/tests/hardening/check_serial_v1_artifact.py"),
             "--root", str(stage), "--version", "v3",
             "--pin", str(stage / "boot/expected-sha256sums.v3"),
             "--out", str(stage / "boot/out/v3")],
            contains="PASS artifact namespace v3",
        )
        run_checked(
            "cross-version substitution negative controls",
            [sys.executable, "-B", str(base / "scripts/cross_version_controls.py"),
             str(stage), str(stage / "boot/out/serial-guest-v1"), str(scratch / "cross")],
            cwd=root,
            contains="CROSS_VERSION PASS",
        )

        try:
            verify_overlay_integrity(stage, stage / "boot/serial-guest-v1", verbose=False)
            checks += 1
            print("PASS staged tree integrity exact (overlay, artifacts, pin, driver, preserved versions)")
        except OverlayError as exc:
            fail(f"staged tree integrity: {exc}")

        try:
            info_after = verify_overlay_integrity(root, base, verbose=False)
            if info_after != info:
                fail("tracked overlay changed during verification")
            else:
                checks += 1
                print("PASS tracked checkout preserved; verification wrote only scratch")
        except OverlayError as exc:
            fail(f"tracked overlay post-check: {exc}")
    finally:
        if failures:
            print(f"KEPT scratch for diagnosis: {scratch}")
            keep = True
        elif args.keep_scratch:
            print(f"KEPT scratch by request: {scratch}")
            keep = True
        elif not keep:
            shutil.rmtree(scratch, ignore_errors=True)

    if failures:
        print(f"VERIFY OVERLAY FAIL: {len(failures)} failure(s) after {checks} passed checks")
        return 1
    print(f"VERIFY OVERLAY PASS: {checks} checks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
