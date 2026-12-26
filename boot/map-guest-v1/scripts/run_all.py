#!/usr/bin/env python3
"""Run the complete lightweight map-guest-v1 suite and write sanitized evidence.

Cheapest first, stop at first failure. Writes generated
`boot/map-guest-v1/evidence/static-checks.txt`. No Blood compiler, build, QEMU,
host scope, Git write, network, delegation, or external scratch is used.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
SCRIPT = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT))
import overlay_common as C  # noqa: E402

BASE = SCRIPT.parent
ROOT = C.find_checkout_root(BASE)
SCRATCH = ROOT / ".bloodos" / "work" / "team-map-final"
DEFAULT_OUT = BASE / "evidence" / "static-checks.txt"
HOME_PREFIX = "/" + "home/"
HOME_RE = re.compile(re.escape(HOME_PREFIX) + r"[^/\s]+")


def sanitize(text: str) -> str:
    text = text.replace(str(ROOT), "<checkout>")
    text = text.replace(str(BASE), "<overlay>")
    text = HOME_RE.sub("<home>", text)
    return text


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    args = parser.parse_args()
    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = ROOT / out_path
    out_path = out_path.resolve()
    allowed_roots = (BASE, SCRATCH)
    if not any(out_path == root or root in out_path.parents for root in allowed_roots):
        raise SystemExit("run_all: evidence output must stay inside overlay or lane scratch")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    SCRATCH.mkdir(parents=True, exist_ok=True)
    tmp_root = SCRATCH / f"lightweight-tmp-{os.getpid()}"
    shutil.rmtree(tmp_root, ignore_errors=True)
    tmp_root.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["TMPDIR"] = str(tmp_root)
    env["TMP"] = str(tmp_root)
    env["TEMP"] = str(tmp_root)

    checks = [
        ("manifests-check", [sys.executable, "-B", str(BASE / "scripts/generate_manifests.py"), "--check"]),
        ("generator-check", [sys.executable, "-B", str(BASE / "tests/hardening/generate_early_guest_tests.py"), "--check"]),
        ("static-fixtures", [sys.executable, "-B", str(BASE / "tests/hardening/early_guest_fixture_tests.py"),
                             str(BASE / "hardening-fixtures"), str(ROOT)]),
        ("independent-oracle", [sys.executable, "-B", str(BASE / "oracle.py"),
                                str(BASE / "hardening-fixtures"), str(ROOT)]),
        ("bash-syntax", ["bash", "-n", str(BASE / "scripts/gated_acceptance.sh")]),
        ("verify-overlay", [sys.executable, "-B", str(BASE / "scripts/verify_overlay.py")]),
        ("unittests", [sys.executable, "-B", "-m", "unittest", "discover",
                       "-s", str(BASE / "tests"), "-p", "test_*.py", "-v"]),
    ]
    chunks: list[str] = []
    rc = 0
    stopped_at = None
    try:
        for label, argv in checks:
            proc = subprocess.run(argv, cwd=str(ROOT), env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, check=False)
            out = sanitize(proc.stdout)
            chunks.append(f"== {label} rc={proc.returncode} ==\n{out.rstrip()}\n")
            print(f"== {label} rc={proc.returncode} ==")
            print(out.rstrip())
            if proc.returncode != 0:
                rc = proc.returncode
                stopped_at = label
                break
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)
    chunks.append(
        f"run_all_rc={rc}\n"
        f"stopped_at={stopped_at or 'none'}\n"
        "scope=lightweight static/host-side checks only; no Blood compiler/build/QEMU/scope/Git\n"
        "runtime=archived gated own-check QEMU/emulator evidence recorded; "
        "publication pass ran lightweight checks only; preserved v3/v2 pins untouched\n")
    out_path.write_text("".join(chunks), encoding="utf-8")
    print(f"run_all_rc={rc}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
