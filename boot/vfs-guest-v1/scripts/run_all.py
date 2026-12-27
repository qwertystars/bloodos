#!/usr/bin/env python3
"""Run the complete lightweight boot/vfs-guest-v1 suite and write sanitized evidence.

Cheapest first, stop at first failure. Writes generated
`boot/vfs-guest-v1/evidence/static-checks.txt` (or --out within overlay/lane scratch).
No Blood compiler, build, QEMU, host scope, Git write, network, delegation, or
external scratch is used. Scratch is confined to checkout
`.bloodos/work/vfs-guest-v1/` and removed on exit.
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
SCRATCH = ROOT / C.SCRATCH_REL
DEFAULT_OUT = BASE / "evidence" / "static-checks.txt"


def sanitize(text: str, tmp_root: Path) -> str:
    text = text.replace(str(tmp_root), "<checkout-scratch>")
    text = text.replace(str(SCRATCH), "<checkout-scratch>")
    text = text.replace(str(ROOT), "<checkout>")
    text = text.replace(str(BASE), "<overlay>")
    text = re.sub(re.escape("/" + "home/") + r"[^/\s]+", "<home>", text)
    # Keep generated static-check evidence byte-reproducible across owner reruns.
    text = re.sub(r"(?m)^(Ran \d+ tests? in )[0-9.]+(s)$", r"\1<elapsed>\2", text)
    return text


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    args = parser.parse_args()
    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = ROOT / out_path
    out_path = out_path.resolve()
    allowed = (BASE, SCRATCH)
    if not any(out_path == r or r in out_path.parents for r in allowed):
        raise SystemExit("run_all: evidence output must stay inside overlay or lane scratch")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    SCRATCH.mkdir(parents=True, exist_ok=True)
    tmp_root = Path(__import__("tempfile").mkdtemp(prefix=f"lightweight-{os.getpid()}-",
                                                   dir=str(SCRATCH)))
    env = dict(os.environ)
    env.update({
        "PYTHONDONTWRITEBYTECODE": "1",
        "TMPDIR": str(tmp_root),
        "TMP": str(tmp_root),
        "TEMP": str(tmp_root),
    })
    checks = [
        ("provenance-check", [sys.executable, "-B", str(BASE / "scripts/write_provenance.py"), "--check"]),
        ("prior-evidence", [sys.executable, "-B", str(BASE / "scripts/check_prior_evidence.py")]),
        ("fixtures-check", [sys.executable, "-B", str(BASE / "scripts/gen_fixtures.py"), "--check"]),
        ("patch-check", [sys.executable, "-B", str(BASE / "scripts/make_patch.py"), "--check"]),
        ("negative-fixtures-check", [sys.executable, "-B", str(BASE / "scripts/gen_negative_fixtures.py"), "--check"]),
        ("stage-check", [sys.executable, "-B", str(BASE / "scripts/stage.py"),
                         "--stage-dir", str(BASE / "staging"), "--check"]),
        ("static-tests", [sys.executable, "-B", str(BASE / "scripts/static_tests.py")]),
        ("unittests", [sys.executable, "-B", "-m", "unittest", "discover",
                       "-s", str(BASE / "tests"), "-p", "test_*.py", "-v"]),
        ("bash-syntax", ["bash", "-n", str(BASE / "scripts/run_gated.sh")]),
    ]
    chunks: list[str] = []
    rc = 0
    stopped_at = None
    try:
        for label, argv in checks:
            proc = subprocess.run(argv, cwd=str(ROOT), env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, check=False)
            out = sanitize(proc.stdout, tmp_root)
            chunks.append(f"== {label} rc={proc.returncode} ==\n{out.rstrip()}\n")
            print(f"== {label} rc={proc.returncode} ==")
            print(out.rstrip())
            if proc.returncode != 0:
                rc = proc.returncode
                stopped_at = label
                break
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)
        try:
            SCRATCH.rmdir()
        except OSError:
            pass
    chunks.append(
        f"run_all_rc={rc}\n"
        f"stopped_at={stopped_at or 'none'}\n"
        "scope=lightweight host-side static/model/tamper/staging/prior-evidence checks only; "
        "no Blood compiler/build/QEMU/scope/Git/delegation\n"
        "prior_run=recorded-sanitized attempt-20 own self-run; fresh gated reproduction "
        "and independent review/publication pending; preserved v3/v2 pins untouched\n")
    out_path.write_text("".join(chunks), encoding="utf-8")
    print(f"run_all_rc={rc}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
