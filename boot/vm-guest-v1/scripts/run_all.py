#!/usr/bin/env python3
"""Run the complete lightweight vm-guest-v1 suite and collect sanitized evidence.

Cheapest first, stop at first failure. Writes the generated evidence file
(`boot/vm-guest-v1/evidence/static-checks.txt` by default). No Blood compiler,
build, QEMU, host scope, Git write, network, delegation, or external scratch.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
SCRIPT = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT))
from overlay_paths import base_from_script, find_repo_root, SCRATCH_REL  # noqa: E402

BASE = base_from_script(Path(__file__).resolve())
REPO = find_repo_root(BASE)
DEFAULT_OUT = BASE / "evidence" / "static-checks.txt"
HOST_HOME_PREFIX = "/" + "home/"
HOST_HOME_RE = re.compile(re.escape(HOST_HOME_PREFIX) + r"[^/\s]+")


def sanitize(text: str) -> str:
    text = text.replace(str(REPO), "<checkout>")
    text = text.replace(str(BASE), "<overlay>")
    text = HOST_HOME_RE.sub("<home>", text)
    return text


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    args = parser.parse_args()
    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = REPO / out_path
    out_path = out_path.resolve()
    allowed_roots = (BASE, REPO / SCRATCH_REL)
    if not any(out_path == root or root in out_path.parents for root in allowed_roots):
        raise SystemExit("run_all: evidence output must stay inside overlay or lane scratch")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    scripts = SCRIPT
    checks = [
        ("provenance-check", [sys.executable, "-B", str(scripts / "write_provenance.py"), "--check"]),
        ("static-review", [sys.executable, "-B", str(scripts / "static_review.py")]),
        ("independent-fixtures", [sys.executable, "-B", str(scripts / "independent_fixtures.py")]),
        ("reference-model", [sys.executable, "-B", str(scripts / "reference_model_test.py")]),
        ("independent-oracle", [sys.executable, "-B", str(scripts / "model_tests.py")]),
        ("mutation-check", [sys.executable, "-B", str(scripts / "mutation_check.py")]),
        ("negative-regressions", [sys.executable, "-B", str(scripts / "negative_tests.py")]),
        ("verify-overlay", [sys.executable, "-B", str(scripts / "verify_overlay.py")]),
    ]
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    chunks: list[str] = []
    rc = 0
    stopped_at = None
    for label, argv in checks:
        proc = subprocess.run(argv, cwd=str(REPO), env=env,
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
    chunks.append(
        f"run_all_rc={rc}\n"
        f"stopped_at={stopped_at or 'none'}\n"
        "scope=lightweight host-side checks only; no Blood compiler/build/QEMU/scope/Git/delegation\n"
        "runtime=heavy compile/host-tests/emit/QEMU pending; planning-only non-claims retained\n")
    out_path.write_text("".join(chunks), encoding="utf-8")
    print(f"run_all_rc={rc}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
