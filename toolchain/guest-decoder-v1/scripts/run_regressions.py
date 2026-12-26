#!/usr/bin/env python3
"""Strict built-emitter regression harness for all frozen fixture sets.

Usage:
  python3 -B scripts/run_regressions.py <fresh-boot-emit> <fresh-out-dir>
      [--root <clean-source-root>] [--log <logfile>]

Exercises all 82 frozen cases (candidate 13 incl. real guest-tasks payload,
review 14, oracle 32, got_prefix 23) plus guest-guard and published v3/v2
kernel payloads. Accepts only exit 0 with a valid ELF32 image and no stdout,
or exit 1 with no output file and the exact expected diagnostic. A stale
pre-fix emitter lacking the legacy-prefix guard is rejected by 15 fixtures.
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import package_lib as pl

HERE = pl.PKG
FIXTURES = HERE / "fixtures"

ERROR_TO_DIAGNOSTIC = {
    "syscall": "Linux syscall opcode",
    "ambiguous66": "ambiguous 66-prefixed near branch",
    "invalid_form": "invalid instruction form",
    "indirect_branch": "unsupported indirect branch",
    "unsupported": "unsupported instruction",
    "truncated": "truncated instruction",
    "overlong": "overlong instruction",
    "branch_target": "not an instruction boundary",
    "unresolved_indirect": "is not file-backed in a non-executable segment",
}


def diagnostic_for(case: dict) -> str | None:
    if "diagnostic_any" in case:
        return None  # special handling: list of alternatives
    if case.get("diagnostic"):
        return case["diagnostic"]
    if case.get("expect_error"):
        return ERROR_TO_DIAGNOSTIC.get(case["expect_error"])
    return None


def match_reject(case: dict, output: str) -> bool:
    if "diagnostic_any" in case:
        return any(tok in output for tok in case["diagnostic_any"])
    diag = diagnostic_for(case)
    return diag is not None and diag in output


def valid_emitted_image(path: Path) -> bool:
    if not path.is_file() or path.is_symlink():
        return False
    blob = path.read_bytes()
    if len(blob) < 52 or blob[:7] != b"\x7fELF\x01\x01\x01":
        return False
    e_type, e_machine, e_version = struct.unpack_from("<HHI", blob, 16)
    if (e_type, e_machine, e_version) != (2, 3, 1):
        return False
    e_phentsize, e_phnum = struct.unpack_from("<HH", blob, 42)
    if e_phentsize != 32 or e_phnum == 0:
        return False
    for i in range(e_phnum):
        off = struct.unpack_from("<I", blob, 28)[0] + i * e_phentsize
        if off + 32 > len(blob):
            return False
        p_type, p_off, _vaddr, _paddr, p_filesz = struct.unpack_from("<IIIII", blob, off)
        if p_type == 1 and p_off + p_filesz > len(blob):
            return False
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("emitter")
    ap.add_argument("out_dir")
    ap.add_argument("--root", default=None)
    ap.add_argument("--log", default=None)
    args = ap.parse_args()

    problems = pl.verify_package_pins()
    root = Path(args.root).resolve() if args.root else None
    if root is not None:
        import strict_check as sc
        problems.extend(sc.check_root(root, require_clean=True))
    if problems:
        print("run_regressions: package/root pin refusal: " + "; ".join(problems[:4]), file=sys.stderr)
        return 2

    emitter = Path(args.emitter)
    if not emitter.is_file() or emitter.is_symlink() or not (emitter.stat().st_mode & 0o111):
        print("run_regressions: emitter must be a regular executable file", file=sys.stderr)
        return 2
    emitter = emitter.resolve()

    out_dir = Path(args.out_dir)
    if out_dir.is_symlink():
        print("run_regressions: output dir symlinked", file=sys.stderr)
        return 2
    if out_dir.exists() and any(out_dir.iterdir()):
        print("run_regressions: output dir must be fresh/empty (refusing stale outputs)", file=sys.stderr)
        return 2
    out_dir.mkdir(parents=True, exist_ok=True)
    out_dir = out_dir.resolve()

    lines = []
    failures: list[dict] = []
    total = 0
    sources: list[tuple[str, Path, dict]] = []
    set_order = [
        ("candidate", FIXTURES / "candidate/manifest.json"),
        ("review", FIXTURES / "review/manifest.json"),
        ("oracle", FIXTURES / "oracle/manifest.json"),
        ("got_prefix", FIXTURES / "got_prefix/manifest.json"),
    ]
    for label, manifest_path in set_order:
        cases = json.loads(manifest_path.read_text())["cases"]
        for case in cases:
            sources.append((label, manifest_path.parent / case["file"], case))
    for label, rel in (
        ("actual", "fixtures/real/guest-guard-payload.elf"),
        ("published-v3", "boot/out/v3/kernel-payload.elf"),
        ("published-v2", "boot/out/kernel-payload.elf"),
    ):
        p = (HERE / rel) if label == "actual" else ((root or pl.find_checkout(HERE)) / rel)
        sources.append((label, p, {"file": rel, "expect": "accept"}))

    for label, src, case in sources:
        total += 1
        if not src.is_file() or src.is_symlink():
            failures.append({"label": label, "case": case["file"], "problem": "source missing/symlinked"})
            lines.append(f"FAIL {label}:{case['file']}: source missing/symlinked")
            continue
        dst = out_dir / f"{label}-{total:03d}-{src.stem}-image.elf"
        if dst.exists():
            failures.append({"label": label, "case": case["file"], "problem": "stale destination exists"})
            lines.append(f"FAIL {label}:{case['file']}: stale destination exists")
            continue
        try:
            proc = subprocess.run(
                [str(emitter), str(src), str(dst)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, timeout=10,
            )
        except subprocess.TimeoutExpired:
            failures.append({"label": label, "case": case["file"], "problem": "timeout"})
            lines.append(f"FAIL {label}:{case['file']}: timeout")
            continue
        output = proc.stdout
        expect_accept = case["expect"] == "accept"
        if expect_accept:
            ok = (
                proc.returncode == 0
                and output == ""
                and valid_emitted_image(dst)
            )
            detail = f"rc={proc.returncode} image={valid_emitted_image(dst)} output={output.strip()!r}"
        else:
            ok = (
                proc.returncode == 1
                and not dst.exists()
                and match_reject(case, output)
            )
            detail = f"rc={proc.returncode} output_exists={dst.exists()} output={output.strip()!r}"
        if ok:
            lines.append(f"PASS {label}:{case['file']}")
        else:
            failures.append({"label": label, "case": case["file"], "problem": detail})
            lines.append(f"FAIL {label}:{case['file']}: {detail}")

    summary = f"released_decoder_regressions: {total - len(failures)}/{total}"
    lines.append(summary)
    text = "\n".join(lines) + "\n"
    if args.log:
        Path(args.log).write_text(text)
    print(summary)
    for f in failures:
        print(f"FAIL {f['label']}:{f['case']}: {f['problem']}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
