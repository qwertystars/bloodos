#!/usr/bin/env python3
"""Public-tree privacy and packaging scan for the components/fdtable candidate.

Rejects host home/checkout paths, account names, private-key headers, raw
numeric scope/uid identifiers, raw lane temp PIDs, internal scratch-lane path
tokens in active files (historical repository-relative labels are allowed only
under `provenance/`), symlinks, bytecode/temp clutter, and binary/NUL/non-UTF-8
files.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import public_paths as pp  # noqa: E402

HOME_PATH_RE = re.compile(r"/(?:home|Users)/[A-Za-z0-9._-]+")
WIN_PATH_RE = re.compile(r"[A-Za-z]:\\Users\\[A-Za-z0-9._-]+")
PRIVATE_KEY_RE = re.compile(r"BEGIN [A-Z ]+PRIVATE KEY")
UID_SCOPE_RE = re.compile(r"bloodos-heavy-[0-9]+\.scope")
UID_SLICE_RE = re.compile(r"\buser-[0-9]+\.slice\b|\buser@[0-9]+\.service\b")
HOST_SCOPE_RE = re.compile(r"\bptyxis-spawn-[0-9a-f-]{36}\b")
LANE_PID_RE = re.compile(r"\bbloodos-fdtable-lane-[0-9]+\b")
INTERNAL_TOKEN_RE = re.compile(r"\." + "bloodos/work/")


def _username_pattern() -> re.Pattern[str] | None:
    names = {os.environ.get("USER", ""), os.environ.get("LOGNAME", "")}
    try:
        import getpass
        names.add(getpass.getuser())
    except Exception:  # noqa: BLE001
        pass
    names = sorted(n for n in names if n and len(n) >= 2 and n not in {"root"})
    if not names:
        return None
    return re.compile(r"\b(?:" + "|".join(re.escape(n) for n in names) + r")\b")


def scan_tree(lane: Path, root: Path) -> tuple[list[str], dict]:
    findings: list[str] = []
    allowed_internal: list[str] = []
    user_re = _username_pattern()
    root_text = str(root.resolve())
    for path in sorted(lane.rglob("*")):
        rel = path.relative_to(lane).as_posix()
        if path.is_symlink():
            findings.append(f"symlink:{rel}")
            continue
        if path.is_dir():
            if path.name.startswith(".tmp-") or path.name == "__pycache__":
                findings.append(f"clutter-dir:{rel}")
            continue
        rel_parts = Path(rel).parts
        if "__pycache__" in rel_parts or path.suffix == ".pyc":
            findings.append(f"bytecode:{rel}")
            continue
        if any(part.startswith(".tmp-") for part in rel_parts):
            findings.append(f"temp-clutter:{rel}")
            continue
        data = path.read_bytes()
        if data.startswith(b"\x7fELF") or b"\x00" in data:
            findings.append(f"binary-or-nul:{rel}")
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            findings.append(f"non-utf8:{rel}")
            continue
        if HOME_PATH_RE.search(text):
            findings.append(f"host-path:{rel}")
        if WIN_PATH_RE.search(text):
            findings.append(f"windows-host-path:{rel}")
        if user_re is not None and user_re.search(text):
            findings.append(f"account-name:{rel}")
        if PRIVATE_KEY_RE.search(text):
            findings.append(f"private-key:{rel}")
        if UID_SCOPE_RE.search(text):
            findings.append(f"uid-scope-leak:{rel}")
        if UID_SLICE_RE.search(text):
            findings.append(f"uid-slice-leak:{rel}")
        if HOST_SCOPE_RE.search(text):
            findings.append(f"host-scope-leak:{rel}")
        if LANE_PID_RE.search(text):
            findings.append(f"lane-pid-leak:{rel}")
        if root_text and len(root_text) > 12 and root_text in text:
            findings.append(f"checkout-absolute-path:{rel}")
        if INTERNAL_TOKEN_RE.search(text):
            if rel.startswith("provenance/"):
                allowed_internal.append(rel)
            else:
                findings.append(f"internal-scratch-token:{rel}")
    return findings, {
        "files": sum(1 for p in lane.rglob("*") if p.is_file()),
        "historical_internal_token_files": sorted(set(allowed_internal)),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lane", type=Path, default=LANE)
    args = parser.parse_args()
    lane = args.lane.resolve()
    root = pp.find_checkout_root(HERE)
    findings, meta = scan_tree(lane, root)
    lines = ["privacy check: " + ("PASS" if not findings else "FAIL")]
    if findings:
        lines.extend("FAIL " + item for item in findings[:80])
    lines.append(
        f"files_scanned={meta['files']} "
        f"historical_internal_token_files={len(meta['historical_internal_token_files'])}")
    for rel in meta["historical_internal_token_files"]:
        lines.append(f"historical-internal-token-allowed:{rel}")
    text = "\n".join(lines) + "\n"
    evidence = lane / "evidence"
    if evidence.is_dir():
        (evidence / "privacy.txt").write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if not findings else 1


if __name__ == "__main__":
    raise SystemExit(main())
