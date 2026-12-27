#!/usr/bin/env python3
"""Portable-stage host-path privacy scanner for the init_vfs public package.

Rules:
- No file under the stage tree may contain absolute host paths
  (checkout root, /home/, /root/, /tmp/, /Users/, file:///).
- No stage file (including stage metadata) may contain `.bloodos/`: the public
  package is self-contained and must not point into checkout scratch.

Read-only scan. Exit 0 clean, 1 leak, 2 usage/error. No external scratch.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from root import find_checkout_root  # noqa: E402

LANE = Path(__file__).resolve().parent.parent
ROOT = find_checkout_root(LANE)

HOST_PATTERNS = [
    re.compile(re.escape(str(ROOT))),
    re.compile(r"/home/"),
    re.compile(r"/root/"),
    re.compile(r"/tmp/"),
    re.compile(r"/Users/"),
    re.compile(r"file:///"),
]
BLOODOS_RE = re.compile(r"\.bloodos/")


def scan(stage_dir: Path, checkout_root: Path | None = None) -> list[dict]:
    root = checkout_root or ROOT
    patterns = [
        re.compile(re.escape(str(root))),
        re.compile(r"/home/"),
            re.compile(r"/root/"),
        re.compile(r"/tmp/"),
        re.compile(r"/Users/"),
        re.compile(r"file:///"),
    ]
    findings: list[dict] = []
    if not stage_dir.is_dir():
        return [{"kind": "missing-stage", "file": str(stage_dir),
                 "line": 0, "text": ""}]
    for path in sorted(p for p in stage_dir.rglob("*") if p.is_file()):
        rel = path.relative_to(stage_dir).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            findings.append({"kind": "non-utf8", "file": rel,
                             "line": 0, "text": "binary/non-UTF8"})
            continue
        lines = text.splitlines()
        for lineno, line in enumerate(lines, 1):
            for pattern in patterns:
                if pattern.search(line):
                    findings.append({"kind": "host-path", "file": rel,
                                     "line": lineno, "text": line.strip()})
                    break
            if BLOODOS_RE.search(line):
                findings.append({"kind": "bloodos-path",
                                 "file": rel, "line": lineno,
                                 "text": line.strip()})
    # Validate stage metadata is parseable JSON; any .bloodos/ is rejected above.
    stage_json = stage_dir / "stage.json"
    if stage_json.is_file():
        try:
            json.loads(stage_json.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            findings.append({"kind": "bad-stage-json", "file": "stage.json",
                             "line": 0, "text": str(exc)})
    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage-dir", type=Path, default=LANE / "stage")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    stage_dir = args.stage_dir.resolve()
    findings = scan(stage_dir)
    if args.json:
        print(json.dumps({"stage": str(stage_dir), "clean": not findings,
                          "findings": findings}, indent=2, sort_keys=True))
    else:
        if not findings:
            print(f"PRIVACY-SCAN PASS {stage_dir} (0 findings)")
        else:
            for item in findings:
                print(f"PRIVACY-SCAN FAIL {item['kind']} {item['file']}:"
                      f"{item['line']} {item['text']}")
    return 0 if not findings else 1


if __name__ == "__main__":
    raise SystemExit(main())
