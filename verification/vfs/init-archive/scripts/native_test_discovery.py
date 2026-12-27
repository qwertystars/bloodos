#!/usr/bin/env python3
"""Static discovery of native Blood test blocks in init_vfs_tests.blood.

No Blood compiler is invoked. Extracts top-level `test "..." { ... }` blocks
from the ready source, checks exact ordered unique names, balanced block
braces, expected fixture/error pairings retained from fix and final-review,
and writes evidence/native-test-discovery.{json,txt}. Inert/static only.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

LANE = Path(__file__).resolve().parent.parent
SRC = LANE / "source"
EVIDENCE = LANE / "evidence"

EXPECTED = [
    "valid archives stage isolated VFS state with clean audit and confined paths",
    "valid symlink kind/target maps into VFS and symlink policy fails typed",
    "aliased symlink target archive fails InvalidRecord before VFS work",
    "canonical record alias rejections leave destination unchanged and retry succeeds",
    "extent trailer and target snapshot regressions leave destination unchanged and retry succeeds",
    "parent ordering duplicate paths and unsupported entries fail at parser earliest",
    "VFS capacity preflight fails atomically and exact boundaries succeed",
    "retry and unchanged destination across failures and isolated success",
    "staged root ownership and released transient handles reject stale probes",
]


def extract_blocks(text: str) -> list[dict]:
    blocks = []
    for m in re.finditer(r'(?m)^test "([^"]+)"\s*\{', text):
        name = m.group(1)
        i = text.find("{", m.start())
        depth = 0
        j = i
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        start_line = text.count("\n", 0, m.start()) + 1
        end_line = text.count("\n", 0, j) + 1
        blocks.append({
            "name": name,
            "start_line": start_line,
            "end_line": end_line,
            "balanced": depth == 0,
            "body": text[i + 1:j],
        })
    return blocks


def main() -> int:
    text = (SRC / "init_vfs_tests.blood").read_text(encoding="utf-8")
    blocks = extract_blocks(text)
    names = [b["name"] for b in blocks]
    problems = []
    if names != EXPECTED:
        problems.append(f"discovered names differ from expected: {names}")
    if len(set(names)) != len(names):
        problems.append("duplicate native test names")
    if not all(b["balanced"] for b in blocks):
        problems.append("unbalanced native test block")
    for path in ("init_vfs.blood", "demo.blood", "init_vfs_fixtures.blood"):
        other = (SRC / path).read_text(encoding="utf-8")
        if re.search(r'(?m)^test\s+"', other):
            problems.append(f"unexpected test block in {path}")
    markers = {
        "fix_lane_canonical_record_alias_block":
            "canonical record alias rejections leave destination unchanged and retry succeeds"
            in names,
        "final_review_extent_trailer_block":
            "extent trailer and target snapshot regressions leave destination unchanged and retry succeeds"
            in names,
        "long_invalid_component_fixture":
            "init_vfs.fixtures.LONG_INVALID_COMPONENT" in text,
        "parser_invalid_path":
            "init_archive.ArchiveError.InvalidPath" in text,
        "trailer_mutations":
            all(marker in text for marker in (
                "trailer_magic_bad", "trailer_name_bad", "trailer_size_bad",
                "trailer_checksum_bad", "trailer_padding_bad",
            )),
        "safeguards_unchanged_destination":
            "dest.counts() == before" in text
            and "dest.audit() == before_audit" in text,
    }
    if not all(markers.values()):
        problems.append(f"missing native markers: "
                        f"{[k for k, v in markers.items() if not v]}")
    result = {
        "scope": "static native test block discovery only; no Blood compile/VM",
        "result": "PASS" if not problems else "FAIL",
        "fixture_source": "source/init_vfs_tests.blood",
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "discovered_count": len(blocks),
        "discovered_names_ordered": names,
        "blocks": [{k: v for k, v in b.items() if k != "body"} for b in blocks],
        "markers": markers,
        "problems": problems,
    }
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / "native-test-discovery.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    lines = [
        f"Native Blood test discovery: {result['result']} "
        f"({len(blocks)} blocks)",
        f"source: source/init_vfs_tests.blood sha256: {result['sha256']}",
    ]
    for idx, b in enumerate(blocks, 1):
        lines.append(
            f"  {idx}. L{b['start_line']}-L{b['end_line']} balanced={b['balanced']} "
            f"{b['name']}"
        )
    lines.append(f"markers: {markers}")
    lines.append(f"problems: {problems}")
    (EVIDENCE / "native-test-discovery.txt").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )
    print("\n".join(lines))
    return 0 if result["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
