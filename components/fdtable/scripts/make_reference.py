#!/usr/bin/env python3
"""Validate the pinned public grammar reference for failing-call propagation.

The stored `references/propagation_grammar.json` contains public-safe labels,
source SHA-256 hashes, line numbers, and excerpts from the pinned Blood v0.0.23
skill docs and inspected Blood dev source; internal snapshot path prefixes were
removed in this public copy and source/public hashes are documented in
`REFERENCES.md`. When a referenced public repository file is present locally,
its hash and line excerpt are also verified. No compiler is run and this
public candidate never regenerates the reference from host scratch.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import public_paths as pp  # noqa: E402

ROOT = pp.find_checkout_root(HERE)
TARGET = LANE / "references/propagation_grammar.json"
SOURCES = [
    {
        "key": "pinned_v0_0_23_skill_language",
        "label": "pinned Blood v0.0.23 skill references/language.md",
        "path": "bloodos-toolchain/v0.0.23/share/skill/references/language.md",
        "line": 221,
        "excerpt": "Declare the failures a function propagates in its `fails` row. Tests infer their failure rows. `?` passes a failure up",
        "meaning": "failing functions declare a fails row, and callers propagate failures explicitly with `?`; there is no implicit tail-call propagation.",
    },
    {
        "key": "pinned_dev_guide_effects",
        "label": "inspected Blood dev docs/guide/effects.md",
        "path": "blood-dev-full/docs/guide/effects.md",
        "line": 46,
        "excerpt": "`?` propagates. On a `Result<T, E>` it returns `.Err(e)` if the fn returns a `Result`",
        "meaning": "`?` is the explicit propagation operator; `try f()`/`??` are explicit handlers; `try { .. }` only catches failures raised with `?`/`fail`.",
    },
    {
        "key": "pinned_dev_compiler_propagate",
        "label": "inspected Blood dev compiler/check/fails/propagate.blood",
        "path": "blood-dev-full/compiler/check/fails/propagate.blood",
        "line": 467,
        "excerpt": "only catches failures raised with `?` or `fail`; add `?` to this call so `try` catches it",
        "meaning": "compiler diagnostic text confirms even calls inside try blocks need explicit `?` so try catches them; tail position is not implicit propagation.",
    },
]


def sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_reference(ref: dict) -> list[str]:
    errors = []
    if ref.get("schema") != 1 or not ref.get("ok"):
        errors.append("reference schema/ok invalid")
    rules = ref.get("rules", {})
    for spec in SOURCES:
        row = rules.get(spec["key"])
        if not row:
            errors.append(f"missing reference rule: {spec['key']}")
            continue
        for field in ("label", "path", "sha256", "line", "excerpt", "meaning"):
            if not row.get(field):
                errors.append(f"reference rule missing {field}: {spec['key']}")
        if row.get("group") is not None and row.get("group") != spec.get("group"):
            errors.append(f"reference rule group mismatch: {spec['key']}")
        if row.get("excerpt") != spec["excerpt"] or row.get("line") != spec["line"]:
            errors.append(f"reference rule excerpt/line mismatch: {spec['key']}")
        if row.get("path") != spec["path"]:
            errors.append(f"reference rule path mismatch: {spec['key']}")
        path = ROOT / spec["path"]
        if path.is_file():
            if sha_file(path) != row.get("sha256"):
                errors.append(f"reference source hash drift: {spec['key']}")
            lines = path.read_text(encoding="utf-8").splitlines()
            line_text = lines[spec["line"] - 1] if 0 < spec["line"] <= len(lines) else ""
            if spec["excerpt"] not in line_text:
                errors.append(f"reference source excerpt drift: {spec['key']}")
    return errors


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if args.write:
        print("propagation-reference: FAIL public candidate validates pinned metadata only; regenerate in owner lane",
              file=sys.stderr)
        return 1
    if not TARGET.is_file():
        print("propagation-reference: FAIL missing reference", file=sys.stderr)
        return 1
    ref = json.loads(TARGET.read_text(encoding="utf-8"))
    errors = validate_reference(ref)
    for err in errors:
        print(f"ERROR {err}", file=sys.stderr)
    print(f"propagation-reference: {'PASS' if not errors else 'FAIL'} "
          f"rules={len(ref.get('rules', {}))} errors={len(errors)}")
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
