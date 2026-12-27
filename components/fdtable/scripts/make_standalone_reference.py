#!/usr/bin/env python3
"""Validate the pinned public direct-x64 type-glue and VFS pattern reference.

The stored `references/standalone_glue.json` records public-safe labels,
source SHA-256 hashes, line numbers, and excerpts from the inspected pinned
Blood dev compiler source and known successful published VFS/pipe standalone
patterns; internal snapshot path prefixes were removed in this public copy and
source/public hashes are documented in `REFERENCES.md`. When a referenced
public repository file is present locally, its hash and line excerpt are also
verified. No compiler is run and this public candidate never regenerates the
reference from host scratch.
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
TARGET = LANE / "references/standalone_glue.json"
ANCHORS = [
    {
        "key": "x64_standalone_rejects_type_glue",
        "group": "pinned_compiler",
        "label": "pinned Blood dev compiler/emit/dev/x64.blood",
        "path": "blood-dev-full/compiler/emit/dev/x64.blood",
        "line": 155,
        "excerpt": 'if units.pool.defs.len() != 0u64 { return .Err("requires LLVM-generated type glue") }',
        "meaning": "direct-x64 standalone rejects any non-empty units.pool.defs type-glue pool.",
    },
    {
        "key": "dev_type_glue_scans_register_types",
        "group": "pinned_compiler",
        "label": "pinned Blood dev compiler/llvm/llvm_unit/decls.blood",
        "path": "blood-dev-full/compiler/llvm/llvm_unit/decls.blood",
        "line": 680,
        "excerpt": "if owns_buf(m, ty, mut memo.abi) { let _ = intern_glue_indexed(mut ids, mut glue_idx, m, mut memo.abi, ty) }",
        "meaning": "dev_type_glue interns glue for every owning-buffer function register type.",
    },
    {
        "key": "dev_type_glue_scans_slot_types",
        "group": "pinned_compiler",
        "label": "pinned Blood dev compiler/llvm/llvm_unit/decls.blood",
        "path": "blood-dev-full/compiler/llvm/llvm_unit/decls.blood",
        "line": 683,
        "excerpt": "if owns_buf(m, s.ty, mut memo.abi) { let _ = intern_glue_indexed(mut ids, mut glue_idx, m, mut memo.abi, s.ty) }",
        "meaning": "dev_type_glue also interns glue for every owning-buffer function slot type.",
    },
    {
        "key": "str_counts_as_owning_buffer",
        "group": "pinned_compiler",
        "label": "pinned Blood dev compiler/codegen/ownership.blood",
        "path": "blood-dev-full/compiler/codegen/ownership.blood",
        "line": 589,
        "excerpt": ".Str => true",
        "meaning": "the ownership analysis treats str as owning a buffer (retain/drop glue needed).",
    },
    {
        "key": "coerce_bytes_to_slice",
        "group": "pinned_compiler",
        "label": "pinned Blood dev compiler/check/expr/coerce.blood",
        "path": "blood-dev-full/compiler/check/expr/coerce.blood",
        "line": 604,
        "excerpt": "priv fn coerce_bytes_to_slice(env: Env, mut s: State, value: u32, slice_ty: blood.TyId, origin: std.meta.Expr) -> u32 fails { blood.Rejected, blood.Unsupported } {",
        "meaning": "a UTF-8 b\"...\" literal directly under a [u8] slot enters coerce_bytes_to_slice.",
    },
    {
        "key": "coerce_bytes_makes_temporary_str",
        "group": "pinned_compiler",
        "label": "pinned Blood dev compiler/check/expr/coerce.blood",
        "path": "blood-dev-full/compiler/check/expr/coerce.blood",
        "line": 606,
        "excerpt": "let text: str = try { std.text.from_utf8(bytes)? } catch { std.Malformed { .. } => return value }",
        "meaning": "UTF-8 bytes become a temporary str value, which owns buffer type glue.",
    },
    {
        "key": "vfs_demo_fixed_byte_array",
        "group": "known_successful_pattern",
        "label": "published components/vfs/demo.blood fixed byte array",
        "path": "components/vfs/demo.blood",
        "line": 21,
        "excerpt": "let name_f = [102u8]",
        "meaning": "successful VFS standalone demo binds a fixed integer byte array local.",
    },
    {
        "key": "vfs_demo_fixed_array_create_file",
        "group": "known_successful_pattern",
        "label": "published components/vfs/demo.blood create_file call",
        "path": "components/vfs/demo.blood",
        "line": 25,
        "excerpt": "let _f = v.create_file(alice, a, name_f)?",
        "meaning": "successful VFS standalone demo passes the fixed array local to create_file.",
    },
    {
        "key": "vfs_demo_fixed_array_path",
        "group": "known_successful_pattern",
        "label": "published components/vfs/demo.blood Path.from_bytes call",
        "path": "components/vfs/demo.blood",
        "line": 33,
        "excerpt": "let abs_af = vfs.Path.from_bytes(abs_af_bytes)?",
        "meaning": "successful VFS standalone demo passes a fixed integer byte array local to Path.from_bytes.",
    },
    {
        "key": "vfs_evidence_standalone_pass",
        "group": "known_successful_pattern",
        "label": "published components/vfs/evidence/test-run.txt standalone pass",
        "path": "components/vfs/evidence/test-run.txt",
        "line": 22,
        "excerpt": "PASS standalone build",
        "meaning": "published VFS independent test-run records direct-x64 standalone build success.",
    },
    {
        "key": "pipe_demo_typed_local_byte_array",
        "group": "known_successful_pattern",
        "label": "published components/pipe/demo.blood typed local byte array",
        "path": "components/pipe/demo.blood",
        "line": 25,
        "excerpt": 'let hello: [u8; 5] = b"hello"',
        "meaning": "successful pipe standalone demo binds bytes to a typed fixed-array local rather than a temporary str argument.",
    },
]


def sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_reference(ref: dict) -> list[str]:
    errors = []
    if ref.get("schema") != 1 or not ref.get("ok"):
        errors.append("reference schema/ok invalid")
    anchors = ref.get("anchors", {})
    for spec in ANCHORS:
        row = anchors.get(spec["key"])
        if not row:
            errors.append(f"missing reference anchor: {spec['key']}")
            continue
        for field in ("group", "label", "path", "sha256", "line", "excerpt", "meaning"):
            if not row.get(field):
                errors.append(f"reference anchor missing {field}: {spec['key']}")
        if row.get("group") != spec["group"]:
            errors.append(f"reference anchor group mismatch: {spec['key']}")
        if row.get("excerpt") != spec["excerpt"] or row.get("line") != spec["line"]:
            errors.append(f"reference anchor excerpt/line mismatch: {spec['key']}")
        if row.get("path") != spec["path"]:
            errors.append(f"reference anchor path mismatch: {spec['key']}")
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
        print("standalone-reference: FAIL public candidate validates pinned metadata only; regenerate in owner lane",
              file=sys.stderr)
        return 1
    if not TARGET.is_file():
        print("standalone-reference: FAIL missing reference", file=sys.stderr)
        return 1
    ref = json.loads(TARGET.read_text(encoding="utf-8"))
    errors = validate_reference(ref)
    for err in errors:
        print(f"ERROR {err}", file=sys.stderr)
    print(f"standalone-reference: {'PASS' if not errors else 'FAIL'} "
          f"anchors={len(ref.get('anchors', {}))} errors={len(errors)}")
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
