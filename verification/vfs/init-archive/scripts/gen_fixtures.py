#!/usr/bin/env python3
"""Generate deterministic inert synthetic newc fixtures and Blood constants.

All fixture bytes are constructed here from fixed textual descriptions; no
external tool, device, host extraction, or third-party archive is read. The
script independently checks each fixture's expected parser outcome and adapter
outcome against scripts/reference.py; ``--check`` verifies exact reproduction
without writing files.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
FIX = BASE / "fixtures"
SRC = BASE / "source"
sys.path.insert(0, str(Path(__file__).resolve().parent))

import reference as ref  # noqa: E402

ALIGN = 4
HEADER = 110


def align4(value: int) -> int:
    return (value + ALIGN - 1) & ~(ALIGN - 1)


def header(mode: int, nlink: int, size: int, name_size: int, ino: int) -> bytes:
    fields = [
        ino, mode, 0, 0, nlink, 0, size, 0, 0, 0, 0, name_size, 0,
    ]
    return b"070701" + b"".join(f"{value:08x}".encode("ascii") for value in fields)


def raw_entry(path: bytes, *, mode: int, data: bytes = b"", nlink: int = 1,
              ino: int = 1, name_field: bytes | None = None,
              declared_size: int | None = None) -> bytes:
    field = path + b"\0" if name_field is None else name_field
    size = len(data) if declared_size is None else declared_size
    out = bytearray(header(mode, nlink, size, len(field), ino))
    out += field
    out += b"\0" * (align4(len(out)) - len(out))
    out += data
    out += b"\0" * (align4(len(out)) - len(out))
    return bytes(out)


def archive(entries: list[bytes], *, trailer: bool = True) -> bytes:
    body = b"".join(entries)
    if trailer:
        body += raw_entry(b"TRAILER!!!", mode=0, nlink=1, ino=0)
    return body


DIR = 0x41ED
FILE = 0x81A4
EXEC = 0x81ED
SYMLINK = 0xA1FF


def build_fixtures() -> list[dict]:
    valid_small = archive([
        raw_entry(b"etc", mode=DIR, nlink=2, ino=1),
        raw_entry(b"etc/conf", mode=FILE, data=b"host=x\n", ino=2),
        raw_entry(b"init", mode=EXEC, data=b"run\n", ino=3),
    ])
    valid_nested = archive([
        raw_entry(b"a", mode=DIR, nlink=2, ino=1),
        raw_entry(b"a/b", mode=DIR, nlink=2, ino=2),
        raw_entry(b"a/b/f", mode=FILE, data=b"xy\n", ino=3),
        raw_entry(b"c", mode=FILE, data=b"z\n", ino=4),
    ])
    valid_symlink = archive([
        raw_entry(b"bin", mode=DIR, nlink=2, ino=1),
        raw_entry(b"bin/tool", mode=EXEC, data=b"ok\n", ino=2),
        raw_entry(b"bin/sh", mode=SYMLINK, data=b"tool", ino=3),
    ])
    valid_trailer_only = archive([], trailer=True)
    alias_symlink_traversal = archive([
        raw_entry(b"bin", mode=DIR, nlink=2, ino=1),
        raw_entry(b"bin/tool", mode=EXEC, data=b"ok\n", ino=2),
        raw_entry(b"bin/sh", mode=SYMLINK, data=b"../x", ino=3),
    ])
    duplicate_path = archive([
        raw_entry(b"d", mode=DIR, nlink=2, ino=1),
        raw_entry(b"d/f", mode=FILE, data=b"1", ino=2),
        raw_entry(b"d/f", mode=FILE, data=b"2", ino=3),
    ])
    reordered_parent = archive([
        raw_entry(b"a/b", mode=FILE, data=b"x", ino=1),
        raw_entry(b"a", mode=DIR, nlink=2, ino=2),
    ])
    parent_not_directory = archive([
        raw_entry(b"a", mode=FILE, data=b"x", ino=1),
        raw_entry(b"a/b", mode=FILE, data=b"y", ino=2),
    ])
    unsupported_device = archive([
        raw_entry(b"dev", mode=0x21A4, nlink=1, ino=1),
    ])
    unsupported_hardlink = archive([
        raw_entry(b"h", mode=FILE, data=b"x", nlink=2, ino=1),
    ])
    truncated_header = valid_small[:109]
    long_invalid_component = archive([
        raw_entry(b"a" * 16 + b"\\", mode=FILE, data=b"", ino=1),
    ])
    return [
        {
            "id": "valid_small", "bytes": valid_small, "expected_error": None,
            "covers": ["valid-import", "file-metadata", "root-and-child"],
        },
        {
            "id": "valid_nested", "bytes": valid_nested, "expected_error": None,
            "covers": ["valid-import", "parent-ordering", "capacity-boundary"],
        },
        {
            "id": "valid_symlink", "bytes": valid_symlink, "expected_error": None,
            "covers": ["valid-import", "symlink-kind", "policy"],
        },
        {
            "id": "valid_trailer_only", "bytes": valid_trailer_only,
            "expected_error": None, "covers": ["valid-import", "empty-import"],
        },
        {
            "id": "alias_symlink_traversal", "bytes": alias_symlink_traversal,
            "expected_error": "PathTraversal",
            "covers": ["aliasing", "symlink-policy", "malformed-earliest-failure"],
        },
        {
            "id": "duplicate_path", "bytes": duplicate_path,
            "expected_error": "DuplicatePath", "covers": ["duplicate-path"],
        },
        {
            "id": "reordered_parent", "bytes": reordered_parent,
            "expected_error": "MissingParentDirectory",
            "covers": ["parent-ordering"],
        },
        {
            "id": "parent_not_directory", "bytes": parent_not_directory,
            "expected_error": "ParentNotDirectory",
            "covers": ["parent-ordering"],
        },
        {
            "id": "unsupported_device", "bytes": unsupported_device,
            "expected_error": "UnsupportedType", "covers": ["unsupported-entry"],
        },
        {
            "id": "unsupported_hardlink", "bytes": unsupported_hardlink,
            "expected_error": "HardLinkUnsupported",
            "covers": ["unsupported-entry"],
        },
        {
            "id": "truncated_header", "bytes": truncated_header,
            "expected_error": "TruncatedHeader",
            "covers": ["malformed-earliest-failure"],
        },
        {
            "id": "long_invalid_component", "bytes": long_invalid_component,
            "expected_error": "InvalidPath",
            "covers": ["malformed-earliest-failure", "path-policy"],
        },
    ]


POLICY_CASES = [
    {
        "id": "symlinks_disabled",
        "fixture": "valid_symlink",
        "policy": {"allow_symlinks": False},
        "expected_error": "SymlinksDisabled",
    },
]


def blood_const_name(fixture_id: str) -> str:
    return fixture_id.upper()


def render_blood(fixtures: list[dict]) -> str:
    lines = [
        "/// Generated by scripts/gen_fixtures.py; do not hand-edit.",
        "/// Deterministic inert synthetic newc archives for adapter regression tests.",
        "namespace init_vfs.fixtures;",
        "",
    ]
    for item in fixtures:
        raw = item["bytes"]
        name = blood_const_name(item["id"])
        lines.append(f"/// {item['id']}: {len(raw)} inert synthetic bytes.")
        lines.append(f"pub const {name}: [u8; {len(raw)}] = [")
        for start in range(0, len(raw), 12):
            chunk = raw[start:start + 12]
            rendered = ", ".join(f"0x{byte:02x}u8" for byte in chunk)
            lines.append(f"    {rendered},")
        lines.append("];")
        lines.append(f"pub const {name}_LEN: u64 = {len(raw)}u64;")
        lines.append("")
    return "\n".join(lines)


def manifest_text(fixtures: list[dict]) -> str:
    items = []
    for item in fixtures:
        raw = item["bytes"]
        expected_error = item["expected_error"]
        items.append({
            "id": item["id"],
            "file": item["id"] + ".newc",
            "constant": blood_const_name(item["id"]),
            "size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "expected_ok": expected_error is None,
            "expected_error": expected_error,
            "covers": item["covers"],
        })
    data = {
        "schema": 1,
        "generator": "scripts/gen_fixtures.py",
        "fixtures": items,
        "policy_cases": POLICY_CASES,
    }
    return json.dumps(data, indent=2, sort_keys=True) + "\n"


def sha_manifest(fixtures: list[dict], manifest_json: str) -> str:
    entries = []
    for item in fixtures:
        raw = item["bytes"]
        entries.append((item["id"] + ".newc", hashlib.sha256(raw).hexdigest()))
    entries.append(("MANIFEST.json", hashlib.sha256(manifest_json.encode()).hexdigest()))
    return "".join(f"{digest}  {name}\n" for name, digest in sorted(entries))


def check_fixture_expectations(fixtures: list[dict]) -> list[str]:
    errors = []
    by_id = {item["id"]: item for item in fixtures}
    valid_config = ref.default_config()
    for item in fixtures:
        raw = item["bytes"]
        try:
            index = ref.parse_newc(raw)
            got_error = None
            entry_count = index["count"]
        except ref.ArchiveReject as exc:
            got_error = exc.code
            entry_count = None
        if got_error != item["expected_error"]:
            errors.append(
                f"{item['id']}: expected parse error {item['expected_error']} got {got_error}"
            )
        if item["expected_error"] is None:
            if not (1 + entry_count <= valid_config["max_nodes"]
                    and 1 + entry_count <= valid_config["max_handles"]):
                errors.append(f"{item['id']}: fixture too large for default test config")
            outcome = ref.run_case(raw, config=valid_config)
            if not outcome["ok"] or outcome["entries"] != entry_count:
                errors.append(f"{item['id']}: adapter did not accept valid fixture: {outcome}")
        else:
            outcome = ref.run_case(raw, config=valid_config)
            if outcome != {"ok": False, "cause": "Archive", "code": item["expected_error"]}:
                errors.append(
                    f"{item['id']}: adapter earliest failure mismatch: {outcome}"
                )
    for case in POLICY_CASES:
        raw = by_id[case["fixture"]]["bytes"]
        try:
            ref.parse_newc(raw, case["policy"])
            got_error = None
        except ref.ArchiveReject as exc:
            got_error = exc.code
        if got_error != case["expected_error"]:
            errors.append(
                f"policy {case['id']}: expected {case['expected_error']} got {got_error}"
            )
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()

    fixtures = build_fixtures()
    errors = check_fixture_expectations(fixtures)
    if errors:
        for err in errors:
            print(f"FAIL {err}")
        return 1

    expected_files = {
        item["id"] + ".newc": item["bytes"] for item in fixtures
    }
    manifest_json = manifest_text(fixtures)
    expected_files["MANIFEST.json"] = manifest_json.encode("utf-8")
    expected_files["MANIFEST.sha256"] = sha_manifest(fixtures, manifest_json).encode("utf-8")
    blood_text = render_blood(fixtures)

    if args.check:
        problems = []
        for name, data in expected_files.items():
            path = FIX / name
            if not path.is_file():
                problems.append(f"missing fixtures/{name}")
            elif path.read_bytes() != data:
                problems.append(f"stale fixtures/{name}")
        extra_newc = sorted(
            p.name for p in FIX.glob("*.newc") if p.name not in expected_files
        )
        if extra_newc:
            problems.append(f"unexpected fixtures: {extra_newc}")
        generated_path = SRC / "init_vfs_fixtures.blood"
        if not generated_path.is_file():
            problems.append("missing source/init_vfs_fixtures.blood")
        elif generated_path.read_text(encoding="utf-8") != blood_text:
            problems.append("stale source/init_vfs_fixtures.blood")
        if problems:
            for problem in problems:
                print(f"FAIL {problem}")
            return 1
        print(f"gen-check: PASS ({len(fixtures)} inert fixtures deterministic)")
        return 0

    FIX.mkdir(parents=True, exist_ok=True)
    for name, data in expected_files.items():
        (FIX / name).write_bytes(data)
    (SRC / "init_vfs_fixtures.blood").write_text(blood_text, encoding="utf-8")
    print(
        f"generated {len(fixtures)} inert fixtures, manifests, and "
        "source/init_vfs_fixtures.blood"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
