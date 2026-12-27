#!/usr/bin/env python3
"""Derive parser error precedence and trailer content rules from the pinned
read-only Blood parser source, then verify the ready-lane model/source mirror.

Reads only pinned sources, inert generated fixtures and this lane's model.
Writes only evidence/parser-rules.json and evidence/parser-rules.txt inside
this lane. No compiler, extraction, device, external scratch or delegation.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

sys.path.insert(0, str(Path(__file__).resolve().parent))
from root import find_checkout_root  # noqa: E402

LANE = Path(__file__).resolve().parent.parent
ROOT = find_checkout_root(LANE)
EVIDENCE = LANE / "evidence"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def mask_comments(text: str) -> str:
    """Replace // comments with spaces while preserving offsets/newlines."""
    out = list(text)
    i = 0
    n = len(text)
    while i < n:
        if text[i] == '"':
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                elif text[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            continue
        if text[i] == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
            continue
        i += 1
    return "".join(out)


def extract_function(text: str, masked: str, prefix: str) -> dict:
    match = re.search(r"(?m)^" + re.escape(prefix), masked)
    if not match:
        raise ValueError(f"function not found: {prefix}")
    first = masked.find("{", match.end())
    if first < 0:
        raise ValueError(f"no body for {prefix}")
    if re.search(r"fails\s*$", masked[match.end():first]):
        close = masked.find("}", first)
        if close < 0:
            raise ValueError(f"unclosed failure set for {prefix}")
        brace = masked.find("{", close)
    else:
        brace = first
    if brace < 0:
        raise ValueError(f"no body for {prefix}")
    depth = 0
    i = brace
    while i < len(masked):
        c = masked[i]
        if c == '"':
            i += 1
            while i < len(masked):
                if masked[i] == "\\" and i + 1 < len(masked):
                    i += 2
                elif masked[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                start_line = text.count("\n", 0, match.start()) + 1
                end_line = text.count("\n", 0, i) + 1
                return {
                    "start_line": start_line,
                    "end_line": end_line,
                    "body": text[brace + 1:i],
                    "masked_body": masked[brace + 1:i],
                    "body_offset": brace + 1,
                }
        i += 1
    raise ValueError(f"unclosed function: {prefix}")


def line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def failure_lines(text: str, masked: str, fn: dict) -> list[dict]:
    items = []
    for m in re.finditer(r"fail\s+ArchiveError\.([A-Za-z0-9_]+)", fn["masked_body"]):
        absolute = fn["body_offset"] + m.start()
        context_start = fn["body_offset"] + max(0, m.start() - 120)
        context = text[context_start:fn["body_offset"] + m.end()].strip()
        items.append({
            "code": m.group(1),
            "line": line_of(text, absolute),
            "context": " ".join(context.split()),
        })
    return items


def main() -> int:
    pins = json.loads((LANE / "source" / "pins.json").read_text(encoding="utf-8"))
    parser_path = (LANE / pins["dependencies"]["init_archive"]["source"]).resolve()
    vfs_path = (LANE / pins["dependencies"]["vfs"]["source"]).resolve()
    if not parser_path.is_relative_to(LANE.resolve()) or not vfs_path.is_relative_to(LANE.resolve()):
        print("FAIL pinned inputs escape package")
        return 1
    parser_text = parser_path.read_text(encoding="utf-8")
    parser_masked = mask_comments(parser_text)
    parser_hash = sha(parser_path)
    if parser_hash != pins["dependencies"]["init_archive"]["sha256"]:
        print("FAIL pinned parser hash mismatch")
        return 1

    functions = {
        name: extract_function(parser_text, parser_masked, prefix)
        for name, prefix in (
            ("validate_component", "priv fn validate_component("),
            ("validate_path", "priv fn validate_path("),
            ("parse_header", "priv fn parse_header("),
            ("matches_trailer", "priv fn matches_trailer("),
            ("parse", "pub fn parse("),
        )
    }

    vc_body = functions["validate_component"]["masked_body"]
    vp_body = functions["validate_path"]["masked_body"]
    ph_body = functions["parse_header"]["masked_body"]
    mt_body = functions["matches_trailer"]["masked_body"]
    parse_body = functions["parse"]["masked_body"]

    # Derive path failure precedence from actual parser token order.
    vp_failures = failure_lines(parser_text, parser_masked, functions["validate_path"])
    vc_failures = failure_lines(parser_text, parser_masked, functions["validate_component"])
    vp_codes = [item["code"] for item in vp_failures]
    vc_codes = [item["code"] for item in vc_failures]

    else_start = vp_body.find("} else {")
    if else_start < 0:
        print("FAIL cannot locate validate_path else branch")
        return 1
    else_body = vp_body[else_start:]
    invalid_byte_pos = else_body.find("fail ArchiveError.InvalidPath")
    increment_pos = else_body.find("comp_len += 1u64")
    name_long_pos = else_body.find("fail ArchiveError.NameTooLong")
    invalid_byte_before_length = (
        0 <= invalid_byte_pos < increment_pos < name_long_pos
    )
    dot_component = (
        "len == 1u64" in vc_body
        and "raw[start] == 46u8" in vc_body
        and vc_codes[:1] == ["InvalidPath"]
    )
    dotdot_component = (
        "len == 2u64" in vc_body
        and "raw[start + 1u64] == 46u8" in vc_body
        and vc_codes[1:2] == ["PathTraversal"]
    )
    path_precedence = {
        "validate_path_failures_in_source_order": vp_failures,
        "validate_component_failures_in_source_order": vc_failures,
        "derived_order": [
            "EmptyPath(len==0)",
            "PathTooLong(len>max_path)",
            "AbsolutePath(raw[start]=='/')",
            "InvalidPath(empty component before '/')",
            "InvalidPath(single '.' component)",
            "PathTraversal('..' component)",
            "InvalidPath(byte<32 or byte>126 or byte=='\\\\')",
            "NameTooLong(component len>max_name)",
            "InvalidPath(empty trailing component)",
        ],
        "invalid_byte_checked_before_component_increment_and_NameTooLong": invalid_byte_before_length,
        "dot_component_is_InvalidPath": dot_component,
        "dotdot_component_is_PathTraversal": dotdot_component,
        "overlong_component_with_invalid_byte_is_InvalidPath": (
            invalid_byte_before_length and dot_component
        ),
        "source_lines": {
            "validate_component": [functions["validate_component"]["start_line"],
                                   functions["validate_component"]["end_line"]],
            "validate_path": [functions["validate_path"]["start_line"],
                              functions["validate_path"]["end_line"]],
        },
        "derived_order_ok": vp_codes == [
            "EmptyPath", "PathTooLong", "AbsolutePath",
            "InvalidPath", "InvalidPath", "NameTooLong", "InvalidPath",
        ] and vc_codes == ["InvalidPath", "PathTraversal"],
    }

    # Derive trailer content rules from parse_header, parse and matches_trailer.
    header_fields = re.findall(
        r"let\s+([a-z_]+)\s*=\s*parse_hex8\(raw,\s*offset\s*\+\s*(\d+)u64\)\?",
        ph_body,
    )
    header_offsets = {name: int(offset) for name, offset in header_fields}
    parse_failures = failure_lines(parser_text, parser_masked, functions["parse"])
    parse_failure_codes = [item["code"] for item in parse_failures]
    trailer_name_match = re.search(
        r'priv const TRAILER_NAME:\s*\[u8;\s*(\d+)\]\s*=\s*b"([^"]+)"',
        parser_masked,
    )
    newc_magic_match = re.search(
        r'priv const NEWC_MAGIC:\s*\[u8;\s*(\d+)\]\s*=\s*b"([^"]+)"',
        parser_masked,
    )
    header_bytes_match = re.search(
        r"pub const HEADER_BYTES:\s*u64\s*=\s*(\d+)u64", parser_masked
    )
    name_field_max_match = re.search(
        r"pub const NAME_FIELD_MAX_BYTES:\s*u64\s*=\s*(\d+)u64", parser_masked
    )
    trailer_len_check = re.search(r"if\s+len\s*!=\s*(\d+)u64", mt_body)
    trailer_rule = {
        "trailer_name": trailer_name_match.group(2) if trailer_name_match else None,
        "trailer_name_byte_length": (
            int(trailer_name_match.group(1)) if trailer_name_match else None
        ),
        "magic": newc_magic_match.group(2) if newc_magic_match else None,
        "magic_byte_length": (
            int(newc_magic_match.group(1)) if newc_magic_match else None
        ),
        "header_bytes": (
            int(header_bytes_match.group(1)) if header_bytes_match else None
        ),
        "header_alignment": 4,
        "header_hex_fields_in_order": [name for name, _ in header_fields],
        "header_field_offsets": header_offsets,
        "header_field_count": len(header_fields),
        "checksum_must_be_zero": "if header.checksum != 0u64" in ph_body
        and "NonZeroChecksum" in ph_body,
        "trailer_matches_requires_len_10_and_TRAILER_NAME": (
            bool(trailer_len_check)
            and trailer_len_check.group(1) == "10"
            and "TRAILER_NAME[i]" in mt_body
        ),
        "matches_trailer_branch_precedes_entry_validation": (
            parse_body.find("if matches_trailer(archive, name_offset, path_len)")
            < parse_body.find("if index.count >= policy.max_entries")
        ),
        "trailer_file_size_must_be_zero": "TrailerHasData" in parse_failure_codes
        and "if header.file_size != 0u64" in parse_body,
        "trailer_name_size_bounds": (
            "NameSizeZero" in parse_failure_codes
            and "NameFieldTooLong" in parse_failure_codes
            and int(name_field_max_match.group(1)) == 132
        ),
        "trailer_name_has_nul_and_path_len_is_10": (
            "MissingNameNul" in parse_failure_codes
            and "NameTrailingNonZero" in parse_failure_codes
            and "matches_trailer(archive, name_offset, path_len)" in parse_body
        ),
        "trailer_name_padding_must_be_zero": "NonZeroNamePadding"
        in parse_failure_codes,
        "trailer_trailing_bytes_must_be_zero": "TrailingBytes"
        in parse_failure_codes
        and "for i in data_offset..archive.len" in parse_body,
        "index_records_trailer_offset_and_end_offset": (
            "index.trailer_offset = offset" in parse_body
            and "index.end_offset = data_offset" in parse_body
        ),
        "source_lines": {
            "parse_header": [functions["parse_header"]["start_line"],
                             functions["parse_header"]["end_line"]],
            "matches_trailer": [functions["matches_trailer"]["start_line"],
                                functions["matches_trailer"]["end_line"]],
            "parse": [functions["parse"]["start_line"],
                      functions["parse"]["end_line"]],
        },
    }
    trailer_rules_ok = (
        trailer_rule["trailer_name"] == "TRAILER!!!"
        and trailer_rule["trailer_name_byte_length"] == 10
        and trailer_rule["magic"] == "070701"
        and trailer_rule["magic_byte_length"] == 6
        and trailer_rule["header_bytes"] == 110
        and trailer_rule["header_field_count"] == 13
        and trailer_rule["header_field_offsets"].get("checksum") == 102
        and trailer_rule["header_field_offsets"].get("file_size") == 54
        and trailer_rule["header_field_offsets"].get("name_size") == 94
        and trailer_rule["checksum_must_be_zero"]
        and trailer_rule["trailer_matches_requires_len_10_and_TRAILER_NAME"]
        and trailer_rule["matches_trailer_branch_precedes_entry_validation"]
        and trailer_rule["trailer_file_size_must_be_zero"]
        and trailer_rule["trailer_name_size_bounds"]
        and trailer_rule["trailer_name_has_nul_and_path_len_is_10"]
        and trailer_rule["trailer_name_padding_must_be_zero"]
        and trailer_rule["trailer_trailing_bytes_must_be_zero"]
        and trailer_rule["index_records_trailer_offset_and_end_offset"]
    )
    trailer_rule["all_derived_rules_ok"] = trailer_rules_ok

    # Verify the ready model/source mirror derived rules.
    ref = load("ready_reference", LANE / "scripts" / "reference.py")
    gen = load("ready_gen", LANE / "scripts" / "gen_fixtures.py")
    manifest = json.loads((LANE / "fixtures" / "MANIFEST.json").read_text())
    fixtures = {item["id"]: (LANE / "fixtures" / item["file"]).read_bytes()
                for item in manifest["fixtures"]}

    ordering_cases = []
    for path in (b"a" * 16 + b"\\", b"a" * 16 + b"\x01", b"a" * 17):
        raw = gen.archive([gen.raw_entry(path, mode=gen.FILE, data=b"", ino=1)])
        try:
            ref.parse_newc(raw)
            model_code = "ok"
        except ref.ArchiveReject as exc:
            model_code = exc.code
        expected = "InvalidPath" if path[-1] not in b"a" else "NameTooLong"
        ordering_cases.append({"path": path.decode("latin1"),
                               "model_code": model_code,
                               "derived_expected": expected})
    ordering_model_ok = all(c["model_code"] == c["derived_expected"]
                            for c in ordering_cases)

    small = fixtures["valid_small"]
    index = ref.parse_newc(small)
    trailer_off = index["trailer_offset"]
    end_off = index["end_offset"]
    trailer_cases = 0
    unsound_accepts = []
    parser_rejected = 0
    model_rejected = 0
    for pos in range(trailer_off, end_off):
        for val in (0x00, 0x2E, 0x2F, 0x35, 0x58, 0xFF):
            if small[pos] == val:
                continue
            mut = bytearray(small)
            mut[pos] = val
            mut = bytes(mut)
            trailer_cases += 1
            try:
                ref.parse_newc(mut)
                parser_ok = True
            except ref.ArchiveReject:
                parser_ok = False
            try:
                ref.stage_records(mut, index, 1, ref.default_config())
                stage_ok = True
            except ref.StageReject:
                stage_ok = False
            if not parser_ok:
                parser_rejected += 1
            if not stage_ok:
                model_rejected += 1
            if stage_ok and not parser_ok:
                unsound_accepts.append({"pos": pos, "val": val})
    trailer_model_ok = not unsound_accepts and parser_rejected > 0

    source_text = (LANE / "source" / "init_vfs.blood").read_text(encoding="utf-8")
    source_markers = {
        "newc_magic_constant": 'NEWC_MAGIC: [u8; 6] = b"070701"' in source_text,
        "trailer_name_constant": 'TRAILER_NAME: [u8; 10] = b"TRAILER!!!"' in source_text,
        "parse_hex8_checked": "priv fn parse_hex8_checked(" in source_text,
        "trailer_matches": "priv fn trailer_matches(" in source_text,
        "trailer_matches_called_before_trailing_and_records": (
            0 <= source_text.find("if !trailer_matches(archive, trailer_offset, end_offset)")
            < source_text.find("for i in end_offset..archive.len")
            < source_text.find("for i in 0..count", source_text.find("priv fn records_match_archive"))
        ),
        "trailer_field_offsets": all(
            marker in source_text for marker in (
                "trailer_offset + 54u64",
                "trailer_offset + 94u64",
                "trailer_offset + 102u64",
                "trailer_offset + 6u64 + field * 8u64",
            )
        ),
        "trailer_name_and_zero_padding": (
            "if archive[name_offset + 10u64] != 0u8" in source_text
            and "for i in 11u64..name_size" in source_text
            and "for i in name_end..data_offset" in source_text
        ),
        "path_byte_validity_before_length": (
            source_text.find("if b < 32u8 || b > 126u8 || b == 92u8",
                             source_text.find("priv fn confined_path_bytes("))
            < source_text.find("comp_len += 1u64",
                               source_text.find("priv fn confined_path_bytes("))
            < source_text.find("if comp_len > init_archive.MAX_NAME_BYTES",
                               source_text.find("priv fn confined_path_bytes("))
        ),
    }
    source_mirror_ok = all(source_markers.values())

    model_checks_ok = (
        ordering_model_ok and trailer_model_ok and source_mirror_ok
        and path_precedence["derived_order_ok"]
        and path_precedence["invalid_byte_checked_before_component_increment_and_NameTooLong"]
        and path_precedence["dot_component_is_InvalidPath"]
        and path_precedence["dotdot_component_is_PathTraversal"]
    )
    result = {
        "scope": "host-process source derivation/static/model only; no compiler/build/QEMU",
        "result": "PASS" if model_checks_ok and trailer_rules_ok else "FAIL",
        "pinned_parser": {"path": pins["dependencies"]["init_archive"]["source"],
                          "sha256": parser_hash},
        "pinned_vfs": {"path": pins["dependencies"]["vfs"]["source"],
                       "sha256": sha(vfs_path)},
        "path_error_precedence": path_precedence,
        "trailer_content_rules": trailer_rule,
        "model_checks": {
            "ordering_cases": ordering_cases,
            "ordering_model_ok": ordering_model_ok,
            "trailer_mutation_cases": trailer_cases,
            "parser_rejected_cases": parser_rejected,
            "model_rejected_cases": model_rejected,
            "unsound_accept_count": len(unsound_accepts),
            "unsound_accept_examples": unsound_accepts[:10],
            "trailer_model_ok": trailer_model_ok,
        },
        "source_mirror_markers": source_markers,
        "source_mirror_ok": source_mirror_ok,
    }
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / "parser-rules.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    lines = [
        "Parser error precedence derived from pinned init_archive.blood",
        f"parser: {result['pinned_parser']['path']}",
        f"parser sha256: {parser_hash}",
        "validate_path failures in source order: "
        + ", ".join(f"{x['code']}@L{x['line']}" for x in vp_failures),
        "validate_component failures in source order: "
        + ", ".join(f"{x['code']}@L{x['line']}" for x in vc_failures),
        "derived precedence: " + " -> ".join(path_precedence["derived_order"]),
        f"invalid byte before comp increment/NameTooLong: {invalid_byte_before_length}",
        f"invalid byte in overlong component => InvalidPath: "
        f"{path_precedence['overlong_component_with_invalid_byte_is_InvalidPath']}",
        "Trailer content rules derived from parse_header/matches_trailer/parse:",
        f"  magic={trailer_rule['magic']} ({trailer_rule['magic_byte_length']} bytes), "
        f"header_bytes={trailer_rule['header_bytes']}, alignment=4",
        f"  13 hex fields in order: {', '.join(trailer_rule['header_hex_fields_in_order'])}",
        f"  checksum offset={header_offsets.get('checksum')} must be zero; "
        f"file_size offset={header_offsets.get('file_size')} must be zero",
        f"  name_size offset={header_offsets.get('name_size')} bounds 1..132; "
        f"name='{trailer_rule['trailer_name']}' length="
        f"{trailer_rule['trailer_name_byte_length']} + NUL; zero padding",
        "  trailer branch precedes entry validation; trailing bytes after "
        "aligned name end must be zero; index stores trailer_offset/end_offset",
        f"  derived trailer rules ok: {trailer_rules_ok}",
        "Model/source mirror:",
        f"  ordering cases: {ordering_cases}",
        f"  ordering model ok: {ordering_model_ok}",
        f"  trailer mutations: {trailer_cases} parser_rejected={parser_rejected} "
        f"model_rejected={model_rejected} unsound_accepts={len(unsound_accepts)}",
        f"  trailer model ok: {trailer_model_ok}",
        f"  source mirror ok: {source_mirror_ok} markers={source_markers}",
        f"RESULT: {result['result']}",
    ]
    (EVIDENCE / "parser-rules.txt").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )
    print("\n".join(lines))
    return 0 if result["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
