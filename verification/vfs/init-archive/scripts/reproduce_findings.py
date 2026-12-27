#!/usr/bin/env python3
"""Reproduce the three findings with exact baseline-vs-corrected failure
evidence and classify source versus harness defects.

Reads frozen fix/final-review lanes and pinned inputs read-only. Writes only
evidence/findings.json and evidence/findings.txt in this lane. Inert synthetic
fixtures only; no compiler, extraction, device, external scratch or delegation.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

sys.path.insert(0, str(Path(__file__).resolve().parent))
from root import find_checkout_root  # noqa: E402

LANE = Path(__file__).resolve().parent.parent
ROOT = find_checkout_root(LANE)
FIX_SNAPSHOT = LANE / "inputs" / "frozen" / "fix"
FINAL_SNAPSHOT = LANE / "inputs" / "frozen" / "final"
FIX_STAGE = LANE / "inputs" / "frozen" / "fix-stage"
EVIDENCE = LANE / "evidence"

PRESERVED_EXPECTED = (
    ("team-init-vfs-REVIEW.md", "frozen team-init-vfs/REVIEW.md",
     "59d4de5f132fc479bd684f49222a2519325a0929c6a2a8dea37f7c733310811c"),
    ("team-init-vfs-fix-REVIEW.md", "frozen team-init-vfs-fix/REVIEW.md",
     "fba12008a34bae8afe2b1dfa6b29eb3d942250a99fc554295045fef8281d592d"),
    ("fix-reproduction.json", "frozen team-init-vfs-fix/evidence/reproduction.json",
     "d9da9d4edcf324d0f1244a8a4af66afc6f353faeed01ed432dcb8be3b8385410"),
    ("fix-reproduction.txt", "frozen team-init-vfs-fix/evidence/reproduction.txt",
     "a14d33da1a8868e1a9cf85780eb69fd0c7f60d5ddc66dd91479579557b7230bd"),
    ("final-review-differential.json",
     "frozen team-init-vfs-final-review/evidence/differential.json",
     "b8c8df502df5aaa08c55cfab30c436b8b976176ea10692514dcc33fcbe147fa4"),
    ("final-review-differential-run.txt",
     "frozen team-init-vfs-final-review/evidence/differential-run.txt",
     "2a24fc098061822d6317c794f22f67c260772d626041250e84305cdd3c252318"),
)


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def parser_outcome(model, raw: bytes, policy=None):
    try:
        idx = model.parse_newc(raw, policy)
        return {"ok": True, "count": idx["count"]}
    except model.ArchiveReject as exc:
        return {"ok": False, "code": exc.code}


def oracle_parse_outcome(model, raw: bytes, policy=None):
    try:
        idx = model.parse_blood(raw, policy)
        return {"ok": True, "count": idx["count"]}
    except model.ArchiveError as exc:
        return {"ok": False, "code": exc.code}


def stage_outcome(model, raw: bytes, index, owner=1, cfg=None):
    try:
        st = model.stage_records(raw, index, owner, cfg or model.default_config())
        return {"ok": True, "entries": st.get("entries", len(index["entries"])),
                "node_count": st.get("node_count"),
                "handle_count": st.get("handle_count")}
    except model.StageReject as exc:
        return {"ok": False, "cause": exc.cause, "code": exc.code}


def main() -> int:
    if not (EVIDENCE / "parser-rules.json").is_file():
        r = subprocess.run(
            [sys.executable, "-B", str(LANE / "scripts" / "parser_rules.py")],
            cwd=LANE, capture_output=True, text=True, timeout=120,
        )
        if r.returncode != 0:
            print(r.stdout + r.stderr)
            return 1
    parser_rules = json.loads(
        (EVIDENCE / "parser-rules.json").read_text(encoding="utf-8")
    )
    fix_ref = load("frozen_fix_reference", FIX_SNAPSHOT / "reference.py")
    ready_ref = load("ready_reference", LANE / "scripts" / "reference.py")
    oracle = load("ready_oracle", LANE / "scripts" / "independent_oracle.py")
    gen = load("ready_gen", LANE / "scripts" / "gen_fixtures.py")
    manifest = json.loads((LANE / "fixtures" / "MANIFEST.json").read_text())
    fixtures = {item["id"]: (LANE / "fixtures" / item["file"]).read_bytes()
                for item in manifest["fixtures"]}

    # Finding 1: parser error-ordering divergence in fix-lane Python model.
    ordering_inputs = [
        ("fixture:long_invalid_component",
         fixtures["long_invalid_component"],
         "InvalidPath"),
        ("generated:a*16+backslash",
         gen.archive([gen.raw_entry(b"a" * 16 + b"\\",
                                    mode=gen.FILE, data=b"", ino=1)]),
         "InvalidPath"),
        ("generated:a*16+0x01",
         gen.archive([gen.raw_entry(b"a" * 16 + b"\x01",
                                    mode=gen.FILE, data=b"", ino=1)]),
         "InvalidPath"),
        ("generated:a*17",
         gen.archive([gen.raw_entry(b"a" * 17,
                                    mode=gen.FILE, data=b"", ino=1)]),
         "NameTooLong"),
    ]
    finding1_cases = []
    for label, raw, expected in ordering_inputs:
        fix_res = parser_outcome(fix_ref, raw)
        ready_res = parser_outcome(ready_ref, raw)
        oracle_res = oracle_parse_outcome(oracle, raw)
        finding1_cases.append({
            "label": label,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "size": len(raw),
            "derived_from_actual_parser_code": expected,
            "baseline_fix_model": fix_res,
            "corrected_ready_model": ready_res,
            "independent_oracle": oracle_res,
            "baseline_failure_reproduced": (
                ready_res.get("code") == expected
                and oracle_res.get("code") == expected
                and (fix_res.get("code") != expected
                     if expected == "InvalidPath"
                     else fix_res.get("code") == expected)
            ),
        })
    # Exact path bytes for the malformed fixture: a*16 + '\' + NUL.
    fixture_path_bytes = b"a" * 16 + b"\\"
    finding1 = {
        "id": "finding-1-parser-error-ordering",
        "classification": "source-or-model-defect",
        "owner": "scripts/reference.py confined_path error precedence",
        "actual_parser_precedence": parser_rules["path_error_precedence"],
        "malformed_path_bytes_repr": repr(fixture_path_bytes),
        "cases": finding1_cases,
        "baseline_failure": (
            "fix-lane reference.parse_newc reports NameTooLong for a 17-byte "
            "component containing an invalid byte; pinned parser checks byte "
            "validity before incrementing component length and reports InvalidPath"
        ),
        "correction": (
            "ready reference.confined_path mirrors pinned validate_path order; "
            "generated fixture long_invalid_component and native regression "
            "assert parser-earliest InvalidPath before invalid VFS settings"
        ),
        "reproduced": (
            all(c["baseline_failure_reproduced"] for c in finding1_cases)
            and any(c["baseline_fix_model"].get("code") !=
                    c["derived_from_actual_parser_code"]
                    for c in finding1_cases)
        ),
    }

    # Finding 2: trailer content not revalidated over borrowed slice.
    sym = fixtures["valid_symlink"]
    fix_sym_index = fix_ref.parse_newc(sym)
    ready_sym_index = ready_ref.parse_newc(sym)
    trailer_off = ready_sym_index["trailer_offset"]
    end_off = ready_sym_index["end_offset"]
    baseline_accept_count = 0
    ready_reject_count = 0
    parser_reject_count = 0
    examples = []
    for pos in range(trailer_off, end_off):
        for val in (0x00, 0x58, 0x2E):
            if sym[pos] == val:
                continue
            mut = bytearray(sym)
            mut[pos] = val
            mut = bytes(mut)
            base_out = stage_outcome(fix_ref, mut, fix_sym_index)
            ready_out = stage_outcome(ready_ref, mut, ready_sym_index)
            parse_after = parser_outcome(ready_ref, mut)
            if base_out["ok"]:
                baseline_accept_count += 1
                if not ready_out["ok"] and ready_out.get("code") == "InvalidRecord":
                    ready_reject_count += 1
                if not parse_after["ok"]:
                    parser_reject_count += 1
                if len(examples) < 10:
                    examples.append({
                        "pos": pos, "val": val,
                        "parser_after_mutation": parse_after,
                        "baseline_fix_stage": base_out,
                        "corrected_ready_stage": ready_out,
                    })
    targeted = []
    small = fixtures["valid_small"]
    fix_small_index = fix_ref.parse_newc(small)
    ready_small_index = ready_ref.parse_newc(small)
    small_trailer = ready_small_index["trailer_offset"]
    for label, pos, val in (
        ("trailer-magic", small_trailer, 0x00),
        ("trailer-name", small_trailer + ready_ref.HEADER_BYTES, 0x58),
        ("trailer-size", small_trailer + 54, 0x31),
        ("trailer-checksum", small_trailer + 102, 0x31),
        ("trailer-padding", small_trailer + 121, 0x58),
    ):
        mut = bytearray(small)
        mut[pos] = val
        mut = bytes(mut)
        base = stage_outcome(fix_ref, mut, fix_small_index)
        ready = stage_outcome(ready_ref, mut, ready_small_index)
        reparsed = parser_outcome(ready_ref, mut)
        targeted.append({
            "label": label, "pos": pos, "val": val,
            "baseline_fix_stage": base,
            "parser_reparse": reparsed,
            "corrected_ready_stage": ready,
            "baseline_failure_reproduced": base["ok"] and not ready["ok"]
            and ready.get("code") == "InvalidRecord",
        })
    fix_source = (FIX_SNAPSHOT / "init_vfs.blood").read_text(encoding="utf-8")
    ready_source = (LANE / "source" / "init_vfs.blood").read_text(encoding="utf-8")
    finding2 = {
        "id": "finding-2-trailer-content-revalidation",
        "classification": "source-or-model-defect",
        "owner": "init_vfs.records_match_archive / reference.records_match_archive trailer revalidation",
        "implemented_trailer_rules": parser_rules["trailer_content_rules"],
        "baseline_fix_source_has_trailer_matches": "trailer_matches" in fix_source,
        "corrected_ready_source_has_trailer_matches": "trailer_matches" in ready_source,
        "mutation_matrix": {
            "fixture": "valid_symlink",
            "trailer_offset": trailer_off,
            "end_offset": end_off,
            "values": [0, 88, 46],
            "baseline_fix_accepted_count": baseline_accept_count,
            "baseline_fix_accepted_parser_rejected_count": parser_reject_count,
            "corrected_ready_rejected_invalid_record_count": ready_reject_count,
            "first_examples": examples,
        },
        "targeted_mutations": targeted,
        "baseline_failure": (
            "fix-lane records_match_archive checks extent and trailing zeros but "
            "not trailer header/name/padding/checksum/file-size content; mutated "
            "trailer slices with a valid index are accepted by fix stage_records "
            "while pinned parser rejects them"
        ),
        "correction": (
            "ready Blood source and reference model revalidate trailer bytes via "
            "trailer_matches/parse_hex8_checked before VFS work as InvalidRecord; "
            "native regressions cover magic/name/file-size/checksum/padding"
        ),
        "reproduced": (
            baseline_accept_count > 0
            and baseline_accept_count == parser_reject_count
            and ready_reject_count == baseline_accept_count
            and all(c["baseline_failure_reproduced"] for c in targeted)
            and "trailer_matches" not in fix_source
            and "trailer_matches" in ready_source
        ),
    }

    # Finding 3: gated handoff host-path grep false positive (harness issue).
    fix_gated = (FIX_SNAPSHOT / "run_gated.sh").read_text(encoding="utf-8")
    filter_gated = (FINAL_SNAPSHOT / "run_gated.sh").read_text(encoding="utf-8")
    fix_grep_line = next(
        line.strip() for line in fix_gated.splitlines()
        if "grep -R" in line and "$LANE/stage" in line
    )
    fix_pattern_match = re.search(r"grep -R -n -E '([^']+)' \"\$LANE/stage\"",
                                  fix_grep_line)
    fix_pattern = fix_pattern_match.group(1) if fix_pattern_match else None
    fix_stage = FIX_STAGE
    proc = subprocess.run(
        ["grep", "-R", "-n", "-E", fix_pattern or "NO_PATTERN", "."],
        cwd=fix_stage, capture_output=True, text=True, timeout=30,
    )
    exact_matches = [line for line in proc.stdout.splitlines() if line.strip()]
    relative_matches = [re.sub(r"^\./", "stage/", line) for line in exact_matches]
    fix_stage_relative_match = relative_matches[0] if relative_matches else None
    sanitized_stdout = "".join(f"{line}\n" for line in relative_matches)
    sanitized_stderr = proc.stderr.replace(str(fix_stage), "<package>")
    # Corrected final-review split grep: stage gets host paths, package gets .bloodos.
    stage_pattern = r"/home/|" + re.escape(str(ROOT))
    reported_stage_pattern = r"/home/|<checkout-root>"
    package_pattern = r"\.bloodos/"
    fix_stage_rel = fix_stage.relative_to(ROOT).as_posix()
    proc_stage = subprocess.run(
        ["grep", "-R", "-n", "-E", stage_pattern, fix_stage_rel],
        cwd=ROOT, capture_output=True, text=True, timeout=30,
    )
    proc_package = subprocess.run(
        ["grep", "-R", "-n", "-E", package_pattern,
         f"{fix_stage_rel}/package"],
        cwd=ROOT, capture_output=True, text=True, timeout=30,
    )
    fix_stage_json = json.loads((fix_stage / "stage.json").read_text())
    finding3 = {
        "id": "finding-3-gated-handoff-grep-false-positive",
        "classification": "harness-or-gate-script-defect",
        "owner": "scripts/run_gated.sh portable stage host-path guard",
        "baseline_fix_grep_line": fix_grep_line,
        "baseline_fix_pattern": fix_pattern,
        "baseline_grep_returncode": proc.returncode,
        "baseline_grep_exact_stdout": sanitized_stdout,
        "baseline_grep_exact_stderr": sanitized_stderr,
        "baseline_grep_stdout_sanitized_relative": True,
        "baseline_match_count": len(exact_matches),
        "baseline_first_match_relative": fix_stage_relative_match,
        "legitimate_stage_json_pin_source": fix_stage_json["dependencies"][
            "init_archive"
        ]["source"],
        "baseline_gate_would_exit": 2 if exact_matches else 0,
        "baseline_failure": (
            "fix-lane run_gated.sh matches '.bloodos/' anywhere under stage/, "
            "including the legitimate checkout-relative pin source recorded in "
            "stage/stage.json, so gated handoff exits 2 before running Blood"
        ),
        "corrected_stage_guard_pattern": reported_stage_pattern,
        "corrected_package_guard_pattern": package_pattern,
        "corrected_grep_on_fix_stage_returncode": proc_stage.returncode,
        "corrected_grep_on_fix_stage_stdout": proc_stage.stdout,
        "corrected_grep_on_fix_package_returncode": proc_package.returncode,
        "corrected_grep_on_fix_package_stdout": proc_package.stdout,
        "corrected_accepts_legitimate_fix_stage": (
            proc_stage.returncode == 1 and proc_package.returncode == 1
        ),
        "source_vs_harness_distinction": (
            "no staged source or model safety rule was changed by this finding; "
            "the false positive was entirely in the gated handoff grep scope"
        ),
        "correction": (
            "ready run_gated.sh rejects host paths across stage/ and rejects "
            "'.bloodos/' only inside stage/package/; package leak guard retained "
            "and strengthened by scripts/privacy_scan.py negative controls"
        ),
        "reproduced": (
            proc.returncode == 0 and len(exact_matches) >= 1
            and proc_stage.returncode == 1 and proc_package.returncode == 1
        ),
    }

    preserved = []
    for name, frozen_label, expected_sha in PRESERVED_EXPECTED:
        copy = EVIDENCE / "preserved" / name
        copy_sha = sha(copy) if copy.is_file() else None
        preserved.append({
            "preserved_file": f"evidence/preserved/{name}",
            "frozen_source": frozen_label,
            "frozen_sha256": expected_sha,
            "preserved_sha256": copy_sha,
            "byte_identical": copy.is_file() and copy_sha == expected_sha,
        })

    all_reproduced = (
        finding1["reproduced"] and finding2["reproduced"] and finding3["reproduced"]
    )
    result = {
        "scope": "host-process/static reproduction only; no compiler/build/QEMU",
        "result": "PASS" if all_reproduced else "FAIL",
        "classification_summary": {
            "source_or_model_issues": [finding1["id"], finding2["id"]],
            "harness_issues": [finding3["id"]],
            "integrated_corrections": [
                "reference.confined_path parser error precedence",
                "long_invalid_component inert fixture and native InvalidPath regression",
                "Blood/model trailer content revalidation (trailer_matches/parse_hex8_checked)",
                "native trailer mutation regressions",
                "run_gated.sh split stage/package host-path privacy guards",
            ],
        },
        "findings": [finding1, finding2, finding3],
        "preserved_failure_evidence": preserved,
        "embedded_review_authorship": (
            "UNKNOWN: preserved REVIEW.md bytes and hashes are established; "
            "authorship and independence are not established and not claimed"
        ),
    }
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / "findings.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    lines = [
        f"Three findings reproduction: {result['result']}",
        "",
        f"[1] {finding1['id']} ({finding1['classification']})",
        f"  malformed path: {finding1['malformed_path_bytes_repr']}",
        f"  actual parser derived precedence: "
        f"{finding1['actual_parser_precedence']['derived_order']}",
    ]
    for case in finding1_cases:
        lines.append(
            f"  {case['label']}: baseline_fix={case['baseline_fix_model']} "
            f"corrected_ready={case['corrected_ready_model']} "
            f"oracle={case['independent_oracle']} "
            f"derived={case['derived_from_actual_parser_code']} "
            f"reproduced={case['baseline_failure_reproduced']}"
        )
    lines += [
        "",
        f"[2] {finding2['id']} ({finding2['classification']})",
        f"  fix source has trailer_matches={finding2['baseline_fix_source_has_trailer_matches']}; "
        f"ready source has trailer_matches={finding2['corrected_ready_source_has_trailer_matches']}",
        f"  valid_symlink trailer mutations: baseline_fix_accepted="
        f"{baseline_accept_count} baseline_parser_rejected="
        f"{parser_reject_count} corrected_ready_rejected="
        f"{ready_reject_count}",
    ]
    for ex in examples[:3]:
        lines.append(
            f"  exact accepted example pos={ex['pos']} val={ex['val']}: "
            f"parser_after={ex['parser_after_mutation']} "
            f"baseline={ex['baseline_fix_stage']} "
            f"corrected={ex['corrected_ready_stage']}"
        )
    for case in targeted:
        lines.append(
            f"  {case['label']}: baseline={case['baseline_fix_stage']} "
            f"parser_reparse={case['parser_reparse']} "
            f"corrected={case['corrected_ready_stage']} "
            f"reproduced={case['baseline_failure_reproduced']}"
        )
    lines += [
        "",
        f"[3] {finding3['id']} ({finding3['classification']})",
        f"  fix gated line: {finding3['baseline_fix_grep_line']}",
        f"  fix grep returncode={finding3['baseline_grep_returncode']} "
        f"match_count={finding3['baseline_match_count']} "
        f"would_exit={finding3['baseline_gate_would_exit']}",
        f"  exact match: {finding3['baseline_first_match_relative']}",
        f"  legitimate stage.json pin source: "
        f"{finding3['legitimate_stage_json_pin_source']}",
        f"  corrected stage grep rc={finding3['corrected_grep_on_fix_stage_returncode']} "
        f"package grep rc={finding3['corrected_grep_on_fix_package_returncode']} "
        f"accepts_fix_stage={finding3['corrected_accepts_legitimate_fix_stage']}",
        "",
        "Preserved exact failure evidence:",
    ]
    for item in preserved:
        lines.append(
            f"  {item['preserved_file']} frozen={item['frozen_source']} "
            f"sha256={item['frozen_sha256']} identical={item['byte_identical']}"
        )
    lines += [
        f"Embedded review authorship: {result['embedded_review_authorship']}",
        f"RESULT: {result['result']}",
    ]
    (EVIDENCE / "findings.txt").write_text("\n".join(lines) + "\n",
                                           encoding="utf-8")
    print("\n".join(lines))
    return 0 if all_reproduced else 1


if __name__ == "__main__":
    raise SystemExit(main())
