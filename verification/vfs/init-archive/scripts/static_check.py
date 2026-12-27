#!/usr/bin/env python3
"""Lightweight static audit for team-init-vfs-ready (no compiler/build/QEMU).

Checks pure-source hygiene, pinned read-only inputs, portable stage identity,
fixture/manifest determinism, native fixture/error pairing, atomic-staging
contract markers, documentation non-claims, and scratch cleanliness. It does
not type-check or execute Blood code.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from root import find_checkout_root  # noqa: E402

BASE = Path(__file__).resolve().parent.parent
ROOT = find_checkout_root(BASE)
SRC = BASE / "source"
FIX = BASE / "fixtures"
STAGE = BASE / "stage"

FORBIDDEN = re.compile(
    r"\b(Vec|Box|String|Map|Set|malloc|unsafe|extern|syscall|asm|ffi|include_str|include_bytes)\b"
    r"|\bstd\."
    r"|\blibc\b"
)
PUBLIC_FUNC = re.compile(r"^pub\s+fn\s+([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)?)\s*\(")
TOP_FN = re.compile(r"^fn\s")


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def strip_comments_and_strings(text: str) -> str:
    out = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == '"':
            out.append('"')
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                elif text[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            out.append('"')
            continue
        out.append(c)
        i += 1
    return "".join(out)


def check_delimiters(path: Path) -> list[str]:
    text = strip_comments_and_strings(path.read_text(encoding="utf-8"))
    pairs = {")": "(", "]": "[", "}": "{"}
    stack: list[str] = []
    errors: list[str] = []
    line = 1
    for ch in text:
        if ch == "\n":
            line += 1
        elif ch in "([{":
            stack.append(ch)
        elif ch in ")]}":
            if not stack or stack.pop() != pairs[ch]:
                errors.append(f"{path.name}:{line}: unmatched {ch}")
                break
    if stack and not errors:
        errors.append(f"{path.name}: unclosed delimiters")
    return errors


def word_count(path: Path) -> int:
    return len(re.findall(r"\S+", path.read_text(encoding="utf-8")))


def main() -> int:
    errors: list[str] = []
    checks: list[str] = []

    def check(ok: bool, msg: str) -> None:
        if ok:
            checks.append(f"PASS {msg}")
        else:
            errors.append(f"FAIL {msg}")

    required = [
        "STATUS.md", "REPORT.md", "README.md", "HANDOFF.md", "REVIEW.md",
        "PROVENANCE.md", "CAUSES.md", "evidence/lightweight.txt",
        "evidence/ready-verification.txt", "evidence/privacy-controls.txt",
        "evidence/differential.json", "evidence/differential-run.txt",
        "evidence/findings.json", "evidence/findings.txt",
        "evidence/parser-rules.json", "evidence/parser-rules.txt",
        "evidence/regeneration.json", "evidence/regeneration.txt",
        "evidence/native-test-discovery.json",
        "evidence/native-test-discovery.txt",
        "evidence/runtime-binding.json",
        "evidence/runtime-run1/status.txt",
        "evidence/runtime-run1/build.log",
        "evidence/runtime-run2/status.txt",
        "evidence/runtime-run2/test-vm.log",
        "evidence/runtime-run2/standalone.txt",
        "pins.json",
        "inputs/init_archive.blood", "inputs/vfs.blood",
        "inputs/frozen/fix/reference.py",
        "inputs/frozen/fix/init_vfs.blood",
        "inputs/frozen/fix/run_gated.sh",
        "inputs/frozen/fix-stage/stage.json",
        "inputs/frozen/final/run_gated.sh",
        "evidence/preserved/team-init-vfs-REVIEW.md",
        "evidence/preserved/team-init-vfs-fix-REVIEW.md",
        "evidence/preserved/fix-reproduction.json",
        "evidence/preserved/fix-reproduction.txt",
        "evidence/preserved/final-review-differential.json",
        "evidence/preserved/final-review-differential-run.txt",
        "source/package.blood", "source/init_vfs.blood",
        "source/init_vfs_tests.blood", "source/init_vfs_fixtures.blood",
        "source/demo.blood", "source/blood-lint.json", "source/pins.json",
        "fixtures/MANIFEST.json", "fixtures/MANIFEST.sha256",
        "scripts/root.py", "scripts/gen_fixtures.py", "scripts/reference.py",
        "scripts/stage.py", "scripts/static_check.py",
        "scripts/independent_oracle.py", "scripts/differential.py",
        "scripts/parser_rules.py", "scripts/reproduce_findings.py",
        "scripts/privacy_scan.py", "scripts/regenerate.py",
        "scripts/native_test_discovery.py", "scripts/verify_ready.py",
        "scripts/make_pins.py", "scripts/check.sh", "scripts/run_gated.sh",
        "tests/test_init_vfs.py", "tests/test_ready.py",
        "tests/test_source_regressions.py", "tests/test_runner_guards.py",
        "stage/.team-init-vfs-public-stage", "stage/stage.json",
        "stage/MANIFEST.sha256",
        "stage/package/package.blood", "stage/package/init_vfs.blood",
        "stage/package/init_vfs_tests.blood",
        "stage/package/init_vfs_fixtures.blood",
        "stage/package/demo.blood", "stage/package/blood-lint.json",
        "stage/package/init_archive.blood", "stage/package/vfs.blood",
    ]
    missing = [r for r in required if not (BASE / r).is_file()]
    check(not missing, f"required lane files present (missing={missing})")
    if errors:
        print("\n".join(errors))
        return 1

    blood_files = [
        SRC / "init_vfs.blood",
        SRC / "init_vfs_tests.blood",
        SRC / "init_vfs_fixtures.blood",
        SRC / "demo.blood",
    ]
    for path in blood_files:
        errs = check_delimiters(path)
        check(not errs, f"balanced delimiters: {path.name}" + (f" ({errs})" if errs else ""))

    core_text = (SRC / "init_vfs.blood").read_text(encoding="utf-8")
    tests_text = (SRC / "init_vfs_tests.blood").read_text(encoding="utf-8")
    generated_text = (SRC / "init_vfs_fixtures.blood").read_text(encoding="utf-8")
    demo_text = (SRC / "demo.blood").read_text(encoding="utf-8")
    package_text = (SRC / "package.blood").read_text(encoding="utf-8")
    lint_text = (SRC / "blood-lint.json").read_text(encoding="utf-8")

    for path, text in (
        (SRC / "init_vfs.blood", core_text),
        (SRC / "init_vfs_tests.blood", tests_text),
        (SRC / "init_vfs_fixtures.blood", generated_text),
        (SRC / "demo.blood", demo_text),
    ):
        code = strip_comments_and_strings(text)
        match = FORBIDDEN.search(code)
        check(match is None, f"no heap/std/FFI/syscall tokens: {path.name}"
              + (f" (found {match.group(0)!r})" if match else ""))
        bad_top = [str(i) for i, line in enumerate(text.splitlines(), 1)
                   if TOP_FN.match(line)]
        check(not bad_top, f"top-level functions have pub/priv: {path.name}")

    for path, text in (
        (SRC / "init_vfs.blood", core_text),
        (SRC / "demo.blood", demo_text),
        (SRC / "init_vfs_fixtures.blood", generated_text),
    ):
        check(re.search(r'(?m)^test\s+"', text) is None,
              f"no test syntax in core/demo/generated: {path.name}")
        check(re.search(r"\[\s*\]", strip_comments_and_strings(text)) is None,
              f"no empty slice literal: {path.name}")

    check(re.search(r"\bcaps\s*:\s*\[\s*\]", package_text) is not None,
          "package caps: []")
    check('entry: "init_vfs.demo.main"' in package_text,
          "package entry init_vfs.demo.main")
    check("namespace init_vfs;" in core_text, "core namespace init_vfs")
    check("namespace init_vfs.tests;" in tests_text, "tests namespace init_vfs.tests")
    check("namespace init_vfs.demo;" in demo_text, "demo namespace init_vfs.demo")
    check("namespace init_vfs.fixtures;" in generated_text,
          "generated fixtures namespace init_vfs.fixtures")
    check('"large_copy_struct"' in lint_text and '"unwired_export"' in lint_text,
          "scoped lint allowances present")

    seen: dict[str, int] = {}
    for line_no, line in enumerate(core_text.splitlines(), 1):
        m = PUBLIC_FUNC.match(line)
        if m:
            name = m.group(1)
            if name in seen:
                errors.append(f"FAIL duplicate public function {name} at {line_no}/{seen[name]}")
            seen[name] = line_no
    check(not any("duplicate public" in e for e in errors),
          "unique public core functions")
    for api in ("plan", "stage_records", "stage_archive"):
        check(f"pub fn {api}(" in core_text or f"pub fn init_vfs.{api}(" in core_text,
              f"public adapter API {api}")

    # Atomic staging and bounded import contract markers (source-level only).
    for marker in (
        "StageError.Archive", "StageError.Vfs", "StageError.InvalidRecord",
        "StageError.AuditFailed", "init_archive.parse", "stage_records(",
        "Vfs.new", "required_nodes", "required_handles", "NodeLimit",
        "HandleLimit", "records_match_archive", "find_parent_slot",
        "confined_path_bytes", "confined_component",
        "MAX_ARCHIVE_BYTES", "index.end_offset()", "index.trailer_offset()",
        "trailer_matches", "confined_path_bytes(target",
        "create_dir", "create_file", "create_symlink", "close_handle",
        "StagedVfs",
    ):
        check(marker in core_text, f"core marker {marker}")
    records_start = core_text.find("pub fn stage_records(")
    archive_start = core_text.find("pub fn stage_archive(")
    records_body = core_text[records_start:archive_start] if 0 <= records_start < archive_start else ""
    archive_body = core_text[archive_start:] if archive_start >= 0 else ""
    check(0 <= archive_body.find("init_archive.parse")
          < archive_body.find("stage_records(archive, index, owner, config)?"),
          "parse precedes stage_records call")
    records_def_start = core_text.find("priv fn records_match_archive")
    records_def_end = core_text.find("priv fn last_slash")
    records_def = (
        core_text[records_def_start:records_def_end]
        if 0 <= records_def_start < records_def_end else ""
    )
    check(0 <= records_def.find("MAX_ARCHIVE_BYTES")
          < records_def.find("index.end_offset()")
          < records_def.find("if !trailer_matches(archive, trailer_offset, end_offset)")
          < records_def.find("for i in 0..count"),
          "records_match_archive checks archive bound/extent/trailer before records")
    check(0 <= records_body.find("records_match_archive")
          < records_body.find("vfs.Vfs.new")
          < records_body.find("NodeLimit")
          < records_body.find("HandleLimit")
          < records_body.find("v.create_dir")
          < records_body.find("confined_path_bytes(target")
          < records_body.find("v.create_symlink")
          < records_body.find("v.close_handle")
          < records_body.find("v.audit().count"),
          "records -> capacity -> create -> local snapshot -> close -> audit order")
    check("HandleId.from_parts" not in core_text
          and "NodeRef.from_parts" not in core_text
          and "Vfs.from_parts" not in core_text,
          "no probe constructors in staging adapter")
    check("test \"" not in core_text, "core has no test blocks")

    # Pinned read-only input provenance (bundled portable snapshots).
    pins = json.loads((SRC / "pins.json").read_text(encoding="utf-8"))
    check(set(pins["dependencies"]) == {"init_archive", "vfs"},
          "pins cover corrected init_archive and published vfs")
    for name, pin in pins["dependencies"].items():
        source = (BASE / pin["source"]).resolve()
        check(source.is_relative_to(BASE.resolve())
              and str(pin["source"]).startswith("inputs/"),
              f"pinned input is package-local snapshot: {name}")
        check(source.is_file(), f"pinned input source exists: {name}")
        if source.is_file():
            actual = sha256(source.read_bytes())
            check(actual == pin["sha256"], f"pin hash matches source: {name}")
            staged = STAGE / "package" / f"{name}.blood"
            check(staged.is_file() and staged.read_bytes() == source.read_bytes(),
                  f"staged dependency byte-identical: {name}")
    corrected = (STAGE / "package" / "init_archive.blood").read_text(encoding="utf-8")
    for marker in ("DuplicatePath", "MissingParentDirectory", "UnsupportedType",
                   "HardLinkUnsupported", "ArchivePolicy", "ArchiveIndex"):
        check(marker in corrected, f"corrected archive marker {marker}")
    published = (STAGE / "package" / "vfs.blood").read_text(encoding="utf-8")
    for marker in ("pub fn Vfs.new", "pub fn Vfs.create_dir", "pub fn Vfs.audit"):
        check(marker in published, f"published VFS marker {marker}")

    # Stage byte-current check through the owning script.
    st = subprocess.run(
        [sys.executable, "-B", str(BASE / "scripts" / "stage.py"), "--check"],
        cwd=BASE, capture_output=True, text=True, timeout=30,
    )
    check(st.returncode == 0, "portable stage byte-current"
          + ("" if st.returncode == 0 else f" ({st.stdout.strip()} {st.stderr.strip()})"))

    # Fixture manifest and deterministic generator.
    manifest = json.loads((FIX / "MANIFEST.json").read_text(encoding="utf-8"))
    fixture_names = sorted(p.name for p in FIX.glob("*.newc"))
    manifest_files = sorted(item["file"] for item in manifest["fixtures"])
    check(fixture_names == manifest_files, "manifest lists exactly fixtures/*.newc")
    identity_errors = []
    for item in manifest["fixtures"]:
        if item["file"] != item["id"] + ".newc":
            identity_errors.append(f"file!=id.newc: {item['id']}")
        if item["constant"] != item["id"].upper():
            identity_errors.append(f"constant!=id.upper: {item['id']}")
        if item["expected_ok"] != (item["expected_error"] is None):
            identity_errors.append(f"expected_ok/error mismatch: {item['id']}")
    for label, values in (
        ("id", [item["id"] for item in manifest["fixtures"]]),
        ("file", [item["file"] for item in manifest["fixtures"]]),
        ("constant", [item["constant"] for item in manifest["fixtures"]]),
    ):
        dupes = sorted({v for v in values if values.count(v) > 1})
        if dupes:
            identity_errors.append(f"duplicate {label}: {dupes}")
    check(not identity_errors, f"fixture identity one-to-one (errors={identity_errors})")

    declared_errors = set(re.findall(
        r"\b([A-Z][A-Za-z0-9_]*)\b",
        re.search(r"pub enum ArchiveError \{(.*?)\n\}", corrected, re.S).group(1),
    ))
    outcome_errors = []
    for item in manifest["fixtures"]:
        if item["expected_ok"]:
            if item["expected_error"] is not None:
                outcome_errors.append(f"valid fixture has error: {item['id']}")
        elif not item["expected_error"] or item["expected_error"] not in declared_errors:
            outcome_errors.append(f"malformed fixture error undeclared: {item['id']}")
    for case in manifest["policy_cases"]:
        if not case["expected_error"] or case["expected_error"] not in declared_errors:
            outcome_errors.append(f"policy error undeclared: {case['id']}")
    check(not outcome_errors, f"expected outcomes consistent and typed (errors={outcome_errors})")

    hashes_ok = True
    for item in manifest["fixtures"]:
        path = FIX / item["file"]
        if not path.is_file():
            hashes_ok = False
            continue
        raw = path.read_bytes()
        if len(raw) != item["size"] or sha256(raw) != item["sha256"]:
            hashes_ok = False
    check(hashes_ok, f"fixture bytes/hashes match manifest ({len(manifest_files)} .newc)")
    sha_lines = "".join(
        f"{sha256((FIX / name).read_bytes())}  {name}\n"
        for name in sorted(["MANIFEST.json"] + manifest_files)
    )
    check((FIX / "MANIFEST.sha256").read_text(encoding="utf-8") == sha_lines,
          "fixtures/MANIFEST.sha256 matches fixture files")

    gen = subprocess.run(
        [sys.executable, "-B", str(BASE / "scripts" / "gen_fixtures.py"), "--check"],
        cwd=BASE, capture_output=True, text=True, timeout=30,
    )
    check(gen.returncode == 0, "generator --check reproduces fixtures and Blood constants"
          + ("" if gen.returncode == 0 else f" ({gen.stdout.strip()} {gen.stderr.strip()})"))

    gen_consts = re.findall(r"^pub const ([A-Z0-9_]+): \[u8; (\d+)\] = \[", generated_text, re.M)
    gen_lens = re.findall(r"^pub const ([A-Z0-9_]+)_LEN: u64 = (\d+)u64;", generated_text, re.M)
    manifest_const_sizes = {item["constant"]: item["size"] for item in manifest["fixtures"]}
    gen_errors = []
    if {n for n, _ in gen_consts} != set(manifest_const_sizes) or len(gen_consts) != len(manifest_const_sizes):
        gen_errors.append("constant set/count mismatch")
    for name, size in gen_consts:
        if manifest_const_sizes.get(name) != int(size):
            gen_errors.append(f"constant size mismatch: {name}")
    if {n for n, _ in gen_lens} != set(manifest_const_sizes) or len(gen_lens) != len(manifest_const_sizes):
        gen_errors.append("_LEN set/count mismatch")
    for name, size in gen_lens:
        if manifest_const_sizes.get(name) != int(size):
            gen_errors.append(f"_LEN size mismatch: {name}")
    check(not gen_errors, f"generated fixture constants one-to-one (errors={gen_errors})")

    # Native executable test coverage and exact malformed-fixture pairing.
    tests_code = strip_comments_and_strings(tests_text)
    for item in manifest["fixtures"]:
        const = item["constant"]
        if item["expected_ok"]:
            used = (f"init_vfs.fixtures.{const}" in tests_code
                    or f"init_vfs.fixtures.{const}_LEN" in tests_code)
            if not used:
                errors.append(f"FAIL valid fixture missing from native tests: {const}")
        else:
            pass
    valid_all_used = not any(e.startswith("FAIL valid fixture") for e in errors)
    check(valid_all_used, "all valid fixtures referenced in executable native tests")
    pair_re = re.compile(
        r"rejects_archive_default\(\s*init_vfs\.fixtures\.([A-Z0-9_]+)\s*,\s*"
        r"init_archive\.ArchiveError\.([A-Za-z0-9_]+)\s*,?\s*\)"
    )
    pair_counts: dict[tuple[str, str], int] = {}
    for const, err in pair_re.findall(tests_code):
        pair_counts[(const, err)] = pair_counts.get((const, err), 0) + 1
    malformed = [item for item in manifest["fixtures"] if not item["expected_ok"]]
    expected_pairs = {(item["constant"], item["expected_error"]) for item in malformed}
    unpaired = sorted(f"{c}->{e}" for c, e in expected_pairs if pair_counts.get((c, e), 0) == 0)
    duplicated = sorted(f"{c}->{e}x{n}" for (c, e), n in pair_counts.items() if n > 1)
    unexpected = sorted(f"{c}->{e}" for (c, e) in pair_counts if (c, e) not in expected_pairs)
    check(not unpaired, f"malformed fixtures paired with expected archive errors (unpaired={unpaired})")
    check(not duplicated, f"malformed pairs asserted exactly once (duplicated={duplicated})")
    check(not unexpected, f"no unexpected malformed pairings (unexpected={unexpected})")

    error_markers = [
        "ArchiveError.DuplicatePath", "ArchiveError.MissingParentDirectory",
        "ArchiveError.ParentNotDirectory", "ArchiveError.UnsupportedType",
        "ArchiveError.HardLinkUnsupported", "ArchiveError.SymlinksDisabled",
        "ArchiveError.InvalidPolicy", "ArchiveError.TruncatedHeader",
        "ArchiveError.PathTraversal", "ArchiveError.InvalidPath",
        "VfsError.NodeLimit", "VfsError.HandleLimit",
        "VfsError.InvalidPrincipal", "VfsError.InvalidConfig",
        "VfsError.RevokedHandle", "VfsError.StaleHandle",
        "VfsError.WrongHolder",
        "StageError.InvalidRecord",
    ]
    for marker in error_markers:
        check(marker in tests_code, f"native regression marker {marker}")
    test_names = re.findall(r'^test "([^"]+)"', tests_text, re.M)
    check(len(test_names) == 9 and len(set(test_names)) == len(test_names),
          f"distinct native test blocks ({len(test_names)})")
    test_name_blob = " ".join(test_names).lower()
    for needle in ("retry", "unchanged destination", "capacity", "parent ordering",
                   "duplicate", "unsupported", "symlink", "aliased", "stale probes",
                   "canonical record alias rejections", "extent trailer"):
        check(needle in test_name_blob, f"native regression coverage keyword {needle}")

    # Hygiene, non-claims, documentation limits, scratch cleanliness.
    readme = (BASE / "README.md").read_text(encoding="utf-8")
    handoff = (BASE / "HANDOFF.md").read_text(encoding="utf-8")
    for label, text in (("README", readme), ("HANDOFF", handoff)):
        for marker in (
            "no compiler", "host extraction", "heavy_job.py",
            "atomic", "corrected", "published",
        ):
            check(marker.lower() in text.lower(),
                  f"{label} documents {marker}")
    # Ready-lane consolidation, provenance, findings and privacy safeguards.
    provenance = (BASE / "PROVENANCE.md").read_text(encoding="utf-8")
    causes = (BASE / "CAUSES.md").read_text(encoding="utf-8")
    review = (BASE / "REVIEW.md").read_text(encoding="utf-8")
    for marker in ("UNKNOWN", "authorship", "not established"):
        check(marker in provenance or marker in review,
              f"provenance documents unknown/established boundary: {marker}")
    check("source" in causes.lower() and "harness" in causes.lower(),
          "CAUSES distinguishes source/model from harness issues")
    findings_json = json.loads(
        (BASE / "evidence" / "findings.json").read_text(encoding="utf-8")
    )
    check(findings_json.get("result") == "PASS"
          and len(findings_json["classification_summary"]["source_or_model_issues"]) == 2
          and len(findings_json["classification_summary"]["harness_issues"]) == 1,
          "findings evidence PASS with 2 source + 1 harness classification")
    parser_json = json.loads(
        (BASE / "evidence" / "parser-rules.json").read_text(encoding="utf-8")
    )
    check(parser_json.get("result") == "PASS"
          and parser_json["path_error_precedence"]
          ["invalid_byte_checked_before_component_increment_and_NameTooLong"]
          and parser_json["trailer_content_rules"]["all_derived_rules_ok"],
          "parser-rules evidence derives precedence and trailer rules from parser")
    regen_json = json.loads(
        (BASE / "evidence" / "regeneration.json").read_text(encoding="utf-8")
    )
    check(regen_json.get("result") == "PASS"
          and not regen_json.get("changed_paths"),
          "clean regeneration evidence byte-identical")
    meta_json = json.loads(
        (STAGE / "stage.json").read_text(encoding="utf-8")
    )
    check(meta_json.get("schema") == "team-init-vfs-public-stage-v1",
          "stage schema public")
    check((STAGE / ".team-init-vfs-public-stage").read_text(encoding="utf-8").strip()
          == "team-init-vfs-public-stage isolated portable stage",
          "stage marker public content")
    run_gated = (BASE / "scripts" / "run_gated.sh").read_text(encoding="utf-8")
    for marker in ("privacy_scan.py", "sha256sum -c MANIFEST.sha256",
                   "BLOOD_DEV_STANDALONE=1", "heavy_job.py"):
        check(marker in run_gated, f"gated handoff retains {marker}")
    check("grep -R -n -E" not in run_gated,
          "gated handoff replaced broad host greps with privacy scanner")
    privacy_proc = subprocess.run(
        [sys.executable, "-B", str(BASE / "scripts" / "privacy_scan.py"),
         "--stage-dir", str(STAGE)],
        cwd=BASE, capture_output=True, text=True, timeout=30,
    )
    check(privacy_proc.returncode == 0 and "PRIVACY-SCAN PASS" in privacy_proc.stdout,
          "privacy scanner accepts ready stage")
    check(word_count(BASE / "STATUS.md") <= 90,
          f"STATUS.md <= 90 words ({word_count(BASE / 'STATUS.md')})")
    check(word_count(BASE / "REPORT.md") <= 85,
          f"REPORT.md <= 85 words ({word_count(BASE / 'REPORT.md')})")
    pycache = [str(p.relative_to(BASE)) for p in BASE.rglob("__pycache__")]
    pyc = [str(p.relative_to(BASE)) for p in BASE.rglob("*.pyc")]
    check(not pycache and not pyc,
          f"no Python cache artifacts (dirs={pycache}, files={pyc})")

    if errors:
        for err in errors:
            print(err)
        print(f"RESULT: FAIL ({len(errors)} failed, {len(checks)} passed)")
        return 1
    for line in checks:
        print(line)
    print(f"RESULT: PASS ({len(checks)} lightweight checks; no compiler/build/QEMU)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
