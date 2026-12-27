#!/usr/bin/env python3
"""Lightweight read-only static/invariant audit for the fdtable candidate.

Not a Blood compiler/type checker. Checks lane structure, package purity,
delimiter balance, forbidden heap/std/FFI tokens in core/demo, API/test/demo/
primary-source anchors, pinned published VFS identity, baseline snapshot
presence, public-API-only native tests, and clean tree. Writes
evidence/static_audit.{json,txt} when invoked as the owning lane script.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LANE = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import public_paths as pp  # noqa: E402

ROOT = pp.find_checkout_root(HERE)
PUBLISHED_VFS = ROOT / "components" / "vfs" / "vfs.blood"
PUBLISHED_VFS_SHA = "5705fffdab608e36726a835f4b7dc86cb84ba0bbeb7b5bb095031bfcce99d184"

REQUIRED = [
    "package.blood",
    "fdtable.blood",
    "fdtable_tests.blood",
    "demo.blood",
    "blood-lint.json",
    "README.md",
    "AGENTS.md",
    "PRIMARY-SOURCE.md",
    "PROVENANCE.md",
    "REFERENCES.md",
    "INVARIANTS.md",
    "FAILURES.md",
    "STATUS.md",
    "HANDOFF.md",
    "UNREACHABLE.md",
    "test.sh",
    "pins.json",
    "references/propagation_grammar.json",
    "references/standalone_glue.json",
    "scripts/public_paths.py",
    "scripts/static_check.py",
    "scripts/fd_model.py",
    "scripts/oracle.py",
    "scripts/run_fixtures.py",
    "scripts/check_heavy.py",
    "scripts/compile_conventions.py",
    "scripts/unused_bindings_check.py",
    "scripts/demo_contract.py",
    "scripts/native_assertions.py",
    "scripts/negative_controls.py",
    "scripts/make_pins.py",
    "scripts/make_reference.py",
    "scripts/make_standalone_reference.py",
    "scripts/reconcile_runtime.py",
    "scripts/standalone_glue.py",
    "scripts/stage.py",
    "scripts/verify.py",
    "scripts/privacy_check.py",
    "scripts/check_paths.py",
    "scripts/evidence_check.py",
    "scripts/repro_check.py",
    "scripts/preserve_inputs.py",
    "tests/test_fdtable.py",
    "fixtures/regressions.json",
    "fixtures/ownership_regressions.json",
    "evidence/earliest_failures.txt",
    "evidence/source-correction.diff",
    "evidence/pre_correction/fd_model_baseline.py",
    "evidence/pre_correction/fdtable_baseline.blood",
    "evidence/warm-only/README.md",
    "evidence/warm-only/heavy_run.txt",
    "evidence/warm-only/heavy_run.rc",
    "evidence/warm-only/heavy_preflight.txt",
    "evidence/warm-only/heavy_preflight.rc",
    "evidence/warm-only/heavy_pre_manifest.sha256",
    "evidence/warm-only/heavy_post_manifest.sha256",
    "evidence/warm-only/heavy_cleanup.txt",
    "evidence/warm-only/heavy_result.json",
    "evidence/warm-only/heavy_result.txt",
    "evidence/independent-repro/README.md",
    "evidence/independent-repro/heavy_run.txt",
    "evidence/independent-repro/heavy_run.rc",
    "evidence/independent-repro/heavy_preflight.txt",
    "evidence/independent-repro/heavy_preflight.rc",
    "evidence/independent-repro/heavy_pre_manifest.sha256",
    "evidence/independent-repro/heavy_post_manifest.sha256",
    "evidence/independent-repro/precheck.json",
    "evidence/independent-repro/precheck.txt",
    "evidence/independent-repro/vm_identities.json",
    "evidence/independent-repro/vm_identities.txt",
    "evidence/independent-repro/log_comparison.json",
    "evidence/independent-repro/log_comparison.txt",
    "evidence/independent-repro/repro_result.json",
    "evidence/independent-repro/repro_result.txt",
    "evidence/independent-repro/post_run_check.txt",
    "evidence/independent-repro/repro_pins.json",
    "provenance/manifests/REPRO-PRESERVED-ORIGINAL.sha256",
    "provenance/manifests/REVIEWED-LANE.sha256",
    "provenance/manifests/REVIEWED-INPUTS.sha256",
    "provenance/manifests/RUNTIME.sha256",
    "provenance/manifests/PRE-PROPAGATION.sha256",
    "provenance/manifests/FAILED-TESTED.sha256",
    "provenance/public-manifests/REVIEWED-LANE.sha256",
    "provenance/public-manifests/REVIEWED-INPUTS.sha256",
    "provenance/public-manifests/RUNTIME.sha256",
    "provenance/public-manifests/PRE-PROPAGATION.sha256",
    "provenance/public-manifests/FAILED-TESTED.sha256",
    "provenance/reviewed-lane/fdtable.blood",
    "provenance/reviewed-lane/fdtable_tests.blood",
    "provenance/reviewed-lane/demo.blood",
    "provenance/reviewed-inputs/components/vfs/vfs.blood",
    "provenance/failed-tested/demo.blood",
    "provenance/failed-tested/heavy_run.log",
    "provenance/runtime/REPORT.md",
    "provenance/runtime/correction-source.patch",
    "provenance/runtime/heavy-run.log",
    "provenance/pre-propagation/fdtable.blood",
    "provenance/pre-propagation/fdtable_tests.blood",
]

EXPECTED_TESTS = [
    "config bounds open close least descriptor and backing handle release",
    "dup shares offset and refs while close-on-exec stays per descriptor",
    "dup chooses lowest free and close releases only the last reference",
    "dup2 overwrites target atomically and invalid source preserves target",
    "dup3 validates flags same descriptor and target generation",
    "F_DUPFD searches minimum and validates source range and capacity",
    "FD_CLOEXEC masks unknown bits and stays per descriptor",
    "exec closes only cloexec and releases orphaned OFD handles",
    "exec releases shared all-cloexec OFD once and keeps noncloexec",
    "attach rejects duplicate VFS handle and independent OFDs do not share offset",
    "backing VFS revocation is reported by audit and fails closed",
    "generation reuse stale tokens refcounts and audit stay consistent",
    "dup2 and dup3 over the same OFD preserve refs and apply per-fd cloexec",
    "dup2 revoked target fails closed before table or VFS mutation",
    "exec preflights revoked backing before any teardown mutation",
    "failed open and attach preserve live VFS handle ownership",
]
TEST_TOKENS = {
    EXPECTED_TESTS[0]: ["FdTable.new", "InvalidPrincipal", "InvalidConfig", "open(", "close(", "audit("],
    EXPECTED_TESTS[1]: ["dup(", "cloexec", "set_offset", "advance_offset", "OffsetOverflow", "audit("],
    EXPECTED_TESTS[2]: ["counts().handles", "dup(", "BadFd", "StaleFd", "generation() == 3u64", "audit("],
    EXPECTED_TESTS[3]: ["dup2(", "StaleFd", "BadFd", "FD_CLOEXEC", "audit("],
    EXPECTED_TESTS[4]: ["dup3(", "InvalidArgument", "InvalidFlags", "BadFd", "O_CLOEXEC", "audit("],
    EXPECTED_TESTS[5]: ["dup_fd(", "DescriptorLimit", "InvalidArgument", "StaleFd", "FD_CLOEXEC"],
    EXPECTED_TESTS[6]: ["set_fd_flags", "get_fd_flags", "255u64", "BadFd", "StaleFd", "audit("],
    EXPECTED_TESTS[7]: ["exec(", "closed_fds == 2u64", "released_ofds == 1u64", "audit("],
    EXPECTED_TESTS[8]: ["exec(", "closed_fds == 2u64", "released_ofds == 1u64", "exec(", "audit("],
    EXPECTED_TESTS[9]: ["attach(", "HandleAlreadyOpen", "OpenFileLimit", "audit("],
    EXPECTED_TESTS[10]: ["BackingHandleInvalid", "RevokedHandle", "audit("],
    EXPECTED_TESTS[11]: ["close(", "BadFd", "StaleFd", "ofd.slot()", "audit("],
    EXPECTED_TESTS[12]: ["dup2(", "dup3(", "StaleFd", "cloexec", "audit("],
    EXPECTED_TESTS[13]: ["dup2(", "RevokedHandle", "BackingHandleInvalid", "fd_count() == 2u64", "audit("],
    EXPECTED_TESTS[14]: ["exec(", "RevokedHandle", "cloexec_count() == 1u64", "audit("],
    EXPECTED_TESTS[15]: ["OpenFileLimit", "attach(", "counts().handles", "audit("],
}

PRIVATE_TEST_TOKENS = [
    r"\.fds\b", r"\.ofds\b", r"\bopen_fds\b", r"\blive_ofds\b",
    r"\bFdSlot\b", r"\bOfdSlot\b", r"\bzero_ofd\b", r"\bzero_handle\b",
    r"\brequire_fd\b", r"\breplace_target\b", r"\bnext_generation\b",
]


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def strip_comments(text: str) -> str:
    out = []
    in_block = False
    for line in text.splitlines():
        buf = ""
        i = 0
        while i < len(line):
            if in_block:
                if line[i:i + 2] == "*/":
                    in_block = False
                    i += 2
                elif line[i:i + 2] == "/*":
                    i += 2
                else:
                    i += 1
            elif line[i:i + 2] == "/*":
                in_block = True
                i += 2
            elif line[i:i + 2] == "//":
                break
            else:
                buf += line[i]
                i += 1
        out.append(buf)
    return "\n".join(out)


def strip_comments_strings(text: str) -> str:
    out = []
    i = 0
    n = len(text)
    while i < n:
        if text[i:i + 2] == "//":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if text[i] == '"':
            out.append('"')
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            out.append('"')
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def check_balance(path: Path, text: str) -> list[str]:
    cleaned = strip_comments_strings(text)
    pairs = {"}": "{", "]": "[", ")": "("}
    stack: list[str] = []
    in_string = False
    i = 0
    while i < len(cleaned):
        ch = cleaned[i]
        if in_string:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[(":
            stack.append(ch)
        elif ch in ")]}":
            if not stack or stack[-1] != pairs[ch]:
                return [f"{path.name}: unmatched closing {ch!r}"]
            stack.pop()
        i += 1
    if in_string:
        return [f"{path.name}: unterminated string"]
    if stack:
        return [f"{path.name}: unclosed delimiters {''.join(stack)}"]
    return []


def mask_comments(text: str) -> str:
    out = []
    ins = False
    i = 0
    while i < len(text):
        c = text[i]
        if ins:
            out.append(c)
            if c == "\\" and i + 1 < len(text):
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                ins = False
            i += 1
            continue
        if c == '"':
            ins = True
            out.append(c)
            i += 1
            continue
        if text[i:i + 2] == "//":
            while i < len(text) and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def test_blocks(text: str):
    code = mask_comments(text)
    out = []
    for m in re.finditer(r'(?m)^test "([^"]+)"\s*\{', code):
        i = m.end() - 1
        depth = 0
        ins = False
        while i < len(code):
            c = code[i]
            if ins:
                if c == "\\":
                    i += 2
                    continue
                if c == '"':
                    ins = False
            else:
                if c == '"':
                    ins = True
                elif c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        break
            i += 1
        out.append((m.group(1), text[m.start():i + 1]))
    return out


def check_lane(lane: Path):
    lane = Path(lane)
    errors = []
    checks = {}
    for rel in REQUIRED:
        if not (lane / rel).is_file():
            errors.append(f"missing required file: {rel}")
    checks["required_files_present"] = not any(e.startswith("missing required") for e in errors)

    if not PUBLISHED_VFS.is_file():
        errors.append("published components/vfs/vfs.blood missing")
    else:
        got = sha_bytes(PUBLISHED_VFS.read_bytes())
        if got != PUBLISHED_VFS_SHA:
            errors.append(f"published components/vfs/vfs.blood changed: {got}")
    snap_vfs = lane / "provenance/reviewed-inputs/components/vfs/vfs.blood"
    if snap_vfs.is_file() and sha_bytes(snap_vfs.read_bytes()) != PUBLISHED_VFS_SHA:
        errors.append("preserved reviewed vfs.blood snapshot hash mismatch")
    checks["pinned_vfs_identity"] = PUBLISHED_VFS.is_file() and sha_bytes(PUBLISHED_VFS.read_bytes()) == PUBLISHED_VFS_SHA

    pkg = lane / "package.blood"
    if pkg.is_file():
        text = pkg.read_text(encoding="utf-8")
        for token in ("name: \"fdtable\"", "entry: \"fdtable.demo.main\"", "caps: []", "Ffi { symbols: [] }"):
            if token not in text:
                errors.append(f"package.blood missing {token!r}")
    checks["package_pure"] = not any("package.blood" in e for e in errors)

    bloods = ["fdtable.blood", "fdtable_tests.blood", "demo.blood", "package.blood"]
    for name in bloods:
        path = lane / name
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        errors.extend(check_balance(path, text))
        if "\t" in text:
            errors.append(f"{name}: tab character found")
        cleaned = strip_comments_strings(text)
        if re.search(r"\blet\s+mut\b", cleaned):
            errors.append(f"{name}: `let mut` is outside pinned Blood style")

    core = lane / "fdtable.blood"
    if core.is_file():
        text = core.read_text(encoding="utf-8")
        cleaned = strip_comments_strings(text)
        forbidden = [
            (r"\bstd\.", "std service reference"),
            (r"\bVec\b", "Vec/heap type"),
            (r"\bBox\b", "Box/heap type"),
            (r"\bString\b", "String/heap type"),
            (r"\buse\b", "use import"),
            (r"\bextern\b", "extern/FFI"),
            (r"\bsyscall\b", "host syscall"),
            (r"\blibc\b", "libc reference"),
            (r"\bunsafe\b", "unsafe"),
            (r"\basm\b", "assembly"),
            (r"\bstatic\b", "writable static state"),
            (r"\balloc\b", "allocator"),
            (r"#\[", "attribute"),
            (r'^\s*test\s+"', "test syntax in core"),
            (r"\bassert\b", "test assert in core"),
        ]
        for pattern, label in forbidden:
            if re.search(pattern, cleaned, re.MULTILINE):
                errors.append(f"fdtable.blood: forbidden {label} ({pattern})")
        anchors = [
            "namespace fdtable;",
            "pub const MAX_FDS: u64 = 16u64;",
            "pub const MAX_OFDS: u64 = 16u64;",
            "pub const O_CLOEXEC: u64 = 524288u64;",
            "pub const FD_CLOEXEC: u64 = 1u64;",
            "pub enum FdError {",
            "pub struct FdTable {",
            "pub fn FdTable.new(",
            "pub fn FdTable.open(",
            "pub fn FdTable.attach(",
            "pub fn FdTable.dup(",
            "pub fn FdTable.dup2(",
            "pub fn FdTable.dup3(",
            "pub fn FdTable.dup_fd(",
            "pub fn FdTable.close(",
            "pub fn FdTable.get_fd_flags(",
            "pub fn FdTable.set_fd_flags(",
            "pub fn FdTable.offset(",
            "pub fn FdTable.set_offset(",
            "pub fn FdTable.advance_offset(",
            "pub fn FdTable.exec(",
            "pub fn FdTable.audit(",
            "let masked = flags & FD_CLOEXEC",
            "if flags != 0u64 && flags != O_CLOEXEC",
            "if current == U64_MAX {",
            "fail FdError.GenerationExhausted",
            "store.open_path(t.owner, dir, path, policy, rights)?",
            "store.close_handle(t.owner, ofd_rec.handle)?",
            "store.handle_info(t.owner, t.ofds[ofd_idx].handle)?",
            "let _ = store.handle_info(t.owner, old_rec.handle)?",
            "replace_target(mut t, mut store, loc.ofd_idx, source_ofd, new_number, false)?",
            "replace_target(mut t, mut store, loc.ofd_idx, source_ofd, new_number, set_cloexec)?",
            "if old.number == new_number {",
            "fail FdError.InvalidArgument",
            "fail FdError.HandleAlreadyOpen",
            "fail FdError.OffsetOverflow",
        ]
        for anchor in anchors:
            if anchor not in text:
                errors.append(f"fdtable.blood: missing anchor {anchor!r}")
        if re.search(r"if !same \{\s*let old_rec = t\.ofds\[old_ofd_idx\]\s*if old_rec\.refs == 1u64",
                     text, re.DOTALL):
            errors.append("fdtable.blood: old target backing preflight still gated on refs==1")
        # Exec preflight loop must precede any close_handle call.
        exec_pos = text.find("pub fn FdTable.exec(")
        if exec_pos >= 0:
            exec_body = text[exec_pos:text.find("pub fn FdTable.audit(", exec_pos)]
            preflight = exec_body.find("store.handle_info")
            close = exec_body.find("store.close_handle")
            if not (0 <= preflight < close):
                errors.append("fdtable.blood: exec backing preflight does not precede close_handle")
    checks["core_purity_anchors_preflight_order"] = not any(
        e.startswith("fdtable.blood:") for e in errors)

    tests = lane / "fdtable_tests.blood"
    if tests.is_file():
        text = tests.read_text(encoding="utf-8")
        blocks = test_blocks(text)
        names = [n for n, _ in blocks]
        if names != EXPECTED_TESTS:
            errors.append(f"fdtable_tests.blood: test names/order mismatch: {names}")
        for name, body in blocks:
            for token in TEST_TOKENS.get(name, []):
                if token not in body:
                    errors.append(f"fdtable_tests.blood: test {name!r} missing token {token!r}")
            if "audit(" not in body:
                errors.append(f"fdtable_tests.blood: test {name!r} lacks audit assertion")
        test_code = strip_comments(text)
        for pat in PRIVATE_TEST_TOKENS:
            if re.search(pat, test_code):
                errors.append(f"fdtable_tests.blood: private-state/backdoor token {pat}")
        if "set_fd_flags(mut t" in text:
            errors.append("fdtable_tests.blood: malformed receiver passed to set_fd_flags")
        if "})?" not in test_code:
            errors.append("fdtable_tests.blood: base_vfs tail call lacks explicit ? propagation")
    checks["native_tests_public_and_complete"] = not any(
        e.startswith("fdtable_tests.blood:") for e in errors)

    demo = lane / "demo.blood"
    if demo.is_file():
        text = demo.read_text(encoding="utf-8")
        cleaned = strip_comments_strings(text)
        for token in (
            "namespace fdtable.demo;",
            "pub fn main() -> u8",
            "priv fn run() -> () fails { fdtable.FdError, vfs.VfsError }",
            "priv fn run_checked() -> () fails { fdtable.FdError }",
            "let outcome: () = try {",
            "let demo_name: [u8; 1] = [102u8]",
            "store.create_file(owner, root, demo_name)?",
            "vfs.Path.from_bytes(demo_name)?",
            "match (try run_checked())",
            "fdtable.FD_CLOEXEC",
        ):
            if token not in text:
                errors.append(f"demo.blood: missing token {token!r}")
        if "match (try run())" in text:
            errors.append("demo.blood: multi-failure match (try run()) forbidden")
        for pattern, label in (
            (r"\bstd\.", "std"), (r"\bVec\b", "Vec"), (r"\bBox\b", "Box"),
            (r"\bString\b", "String"), (r"\bextern\b", "extern"), (r"\bsyscall\b", "syscall"),
            (r"\blibc\b", "libc"), (r"^\s*test\s+\"", "test syntax"),
        ):
            if re.search(pattern, cleaned, re.MULTILINE):
                errors.append(f"demo.blood: forbidden {label} ({pattern})")
        if re.search(r"\[\s*\]", cleaned):
            errors.append("demo.blood: empty slice literal outside guest-core convention")
        if re.search(r'(?<![A-Za-z0-9_])b"', cleaned):
            errors.append("demo.blood: direct byte literal risks temporary str type glue (F19)")
    checks["demo_no_std_single_failure_main"] = not any(
        e.startswith("demo.blood:") for e in errors)

    primary = lane / "PRIMARY-SOURCE.md"
    if primary.is_file():
        text = primary.read_text(encoding="utf-8")
        for anchor in (
            "dup(2)", "dup2(2)", "dup3", "close(2)", "fcntl(2)", "F_DUPFD",
            "F_DUPFD_CLOEXEC", "F_GETFD", "F_SETFD", "open(2)", "fork(2)",
            "execve(2)", "getrlimit(2)", "RLIMIT_NOFILE",
            "a79543c10b2022bbe6bc557a4c2f945f3b959e9e",
            "fs/file.c", "fs/fcntl.c", "fs/open.c", "fs/exec.c",
            "ksys_dup3", "f_dupfd", "do_dup2", "set_close_on_exec(fd, argi & FD_CLOEXEC)",
        ):
            if anchor not in text:
                errors.append(f"PRIMARY-SOURCE.md: missing source anchor {anchor!r}")
    testsh = lane / "test.sh"
    if testsh.is_file():
        sh = testsh.read_text(encoding="utf-8")
        for token in (
            "scripts/check_heavy.py selftest",
            'scripts/check_heavy.py" check "$WORK/check.log"',
            'scripts/check_heavy.py" lint "$WORK/lint.log"',
            'scripts/check_heavy.py" list "$WORK/test-list.log"',
            'scripts/check_heavy.py" vm "$WORK/vm.log"',
            'scripts/check_heavy.py" demo "$WORK/demo.log" --binary "$WORK/fdtable-demo-x64"',
            "scripts/standalone_glue.py",
            "scripts/make_standalone_reference.py --check",
            "fdtable-demo-x64-rebuild",
            "demo_hash",
            "rebuild_hash",
            "sha256sum fdtable-demo-x64",
        ):
            if token not in sh:
                errors.append(f"test.sh: missing heavy-output/hash enforcement token {token!r}")
    checks["heavy_output_and_hash_enforcement_anchors"] = not any(
        e.startswith("test.sh:") for e in errors)
    ref = lane / "references/propagation_grammar.json"
    if not ref.is_file():
        errors.append("references/propagation_grammar.json missing")
    checks["propagation_grammar_reference_present"] = ref.is_file()
    glue_ref = lane / "references/standalone_glue.json"
    if not glue_ref.is_file():
        errors.append("references/standalone_glue.json missing")
    checks["standalone_glue_reference_present"] = glue_ref.is_file()
    checks["primary_source_anchors"] = not any(
        e.startswith("PRIMARY-SOURCE.md:") for e in errors)

    for path in lane.rglob("*"):
        rel = path.relative_to(lane)
        if path.is_dir() and path.name == "__pycache__":
            errors.append(f"generated __pycache__ present: {rel}")
        if path.is_file() and path.suffix in {".o", ".so", ".a", ".pyc"}:
            errors.append(f"generated binary present: {rel}")
        if path.is_symlink():
            errors.append(f"symlink present: {rel}")
    tmp = lane / "tmp"
    if tmp.exists() and any(tmp.iterdir()):
        errors.append(f"uncleaned lane tmp files: {[p.name for p in tmp.iterdir()]}")
    checks["clean_tree_no_symlinks_or_clutter"] = not any(
        ("clutter" in e or "__pycache__" in e or "generated binary" in e
         or "symlink present" in e or "unclean" in e) for e in errors)
    checks["ok"] = not errors
    payload = {
        "schema": 1,
        "scope": "host-static fdtable lane/purity/anchor/pin audit; not a Blood compiler check",
        "ok": not errors,
        "checks": checks,
        "errors": errors,
        "source_sha256": {
            name: sha_bytes((lane / name).read_bytes())
            for name in bloods if (lane / name).is_file()
        },
        "published_vfs_sha256": PUBLISHED_VFS_SHA,
    }
    lines = [f"{'PASS' if v else 'FAIL'} {k}" for k, v in checks.items() if isinstance(v, bool)]
    lines += [f"ERROR {e}" for e in errors]
    lines.append(f"static-audit: {'PASS' if not errors else 'FAIL'} errors={len(errors)}")
    return payload, lines


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--portable", action="store_true",
                        help="accepted for relocation parity; root discovery is upward")
    parser.add_argument("--lane", type=Path, default=None)
    parser.add_argument("--no-evidence", action="store_true")
    args = parser.parse_args(argv)
    lane = (args.lane or LANE).resolve()
    payload, lines = check_lane(lane)
    text = "\n".join(lines) + "\n"
    if not args.no_evidence:
        ev = lane / "evidence"
        ev.mkdir(parents=True, exist_ok=True)
        (ev / "static_audit.json").write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (ev / "static_audit.txt").write_text(text, encoding="utf-8")
    print(text, end="")
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
