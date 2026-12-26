#!/usr/bin/env python3
"""Strict contract, version-separation, and relaxed-check refusal verification.

Checks only package-contained overlay/fixture pins plus clean published v3/root
files. Fails closed if a guard/assertion/check is relaxed, if a stale/raw scan
path returns, if a historical version is touched, or if v1/v2/v3 pins drift.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import package_lib as pl

PKG = pl.PKG
EXPECTED_PATCH_TARGETS = {
    "toolchain/boot_emit/main.blood",
    "toolchain/boot_emit/x86.blood",
    "toolchain/boot_emit/x86_decode_tests.blood",
    "boot/test.sh",
    "evaluation/bloodos_eval/blood_smoke.py",
    "evaluation/bloodos_eval/x86_code_purity.py",
}
HISTORICAL_FILES = {
    "architecture/check_references.py",
    "verification/boot/v3/verify_static.py",
    "boot/hardening-fixtures/validate_fixtures.py",
    "boot/tests/hardening/make_probe_fixtures.py",
    "toolchain/patches/blood-freestanding.patch",
}
LEGACY_PREFIXES = [0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3]
# Exact source hashes staged by the passing isolated runtime attempt4 run.
ATTEMPT4_OVERLAY_SOURCES = {
    "toolchain/boot_emit/main.blood": "2107671f6c812759c9732350b4ce1addd911e2577b9c05b953485c4712724f99",
    "toolchain/boot_emit/x86.blood": "1e481f0aa5b49783d0bc6a1d9d3166cdb50f9e82a3f0a3d23a81cd85703ffec5",
    "toolchain/boot_emit/x86_decode_tests.blood": "7542b2cdd24cdd6a133b9bb34688ac00eb09a4c639cc29f88bfcf5ba424c3253",
}
ATTEMPT4_SUPPORT_SOURCES = {
    "toolchain/boot_emit/package.blood": "c1a1b4ac90d29437afdc8306886c7ed1c9e2cf4ac32ad4430e9f6a45ce319ec1",
}
EXPECTED_TEST_NAMES = [
    "real jump displacement containing 0f05 decodes as data",
    "valid executable with 0f05 bytes in branch displacement is accepted",
    "0f05 and unsupported bytes inside immediates or displacements are data",
    "actual syscall instructions are rejected at instruction boundaries",
    "direct branch targets into embedded bytes or outside the segment are rejected",
    "unsupported and truncated instructions fail closed",
    "canonical startup tail and freestanding trap stubs are accepted",
    "legacy-prefixed FF15 indirect calls reject as noncanonical",
    "indirect jumps reject while canonical GOT calls record a resolution slot",
    "66-prefixed near branches fail closed as vendor-ambiguous",
    "invalid ModRM forms reject while 8F /0 POP r/m64 is accepted",
    "prefix truncation, maximum length, overlong and prefixed syscalls are exact",
    "cross-RX direct calls validate globally and prefix-sequence targets reject",
]


def table(text: str, name: str) -> list[int]:
    m = re.search(r"const " + name + r": \[u8; \d+\] = \[(.*?)\]", text, re.S)
    if not m:
        raise ValueError(f"missing table {name}")
    return [int(x) for x in re.findall(r"(\d+)u8", m.group(1))]


def check_patch_targets() -> list[str]:
    problems = []
    patches = sorted((PKG / "patches").glob("*.patch"))
    combined_targets = None
    for patch in patches:
        targets = set()
        for line in patch.read_text().splitlines():
            if line.startswith("+++ b/") or line.startswith("--- a/"):
                rel = line[6:].strip()
                if rel != "/dev/null":
                    targets.add(rel)
        if targets & HISTORICAL_FILES:
            problems.append(f"patch touches historical file: {patch.name}: {sorted(targets & HISTORICAL_FILES)}")
        if patch.name == "00-03-integrated.patch":
            combined_targets = targets
            if targets != EXPECTED_PATCH_TARGETS:
                problems.append(f"combined patch target mismatch: {sorted(targets)}")
        elif not targets <= EXPECTED_PATCH_TARGETS:
            problems.append(f"patch target outside active paths: {patch.name}: {sorted(targets - EXPECTED_PATCH_TARGETS)}")
        if patch.name == "03-got-legacy-prefix-guard.patch":
            want = {
                "toolchain/boot_emit/x86.blood",
                "toolchain/boot_emit/x86_decode_tests.blood",
                "evaluation/bloodos_eval/x86_code_purity.py",
            }
            if targets != want:
                problems.append("03 patch target set changed")
    if combined_targets != EXPECTED_PATCH_TARGETS:
        problems.append("combined patch missing or unexpected targets")
    return problems


def check_contract() -> list[str]:
    problems = []
    overlay = PKG / "overlay"
    x86 = (overlay / "toolchain/boot_emit/x86.blood").read_text()
    x86_tests = (overlay / "toolchain/boot_emit/x86_decode_tests.blood").read_text()
    main = (overlay / "toolchain/boot_emit/main.blood").read_text()
    scanner = (overlay / "evaluation/bloodos_eval/x86_code_purity.py").read_text()
    smoke = (overlay / "evaluation/bloodos_eval/blood_smoke.py").read_text()
    boot_test = (overlay / "boot/test.sh").read_text()

    # Blood decoder strict legacy-prefix guard.
    guard = (
        "if modrm_val != 0x15u8 || (pflags & 0x1fu8) != 0u8 {\n"
        "                        return decode_fail(.IndirectBranch, opcode)\n"
        "                    }"
    )
    if guard not in x86:
        problems.append("relaxed/missing Blood legacy-prefix GOT guard")
    if "modrm_reg == 2u8" not in x86:
        problems.append("Blood FF/2 branch missing")
    pref = table(x86, "PREFIX_LUT")
    if len(pref) != 256:
        problems.append("PREFIX_LUT length changed")
    for b in LEGACY_PREFIXES:
        if pref[b] & 0x1F == 0:
            problems.append(f"legacy prefix {b:#x} loses legacy flag bit")
    for b in range(0x40, 0x50):
        if pref[b] & 0x1F:
            problems.append(f"REX {b:#x} sets legacy flag bit")
    if "(pflags & 0xBFu8) | add" not in x86:
        problems.append("REX.W clearing semantics changed")

    # Blood source must use instruction decoding, not raw byte scan.
    if "x86.scan_segment(code, s.vaddr)" not in main:
        problems.append("main.blood does not scan segments with x86.scan_segment")
    if "x86.validate_targets(all_starts, all_targets)" not in main:
        problems.append("main.blood does not globally validate targets")
    if "payload_u64_at(pay, segs, slot)" not in main:
        problems.append("main.blood GOT slot resolution missing")
    if re.search(r"pay\[s\.file_off \+ k\] == 0x0fu8", main):
        problems.append("raw syscall byte loop returned in main.blood")
    needed_reasons = [
        "payload executable segment contains a Linux syscall opcode",
        "ambiguous 66-prefixed near branch (unsupported instruction)",
        "invalid instruction form (unsupported instruction)",
        "unsupported indirect branch",
        "unsupported instruction",
        "truncated instruction",
        "overlong instruction",
        "is not an instruction boundary",
        "is not file-backed in a non-executable segment",
    ]
    for reason in needed_reasons:
        if reason not in main:
            problems.append(f"emitter diagnostic relaxed/missing: {reason}")

    # Blood test file contract + inferred discovery naming.
    names = re.findall(r'(?m)^\s*test\s+"([^"]+)"\s*\{', x86_tests)
    if names != EXPECTED_TEST_NAMES:
        problems.append(f"Blood test declarations changed/missing: {len(names)}")
    if len(re.findall(r"\bassert\b", x86_tests)) != 85:
        problems.append("Blood test assertion count changed/relaxed")
    if "assert scan_tail.instructions == 3u64" not in x86_tests:
        problems.append("startup-tail instruction count correction missing (expected 3u64)")
    if "assert scan_tail.instructions == 4u64" in x86_tests:
        problems.append("stale pre-fix startup-tail instruction count 4u64 present")
    manifest = pl.load_manifest()
    for rel, want in ATTEMPT4_OVERLAY_SOURCES.items():
        p = PKG / "overlay" / rel
        if p.is_symlink() or not p.is_file() or pl.sha_path(p) != want:
            problems.append(f"attempt4 source parity mismatch: {rel}")
    for rel, want in ATTEMPT4_SUPPORT_SOURCES.items():
        got = manifest.get("support_files", {}).get(rel, {}).get("sha256")
        if got != want:
            problems.append(f"attempt4 support source parity mismatch: {rel}")
    if re.search(r"(?m)^\s*skip\b|@skip|#[^\n]*skip", x86_tests):
        problems.append("relaxed/skipped Blood test marker present")
    for marker in (
        'assert s_plain.error is .Ok',
        'assert s_rex.error is .Ok',
        'assert s_67.error is .IndirectBranch',
        'assert s_fs.error is .IndirectBranch',
        'assert s_66.error is .IndirectBranch',
        'assert s_lock.error is .IndirectBranch',
        'assert s_bnd.error is .IndirectBranch',
    ):
        if marker not in x86_tests:
            problems.append(f"Blood GOT-prefix test assertion relaxed/missing: {marker}")

    # Independent Python scanner strict guard.
    if "if modrm_val != 0x15 or (pf & 0x1F):" not in scanner:
        problems.append("independent Python scanner legacy-prefix guard relaxed/missing")
    if 'return 0, "indirect_branch", opcode, None' not in scanner:
        problems.append("independent scanner indirect_branch return missing")
    if 'if op == 0x0F05:' not in scanner or 'return "syscall", starts, direct, slots' not in scanner:
        problems.append("scanner syscall rejection missing")
    if "b\"\\x0f\\x05\"" in scanner or "b'\\x0f\\x05'" in scanner:
        problems.append("raw 0f05 substring matching returned in scanner")
    for key in ("PREFIX_LUT", "OP1_LUT", "MODRM_LUT"):
        if key not in scanner:
            problems.append(f"scanner table missing: {key}")

    # Evaluation validators use independent scanner (no relaxed raw scan).
    if "from . import x86_code_purity" not in smoke:
        problems.append("blood_smoke.py independent scanner import missing")
    if smoke.count("x86_code_purity.scan_segments(") != 3:
        problems.append("blood_smoke.py scanner call sites changed/relaxed")
    if "syscall_opcode_0f05_in_exec_segment_" not in smoke:
        problems.append("evaluation syscall issue name changed")
    if "payload_syscall_opcode_in_exec_segment_" not in smoke:
        problems.append("evaluation payload syscall issue name changed")

    # boot/test.sh strict controls and v3/v2 separation.
    for marker in (
        'OUT="$ROOT/boot/out/v3"',
        'EXPECTED_HASHES="$ROOT/boot/expected-sha256sums.v3"',
        '"$PATCHED_BLOOD" build --dev boot.emit.main -o "$S/boot-emit"',
        "subprocess.run([emitter, path, out]",
        "payload executable segment contains a Linux syscall opcode",
        "emitter rejects syscall opcode with explicit diagnostic",
        "sha256sum -c \"$EXPECTED_HASHES\"",
        "commit staged publication into boot/out/v3",
    ):
        if marker not in boot_test:
            problems.append(f"boot/test.sh strict marker missing: {marker}")
    if "b'\\x0f\\x05' not in seg" in boot_test:
        problems.append("boot/test.sh raw payload purity assertion returned")
    if 'OUT="$ROOT/boot/out"' in boot_test or 'EXPECTED_HASHES="$ROOT/boot/expected-sha256sums"' in boot_test:
        problems.append("boot/test.sh v3/v2 publication path conflated")
    if "bad-syscall.elf" not in boot_test:
        problems.append("boot/test.sh syscall negative control missing")
    return problems


def check_root(root: Path, staged_root: Path | None = None, require_clean: bool = False) -> list[str]:
    problems = []
    manifest = pl.load_manifest()
    for rel, info in manifest["overlay_files"].items():
        base = manifest["base_files"][rel]
        p = root / rel
        if p.is_symlink():
            problems.append(f"root target symlinked: {rel}")
            continue
        if base["exists"]:
            if not p.is_file():
                problems.append(f"root target missing: {rel}")
                continue
            got = pl.sha_path(p)
            if require_clean and got != base["sha256"]:
                problems.append(f"root is not clean published baseline: {rel}")
            elif got not in (base["sha256"], info["sha256"]):
                problems.append(f"root target neither baseline nor overlay pin: {rel}")
        else:
            if require_clean:
                if p.exists():
                    problems.append(f"root new-file baseline unexpectedly present: {rel}")
            elif p.exists() and (not p.is_file() or pl.sha_path(p) != info["sha256"]):
                problems.append(f"root new-file target neither absent nor overlay pin: {rel}")
    if staged_root is not None:
        for rel, info in manifest["overlay_files"].items():
            p = staged_root / rel
            if p.is_symlink() or not p.is_file() or pl.sha_path(p) != info["sha256"]:
                problems.append(f"staged target mismatch: {rel}")
    for section in ("support_files", "historical_controls"):
        for rel, info in manifest.get(section, {}).items():
            p = root / rel
            if p.is_symlink() or not p.is_file():
                problems.append(f"{section} missing/symlinked: {rel}")
                continue
            data = p.read_bytes()
            if pl.sha_bytes(data) != info["sha256"]:
                problems.append(f"{section} hash mismatch: {rel}")
            if info.get("git_blob_sha1") and pl.git_blob_sha1(data) != info["git_blob_sha1"]:
                problems.append(f"{section} blob hash mismatch: {rel}")
    for rel, info in manifest.get("published_files", {}).items():
        p = root / rel
        if p.is_symlink() or not p.is_file() or pl.sha_path(p) != info["sha256"]:
            problems.append(f"published version pin mismatch: {rel}")

    # Version-separated pin file self-consistency.
    version_checks = [
        ("v3", root / "boot/out/v3", root / "boot/expected-sha256sums.v3", "boot/out/v3/SHA256SUMS"),
        ("v2", root / "boot/out", root / "boot/expected-sha256sums", "boot/out/SHA256SUMS"),
        ("v1", root / "boot/out/legacy-v1", root / "boot/out/legacy-v1/SHA256SUMS", None),
    ]
    resolved = {}
    for label, base, expected_file, manifest_file in version_checks:
        try:
            expected = pl.parse_sums(expected_file)
        except Exception as exc:
            problems.append(f"{label} pin file invalid: {exc}")
            continue
        for name, want in expected.items():
            p = base / name
            if p.is_symlink() or not p.is_file() or pl.sha_path(p) != want:
                problems.append(f"{label} artifact pin mismatch: {name}")
        resolved[label] = expected
        if manifest_file:
            mf = root / manifest_file
            if mf.is_file() and pl.parse_sums(mf) != expected:
                problems.append(f"{label} SHA256SUMS differs from expected pin file")
    if resolved.get("v3") == resolved.get("v2"):
        problems.append("v3 and v2 pin sets are not distinct")
    legacy = (root / "boot/out/legacy-v1/kernel-payload.elf")
    if legacy.is_file() and b"\x0f\x05" not in legacy.read_bytes():
        problems.append("legacy-v1 historical syscall tail missing")
    for label, path in (
        ("v2", root / "boot/out/kernel-payload.elf"),
        ("v3", root / "boot/out/v3/kernel-payload.elf"),
    ):
        if path.is_file() and b"\x0f\x05" in path.read_bytes():
            problems.append(f"{label} payload unexpectedly contains raw 0f05 bytes")
    v3_dir = root / "boot/out/v3"
    v2_dir = root / "boot/out"
    if v3_dir.exists() and v3_dir.resolve() == v2_dir.resolve():
        problems.append("v3 output directory aliases v2 output directory")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=None)
    ap.add_argument("--staged-root", default=None)
    ap.add_argument("--require-clean", action="store_true")
    ap.add_argument("--json", action="store_true", dest="as_json")
    ap.add_argument("--log", default=None)
    args = ap.parse_args()
    root = Path(args.root).resolve() if args.root else pl.find_checkout(PKG)
    staged = Path(args.staged_root).resolve() if args.staged_root else None

    result = {"checks": {}, "problems": []}
    pkg_problems = pl.verify_package_pins()
    result["checks"]["package_pins"] = {"pass": not pkg_problems, "problems": pkg_problems[:8]}
    result["problems"].extend(pkg_problems)

    patch_problems = check_patch_targets()
    result["checks"]["patch_separation"] = {"pass": not patch_problems, "problems": patch_problems}
    result["problems"].extend(patch_problems)

    contract = check_contract()
    result["checks"]["strict_contract"] = {"pass": not contract, "problems": contract}
    result["problems"].extend(contract)

    root_problems = check_root(root, staged, args.require_clean)
    result["checks"]["clean_root_and_versions"] = {
        "pass": not root_problems, "problems": root_problems,
    }
    result["problems"].extend(root_problems)

    result["pass"] = not result["problems"]
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.log:
        Path(args.log).write_text(text)
    if args.as_json:
        sys.stdout.write(text)
    else:
        print(
            f"strict_check: pass={result['pass']} "
            f"checks={len(result['checks'])} problems={len(result['problems'])}"
        )
        for p in result["problems"]:
            print(f"FAIL {p}", file=sys.stderr)
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
